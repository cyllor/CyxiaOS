//! Ordinary signed ABI3 client. The frozen classifier is data, and predictions
//! are returned to the caller only. No controller entry point or submit SVC.
#![no_std]
#![no_main]

mod r712_m1_file;
use core::arch::{asm, global_asm};

#[allow(dead_code)]
#[path = "../../crates/control-model/src/abi.rs"]
mod abi;
#[allow(dead_code)]
#[path = "../../crates/control-model/src/model.rs"]
mod model;

// Keep the readback outside Rust frames, below the optional bootstrap.
global_asm!(
    ".section .text.entry,\"ax\"",
    ".global _start",
    "_start:",
    "sub sp, sp, #128",
    "mov x2, sp",
    "b run",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(127)
}

fn call(number: u64, args: [u64; 6]) -> i64 {
    let result: i64;
    // SAFETY: register layout is the ABI3 lifecycle/task/VM calling convention.
    unsafe {
        asm!("svc #0", inlateout("x0") args[0] => result, in("x1") args[1],
             in("x2") args[2], in("x3") args[3], in("x4") args[4], in("x5") args[5],
             in("x8") number, options(nostack));
    }
    result
}

fn exit(code: u64) -> ! {
    call(1, [code, 0, 0, 0, 0, 0]);
    loop {
        call(2, [0; 6]);
    }
}

fn now() -> Result<u64, i64> {
    let t = call(4, [0; 6]);
    if t <= 0 { Err(-100) } else { Ok(t as u64) }
}

fn retry(number: u64, args: [u64; 6]) -> Result<(), i64> {
    for _ in 0..4096 {
        match call(number, args) {
            0 => return Ok(()),
            -13 => {
                call(2, [0; 6]);
            }
            e => return Err(e),
        }
    }
    Err(-13)
}

fn batch(weights: &[u8], p: &mut [u64; 16]) -> Result<(), i64> {
    let mut input = abi::Input {
        boot: 1,
        controller: 1,
        model_epoch: 1,
        resources: 1,
        cores: 1,
        sequence: 1,
        window: 1,
        sample_start: 1,
        sampled_at: 2,
        issued: 3,
        expires: 4,
        online: 15,
        control: 3,
        protected_control: 0,
        protected_business: 0,
        features: [0; 64],
    };
    for i in 0..4 {
        input.features[8 + 7 * i] = 32767;
        input.features[9 + 7 * i] = if i < 2 { 32767 } else { 0 };
    }
    for (i, pressure) in [12000, 32767, 0].into_iter().enumerate() {
        input.features[0] = pressure;
        input.features[1] = pressure;
        let output = model::infer_with(&input, weights).map_err(|_| -101)?;
        let [a, b, c] = output.logits;
        p[5 + i] = (output.action << 48)
            | ((c as u16 as u64) << 32)
            | ((b as u16 as u64) << 16)
            | a as u16 as u64;
        p[13] += 1;
    }
    p[3] = now()?;
    retry(3, [p[3] + 2_000_000, 0, 0, 0, 0, 0])?;
    p[4] = now()?;
    Ok(())
}

fn parent(header: &[u64; 5], p: &mut [u64; 16]) -> Result<(), i64> {
    if header[0] != u64::from_le_bytes(*b"CYXTASK1") {
        return Err(-102);
    }
    let mut region = [0u64; 4];
    retry(0x20, [0, 4096, 0, 104, region.as_mut_ptr() as u64, 32])?;
    p[11] = region[1];
    p[1] = 2;
    // SAFETY: the successful reserve owns a writable 4096-byte mapping until
    // unmap. The first read faults in the anonymous page before decoding.
    let result = unsafe {
        let ptr = region[1] as *mut u8;
        if ptr.read_volatile() != 0 {
            Err(-103)
        } else {
            let weights = core::slice::from_raw_parts_mut(ptr, abi::MODEL_BYTES.len());
            weights.copy_from_slice(abi::MODEL_BYTES);
            batch(weights, p)
        }
    };
    retry(0x22, [region[0], 0, 4096, 105, 0, 0])?;
    p[12] = 1;
    result?;
    p[1] = 3;
    let mut spawn = [
        header[2],
        header[1] & 0xffff_ffff,
        1,
        8,
        u64::from_le_bytes(*b"CYXM1JOB"),
    ];
    let mut info = [0u64; 6];
    let reply = info.as_mut_ptr() as u64;
    // A rejected group cannot consume the request id or create a child.
    spawn[1] += 1;
    if call(0x10, [header[3], spawn.as_ptr() as u64, 40, reply, 48, 0]) != -1 || info != [0; 6] {
        return Err(-107);
    }
    spawn[1] -= 1;
    retry(0x10, [header[3], spawn.as_ptr() as u64, 40, reply, 48, 0])?;
    p[8] = info[0];
    p[9] = info[1];
    p[1] = 4;
    // Expiring one wait does not cancel the job. Rejoin the same generation
    // with a finite deadline while the child is asleep, then replay once.
    if call(0x13, [p[8], p[9] + 1, 0, reply, 48, 0]) != -4 {
        return Err(-108);
    }
    let join = [p[8], p[9], 0, reply, 48, 0];
    if call(0x13, join) != -6 {
        return Err(-109);
    }
    let mut wait = join;
    wait[2] = now()? + 2_000_000_000;
    retry(0x13, wait)?;
    if (info[2] >> 32) & 0xffff != 8 {
        return Err(-104);
    }
    p[10] = info[3] & 0xffff_ffff;
    p[1] = 5;
    let previous = info;
    info.fill(0);
    retry(0x13, join)?;
    if previous != info {
        return Err(-105);
    }
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn run(args: *const u64, size: usize, p: &mut [u64; 16]) -> ! {
    p.fill(0);
    p[0] = u64::from_le_bytes(*b"CYXM1CPU");
    p[1] = 1;
    p[2] = now().unwrap_or_else(|_| exit(126));
    let mut weights = [0u8; 52];
    // Keep the model load and decode inside this measurement.
    if size == 0 || size == 8 {
        for (i, byte) in weights.iter_mut().enumerate() {
            // SAFETY: the immutable model has exactly 52 bytes.
            *byte = unsafe { abi::MODEL_BYTES.as_ptr().add(i).read_volatile() };
        }
    }
    let result = match size {
        0 => batch(&weights, p),
        8 => {
            // SAFETY: the spawn ABI copied one aligned word onto this stack.
            if unsafe { args.read() } != u64::from_le_bytes(*b"CYXM1JOB")
                || batch(&weights, p).is_err()
                || p[4] < p[3] + 2_000_000
            {
                exit(125);
            }
            if retry(3, [p[4] + 300_000_000, 0, 0, 0, 0, 0]).is_err()
                || now().unwrap_or_default() < p[4] + 300_000_000
            {
                exit(124);
            }
            exit((p[5] >> 48) + 4 * (p[6] >> 48) + 16 * (p[7] >> 48))
        }
        // SAFETY: the signed FILE bootstrap supplies three aligned words.
        24 => r712_m1_file::infer(unsafe { args.cast::<[u64; 3]>().read() }, p),
        // SAFETY: the signed task bootstrap supplies five aligned words.
        40 => parent(unsafe { &*args.cast() }, p),
        _ => Err(-106),
    };
    p[15] = now().unwrap_or_default();
    if let Err(error) = result {
        p[14] = error as u64;
    }
    // SAFETY: publish the terminal word only after the rest of the probe.
    unsafe {
        asm!("dmb ishst", options(nostack));
        p.as_mut_ptr().add(1).write_volatile(6);
    }
    loop {
        call(2, [0; 6]);
    }
}
