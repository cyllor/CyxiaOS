//! PUBLIC-fixture role12: bounded READ admission and actual completion.
//! Data arrives only from the protected FILE owner's mounted read path. This
//! service computes the effect from those exact bytes and never invents data,
//! grants a caller authority, maps an ELF, or reports process execution.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[path = "../../user/v0199-control/audit_hash.rs"]
mod audit_hash;
use audit_hash::sha256;

const FRAME_BYTES: usize = 552;
const MAX_READ: usize = if cfg!(feature = "v0303-browser-image-trial") {
    416
} else {
    256
};
const MAX_FRAME: usize = 120 + MAX_READ;
const _: () = assert!(MAX_FRAME <= FRAME_BYTES);

fn word(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}
fn narrow(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}
fn put(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

struct ReadEvidence {
    admit: [u8; 128],
    operation: [u8; 32],
    response: [u8; 32],
    context: u64,
}

fn prepare_read(
    epoch: u64,
    generation: u64,
    version: u64,
    frame: &[u8],
) -> Result<ReadEvidence, u32> {
    if epoch == 0 || generation == 0 || version == 0 || !(120..=MAX_FRAME).contains(&frame.len()) {
        return Err(1);
    }
    let work = &frame[40..];
    let requested = narrow(work, 40) as usize;
    let copied = narrow(work, 44) as usize;
    let request_id = word(work, 16);
    let context = word(work, 24);
    if word(frame, 0) == 0
        || word(frame, 8) == 0
        || word(frame, 16) != request_id
        || word(frame, 24) != epoch
        || narrow(frame, 32) as usize != work.len()
        || narrow(frame, 36) != 0
        || word(work, 0) != 0x0020_0004_4359_4651
        || work[8..12] != [3, 0, 0, 0]
        || narrow(work, 12) != 12
        || request_id == 0
        || context == 0
        || requested > MAX_READ
        || copied > requested
        || work.len() != 80 + copied
        || word(work, 72) != generation
        || !(1..224).contains(&word(work, 48))
        || word(work, 56) == 0
        || word(work, 64) == 0
    {
        return Err(2);
    }
    let mut original = [0; 44];
    original.copy_from_slice(&work[..44]);
    original[24..32].fill(0);
    let mut admit = [0; 128];
    put(&mut admit, 0, 0x0080_0003_4359_5646);
    for (index, value) in [
        context,
        word(work, 48),
        word(work, 56),
        1 << 8,
        request_id,
        version,
        word(work, 64),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut admit, 8 + index * 8, value);
    }
    // READ carries no frozen write digest. The EL1 owner independently
    // compares this exact original request and current grant/ACL/version.
    let mut material = [0; 145];
    material[..17].copy_from_slice(b"CYX/FILE-ADMIT/v3");
    put(&mut material, 17, epoch);
    put(&mut material, 25, context);
    material[33..65].copy_from_slice(&sha256(&original));
    material[65..].copy_from_slice(&admit[16..96]);
    let operation = sha256(&material);
    admit[96..].copy_from_slice(&operation);

    let mut response = [0; 128 + MAX_READ];
    put(&mut response, 0, 0x0080_0003_4359_4652);
    put(&mut response, 8, request_id);
    put(&mut response, 16, generation);
    response[36..40].copy_from_slice(&(copied as u32).to_le_bytes());
    put(&mut response, 72, word(work, 56));
    response[128..128 + copied].copy_from_slice(&work[80..]);
    Ok(ReadEvidence {
        admit,
        operation,
        response: sha256(&response[..128 + copied]),
        context,
    })
}

fn completion(epoch: u64, generation: u64, admission: u64, evidence: &ReadEvidence) -> [u8; 56] {
    let mut material = [0; 111];
    material[..23].copy_from_slice(b"CYX/FILE-READ-EFFECT/v1");
    put(&mut material, 23, epoch);
    put(&mut material, 31, generation);
    put(&mut material, 39, admission);
    material[47..79].copy_from_slice(&evidence.operation);
    material[79..].copy_from_slice(&evidence.response);
    let mut frame = [0; 56];
    put(&mut frame, 0, 0x0038_0001_4359_4643);
    put(&mut frame, 8, admission);
    put(&mut frame, 16, 1);
    frame[24..].copy_from_slice(&sha256(&material));
    frame
}

#[cfg(all(target_arch = "aarch64", not(test)))]
mod guest {
    use super::*;
    use core::{arch::asm, panic::PanicInfo};
    const AGAIN: i64 = -13;

    fn svc(number: u64, args: [u64; 6]) -> i64 {
        let [mut result, x1, x2, x3, x4, x5] = args;
        unsafe {
            asm!("svc #0", inlateout("x0") result, in("x1") x1, in("x2") x2,
                in("x3") x3, in("x4") x4, in("x5") x5, in("x8") number, options(nostack));
        }
        result as i64
    }
    fn fail(code: u64) -> ! {
        svc(1, [code, 0, 0, 0, 0, 0]);
        loop {
            svc(2, [0; 6]);
        }
    }
    fn pause() {
        let now = svc(4, [0; 6]);
        if now <= 0 {
            fail(0x31);
        }
        let until = (now as u64)
            .checked_add(1_000_000)
            .unwrap_or_else(|| fail(0x32));
        if svc(3, [until, 0, 0, 0, 0, 0]) != 0 {
            fail(0x33);
        }
    }
    fn call(endpoint: u64, input: &[u8], output: &mut [u8]) -> i64 {
        loop {
            let code = svc(
                0x50,
                [
                    endpoint,
                    input.as_ptr() as u64,
                    input.len() as u64,
                    0,
                    output.as_mut_ptr() as u64,
                    output.len() as u64,
                ],
            );
            if code != AGAIN {
                return code;
            }
            pause();
        }
    }

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text.entry")]
    extern "C" fn _start(args: *const u64, len: usize) -> ! {
        if len != 24 || args.is_null() {
            fail(0x10);
        }
        // The authenticated native role loader owns this exact startup span.
        let [epoch, generation, endpoint] = unsafe { args.cast::<[u64; 3]>().read_volatile() };
        if epoch == 0
            || epoch >= (1 << 48)
            || generation == 0
            || endpoint != ((epoch << 16) | 0xf200)
        {
            fail(0x11);
        }
        let work_selector = (epoch << 16) | 0xf201;
        let mut sequence = 1u64;
        loop {
            let mut frame = [0; FRAME_BYTES];
            let used = loop {
                let code = svc(
                    0x31,
                    [
                        work_selector,
                        frame.as_mut_ptr() as u64,
                        FRAME_BYTES as u64,
                        0,
                        1,
                        sequence,
                    ],
                );
                if code != AGAIN {
                    break code;
                }
                pause();
            };
            if !(120..=MAX_FRAME as i64).contains(&used) {
                fail(0x20);
            }
            let evidence = prepare_read(epoch, generation, sequence, &frame[..used as usize])
                .unwrap_or_else(|code| fail(0x40 + u64::from(code)));
            let mut reply = [0; 48];
            if call(endpoint, &evidence.admit, &mut reply) != 0
                || word(&reply, 0) != 0x0030_0003_4359_5652
                || word(&reply, 8) != evidence.context
                || reply[16..24] != [1, 0, 0, 0, 0, 0, 0, 0]
                || word(&reply, 24) != 0
                || word(&reply, 32) == 0
            {
                fail(0x21);
            }
            let admission = word(&reply, 32);
            let mut done = [0; 8];
            if call(
                endpoint,
                &completion(epoch, generation, admission, &evidence),
                &mut done,
            ) != 0
                || done != [0; 8]
            {
                fail(0x22);
            }
            // Release the actual receive slot only after successful terminal
            // completion. The client separately acknowledges its reply.
            if svc(0x31, [work_selector, 0, 0, 0, 2, sequence]) != 0 {
                fail(0x23);
            }
            sequence = sequence.checked_add(1).unwrap_or_else(|| fail(0x24));
        }
    }
    #[panic_handler]
    fn panic(_: &PanicInfo<'_>) -> ! {
        fail(0x7f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn message(copied: usize, requested: usize) -> [u8; FRAME_BYTES] {
        let mut raw = [0; FRAME_BYTES];
        for (at, value) in [(0, 0xb002), (8, 1), (16, 77), (24, 1)] {
            put(&mut raw, at, value);
        }
        raw[32..36].copy_from_slice(&((80 + copied) as u32).to_le_bytes());
        let work = &mut raw[40..];
        put(work, 0, 0x0020_0004_4359_4651);
        work[8..10].copy_from_slice(&3u16.to_le_bytes());
        work[12..16].copy_from_slice(&12u32.to_le_bytes());
        for (at, value) in [
            (16, 77),
            (24, 99),
            (32, 4091),
            (48, 1),
            (56, 1),
            (64, 1),
            (72, 1),
        ] {
            put(work, at, value);
        }
        work[40..44].copy_from_slice(&(requested as u32).to_le_bytes());
        work[44..48].copy_from_slice(&(copied as u32).to_le_bytes());
        for (i, b) in work[80..80 + copied].iter_mut().enumerate() {
            *b = i as u8;
        }
        raw
    }
    #[test]
    fn read_width_is_bound_to_the_selected_role_and_all_bytes_enter_the_effect() {
        let maximum = if cfg!(feature = "v0303-browser-image-trial") {
            416
        } else {
            256
        };
        let mut raw = message(maximum, maximum);
        let len = 120 + maximum;
        let first = prepare_read(1, 1, 1, &raw[..len]).unwrap_or_else(|e| panic!("{e}"));
        raw[len - 1] ^= 1;
        let changed = prepare_read(1, 1, 1, &raw[..len]).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(first.response, changed.response);
        assert!(prepare_read(1, 1, 1, &raw[..len - 1]).is_err());
        let over = message(maximum + 1, maximum + 1);
        assert!(prepare_read(1, 1, 1, &over[..len + 1]).is_err());
    }
    #[test]
    fn actual_read_extent_and_data_bind_terminal_evidence() {
        for count in [0, 1, 8, 255, 256] {
            let raw = message(count, 256);
            let evidence =
                prepare_read(1, 1, 4, &raw[..120 + count]).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(word(&evidence.admit, 32), 1 << 8);
            assert_eq!(word(&evidence.admit, 40), 77);
            assert_eq!(word(&evidence.admit, 48), 4);
            assert_eq!(evidence.context, 99);
            assert_eq!(evidence.admit[64..96], [0; 32]);
            assert_ne!(evidence.response, [0; 32]);
            let completed = completion(1, 1, 8, &evidence);
            assert_eq!(word(&completed, 16), 1);
            assert_ne!(completed[24..], [0; 32]);
        }
        let original = message(256, 256);
        let first = prepare_read(1, 1, 1, &original[..376]).unwrap_or_else(|e| panic!("{e}"));
        let mut changed = original;
        changed[120] ^= 1;
        let second = prepare_read(1, 1, 1, &changed[..376]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(first.operation, second.operation);
        assert_ne!(first.response, second.response);
        assert_ne!(completion(1, 1, 8, &first), completion(1, 1, 8, &second));
        assert_ne!(completion(1, 1, 8, &first), completion(1, 1, 9, &first));
    }
    #[test]
    fn malformed_write_truncated_and_stale_work_cannot_complete() {
        let original = message(256, 256);
        for (at, size) in [
            (0, 8),
            (8, 8),
            (16, 8),
            (24, 8),
            (32, 4),
            (36, 4),
            (40, 8),
            (48, 2),
            (50, 2),
            (52, 4),
            (56, 8),
            (64, 8),
            (84, 4),
            (88, 8),
            (96, 8),
            (104, 8),
            (112, 8),
        ] {
            let mut changed = original;
            changed[at..at + size].fill(0);
            if changed == original {
                changed[at] = 1;
            }
            assert!(
                prepare_read(1, 1, 1, &changed[..376]).is_err(),
                "offset {at}"
            );
        }
        assert!(prepare_read(1, 1, 1, &original[..375]).is_err());
        assert!(prepare_read(2, 1, 1, &original[..376]).is_err());
        assert!(prepare_read(1, 2, 1, &original[..376]).is_err());
        assert!(prepare_read(1, 1, 0, &original[..376]).is_err());
        let too_long = message(256, MAX_READ + 1);
        assert!(prepare_read(1, 1, 1, &too_long[..376]).is_err());
        let too_short = message(8, 7);
        assert!(prepare_read(1, 1, 1, &too_short[..128]).is_err());
    }
}
