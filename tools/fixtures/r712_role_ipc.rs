#![no_std]
#![no_main]
//! ABI3 signed test roles for a fresh, disposable boot at epoch 1.
//! The only granted edge is roster index 0 (role 6) to index 1 (role 7).
//! Finish exactly eight exchanges. A transient Again keeps the sequence.
//! A terminal error cannot be overwritten by a later success.
#[cfg(control_role = "6")]
const ROLE: u8 = 6;
#[cfg(control_role = "7")]
const ROLE: u8 = 7;
#[used]
#[unsafe(link_section = ".rodata.role")]
static ROLE_NOTE: [u8; 8] = [b'C', b'Y', b'R', b'3', ROLE, 3, 0, 0];
#[used]
#[unsafe(link_section = ".role_probe")]
static mut PROBE: [u64; 4] = [0; 4];
fn call(no: u64, a: [u64; 6]) -> i64 {
    let [mut x0, x1, x2, x3, x4, x5] = a;
    // SAFETY: ABI3 returns x0 and preserves the remaining argument registers.
    unsafe {
        core::arch::asm!("svc #0",inlateout("x0")x0,in("x1")x1,in("x2")x2,
        in("x3")x3,in("x4")x4,in("x5")x5,in("x8")no,options(nostack));
    }
    x0 as i64
}
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let mut seq = 1u64;
    let mut output = [0u64; 69];
    loop {
        let result = if ROLE == 6 {
            output[0] = seq;
            output[1] = !seq;
            call(0x30, [0x100000201, output.as_ptr() as u64, 16, seq, 0, 1])
        } else {
            let r = call(
                0x31,
                [0x100000301, output.as_mut_ptr() as u64, 552, 0, 1, seq],
            );
            if r >= 0 && (r != 56 || output[..7] != [6, 1, seq, 1, 16, seq, !seq]) {
                // Never ACK a corrupt message. Preserve the failure through preemption.
                // SAFETY: the receiver alone writes its probe.
                unsafe {
                    core::ptr::addr_of_mut!(PROBE).write_volatile([
                        7,
                        seq - 1,
                        u64::MAX,
                        output[0],
                    ]);
                }
                loop {
                    core::hint::spin_loop()
                }
            }
            if r >= 0 {
                call(0x31, [0x100000301, 0, 0, 0, 2, seq])
            } else {
                r
            }
        };
        if result == 0 {
            seq += 1
        }
        // SAFETY: each probe has one EL0 writer and is sampled with all CPUs stopped.
        unsafe {
            core::ptr::addr_of_mut!(PROBE).write_volatile([
                ROLE as u64,
                seq - 1,
                result as u64,
                output[0],
            ])
        };
        if seq == 9 || !matches!(result, 0 | -13) {
            loop {
                call(3, [u64::MAX, 0, 0, 0, 0, 0]);
            }
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}
