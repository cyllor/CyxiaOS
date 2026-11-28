//! Signed load fixture for the real CPU0 snapshot service.
//! It measures the two role transports while they are continuously runnable.

use core::{arch::asm, ptr::addr_of_mut};

use super::{ROLE, brain::SnapshotReplyV3, call, read_snapshot};

const MAGIC: u64 = 0x4359_584a_4255_4400 | ROLE as u64;
const WINDOW_NS: u64 = 100_000_000;
const MASK: u64 = if ROLE == 6 { 0x140 } else { 0x040 };
const SIBLING: u64 = if ROLE == 6 { 0xc001 } else { 0xc000 };
const WINDOW_WORDS: usize = 4;

// A stopped guest's private witness. The kernel never consumes this page.
#[used]
#[unsafe(link_section = ".role_probe")]
static mut PROBE: [u64; 12 + WINDOW_WORDS] = [0; 12 + WINDOW_WORDS];

fn record(slot: usize, value: u64) {
    // SAFETY: all callers use in-bounds slots on the only thread in this role.
    unsafe {
        addr_of_mut!(PROBE)
            .cast::<u64>()
            .add(slot)
            .write_volatile(value)
    };
}

fn fail(code: u64) -> ! {
    record(11, code);
    call(1, [code, 0, 0, 0, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

fn load_block(mut state: u64) -> u64 {
    // SAFETY: this is the bounded register-only load used by the signed
    // acceptance packages. It is independent of model and decision state.
    unsafe {
        asm!(
            "1:",
            "eor {state}, {state}, {state}, ror #11",
            "add {state}, {state}, #1",
            "subs {count}, {count}, #1",
            "b.ne 1b",
            state = inout(reg) state,
            count = inout(reg) 65_536u64 => _,
            options(nomem, nostack),
        );
    }
    state
}

fn verify_snapshot(wire: &[u8; 264], epoch: u64, target: u64) -> (u64, u64) {
    let Ok(snapshot) = SnapshotReplyV3::decode(wire) else {
        fail(3);
    };
    let mask = snapshot
        .fields
        .iter()
        .enumerate()
        .fold(0, |bits, (idx, field)| {
            bits | (u64::from(field.is_some()) << idx)
        });
    let Some(age) = snapshot.fields[6].filter(|age| *age < WINDOW_NS / 1000) else {
        fail(4);
    };
    let Some(timestamp) = snapshot.sampled_ns.checked_add(age * 1000) else {
        fail(4);
    };
    if snapshot.boot_epoch != epoch
        || snapshot.domain != 1
        || snapshot.target_id != target
        || snapshot.target_generation != epoch
        || snapshot.ledger_generation != epoch
        || snapshot.core_generation != epoch
        || mask != MASK
    {
        fail(5);
    }
    (snapshot.snapshot_seq, timestamp)
}

pub(super) fn run(cap: u64, target: u64, generation: u64) -> ! {
    let epoch = cap >> 16;
    record(0, MAGIC);
    record(1, epoch);
    record(2, generation);
    record(3, cap);
    if epoch == 0 || target == 0 || generation == 0 {
        fail(1);
    }

    let mut reply = [0xa5; 264];
    let sibling = (cap & !0xffff) | SIBLING;
    let denied = read_snapshot(sibling, target, &mut reply);
    record(4, denied as u64);
    if denied != -1 || reply.iter().any(|&byte| byte != 0xa5) {
        fail(2);
    }

    let mut first_window = None;
    let mut windows = [0u64; WINDOW_WORDS];
    let mut success = 0u64;
    let mut retries = 0u64;
    let mut prior_timestamp = 0;
    let mut prior_seq = 0;
    let mut state = u64::from(ROLE);
    loop {
        reply.fill(0xa5);
        let status = read_snapshot(cap, target, &mut reply);
        if status == 0 {
            let (seq, timestamp) = verify_snapshot(&reply, epoch, target);
            if timestamp < prior_timestamp || seq < prior_seq {
                fail(6);
            }
            prior_timestamp = timestamp;
            prior_seq = seq;
            success += 1;
            record(6, success);
            record(7, seq);
            record(8, MASK);
            record(10, timestamp);

            // Age is measured in microseconds at protected copyout. Skip
            // the final partial microsecond where flooring could shift the
            // event across an aligned budget-window boundary.
            let window = timestamp / WINDOW_NS;
            if timestamp % WINDOW_NS <= WINDOW_NS - 1000 {
                let anchor = *first_window.get_or_insert(window);
                record(5, anchor);
                let delta = (window - anchor) as usize;
                let word = delta / 64;
                if let Some(bits) = windows.get_mut(word) {
                    *bits |= 1 << (delta % 64);
                    record(12 + word, *bits);
                }
            }
        } else if matches!(status, -13 | -4 | -10) && reply.iter().all(|&byte| byte == 0xa5) {
            retries += 1;
            record(9, retries);
        } else {
            fail(7);
        }
        state = core::hint::black_box(load_block(state));
    }
}
