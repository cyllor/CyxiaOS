//! First legacy child failure, captured before retirement changes its context.
//! This bounded observation is neither a scheduler receipt nor an exit oracle.
use core::sync::atomic::{AtomicU64, Ordering};

// 0 magic, 1 version, 2 sequence begin, 3 cause, 4 CPU, 5 actor, 6 generation,
// 7 failure time, 8 exit code; 9 PC, 10 ESR, 11 FAR, 12 x8, 13 x19, 14 kind,
// 15 SP, 16 captured root, 17 context present; 18 reserved, 19 actual,
// 20 finished, 21 settled (absent=0, success=1, rejected=2), 22 raw D01 error,
// 23 continued, 24 entered, 25 dispatch start, 26 dispatch window,
// 27 context source (auth branch=1, returned child before retirement=2),
// 28..30 reserved, 31 sequence end. Raw error zero is a valid Rust variant.
#[used]
#[unsafe(export_name = "V0303_NATIVE_CHILD_FAILURE_DIAGNOSTIC")]
static WORDS: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&WORDS);

fn put(index: usize, value: u64) { WORDS[index].store(value, Ordering::Relaxed); }
fn publish(sequence: u64) {
    WORDS[31].store(sequence, Ordering::Release);
    WORDS[2].store(sequence, Ordering::Release);
}
fn first(owner: [u64; 3], cause: u64, when: u64, context: Option<[u64; 8]>, source: u64) -> bool {
    if WORDS[2].compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() { return false; }
    WORDS[31].store(1, Ordering::Release);
    put(0, 0x4359_5843_4641_4931); put(1, 1); put(3, cause);
    for (index, value) in owner.into_iter().enumerate() { put(4 + index, value); }
    put(7, when); put(8, 125);
    if let Some(context) = context {
        for (index, value) in context.into_iter().enumerate() { put(9 + index, value); }
        put(17, 1); put(27, source);
    }
    true
}

/// Auth causes: prepare=2, returned-root=3, syscall=4. No context is rewritten.
pub(super) fn auth(owner: [u64; 3], cause: u64, when: u64, context: [u64; 8]) {
    if first(owner, cause, when, Some(context), 1) { publish(2); }
}

/// A prior auth failure may receive only its first matching D01 settlement.
pub(super) fn needs_settlement(owner: [u64; 3]) -> bool {
    WORDS[2].load(Ordering::Acquire) == 2
        && owner.into_iter().enumerate().all(|(index, value)| WORDS[4 + index].load(Ordering::Relaxed) == value)
        && WORDS[21].load(Ordering::Relaxed) == 0
}

pub(super) fn dispatch(owner: [u64; 3], context: Option<[u64; 8]>,
    reserved: u64, actual: u64, finished: u64, ok: bool, raw_error: u64,
    continued: bool, entered: bool, started: u64, window: u64) {
    let sequence = if !ok && first(owner, 1, finished, context, 2) { 2 }
    else if needs_settlement(owner)
        && WORDS[2].compare_exchange(2, 3, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        WORDS[31].store(3, Ordering::Release); 4
    } else { return; };
    for (index, value) in [reserved, actual, finished, if ok { 1 } else { 2 },
        raw_error, u64::from(continued), u64::from(entered), started, window].into_iter().enumerate() {
        put(18 + index, value);
    }
    publish(sequence);
}
