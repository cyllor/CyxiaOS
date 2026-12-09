use cyxia_posix::linux_abi::{Call, Invocation, decode, encode_sigpending};
use cyxia_posix::signal::{Actions, Info, Signals};
use cyxia_posix::{Errno, ImageAbi};

fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

#[test]
fn both_linux_abis_decode_sigpending_without_rewriting_arguments() {
    let args = [0x4000, 8, 0, 0, 0, 0];
    for (abi, number) in [(ImageAbi::X86_64, 127), (ImageAbi::Aarch64, 136)] {
        assert_eq!(
            decode(abi, number, args),
            Ok(Invocation {
                call: Call::RtSigpending,
                args
            })
        );
    }
}

#[test]
fn pending_snapshot_unions_blocked_thread_and_process_signals_without_consuming() {
    let actions = Actions::new();
    let mut thread = Signals::new();
    let mut process = Signals::new();
    thread.set_mask(bit(10) | bit(12));
    thread.raise(&actions, 10, Info::EMPTY, false).unwrap();
    thread.raise(&actions, 2, Info::EMPTY, false).unwrap();
    process.raise(&actions, 12, Info::EMPTY, false).unwrap();
    process.raise(&actions, 3, Info::EMPTY, false).unwrap();
    let expected = (bit(10) | bit(12)).to_le_bytes();
    assert_eq!(encode_sigpending(&thread, &process, 8), Ok(expected));
    assert_eq!(encode_sigpending(&thread, &process, 8), Ok(expected));
    assert_eq!(thread.mask(), bit(10) | bit(12));
    assert_eq!(thread.pending(), bit(10) | bit(2));
    assert_eq!(process.pending(), bit(12) | bit(3));
}

#[test]
fn pending_snapshot_does_not_expose_another_threads_private_signals() {
    let actions = Actions::new();
    let mut caller = Signals::new();
    let mut other = Signals::new();
    let process = Signals::new();
    caller.set_mask(bit(10));
    other.set_mask(bit(10));
    other.raise(&actions, 10, Info::EMPTY, false).unwrap();
    assert_eq!(encode_sigpending(&caller, &process, 8), Ok([0; 8]));
    assert_eq!(
        encode_sigpending(&other, &process, 8),
        Ok(bit(10).to_le_bytes())
    );
    assert_eq!(other.pending(), bit(10));
}

#[test]
fn pending_snapshot_uses_the_calling_threads_mask_for_shared_pending() {
    let actions = Actions::new();
    let thread = Signals::new();
    let mut process = Signals::new();
    process.set_mask(bit(12));
    process.raise(&actions, 12, Info::EMPTY, false).unwrap();
    assert_eq!(encode_sigpending(&thread, &process, 8), Ok([0; 8]));
    assert_eq!(process.pending(), bit(12));
}

#[test]
fn pending_snapshot_requires_the_linux_kernel_sigset_width() {
    let thread = Signals::new();
    let process = Signals::new();
    for size in [0, 1, 4, 7, 9, 16, 128, u64::MAX] {
        assert_eq!(
            encode_sigpending(&thread, &process, size),
            Err(Errno::Inval)
        );
    }
    assert_eq!(encode_sigpending(&thread, &process, 8), Ok([0; 8]));
}
