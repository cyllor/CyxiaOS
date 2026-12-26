//! Round-15 host contract guard for the still-unbound F04.CompletionPoll /
//! F04.CancelWait logical interfaces.
//!
//! These assertions do not add or exercise an ABI entry. They pin the facts
//! that make the owner decision necessary: the native syscall table is the
//! frozen 19 entries, wait-adjacent flag bits stay closed in v3 preflight,
//! and the catalog signed path has no poll/cancel call. The design remains
//! Proposed and runtime NOT_RUN.
use cyxia_kernel_core::security::{
    Error as SecurityError,
    ipc_receive_v3::FRAME_BYTES,
    syscall::decode_syscall,
    syscall_v3::{ABI_VERSION, decode_v3},
};

const REGISTERED_SYSCALLS: [u64; 19] = [
    0x01, 0x02, 0x03, 0x04, 0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x30, 0x31, 0x32, 0x40, 0x41,
    0x42, 0x43, 0x50,
];

#[test]
fn the_native_syscall_closure_is_still_exactly_19_registered_numbers() {
    let mut found = Vec::new();
    for number in 0..=0xffffu64 {
        if decode_syscall(number).is_ok() {
            found.push(number);
        }
    }
    assert_eq!(found, REGISTERED_SYSCALLS);
    for hole in [0x05, 0x14, 0x23, 0x33, 0x34, 0x44, 0x51] {
        assert_eq!(decode_syscall(hole), Err(SecurityError::Invalid));
    }
}

#[test]
fn send_and_receive_flags_carry_no_wait_poll_or_cancel_bit() {
    let send = |flags: u64| [1u64, 0x1000, 1, 7, 100, flags];
    for flags in 0..=0xffffu64 {
        assert_eq!(
            decode_v3(ABI_VERSION, 0x30, send(flags)).is_ok(),
            flags <= 1,
            "0x30 flags={flags:#x}"
        );
    }

    let recv = |flags: u64| [1u64, 0x1000, FRAME_BYTES as u64, 100, flags, 1];
    for flags in 0..=0xffffu64 {
        assert_eq!(
            decode_v3(ABI_VERSION, 0x31, recv(flags)).is_ok(),
            flags <= 1,
            "0x31 flags={flags:#x}"
        );
    }

    // flags=2 is the frozen ACK shape, not a spare poll/cancel bit: all
    // three payload registers must be zero. A poll/cancel extension cannot
    // hide in that shape either.
    let ack = [1u64, 0, 0, 0, 2, 1];
    assert!(decode_v3(ABI_VERSION, 0x31, ack).is_ok());
    assert_eq!(
        decode_v3(ABI_VERSION, 0x31, recv(2)),
        Err(SecurityError::Invalid)
    );
}

#[test]
fn catalog_signed_path_has_no_wait_poll_or_cancel_call() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let signed = std::fs::read_to_string(
        manifest.join("../../kernel/src/arch/aarch64/production/signed_syscalls.rs"),
    )
    .unwrap();
    for needle in [".poll(", ".cancel(", "CompletionPoll", "CancelWait"] {
        assert!(
            !signed.contains(needle),
            "unexpected wait poll/cancel production reference: {needle}"
        );
    }
}
