"""Execute the real scratch completion callers against an explicit driver seam.

The seam makes one driver's inner checkpoint observable. Queue/DMA custody is
tested separately by driver-virtio's real batched-block unit tests. This host
test proves callback/error wiring, not device timing or native acceptance.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
SCRATCH = ROOT / "kernel/src/arch/aarch64/scratch_blk.rs"


def item(source, anchor):
    start = source.index(anchor)
    opening = source.index("{", start)
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def function(source, name):
    return item(source, "fn " + name + "(")


def observer_module(enabled, tests=""):
    source = (ROOT / "kernel/src/platform/virt/virtio_platform.rs").read_text()
    source = item(source, "pub(crate) mod block_budget_observation {")
    work = item(source, "#[derive(Clone, Copy)]")
    selected = item(source, "mod " + ("enabled" if enabled else "disabled") + " {")
    if tests:
        selected = selected[:-1] + tests + "\n}"
    return "mod budget_observation {\n" + work + "\n" + selected + "\n pub(crate) use " + (
        "enabled" if enabled else "disabled") + "::*;\n}\n"


SEAM = r'''
#![allow(dead_code)]
use std::cell::Cell;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum SecurityError { Unknown, Budget }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum DriverError { Response, Address }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum PollError<E> { Driver(DriverError), Checkpoint(E) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Token(u8);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum Operation { Read(u64), Write(u64), Flush }
struct Completion { token: Token, operation: Operation, latency_ns: u64 }
struct Board;
const TRANSFER_BYTES: usize = 8;
const BLOCK_BYTES: usize = 16;
const SECTORS_PER_TRANSFER: u64 = 4;
const SECTORS_PER_BLOCK: u64 = 8;
const CHAINS_PER_BLOCK: usize = 2;
const EMPTY_INPUT: [u8; TRANSFER_BYTES] = [0; TRANSFER_BYTES];
const KIND_READ: u64 = 1;
const KIND_WRITE: u64 = 2;
const KIND_FLUSH: u64 = 3;
const PHASE_BEGIN: u64 = 1;
const PHASE_DRAIN: u64 = 2;
const PHASE_POLL: u64 = 3;
const PHASE_ACK: u64 = 4;
const PHASE_MISMATCH: u64 = 5;
#[derive(Default)]
struct ScratchBlock {
    acknowledgments: usize, polls: usize, inner_checks: usize,
    fenced: bool, sealed: Cell<bool>, stops: usize, flush: bool,
    driver_error: bool,
    unpublished: usize, hints: usize, fail_after_hint: bool,
    begins: usize, begin_checks: usize, drains: usize, drain_checks: usize,
    operations: [Option<Operation>; CHAINS_PER_BLOCK],
}
impl ScratchBlock {
    fn sectors(&self) -> u64 { 16 }
    fn begin(&mut self, operation: Operation, _: &[u8; TRANSFER_BYTES], _: bool,
             _: bool, _: &Board) -> Result<Token, DriverError> {
        let token = Token(self.begins as u8);
        self.operations[self.begins] = Some(operation);
        self.begins += 1;
        self.flush = matches!(operation, Operation::Flush); Ok(token)
    }
    fn begin_with_checkpoint<E>(
        &mut self, operation: Operation, input: &[u8; TRANSFER_BYTES], sync: bool,
        isolated: bool, p: &Board,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Token, PollError<E>> {
        // Only callback/error wiring is modeled here. The real driver's tests
        // verify capacity snapshots, DMA reservation and publication custody.
        for _ in 0..4 {
            self.begin_checks += 1;
            checkpoint().map_err(PollError::Checkpoint)?;
        }
        let token = self.begin(operation, input, sync, isolated, p).map_err(PollError::Driver)?;
        self.begin_checks += 1;
        checkpoint().map_err(PollError::Checkpoint)?;
        Ok(token)
    }
    fn drain(&mut self, _: &Board) -> Result<(), DriverError> {
        self.drains += 1;
        if self.driver_error { Err(DriverError::Response) } else { Ok(()) }
    }
    fn drain_with_checkpoint<E>(
        &mut self, p: &Board,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<(), PollError<E>> {
        for _ in 0..3 {
            self.drain_checks += 1;
            checkpoint().map_err(PollError::Checkpoint)?;
        }
        self.drain(p).map_err(PollError::Driver)
    }
    fn wait_for_read_progress(&mut self, _: &Board) {
        // A hint can observe a used index but cannot consume the record.
        self.hints += 1;
        self.unpublished = self.unpublished.saturating_sub(16);
        if self.fail_after_hint { self.driver_error = true; }
    }
    fn poll(&mut self, out: &mut [u8; TRANSFER_BYTES], _: &Board)
            -> Result<Option<Completion>, DriverError> {
        self.polls += 1;
        if self.driver_error { return Err(DriverError::Response); }
        if self.unpublished != 0 {
            self.unpublished -= 1;
            return Ok(None);
        }
        out.fill(self.acknowledgments as u8 + 1);
        let token = Token(self.acknowledgments as u8);
        Ok(Some(Completion { token, operation: self.operations[self.acknowledgments]
            .unwrap_or(if self.flush { Operation::Flush }
            else { Operation::Read(token.0 as u64 * 4) }), latency_ns: 1 }))
    }
    fn poll_with_checkpoint<E>(
        &mut self, out: &mut [u8; TRANSFER_BYTES], p: &Board,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<Completion>, PollError<E>> {
        self.inner_checks += 1;
        checkpoint().map_err(PollError::Checkpoint)?;
        self.poll(out, p).map_err(PollError::Driver)
    }
    fn acknowledge_completion(&mut self, completion: Completion) -> Result<(), DriverError> {
        let index = self.acknowledgments;
        let expected = self.operations[index].unwrap_or(if self.flush {
            Operation::Flush
        } else {
            Operation::Read(index as u64 * SECTORS_PER_TRANSFER)
        });
        if completion.token != Token(index as u8) || completion.operation != expected {
            return Err(DriverError::Response);
        }
        self.acknowledgments += 1; Ok(())
    }
    fn fence_for_recovery(&mut self) { self.fenced = true; }
}
fn retain_for_recovery(device: &ScratchBlock) { device.sealed.set(true); }
fn finish_io(device: &mut ScratchBlock, result: Result<(), SecurityError>,
             _: &mut dyn FnMut() -> Result<(), SecurityError>) -> Result<(), SecurityError> {
    device.stops += usize::from(result.is_err()); result
}
fn observe(_: u64, _: u64, _: u64) {}
fn record(_: u64, _: u64, _: u64, _: u64) -> SecurityError { SecurityError::Unknown }
fn driver(_: u64, _: u64, _: u64) -> impl FnOnce(DriverError) -> SecurityError {
    |_| SecurityError::Unknown
}
'''

CASES = r'''
#[test]
fn inner_transfer_refusal_retains_custody_before_any_ack_or_reset() {
    let mut device = ScratchBlock::default();
    let mut calls = 0;
    let mut checkpoint = || { calls += 1; if calls == 2 { Err(SecurityError::Budget) } else { Ok(()) } };
    let result = drive_metered(&mut device, &mut checkpoint, |device, checkpoint| {
        complete(device, 0, &[Some(Token(0)), Some(Token(1))], false,
                 &mut [0; BLOCK_BYTES], checkpoint)
    });
    assert_eq!(result, Err(SecurityError::Budget));
    assert_eq!(device.acknowledgments, 0, "outer-only polling acknowledged before the refused inner grant");
    assert_eq!(device.inner_checks, 1);
    assert!(device.fenced && device.sealed.get());
    assert_eq!(device.stops, 0, "budget refusal must not authorize reset");
}
#[test]
fn inner_flush_refusal_is_returned_unchanged_and_never_acknowledged() {
    let mut device = ScratchBlock::default();
    let mut calls = 0;
    let mut checkpoint = || { calls += 1; if calls == 8 { Err(SecurityError::Budget) } else { Ok(()) } };
    let result = drive_metered(&mut device, &mut checkpoint, |device, checkpoint| {
        issue_flush(device, checkpoint)
    });
    assert_eq!(result, Err(SecurityError::Budget), "flush skipped the inner budget refusal");
    assert_eq!(device.acknowledgments, 0);
    assert_eq!(device.inner_checks, 1);
    assert!(device.fenced && device.sealed.get());
    assert_eq!(device.stops, 0);
}
#[test]
fn renewed_grants_complete_both_transfers_and_flush() {
    let mut device = ScratchBlock::default();
    let mut checks = 0;
    let mut checkpoint = || { checks += 1; Ok(()) };
    assert_eq!(drive_metered(&mut device, &mut checkpoint, |device, checkpoint| {
        complete(device, 0, &[Some(Token(0)), Some(Token(1))], false,
                 &mut [0; BLOCK_BYTES], checkpoint)
    }), Ok(()));
    assert_eq!((device.acknowledgments, device.inner_checks), (2, 2));
    assert_eq!(checks, 4);
    assert!(!device.fenced && !device.sealed.get());
    let mut flush = ScratchBlock::default();
    assert_eq!(drive_metered(&mut flush, &mut || Ok(()), |device, checkpoint| {
        issue_flush(device, checkpoint)
    }), Ok(()));
    assert_eq!((flush.acknowledgments, flush.inner_checks), (1, 1));
}
#[test]
fn driver_error_keeps_its_distinct_existing_cleanup_route() {
    let mut device = ScratchBlock { driver_error: true, ..ScratchBlock::default() };
    assert_eq!(drive_metered(&mut device, &mut || Ok(()), |device, checkpoint| {
        issue_flush(device, checkpoint)
    }), Err(SecurityError::Unknown));
    assert_eq!(device.acknowledgments, 0);
    assert_eq!(device.stops, 1);
}
'''

DRAIN_CASES = r'''
#[test]
fn explicit_drain_forwards_each_inner_refusal_without_poll_ack_or_reset() {
    for write in [false, true] {
        for refused_at in 1..=3 {
            let mut device = ScratchBlock::default();
            let mut calls = 0;
            let mut checkpoint = || {
                calls += 1;
                if calls == 13 + refused_at { Err(SecurityError::Budget) } else { Ok(()) }
            };
            let input = [0x42; BLOCK_BYTES];
            let result = drive_metered(&mut device, &mut checkpoint, |device, checkpoint| {
                transfer(device, 0, write.then_some(&input), &mut [0; BLOCK_BYTES], checkpoint)
            });
            assert_eq!(result, Err(SecurityError::Budget));
            assert_eq!(device.drain_checks, refused_at, "scratch called unmetered explicit drain");
            assert_eq!(calls, 13 + refused_at);
            assert_eq!((device.begins, device.drains, device.polls, device.acknowledgments), (2, 0, 0, 0));
            assert!(device.fenced && device.sealed.get());
            assert_eq!(device.stops, 0, "budget refusal authorized device reset");
        }
    }
}
#[test]
fn explicit_drain_success_and_real_driver_failure_keep_original_routes() {
    for write in [false, true] {
        let mut device = ScratchBlock::default();
        let input = [0x42; BLOCK_BYTES];
        let result = drive_metered(&mut device, &mut || Ok(()), |device, checkpoint| {
            transfer(device, 0, write.then_some(&input), &mut [0; BLOCK_BYTES], checkpoint)
        });
        assert_eq!(result, Ok(()));
        assert_eq!((device.drain_checks, device.drains, device.acknowledgments), (3, 1, 2));
        assert!(!device.fenced && !device.sealed.get());
    }
    let mut device = ScratchBlock { driver_error: true, ..ScratchBlock::default() };
    let result = drive_metered(&mut device, &mut || Ok(()), |device, checkpoint| {
        transfer(device, 0, None, &mut [0; BLOCK_BYTES], checkpoint)
    });
    assert_eq!(result, Err(SecurityError::Unknown));
    assert_eq!((device.drains, device.polls, device.acknowledgments, device.stops), (1, 0, 0, 1));
    assert!(!device.fenced && !device.sealed.get());
}
#[test]
fn first_post_drain_checkpoint_still_refuses_before_any_completion_or_ack() {
    let mut device = ScratchBlock::default();
    let mut calls = 0;
    let result = drive_metered(&mut device, &mut || {
        calls += 1;
        if calls == 17 { Err(SecurityError::Budget) } else { Ok(()) }
    }, |device, checkpoint| transfer(device, 0, None, &mut [0; BLOCK_BYTES], checkpoint));
    assert_eq!(result, Err(SecurityError::Budget));
    assert_eq!(calls, 17);
    assert_eq!((device.begins, device.drain_checks, device.drains), (2, 3, 1));
    assert_eq!((device.polls, device.acknowledgments, device.stops), (0, 0, 0));
    assert!(device.fenced && device.sealed.get());
}
'''



BEGIN_CASES = r'''
#[test]
fn ordinary_and_flush_begin_forward_all_inner_refusals_without_losing_prepared_tokens() {
    for kind in 0..3 {
        for part in 0..if kind == 2 { 1 } else { 2 } {
            for gate in 1..=5 {
                let mut device = ScratchBlock::default();
                let mut calls = 0;
                let refusal = part * 6 + 1 + gate;
                let result = drive_metered(&mut device, &mut || {
                    calls += 1;
                    if calls == refusal { Err(SecurityError::Budget) } else { Ok(()) }
                }, |d, checkpoint| {
                    if kind == 2 { issue_flush(d, checkpoint) }
                    else { transfer(d, 0, (kind == 1).then_some(&[0x42; BLOCK_BYTES]),
                                    &mut [0; BLOCK_BYTES], checkpoint) }
                });
                assert_eq!(result, Err(SecurityError::Budget));
                assert_eq!((calls,device.begin_checks),(refusal,part*5+gate));
                assert_eq!(device.begins, part + usize::from(gate == 5));
                assert_eq!((device.drains,device.polls,device.acknowledgments,device.stops),(0,0,0,0));
                assert!(device.fenced && device.sealed.get());
            }
        }
    }
}
'''

READ_CASES = r'''
#[test]
fn late_ordinary_read_uses_bounded_hints_and_requires_both_full_polls() {
    for empty in [0, 1, 2, 127, 141] {
        let mut device = ScratchBlock { unpublished: empty, ..ScratchBlock::default() };
        let mut out = [0; BLOCK_BYTES];
        let mut checks = 0;
        let result = drive_metered(&mut device, &mut || { checks += 1; Ok(()) }, |d, checkpoint| {
            complete(d, 0, &[Some(Token(0)), Some(Token(1))], false, &mut out, checkpoint)
        });
        assert_eq!(result, Ok(()));
        let hints = empty.saturating_sub(1).div_ceil(17);
        let full = empty.min(1) + hints + 2;
        assert_eq!((device.polls, device.hints), (full, hints));
        assert_eq!(device.acknowledgments, 2);
        assert_eq!(checks, 2 * full + hints + 2);
        assert_eq!(&out[..TRANSFER_BYTES], &[1; TRANSFER_BYTES]);
        assert_eq!(&out[TRANSFER_BYTES..], &[2; TRANSFER_BYTES]);
    }
}
#[test]
fn ordinary_writes_keep_their_original_poll_and_ack_path() {
    let mut device = ScratchBlock { unpublished: 127, ..ScratchBlock::default() };
    let mut out = [0x55; BLOCK_BYTES];
    let result = drive_metered(&mut device, &mut || Ok(()), |d, checkpoint| {
        transfer(d, 0, Some(&[11; BLOCK_BYTES]), &mut out, checkpoint)
    });
    assert_eq!(result, Ok(()));
    assert_eq!((device.polls, device.hints, device.acknowledgments), (129, 0, 2));
    assert_eq!(out, [0x55; BLOCK_BYTES]);
}
#[test]
fn refusal_before_hint_or_after_copy_keeps_each_unacknowledged_token() {
    for (empty, stop, expected_hints, expected_acks) in [
        (2, 5, 0, 0), (2, 6, 1, 0), (0, 3, 0, 0), (0, 6, 0, 1)
    ] {
        let mut device = ScratchBlock { unpublished: empty, ..ScratchBlock::default() };
        let mut checks = 0;
        let result = drive_metered(&mut device, &mut || {
            checks += 1;
            if checks == stop { Err(SecurityError::Budget) } else { Ok(()) }
        }, |d, checkpoint| {
            complete(d, 0, &[Some(Token(0)), Some(Token(1))], false, &mut [0; BLOCK_BYTES], checkpoint)
        });
        assert_eq!(result, Err(SecurityError::Budget));
        assert_eq!((device.hints, device.acknowledgments), (expected_hints, expected_acks));
        assert!(device.fenced && device.sealed.get() && device.stops == 0);
    }
}
#[test]
fn hint_never_approves_a_malformed_completion() {
    let mut device = ScratchBlock { unpublished: 2, fail_after_hint: true, ..ScratchBlock::default() };
    let result = drive_metered(&mut device, &mut || Ok(()), |d, checkpoint| {
        complete(d, 0, &[Some(Token(0)), Some(Token(1))], false, &mut [0; BLOCK_BYTES], checkpoint)
    });
    assert_eq!(result, Err(SecurityError::Unknown));
    assert_eq!((device.hints, device.polls, device.acknowledgments), (1, 3, 0));
    assert_eq!(device.stops, 1);
}
'''


class ScratchBlockMeteredTests(unittest.TestCase):
    def test_actual_begin_callers_propagate_pre_and_post_acceptance_refusals(self):
        self.run_actual(("operation", "drive_metered", "transfer", "complete", "issue_flush"), BEGIN_CASES)

    def test_dynamic_read_backoff_and_last_pre_ack_checkpoint(self):
        self.run_actual(("operation", "drive_metered", "transfer", "complete"), READ_CASES,
                        "--cfg", 'feature="v0303-dynamic-runtime-trial"')

    def test_actual_explicit_drain_caller_propagates_budget_errors(self):
        self.run_actual(("operation", "drive_metered", "transfer", "complete"), DRAIN_CASES)

    def test_actual_completion_callers_propagate_budget_errors(self):
        self.run_actual(("operation", "drive_metered", "complete", "issue_flush"), CASES)

    def run_actual(self, functions, cases, *cfg):
        source = SCRATCH.read_text()
        actual = "\n".join(function(source, name) for name in functions)
        with tempfile.TemporaryDirectory(prefix="cyx-scratch-metered-") as temporary:
            directory = Path(temporary)
            program, binary = directory / "scratch.rs", directory / "scratch"
            observer = ('extern crate self as cyxia_kernel_core;\n'
                        'mod security { pub(crate) type Error = crate::SecurityError; }\n'
                        + observer_module(False))
            program.write_text(SEAM + observer + actual + cases)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                                    *cfg, "--test", str(program), "-o", str(binary)],
                                   text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
