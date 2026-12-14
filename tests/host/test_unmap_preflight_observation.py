"""Stopped munmap preaccept evidence is bounded and independent of PASS authority."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block
from tests.host.test_native_dynamic_sdk_fixture import fixture, manifest, raw_report
from doctor import RUST_BIN, env


ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
NAME = "unmap-preflight-observation"
MAX = (1 << 64) - 1


def report(**changes):
    row = dict.fromkeys(fixture.UNMAP_PREFLIGHT_FIELDS, 0)
    row.update(state=2, magic=0x435958554D505231, version=1, request_id=7,
               owner_id=258, owner_generation=1, frame_owner_slot=2, frame_owner_generation=1,
               root_pa=0x400000, asid=3, asid_generation=1, executing_cpu=2,
               executing_cpu_generation=1, context_matches_owner=1, cap=0x410, offset=0,
               length=65536, linux_address=0x2003000000, linux_length=65536,
               deadline_ns=10000, entry_wall_ns=9000, start_cpu_ticks=1234,
               before_validate_ns=100, after_validate_ns=2300, before_begin_ns=2320,
               after_begin_ns=2340, exit_ns=2350, return_wall_ns=11350,
               result_errno=(1 << 64) - 13, last_phase=5, returned=1, observed_turns=3,
               selected_turn=2, before_begin_wall_ns=11320, after_begin_wall_ns=11340,
               published_returns=3)
    row.update(changes)
    return struct.pack("<40Q", *row.values())


def workload():
    trial = fixture.DynamicWorkload({})
    trial.manifest = manifest()
    return trial


class UnmapPreflightObservationTests(unittest.TestCase):
    def test_zero_and_unpublished_payload_never_invent_a_result(self):
        row = fixture.decode_unmap_preflight_observation(bytes(320))
        self.assertEqual(row["state_name"], "empty")
        self.assertFalse(row["recorded"])
        for words in ([1] + [0] * 39, [1] + [MAX] * 39):
            row = fixture.decode_unmap_preflight_observation(struct.pack("<40Q", *words))
            self.assertEqual(row["raw_words"], words)
            self.assertEqual(row["state_name"], "incomplete")
            self.assertFalse(row["publication_complete"])
            self.assertFalse(row["timing_usable"])
            self.assertNotIn("result_errno", row)
            self.assertNotIn("status", row)

    def test_returned_phase_clocks_keep_native_errno_and_original_identity(self):
        row = fixture.decode_unmap_preflight_observation(report())
        self.assertEqual((row["request_id"], row["owner_id"], row["root_pa"]), (7, 258, 0x400000))
        self.assertEqual((row["result_errno"], row["result_name"]), (-13, "Again"))
        self.assertEqual(row["result_namespace"], "control_rpc_v1::Error")
        self.assertEqual(row["phase_durations_ns"], {"validate_ns": 2200, "begin_batch_ns": 20})
        self.assertEqual(row["custody_after_mask"], 0)
        self.assertTrue(row["timing_usable"])
        self.assertFalse(row["authoritative"])
        self.assertNotIn("status", row)
        row = fixture.decode_unmap_preflight_observation(report(custody_after_mask=(1 << 6) | 1))
        self.assertTrue(row["custody_after"]["same_request_unmap"])
        self.assertTrue(row["custody_after"]["pending_unmap"])
        # Refused inputs are evidence too: the observer performs no admission.
        row = fixture.decode_unmap_preflight_observation(report(cap=0, linux_address=3, linux_length=1))
        self.assertEqual((row["cap"], row["linux_address"], row["linux_length"]), (0, 3, 1))

    def test_partial_turn_and_uncertain_clock_remain_distinct(self):
        partial = report(last_phase=3, before_begin_ns=0, after_begin_ns=0, exit_ns=0,
                         return_wall_ns=0, result_errno=0, returned=0, before_begin_wall_ns=0,
                         after_begin_wall_ns=0, observed_turns=1, selected_turn=1, published_returns=0)
        row = fixture.decode_unmap_preflight_observation(partial)
        self.assertTrue(row["publication_complete"])
        self.assertFalse(row["turn_complete"])
        self.assertEqual(row["phase_name"], "after_validate")
        self.assertEqual(row["unfinished_or_unpublished_turns"], 1)
        self.assertEqual(row["phase_durations_ns"], {})
        row = fixture.decode_unmap_preflight_observation(
            report(clock_uncertain=1, uncertain_returns=1, after_validate_ns=MAX, exit_ns=MAX))
        self.assertEqual(row["state_name"], "clock-uncertain")
        self.assertFalse(row["timing_usable"])
        self.assertEqual(row["phase_durations_ns"], {})
        row = fixture.decode_unmap_preflight_observation(report(observed_turns=4))
        self.assertTrue(row["turn_complete"])
        self.assertEqual(row["unfinished_or_unpublished_turns"], 1)

    def test_execution_fence_presence_never_claims_receipt_identity(self):
        row = fixture.decode_unmap_preflight_observation(
            report(custody_before_mask=12, custody_after_mask=12))
        for when in ("before", "after"):
            custody = row["custody_" + when]
            self.assertTrue(custody["execution_frozen"])
            self.assertTrue(custody["execution_stopping"])
            self.assertNotIn("same_request_frozen", custody)
            self.assertNotIn("same_request_stopping", custody)
            # Bits 8/9 are reserved; even a matching numeric fence key cannot
            # be decoded as ownership of this VM receipt request.
            for bit in (8, 9):
                with self.subTest(when=when, bit=bit), self.assertRaises(ValueError):
                    fixture.decode_unmap_preflight_observation(
                        report(**{"custody_" + when + "_mask": 12 | (1 << bit)}))

    def test_invalid_wire_is_rejected_without_reading_it_as_a_guest_result(self):
        good = report()
        invalid = (b"", good[:-1], good + b"\0", bytearray(good), None,
                   report(state=0), report(state=3), report(magic=0), report(version=2),
                   report(returned=2), report(clock_uncertain=2), report(context_matches_owner=2),
                   report(executing_cpu=4), report(executing_cpu=MAX), report(executing_cpu_generation=0),
                   report(last_phase=0), report(last_phase=6), report(selected_turn=0),
                   report(selected_turn=4), report(published_returns=4), report(published_returns=0),
                   report(uncertain_returns=4), report(clock_uncertain=1),
                   report(custody_before_mask=1 << 11), report(custody_after_mask=1 << 6),
                   report(result_errno=1), report(result_errno=(1 << 64) - 17),
                   report(after_validate_ns=10), report(exit_ns=2339),
                   report(last_phase=3), report(returned=0))
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                fixture.decode_unmap_preflight_observation(raw)

    def test_error_namespace_matches_the_native_error_owner(self):
        source = (ROOT / "crates/kernel-core/src/control_plane/control_rpc_v1.rs").read_text()
        errors = re.findall(r"(\w+) = -(\d+),", block(source, "pub enum Error {"))
        for name, number in errors:
            row = fixture.decode_unmap_preflight_observation(report(result_errno=(1 << 64) - int(number)))
            self.assertEqual(row["result_name"], name)
        self.assertEqual(len(errors) + 1, len(fixture.UNMAP_PREFLIGHT_ERRORS))

    def test_optional_capture_never_changes_the_existing_pass_oracle(self):
        trial = workload()
        primary = {"dynamic-sdk": raw_report()}
        protected = {"status": "PASS", "state": 4}
        expected = trial.verify_extra(primary, protected)
        self.assertIn(NAME, trial.optional_observation_reports)
        self.assertEqual(trial.extra_reports[NAME], ("V0303_LINUX_UNMAP_PREFLIGHT", 320))
        for raw in (None, b"malformed", bytes(320), report(), report(state=1), report(version=2)):
            captures = primary if raw is None else {**primary, NAME: raw}
            self.assertEqual(trial.verify_extra(captures, protected), expected)
            with self.assertRaises(ValueError):
                trial.verify_extra(captures, {"status": "FAIL", "state": 4})
            with self.assertRaises(ValueError):
                trial.verify_extra({**captures, "dynamic-sdk": bytes(768)}, protected)
        row = trial.observations({**primary, NAME: b"short"})[NAME]
        self.assertFalse(row["authoritative"])
        self.assertIn("decode_error", row)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "native-dynamic-sdk.bin").write_bytes(raw_report())
            self.assertEqual(trial.read_extra_captures(directory), primary)
            (directory / ("native-" + NAME + ".bin")).write_bytes(report())
            self.assertEqual(trial.read_extra_captures(directory), {**primary, NAME: report()})

    def test_actual_writer_retains_first_identity_slowest_valid_and_partial_turn(self):
        module = block(NATIVE.read_text(), "mod unmap_preflight_diagnostic {")
        source = WRITER_SEAMS + module[:-1] + WRITER_TESTS + "\n}\n"
        rustc = Path(os.environ.get("RUSTC", str(RUST_BIN / "rustc")))
        self.assertTrue(rustc.is_absolute())
        evidence = os.environ.get("CYX_UNMAP_PREFLIGHT_EVIDENCE_DIR")
        with tempfile.TemporaryDirectory(prefix="cyx-unmap-preflight-") as temporary:
            directory = Path(temporary)
            path, binary = directory / "writer.rs", directory / "writer"
            path.write_text(source)
            command = [str(rustc), "--edition=2024", "--test", str(path), "-o", str(binary)]
            compiled = subprocess.run(command, cwd=ROOT, env=env(), capture_output=True, text=True, timeout=60)
            run = None if compiled.returncode else subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"], capture_output=True, text=True, timeout=30)
            if evidence:
                output = Path(evidence)
                output.mkdir(parents=True, exist_ok=True)
                (output / "writer.rs").write_text(source)
                (output / "writer-compile.log").write_text(compiled.stdout + compiled.stderr)
                if run is not None:
                    (output / "writer-run.log").write_text(run.stdout + run.stderr)
                (output / "writer-receipt.json").write_text(json.dumps({
                    "source_sha256": sha256(source.encode()).hexdigest(),
                    "production_module_sha256": sha256(module.encode()).hexdigest(),
                    "command": command, "compile_exit": compiled.returncode,
                    "run_exit": None if run is None else run.returncode,
                    "binary_sha256": sha256(binary.read_bytes()).hexdigest() if binary.exists() else None,
                    "binary_bytes": binary.stat().st_size if binary.exists() else 0,
                    "binary_retained": False, "native_guest_execution": False,
                }, indent=2) + "\n")
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            actual = re.search(r"UNMAP_PREFLIGHT_WIRE=([0-9a-f]{640})", run.stdout)
            self.assertIsNotNone(actual, run.stdout)
            row = fixture.decode_unmap_preflight_observation(bytes.fromhex(actual[1]))
            self.assertEqual((row["result_errno"], row["result_name"]), (-13, "Again"))
            self.assertEqual(row["phase_durations_ns"], {"validate_ns": 100, "begin_batch_ns": 100})
            self.assertEqual(row["custody_after_mask"], 0)
            fences = re.findall(r"UNMAP_PREFLIGHT_FENCE_WIRE=(\d+):(\d+):([0-9a-f]{640})", run.stdout)
            self.assertEqual({(int(frozen), int(stopping)) for frozen, stopping, _ in fences}, {(70, 80), (7, 7)})
            for frozen, stopping, wire in fences:
                with self.subTest(frozen=frozen, stopping=stopping):
                    row = fixture.decode_unmap_preflight_observation(bytes.fromhex(wire))
                    self.assertEqual((row["request_id"], row["custody_before_mask"], row["custody_after_mask"]),
                                     (7, 12, 12))
                    for when in ("before", "after"):
                        self.assertNotIn("same_request_frozen", row["custody_" + when])
                        self.assertNotIn("same_request_stopping", row["custody_" + when])


WRITER_SEAMS = r'''
#![allow(dead_code)]
use core::sync::atomic::{AtomicU64, Ordering};
static CLOCK: AtomicU64 = AtomicU64::new(1000);
fn now_ns() -> u64 { CLOCK.load(Ordering::Relaxed) + 100_000 }
mod timer {
    pub fn cpu_ticks() -> u64 { super::CLOCK.load(super::Ordering::Relaxed) }
    pub fn cpu_ns(ticks: u64) -> u64 { ticks }
}
mod cpu { pub fn registered_slot() -> Option<usize> { Some(2) } }
#[derive(Clone, Copy, PartialEq)] struct Identity { id: u64, generation: u64 }
#[derive(Clone, Copy)] struct Frames { slot: u16, generation: u64 }
#[derive(Clone, Copy, PartialEq)] struct Binding(u64);
impl Binding {
    fn subject(self) -> Identity { Identity { id: 256 + self.0, generation: 1 } }
    fn frames(self) -> Frames { Frames { slot: self.0 as u16, generation: 1 } }
    fn root_pa(self) -> u64 { 0x400000 + self.0 * 4096 }
    fn asid(self) -> u16 { self.0 as u16 + 1 }
    fn asid_generation(self) -> u64 { 1 }
}
mod owner_context {
    use super::*;
    std::thread_local! { static BINDING: std::cell::Cell<Binding> = const { std::cell::Cell::new(Binding(2)) }; }
    pub fn set(binding: Binding) { BINDING.set(binding); }
    pub fn current() -> Result<(Binding, usize, u64), ()> { Ok((BINDING.get(), 2, 1)) }
}
#[derive(Clone, Copy)] struct Receipt { id: u64 }
#[derive(Clone, Copy)] struct Pending { receipt: Receipt }
struct Execution { frozen: Option<u64>, stopping: Option<u64> }
impl Execution {
    fn frozen_request(&self) -> Option<u64> { self.frozen }
    fn stopping_request(&self) -> Option<u64> { self.stopping }
}
struct Header { owner_binding: Binding, retiring: bool, pending_unmap: Option<Pending>,
                pending_protect: Option<Pending>, execution: Execution }
struct Vm { header: Header }
impl Vm {
    fn new(owner: u64) -> Self {
        Self { header: Header { owner_binding: Binding(owner), retiring: false,
            pending_unmap: None, pending_protect: None, execution: Execution { frozen: None, stopping: None } } }
    }
}
mod linux_vm { #[derive(Clone, Copy)] pub enum Call { Munmap { address: u64, length: u64 } } }
#[derive(Clone, Copy)] enum Operation { Native, Linux(linux_vm::Call) }
#[derive(Clone, Copy)] #[repr(i32)] enum Errno { Again = -13 }
'''


WRITER_TESTS = r'''
    #[cfg(test)] mod tests {
        use super::*;
        fn reset() { for cell in &TRACE { cell.store(0, Ordering::Relaxed); } CLOCK.store(1000, Ordering::Relaxed); }
        fn clock(value: u64) { CLOCK.store(value, Ordering::Relaxed); }
        fn snapshot() -> [u64; WORDS] { core::array::from_fn(|i| TRACE[i].load(Ordering::Relaxed)) }
        fn begin(vm: &Vm, id: u64) -> Turn {
            owner_context::set(vm.header.owner_binding);
            Turn::begin(vm, 999_999, 0x410, 0, 8192, id,
                Operation::Linux(linux_vm::Call::Munmap { address: 0x2003000000, length: 8192 }))
        }
        #[test] fn early_again_has_phases_and_no_custody() {
            reset(); let vm = Vm::new(2); let mut turn = begin(&vm, 7);
            assert_eq!((snapshot()[0], snapshot()[31], snapshot()[32]), (2, 1, 0));
            clock(1100); turn.before_validate(); clock(1200); turn.after_validate();
            assert_eq!((snapshot()[31], snapshot()[23], snapshot()[32]), (3, 200, 0));
            clock(1300); turn.before_begin(); clock(1400); turn.after_begin();
            clock(1500); turn.returned(&vm, &Err(Errno::Again));
            let row = snapshot();
            assert_eq!((row[26], row[28] as i64, row[30], row[39]), (500, -13, 0, 1));
            print!("UNMAP_PREFLIGHT_WIRE=");
            for word in row { for byte in word.to_le_bytes() { print!("{byte:02x}"); } }
            println!();
        }
        #[test] fn only_first_identity_and_slowest_return_are_retained() {
            reset(); let vm = Vm::new(2);
            for (start, delta) in [(1000, 100), (2000, 200), (3000, 50)] {
                clock(start); let mut turn = begin(&vm, 7); clock(start + delta); turn.returned(&vm, &Ok(()));
            }
            let row = snapshot(); assert_eq!((row[34], row[35], row[26], row[39]), (3, 2, 200, 3));
            for (other, id) in [(Vm::new(2), 8), (Vm::new(3), 7)] {
                let mut turn = begin(&other, id); turn.returned(&other, &Ok(()));
                assert_eq!(snapshot(), row);
            }
            let _unfinished = begin(&vm, 7);
            assert_eq!((snapshot()[34], snapshot()[35], snapshot()[39]), (4, 2, 3));
        }
        #[test] fn execution_fence_keys_are_not_receipt_ids_even_when_numerically_equal() {
            for (frozen, stopping) in [(70, 80), (7, 7)] {
                reset(); let mut vm = Vm::new(2);
                vm.header.execution.frozen = Some(frozen);
                vm.header.execution.stopping = Some(stopping);
                let mut turn = begin(&vm, 7);
                assert_eq!(snapshot()[29], 12);
                clock(1100); turn.returned(&vm, &Err(Errno::Again));
                let row = snapshot(); assert_eq!(row[30], 12);
                print!("UNMAP_PREFLIGHT_FENCE_WIRE={frozen}:{stopping}:");
                for word in row { for byte in word.to_le_bytes() { print!("{byte:02x}"); } }
                println!();
            }
        }
        #[test] fn uncertain_returns_never_displace_a_known_slowest_sample() {
            reset(); let vm = Vm::new(2); let mut turn = begin(&vm, 7);
            clock(990); turn.returned(&vm, &Ok(()));
            assert_eq!((snapshot()[33], snapshot()[38]), (1, 1));
            clock(2000); let mut turn = begin(&vm, 7); clock(2100); turn.returned(&vm, &Ok(()));
            assert_eq!((snapshot()[33], snapshot()[35], snapshot()[38]), (0, 2, 1));
            clock(3000); let mut turn = begin(&vm, 7); clock(2999); turn.returned(&vm, &Ok(()));
            assert_eq!((snapshot()[35], snapshot()[38], snapshot()[39]), (2, 2, 3));
        }
        #[test] fn older_partial_phase_cannot_mix_into_a_published_return() {
            reset(); let vm = Vm::new(2); let mut older = begin(&vm, 7);
            clock(2000); let mut newer = begin(&vm, 7); clock(2100); newer.returned(&vm, &Ok(()));
            let returned = snapshot(); clock(2200); older.before_validate();
            assert_eq!(snapshot(), returned);
            older.returned(&vm, &Ok(())); assert_eq!(snapshot()[39], 2);
        }
        #[test] fn concurrent_owners_cannot_publish_a_mixed_identity() {
            reset(); let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
            let workers: Vec<_> = (0..16).map(|i| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let vm = Vm::new(i); barrier.wait(); let mut turn = begin(&vm, 7 + i);
                    turn.before_validate(); turn.after_validate(); turn.returned(&vm, &Ok(()));
                })
            }).collect();
            for worker in workers { worker.join().unwrap(); }
            let row = snapshot(); let owner = row[6];
            assert_eq!((row[0], row[3], row[4], row[8], row[9]), (2, 7 + owner, 256 + owner, 0x400000 + owner * 4096, owner + 1));
            assert_eq!((row[34], row[35]), (1, 1));
            // A contending observer may make the one-shot return CAS skip.
            // The stable snapshot must then remain explicitly incomplete.
            assert!(row[39] <= 1);
            assert_eq!(row[32], row[39]);
        }
    }
'''


if __name__ == "__main__":
    unittest.main()
