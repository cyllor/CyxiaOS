"""Independent rejection tests for the native Linux-process evidence reader."""

from pathlib import Path
from collections import Counter
import re
import struct
import sys
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import v0303_linux_process_fixture as fixture
from transport import FrameDecoder


class LinuxProcessEvidenceTests(unittest.TestCase):
    def wire(self, **changes):
        row = dict(magic=fixture.REPORT_MAGIC, version=1, state=4,
                   task_id=0x102, generation=1, syscalls=27, faults=11,
                   pending_resumes=0, exit_code=0, vm_live_pages=0,
                   reservations=0, request_id=20)
        row.update(changes)
        return struct.pack("<12Q", *row.values())

    def test_retired_success_does_not_require_artificial_pending(self):
        report = fixture.verify_report(self.wire())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["faults"], 11)
        self.assertEqual(report["pending_resumes"], 0)

    def test_busy_fault_retry_does_not_claim_an_extra_page(self):
        report = fixture.verify_report(self.wire(faults=12))
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["faults"], 12)

    def test_loaded_running_and_stopped_are_not_retirement(self):
        for state in (0, 1, 2, 3, 5):
            with self.subTest(state=state), self.assertRaises(ValueError):
                fixture.verify_report(self.wire(state=state))

    def test_exit_failure_or_remaining_obligations_cannot_pass(self):
        for change in (dict(exit_code=13), dict(vm_live_pages=1), dict(reservations=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.verify_report(self.wire(**change))

    def test_kernel_conservative_close_is_not_an_el0_assertion_phase(self):
        with self.assertRaisesRegex(ValueError, "kernel conservatively closed") as error:
            fixture.verify_report(self.wire(exit_code=125))
        self.assertNotIn("phase 125", str(error.exception))

    def test_only_declared_assertion_codes_are_reported_as_fixture_phases(self):
        for code in (1, 18, 37, 38):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"phase {code}$"):
                fixture.verify_report(self.wire(exit_code=code))
        for code in (39, 124, 255):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "outside fixture phases"):
                fixture.verify_report(self.wire(exit_code=code))

    def test_no_false_success_without_real_calls_faults_and_identity(self):
        for change in (dict(task_id=0), dict(generation=0), dict(syscalls=26),
                       dict(syscalls=28), dict(faults=10), dict(request_id=0),
                       dict(request_id=19), dict(request_id=21)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.verify_report(self.wire(**change))

    def test_old_private_only_workload_cannot_satisfy_completed_vm_trial(self):
        with self.assertRaises(ValueError):
            fixture.verify_report(self.wire(syscalls=15, faults=3, request_id=8))

    def test_signed_assembly_has_independently_counted_calls_and_phases(self):
        source = (ROOT / "tools/fixtures/v0303-linux-process.S").read_text()
        success = source.split("_start:\n", 1)[1].split(".Lfailed:\n", 1)[0]
        phases = [int(value) for value in re.findall(r"(?m)^    phase (\d+)\s*$", success)]
        self.assertEqual(phases, list(range(1, 39)))
        calls = Counter(int(value, 0) for value in re.findall(r"(?m)^    call (0x[0-9a-f]+|\d+)\b", success))
        # Eleven mmap SVCs include two parser refusals; five mprotect SVCs
        # include one EXEC refusal. The seven munmaps all reach the owner.
        self.assertEqual(calls, {64: 1, 80: 1, 233: 1, 222: 11, 226: 5, 215: 7, 93: 1})
        self.assertEqual(sum(calls.values()), 27)
        self.assertEqual(calls[222] - 2 + calls[226] - 1 + calls[215], 20)

    def test_actual_instruction_reader_refuses_missing_extra_or_changed_calls(self):
        # A separate test vector checks strict binary counting without claiming
        # these synthetic instruction bytes are a compiled or executed guest.
        expected = [64, 80, 233, 222, 222, 222, 226, 226, 226, 226, 226,
                    215, 215, 222, 215, 222, 215, 222, 222, 215, 222, 215,
                    222, 222, 215, 222, 93]

        def code(calls):
            return b"".join(struct.pack("<II", 0xD2800008 | value << 5, 0xD4000001)
                            for value in calls)

        self.assertEqual(fixture.validate_svc_sequence(code(expected)), expected)
        for bad in (expected[:-1], expected + [93], [65] + expected[1:]):
            with self.subTest(calls=bad), self.assertRaisesRegex(ValueError, "sequence changed"):
                fixture.validate_svc_sequence(code(bad))
        for bad in (b"", b"\0", struct.pack("<I", 0xD4000001),
                    struct.pack("<II", 0xD2800000, 0xD4000001)):
            with self.subTest(bytes=len(bad)), self.assertRaises(ValueError):
                fixture.validate_svc_sequence(bad)

    def test_unknown_or_truncated_wire_is_rejected(self):
        for wire in (bytes(96), self.wire()[:-1], self.wire() + b"\0",
                     self.wire(version=2), self.wire(magic=1)):
            with self.subTest(bytes=len(wire)), self.assertRaises(ValueError):
                fixture.verify_report(wire)


class LinuxUnmapDiagnosticTests(unittest.TestCase):
    """Independent stopped-wire checks; none grants a VM/guest verdict."""

    def wire(self, **changes):
        row = dict.fromkeys(fixture.UNMAP_DIAGNOSTIC_FIELDS, 0)
        row.update(magic=fixture.UNMAP_DIAGNOSTIC_MAGIC, version=1, request_id=6,
                   fence=5, owner_id=0x102, owner_generation=1, frame_owner_slot=2,
                   frame_owner_generation=7, root_pa=0x50000000, asid=0xB2,
                   asid_generation=9, executing_cpu=2, executing_cpu_generation=1,
                   context_matches_owner=1, seen_mask=4, pending_mask_before=4,
                   target_generation_2=1, first_page=0, end_page=1,
                   observed_turns=3, selected_turn=2, last_phase=6,
                   completed_data_pages=1, data_retired_at_exit=1,
                   start_cpu_ticks=9000000, ack_ns=100, verify_ns=200,
                   data_ns=1100, prune_ns=2200, backing_ns=2300,
                   finalize_ns=2400, exit_ns=2500, return_state=2)
        row.update(changes)
        return struct.pack("<40Q", *row.values())

    def test_unvisited_first_munmap_is_unrecorded_not_success(self):
        row = fixture.decode_unmap_diagnostic(bytes(320))
        self.assertFalse(row["recorded"])
        self.assertFalse(row["authoritative"])
        self.assertNotIn("status", row)

    def test_selected_turn_retains_exact_owner_cpu_and_cumulative_phases(self):
        row = fixture.decode_unmap_diagnostic(self.wire())
        self.assertEqual(row["selection"], "FIRST_LINUX_MUNMAP_MAX_CPU_RETURNED_TURN")
        self.assertEqual(row["static_bytes"], 320)
        self.assertEqual((row["request_id"], row["fence"], row["owner_id"]), (6, 5, 0x102))
        self.assertEqual((row["frame_owner_generation"], row["asid_generation"]), (7, 9))
        self.assertEqual((row["executing_cpu"], row["target_generation_2"]), (2, 1))
        self.assertEqual((row["observed_turns"], row["selected_turn"]), (3, 2))
        self.assertEqual((row["data_ns"], row["prune_ns"], row["exit_ns"]), (1100, 2200, 2500))
        self.assertEqual(row["last_phase_name"], "finalize")
        self.assertEqual(row["return_state_name"], "completed")
        self.assertFalse(row["authoritative"])
        self.assertNotIn("status", row)

    def test_pending_and_skipped_phases_remain_distinguishable(self):
        pending = fixture.decode_unmap_diagnostic(self.wire(
            last_phase=1, return_state=1, pending_mask_after=4, completed_data_pages=0,
            data_retired_at_exit=0, verify_ns=0, data_ns=0, prune_ns=0,
            backing_ns=0, finalize_ns=0))
        self.assertEqual(pending["last_phase_name"], "ack")
        self.assertEqual(pending["return_state_name"], "returned_before_completion")
        skipped = fixture.decode_unmap_diagnostic(self.wire(
            data_retired_at_entry=1, completed_data_pages=0, verify_ns=0, data_ns=0, prune_ns=0))
        self.assertEqual(skipped["data_retired_at_entry"], 1)
        self.assertEqual(skipped["data_ns"], 0)
        self.assertEqual(skipped["completed_data_pages"], 0)

    def test_cpu_counter_regression_is_preserved_without_clamping(self):
        row = fixture.decode_unmap_diagnostic(self.wire(counter_regressed=1, exit_ns=(1 << 64) - 1))
        self.assertEqual(row["counter_regressed"], 1)
        self.assertEqual(row["exit_ns"], (1 << 64) - 1)

    def test_wrong_extent_header_or_progress_is_rejected(self):
        for raw in (self.wire()[:-1], self.wire() + b"\0", self.wire(magic=1),
                    self.wire(version=2), self.wire(last_phase=7), self.wire(return_state=3)):
            with self.subTest(raw=raw[:16]), self.assertRaises(ValueError):
                fixture.decode_unmap_diagnostic(raw)


class LinuxProcessCaptureTests(unittest.TestCase):
    """Exercise capture ordering with real UART framing, not guest verdicts."""

    @staticmethod
    def frame(payload=b"V020_SIGNED_RESIDENT_ROLE a=5 b=3 c=1\n", seq=1):
        raw = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, seq) + payload
        return raw + struct.pack("<I", zlib.crc32(raw))

    def capture(self, chunks, *, deadline=1.0, previous_deadline=None):
        now, commands, payloads, snapshots = [0.0], [], [], []
        decoder = FrameDecoder()
        chunks = iter(chunks)

        class Qmp:
            running = True
            continuations = 0

            def execute(self, command):
                commands.append((command, self.deadline))
                self.running = command == "cont"
                if self.running:
                    self.continuations += 1

        qmp = Qmp()
        qmp.deadline = previous_deadline

        def serial_read():
            self.assertFalse(qmp.running, "UART must be drained while all CPUs are stopped")
            payloads.extend(decoder.feed(next(chunks, b"")))

        def snapshot():
            self.assertFalse(qmp.running)
            snapshots.append(qmp.continuations)
            return b"fresh report " + str(qmp.continuations).encode()

        def sleep(seconds):
            self.assertGreater(seconds, 0)
            now[0] += seconds

        state = dict(qmp=qmp, decoder=decoder, commands=commands, payloads=payloads,
                     snapshots=snapshots, now=now)
        self.last_capture = state
        with patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(fixture.time, "sleep", side_effect=sleep):
            result = fixture.freeze_complete_capture(qmp, serial_read, decoder, snapshot, deadline)
        return result, state

    def test_complete_frame_is_captured_without_resuming(self):
        result, state = self.capture([self.frame()], previous_deadline=2.0)
        self.assertEqual(result, b"fresh report 0")
        self.assertEqual(state["commands"], [("stop", 1.0)])
        self.assertEqual(state["qmp"].deadline, 2.0)
        self.assertFalse(state["decoder"].buffer)

    def test_partial_header_payload_or_crc_requires_fresh_stopped_snapshot(self):
        frame = self.frame()
        # The observed CI failures cut two/three CRC bytes. Header/payload
        # cuts must obey the same complete-frame boundary.
        for split in (2, 20, 30, len(frame) - 3, len(frame) - 2):
            with self.subTest(split=split):
                result, state = self.capture([frame[:split], frame[split:]])
                self.assertEqual(result, b"fresh report 1")
                self.assertEqual(state["snapshots"], [0, 1])
                self.assertEqual(state["commands"], [("stop", 1.0), ("cont", 1.0), ("stop", 1.0)])
                self.assertEqual(state["decoder"].frames, 1)
                self.assertEqual(state["decoder"].loss, 0)
                self.assertEqual(state["decoder"].corrupt, 0)
                self.assertFalse(state["decoder"].buffer)

    def test_partial_frame_cannot_extend_deadline_or_return_a_valid_capture(self):
        with self.assertRaisesRegex(TimeoutError, "UART.*deadline"):
            self.capture([self.frame()[:-2]], deadline=0.12)
        state = self.last_capture
        self.assertEqual(state["now"][0], 0.12)
        self.assertEqual(state["snapshots"], [0, 1, 2])
        self.assertTrue(state["decoder"].buffer)
        self.assertEqual({limit for _, limit in state["commands"]}, {0.12})
        self.assertIsNone(state["qmp"].deadline)

    def test_corruption_or_lost_frame_is_not_repaired_by_continuation(self):
        bad_crc = self.frame()[:-1] + bytes([self.frame()[-1] ^ 1])
        for raw in (bad_crc, self.frame(seq=2)):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "UART"):
                self.capture([raw])
            self.assertEqual(self.last_capture["commands"], [("stop", 1.0)])
            self.assertEqual(self.last_capture["snapshots"], [0])

    def test_later_uart_failure_is_preserved_for_final_verification(self):
        frame = self.frame()
        result, state = self.capture([frame[:-2], frame[-2:] + self.frame(b"FAIL\n", seq=2)])
        self.assertEqual(result, b"fresh report 1")
        self.assertEqual(state["payloads"][-1], b"FAIL\n")
        self.assertEqual(state["snapshots"], [0, 1])


if __name__ == "__main__":
    unittest.main()
