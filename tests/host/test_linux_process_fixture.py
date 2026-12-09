"""Independent rejection tests for the native Linux-process evidence reader."""

from pathlib import Path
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
                   task_id=0x102, generation=1, syscalls=15, faults=3,
                   pending_resumes=0, exit_code=0, vm_live_pages=0,
                   reservations=0, request_id=8)
        row.update(changes)
        return struct.pack("<12Q", *row.values())

    def test_retired_success_does_not_require_artificial_pending(self):
        report = fixture.verify_report(self.wire())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["faults"], 3)
        self.assertEqual(report["pending_resumes"], 0)

    def test_busy_fault_retry_does_not_claim_an_extra_page(self):
        report = fixture.verify_report(self.wire(faults=4))
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["faults"], 4)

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
        for code in (1, 18):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"phase {code}$"):
                fixture.verify_report(self.wire(exit_code=code))
        for code in (19, 124, 255):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "outside fixture phases"):
                fixture.verify_report(self.wire(exit_code=code))

    def test_no_false_success_without_real_calls_faults_and_identity(self):
        for change in (dict(task_id=0), dict(generation=0), dict(syscalls=14),
                       dict(syscalls=16), dict(faults=2), dict(request_id=0),
                       dict(request_id=7), dict(request_id=9)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.verify_report(self.wire(**change))

    def test_unknown_or_truncated_wire_is_rejected(self):
        for wire in (bytes(96), self.wire()[:-1], self.wire() + b"\0",
                     self.wire(version=2), self.wire(magic=1)):
            with self.subTest(bytes=len(wire)), self.assertRaises(ValueError):
                fixture.verify_report(wire)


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
