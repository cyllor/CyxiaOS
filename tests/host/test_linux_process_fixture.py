"""Independent rejection tests for the native Linux-process evidence reader."""

from pathlib import Path
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import base64
import json
import re
import struct
import sys
import tempfile
from types import SimpleNamespace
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

    def capture(self, chunks, *, deadline=1.0, previous_deadline=None,
                running_read_delay=0.0, legacy=False):
        now, commands, payloads, snapshots, reads = [0.0], [], [], [], []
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

        def read_uart(running):
            self.assertEqual(qmp.running, running)
            reads.append((running, now[0], qmp.deadline))
            if running:
                now[0] += running_read_delay
            payloads.extend(decoder.feed(next(chunks, b"")))

        def serial_read():
            read_uart(False)

        def running_serial_read():
            read_uart(True)

        def snapshot():
            self.assertFalse(qmp.running)
            snapshots.append(qmp.continuations)
            return b"fresh report " + str(qmp.continuations).encode()

        def sleep(seconds):
            self.assertGreater(seconds, 0)
            now[0] += seconds

        state = dict(qmp=qmp, decoder=decoder, commands=commands, payloads=payloads,
                     snapshots=snapshots, reads=reads, now=now)
        self.last_capture = state
        with patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(fixture.time, "sleep", side_effect=sleep):
            if legacy:
                result = fixture.freeze_complete_capture(qmp, serial_read, decoder, snapshot, deadline)
            else:
                result = fixture.freeze_complete_capture(qmp, serial_read, decoder, snapshot, deadline,
                                                         running_serial_read=running_serial_read)
        return result, state

    def test_legacy_stopped_only_callback_remains_bounded(self):
        frame = self.frame()
        result, state = self.capture([frame[:22], b"", frame[22:]],
                                     previous_deadline=0.2, legacy=True)
        self.assertEqual(result, b"fresh report 2")
        self.assertEqual(state["snapshots"], [0, 1, 2])
        self.assertEqual(state["commands"], [("stop", 0.2), ("cont", 0.2),
                                             ("stop", 0.2), ("cont", 0.2), ("stop", 0.2)])
        self.assertEqual([running for running, _, _ in state["reads"]], [False] * 3)
        self.assertEqual(state["decoder"].frames, 1)
        self.assertFalse(state["decoder"].buffer)
        self.assertEqual(state["qmp"].deadline, 0.2)
        with self.assertRaisesRegex(TimeoutError, "UART.*deadline"):
            self.capture([frame[:22]], deadline=1.0, previous_deadline=0.12, legacy=True)
        state = self.last_capture
        self.assertEqual(state["snapshots"], [0, 1, 2])
        self.assertEqual([running for running, _, _ in state["reads"]], [False] * 3)
        self.assertTrue(all(at < 0.12 for _, at, _ in state["reads"]))
        self.assertEqual(state["now"][0], 0.12)
        self.assertEqual(state["qmp"].deadline, 0.12)
        self.assertTrue(state["decoder"].buffer)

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
        self.assertEqual(state["snapshots"], [0])
        self.assertEqual(state["commands"], [("stop", 0.12), ("cont", 0.12)])
        self.assertEqual([running for running, _, _ in state["reads"]], [False, True, True])
        self.assertTrue(all(at < 0.12 for _, at, _ in state["reads"]))
        self.assertTrue(state["decoder"].buffer)
        self.assertEqual({limit for _, limit in state["commands"]}, {0.12})
        self.assertIsNone(state["qmp"].deadline)

    def test_unchanged_partial_header_does_not_repeat_stopped_snapshots(self):
        frame = self.frame()
        result, state = self.capture([frame[:22], *([b""] * 1617), frame[22:]],
                                     deadline=100.0)
        self.assertEqual(result, b"fresh report 1")
        self.assertEqual(state["snapshots"], [0, 1])
        self.assertEqual(state["commands"], [("stop", 100.0), ("cont", 100.0),
                                             ("stop", 100.0)])
        self.assertEqual(sum(running for running, _, _ in state["reads"]), 1618)
        self.assertEqual(state["decoder"].frames, 1)
        self.assertFalse(state["decoder"].buffer)
        self.assertAlmostEqual(state["now"][0], 80.9)

    def test_running_early_completion_at_nested_deadline_cannot_return_capture(self):
        frame = self.frame()
        for delay in (0.05, 0.2):
            with self.subTest(delay=delay), self.assertRaisesRegex(TimeoutError, "UART.*deadline"):
                self.capture([frame[:22], frame[22:]], deadline=1.0,
                             previous_deadline=0.1, running_read_delay=delay)
            state = self.last_capture
            self.assertEqual(state["commands"], [("stop", 0.1), ("cont", 0.1)])
            self.assertEqual(state["snapshots"], [0])
            self.assertFalse(state["decoder"].buffer)
            self.assertEqual(state["qmp"].deadline, 0.1)
            self.assertGreaterEqual(state["now"][0], 0.1)

    def test_running_crc_or_sequence_error_cannot_retry_stopped_capture(self):
        frame = self.frame()
        tails = (frame[22:-1] + bytes([frame[-1] ^ 1]),
                 frame[22:] + self.frame(seq=3))
        for tail in tails:
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "UART"):
                self.capture([frame[:22], tail])
            self.assertEqual(self.last_capture["commands"],
                             [("stop", 1.0), ("cont", 1.0)])
            self.assertEqual(self.last_capture["snapshots"], [0])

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


class TerminalDiagnosticTests(unittest.TestCase):
    """Synthetic bounded memory records are observations, never guest proof."""

    @staticmethod
    def layout():
        va, pa = 0xFFFFFFC040600000, 0x40600000
        parsed = {"kind": 2, "machine": 183, "segments": [
            {"type": 1, "flags": 6, "va": va, "pa": pa, "mem": 0x10000}]}
        symbols = {
            "__exception_scratch": {"va": va + 0x1000, "pa": pa + 0x1000, "size": 0},
            "__exception_scratch_end": {"va": va + 0x5000, "pa": pa + 0x5000, "size": 0},
            "CYXIA_STOP_EVIDENCE": {"va": va + 0x8000, "pa": pa + 0x8000, "size": 4096},
        }
        return parsed, symbols

    @staticmethod
    def fault(cpu):
        return struct.pack("<7Q", 2, 4, 0x50000000 + cpu * 4096,
                           0x40201234 + cpu * 4, 0x96000046, 0x50000000 + cpu * 4096 - 8, 0)

    @staticmethod
    def stop():
        values = [fixture.TERMINAL_STOP_MAGIC, 1, 0x101, 15, 15, 0, 1, 100, 110, 1000, 14]
        for cpu in range(4):
            values.extend((cpu, 1 << cpu, 0x101, cpu, 105, 15))
        # The four inactive slots still occupy six u64 words each in StopRecord.
        values.extend((0,) * 24)
        values.extend((110, 115, 2, 44, 1))
        return struct.pack("<64Q", *values) + bytes(4096 - 512)

    def test_per_cpu_offsets_and_zero_size_linker_boundary_are_resolved(self):
        parsed, symbols = self.layout()
        with patch.object(fixture, "symbol", side_effect=lambda raw, name, loads: symbols[name]):
            locations, errors = fixture.terminal_report_locations(b"", parsed)
        self.assertEqual(errors, {})
        self.assertEqual(set(locations), {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})
        for cpu in range(4):
            self.assertEqual(locations["cpu_" + str(cpu)], {
                "va": symbols["__exception_scratch"]["va"] + cpu * 4096 + 400,
                "pa": symbols["__exception_scratch"]["pa"] + cpu * 4096 + 400,
                "size": 56, "cpu": cpu})

    def test_bounds_and_physical_mapping_are_checked_before_any_read(self):
        for change in ("short_scratch", "outside_load", "wrong_pa", "unreadable_load",
                       "overlapping_load", "misaligned_stop", "short_stop"):
            parsed, symbols = self.layout()
            if change == "short_scratch":
                symbols["__exception_scratch_end"]["va"] -= 4096
            elif change == "outside_load":
                parsed["segments"][0]["mem"] = 0x3000
            elif change == "wrong_pa":
                symbols["__exception_scratch"]["pa"] += 4096
                symbols["__exception_scratch_end"]["pa"] += 4096
            elif change == "unreadable_load":
                parsed["segments"][0]["flags"] = 2
            elif change == "overlapping_load":
                parsed["segments"].append(dict(parsed["segments"][0]))
            elif change == "misaligned_stop":
                symbols["CYXIA_STOP_EVIDENCE"]["pa"] += 1
            else:
                symbols["CYXIA_STOP_EVIDENCE"]["size"] = 56
            with self.subTest(change=change), patch.object(
                    fixture, "symbol", side_effect=lambda raw, name, loads: symbols[name]):
                locations, errors = fixture.terminal_report_locations(b"", parsed)
                self.assertTrue(errors)
                if change in ("short_scratch", "outside_load", "wrong_pa", "unreadable_load", "overlapping_load"):
                    self.assertFalse(any(name.startswith("cpu_") for name in locations))
                else:
                    self.assertNotIn("stop", locations)

    def test_fault_fields_and_stop_acks_remain_nonauthoritative_observations(self):
        import verify_v020_panic_stop as stop_verifier
        self.assertEqual(fixture.TERMINAL_SCRATCH_OFFSET, stop_verifier.SCRATCH_FATAL)
        self.assertEqual(fixture.TERMINAL_STOP_MAGIC, stop_verifier.MAGIC)
        self.assertEqual(len(fixture.TERMINAL_STOP_FIELDS), stop_verifier.HEADER)
        self.assertEqual(len(fixture.TERMINAL_STOP_CPU_FIELDS), stop_verifier.ROW)
        self.assertEqual(fixture.TERMINAL_STOP_CPU_CAPACITY, stop_verifier.CPU_CAPACITY)
        self.assertEqual(fixture.TERMINAL_STOP_UART_WORD, stop_verifier.UART)
        for cpu in range(4):
            row = fixture.decode_terminal_fault(self.fault(cpu), cpu)
            self.assertEqual(row["cpu"], cpu)
            self.assertEqual(row["elr"], 0x40201234 + cpu * 4)
            self.assertEqual(row["esr"], 0x96000046)
            self.assertEqual(row["state_name"], "sealed")
            self.assertFalse(row["authoritative"])
            self.assertNotIn("status", row)
        stop = fixture.decode_terminal_stop(self.stop())
        self.assertEqual(stop["confirmed_mask"], 15)
        self.assertEqual(stop["cpus"][3]["ack_token"], 0x101)
        self.assertEqual(stop["uart"]["written"], 44)
        self.assertFalse(stop["authoritative"])
        self.assertNotIn("status", stop)

    def test_terminal_uart_does_not_alias_unused_cpu_slot(self):
        raw = bytearray(self.stop())
        # Deliberately nonzero slot 4 data at the old, incorrect UART offset.
        struct.pack_into("<5Q", raw, 280, 11, 22, 33, 44, 55)
        stop = fixture.decode_terminal_stop(raw)
        self.assertEqual(len(stop["cpus"]), 4)
        self.assertEqual(stop["uart"], {"began": 110, "ended": 115,
                                       "sequence": 2, "written": 44, "status": 1})
        self.assertFalse(stop["authoritative"])
        self.assertNotIn("status", stop)

    def test_empty_partial_or_unknown_records_do_not_become_success(self):
        self.assertFalse(fixture.decode_terminal_fault(bytes(56), 0)["recorded"])
        self.assertFalse(fixture.decode_terminal_stop(bytes(4096))["recorded"])
        for raw in (bytes(55), bytes(57)):
            with self.assertRaisesRegex(ValueError, "exception record"):
                fixture.decode_terminal_fault(raw, 0)
        for raw in (bytes(4095), bytes(4097), b"badmagic" + self.stop()[8:]):
            with self.assertRaises(ValueError):
                fixture.decode_terminal_stop(raw)

    def test_capture_failures_are_per_record_and_keep_other_cpu_evidence(self):
        parsed, symbols = self.layout()
        with patch.object(fixture, "symbol", side_effect=lambda raw, name, loads: symbols[name]):
            locations, _ = fixture.terminal_report_locations(b"", parsed)

        def capture(name, location):
            if name == "terminal-cpu-1.bin":
                raise OSError("CPU1 readback unavailable")
            if name == "terminal-cpu-2.bin":
                return self.fault(2)[:-1]
            return self.fault(location["cpu"]) if "cpu" in location else self.stop()

        observations, errors, evidence = fixture.capture_terminal_reports(locations, capture)
        self.assertEqual(set(observations), {"cpu_0", "cpu_3", "stop"})
        self.assertEqual(set(errors), {"cpu_1", "cpu_2"})
        self.assertEqual(evidence["cpu_2"]["bytes"], 55)
        self.assertIn("incomplete", errors["cpu_2"])
        for error in (OSError("unavailable"), ValueError("partial"),
                      RuntimeError("QMP failure"), TimeoutError("deadline")):
            with self.subTest(error=str(error)):
                observed, failed, _ = fixture.capture_terminal_reports(locations,
                    lambda name, location: (_ for _ in ()).throw(error))
                self.assertEqual(observed, {})
                self.assertEqual(set(failed), set(locations))


class TerminalStackTests(unittest.TestCase):
    """Bound stack reads to the exact normal stack of the recorded CPU."""

    @staticmethod
    def layout():
        parsed, symbols = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        load["mem"] = 0x110000
        va, pa = load["va"], load["pa"]
        arena = "_ZN12cyxia_kernel3smp6STACKS17h0123456789abcdefE"
        for name, offset, size in (("__stack_base", 0x10000, 0),
                ("__stack_top", 0x50000, 0), ("SMP_STACK_TOPS", 0x9000, 8 * 8),
                (arena, 0x70000, 8 * 0x11000),
                ("__secondary_stacks_start", 0x100000, 0)):
            symbols[name] = {"va": va + offset, "pa": pa + offset, "size": size}
        return parsed, symbols, b"\0" + arena.encode("ascii") + b"\0"

    def bounds(self):
        parsed, symbols, raw = self.layout()
        with patch.object(fixture, "symbol", side_effect=lambda raw, name, loads: symbols[name]):
            bounds, errors = fixture.terminal_stack_bounds(raw, parsed)
        self.assertEqual(errors, {})
        return bounds

    @staticmethod
    def fault(cpu, sp, **changes):
        return {"cpu": cpu, "state": 2, "kind": 16, "sp": sp, **changes}

    def test_actual_secondary_static_and_declared_slot_count_select_each_cpu(self):
        bounds = self.bounds()
        parsed, symbols, _ = self.layout()
        va = parsed["segments"][0]["va"]
        self.assertEqual(set(bounds), {"cpu_0", "cpu_1", "cpu_2", "cpu_3"})
        self.assertEqual(bounds["cpu_0"]["va"], symbols["__stack_base"]["va"])
        self.assertEqual(bounds["cpu_0"]["size"], 0x40000)
        for cpu in range(1, 4):
            row = bounds["cpu_" + str(cpu)]
            self.assertEqual(row["va"], va + 0x70000 + cpu * 0x11000 + 4096)
            self.assertEqual(row["size"], 65536)
            self.assertEqual(row["arena_slots"], 8)
            self.assertNotEqual(row["va"], symbols["__secondary_stacks_start"]["va"])

    def test_elf_bounds_mapping_permissions_and_arena_geometry_fail_closed(self):
        for change in ("primary_short", "primary_wrong_pa", "arena_outside_load",
                       "arena_unaligned", "bad_stride", "short_slot_count", "overlap", "readonly"):
            parsed, symbols, raw = self.layout()
            arena = next(name for name in symbols if "3smp6STACKS" in name)
            if change == "primary_short":
                for field in ("va", "pa"):
                    symbols["__stack_top"][field] = symbols["__stack_base"][field] + 4096
            elif change == "primary_wrong_pa":
                symbols["__stack_base"]["pa"] += 4096
                symbols["__stack_top"]["pa"] += 4096
            elif change == "arena_outside_load":
                parsed["segments"][0]["mem"] = 0x80000
            elif change == "arena_unaligned":
                symbols[arena]["va"] += 1
                symbols[arena]["pa"] += 1
            elif change == "bad_stride":
                symbols[arena]["size"] -= 4096
            elif change == "short_slot_count":
                symbols["SMP_STACK_TOPS"]["size"] = 3 * 8
            elif change == "overlap":
                for field in ("va", "pa"):
                    symbols[arena][field] = symbols["__stack_base"][field]
            else:
                parsed["segments"][0]["flags"] = 4
            with self.subTest(change=change), patch.object(fixture, "symbol",
                    side_effect=lambda raw, name, loads: symbols[name]):
                bounds, errors = fixture.terminal_stack_bounds(raw, parsed)
            self.assertTrue(errors)
            if change.startswith("primary") or change == "readonly":
                self.assertNotIn("cpu_0", bounds)
            if not change.startswith("primary"):
                self.assertFalse(any("cpu_" + str(cpu) in bounds for cpu in range(1, 4)))

    def test_samples_are_bounded_and_truncate_at_the_exact_stack_end(self):
        bounds = self.bounds()
        observations = {"cpu_" + str(cpu): self.fault(cpu, bounds["cpu_" + str(cpu)]["va"] + 16)
                        for cpu in (0, 1)}
        row = bounds["cpu_3"]
        observations["cpu_3"] = self.fault(3, row["va"] + row["size"] - 16)
        reads = []

        def capture(name, location):
            reads.append((name, location))
            return bytes(location["size"])

        samples, errors = fixture.capture_terminal_stacks(observations, bounds, capture)
        self.assertEqual(errors, {})
        self.assertEqual([location["size"] for _, location in reads], [128, 128, 16])
        self.assertEqual(samples["cpu_3"]["location"]["pa"], row["pa"] + row["size"] - 16)
        for sample in samples.values():
            self.assertFalse(sample["authoritative"])
            self.assertTrue(sample["complete"])
            self.assertEqual(sample["interpretation"], "RAW_STACK_BYTES_NOT_A_BACKTRACE")
            self.assertNotIn("status", sample)
            self.assertNotIn("backtrace", sample)

    def test_outside_guard_emergency_other_cpu_and_unaligned_sp_never_read(self):
        bounds = self.bounds()
        row = bounds["cpu_2"]
        emergency = bounds["cpu_0"]["va"] + bounds["cpu_0"]["size"] + 0x6000
        for sp in (row["va"] - 16, row["va"] + row["size"], row["va"] + 1,
                   bounds["cpu_3"]["va"], bounds["cpu_0"]["va"], emergency, -16):
            with self.subTest(sp=sp):
                capture = lambda *args: self.fail("out-of-range stack must not be read")
                samples, errors = fixture.capture_terminal_stacks(
                    {"cpu_2": self.fault(2, sp)}, bounds, capture)
                self.assertEqual(samples, {})
                self.assertIn("cpu_2", errors)
        samples, errors = fixture.capture_terminal_stacks(
            {"cpu_2": self.fault(3, row["va"])}, bounds,
            lambda *args: self.fail("CPU identity mismatch must not be read"))
        self.assertEqual(samples, {})
        self.assertIn("cpu_2", errors)

    def test_unsealed_exception_or_observer_records_do_not_authorize_stack_reads(self):
        bounds = self.bounds()
        for changes in ({"state": 0}, {"state": 1}, {"state": 3}, {"kind": 4}, {"kind": 0x90}):
            with self.subTest(changes=changes):
                result = fixture.capture_terminal_stacks(
                    {"cpu_2": self.fault(2, bounds["cpu_2"]["va"], **changes)}, bounds,
                    lambda *args: self.fail("unsealed/non-software record must not read normal stack"))
                self.assertEqual(result, ({}, {}))

    def test_partial_missing_or_failed_reads_are_diagnostics_only(self):
        bounds = self.bounds()
        observations = {"cpu_2": self.fault(2, bounds["cpu_2"]["va"])}
        samples, errors = fixture.capture_terminal_stacks(observations, bounds,
                                                         lambda name, location: bytes(127))
        self.assertFalse(samples["cpu_2"]["complete"])
        self.assertEqual(samples["cpu_2"]["bytes"], 127)
        self.assertEqual(samples["cpu_2"]["sha256"], sha256(bytes(127)).hexdigest())
        self.assertIn("partial", errors["cpu_2"])
        for error in (OSError("unavailable"), TimeoutError("deadline"), RuntimeError("QMP failed")):
            with self.subTest(error=str(error)):
                samples, errors = fixture.capture_terminal_stacks(observations, bounds,
                    lambda *args: (_ for _ in ()).throw(error))
                self.assertEqual(samples, {})
                self.assertEqual(errors, {"cpu_2": str(error)})
        samples, errors = fixture.capture_terminal_stacks(observations, {},
            lambda *args: self.fail("missing ELF bounds must not read a stack"))
        self.assertEqual(samples, {})
        self.assertIn("cpu_2", errors)


class LinuxProcessTerminalRunTests(unittest.TestCase):
    """Exercise the actual runner with synthetic UART and bounded QMP reads."""

    def run_fixture(self, chunks, *, fail_terminal=False, missing_terminal=False,
                    fail_report=False, exit_code=0, software_fault=False, fail_stack=False,
                    budget_trace=None, fail_budget_trace=False, short_budget_trace=False,
                    host_qmp_timing=None, timing_clock=None, fail_start=False,
                    fail_shutdown=False, fail_stop=False, short_terminal=False,
                    stopped_read_delay=0.0, initial_qmp_deadline=None,
                    inline_response=None, inline_error=None, live_report=None,
                    stopped_report=None, stopped_reports=(), inline_delay=0.0, business_observations=False,
                    role_observations=False, role_gate_observations=False):
        if software_fault:
            parsed, symbols, stack_name = TerminalStackTests.layout()
        else:
            parsed, symbols = TerminalDiagnosticTests.layout()
            stack_name = b""
        base = parsed["segments"][0]
        business_name = "_ZN12cyxia_kernel3smp10production15signed_business29GENERAL_BUDGET_RECEIPT_DETAIL17h0123456789abcdefE"
        if business_observations:
            for name, offset, size in ((business_name, 0xA000, 256),
                                        (fixture.BUSINESS_RETIRE_REASON_SYMBOL, 0xA100, 32)):
                symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
        if role_observations:
            for name, offset, size in (("V040_ROLE_FAILURE", 0xB000, 32),
                                       ("V040_ROLE_HANDOFF", 0xB100, 280)):
                symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
        if role_gate_observations:
            for name, offset, size in ((fixture.ROLE_DEADLINE_SYMBOL, 0xB300, 112),
                                       (fixture.ROLE_DEADLINE_GATE_SYMBOL, 0xB400, 40)):
                symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
        if budget_trace is not None:
            extent = len(budget_trace)
            symbols[fixture.FAILURE_BUDGET_TRACE_SYMBOL] = {
                "va": base["va"] + 0x9000, "pa": base["pa"] + 0x9000, "size": extent}
            base["mem"] = max(base["mem"], 0x9000 + extent)
        for name, offset, size in ((fixture.REPORT_SYMBOL, 0x100, 96),
                ("V0303_LINUX_PROCESS_DIAGNOSTIC", 0x200, 72),
                (fixture.UNMAP_DIAGNOSTIC_SYMBOL, 0x300, 320)):
            symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
        report = LinuxProcessEvidenceTests().wire(exit_code=exit_code)
        chunks = iter(chunks)
        stopped_reports = iter(stopped_reports)
        now, commands, attempts = [0.0], [], []
        process = SimpleNamespace(returncode=None, poll=lambda: None)

        class Qmp:
            deadline = None
            transcript = []
            running = True

            def receive(self, deadline):
                return {"QMP": {}}

            def execute(self, command, arguments=None):
                name = (Path(arguments["filename"]).name
                        if command == "pmemsave" else None)
                attempts.append((command, name, self.deadline, now[0], self.running))
                if self.deadline is not None and now[0] >= self.deadline:
                    raise TimeoutError("QMP capture deadline")
                commands.append((command, arguments))
                if command == "stop" and fail_stop:
                    raise OSError("synthetic stop failure")
                if command in ("stop", "cont"):
                    self.running = command == "cont"
                if command == "ringbuf-read":
                    return base64.b64encode(next(chunks, b"")).decode("ascii")
                if command == "human-monitor-command":
                    self_test.assertTrue(self.running,
                        "inline read is restricted to the active small report")
                    self_test.assertEqual(arguments, {
                        "command-line": f"xp /96xb 0x{symbols[fixture.REPORT_SYMBOL]['pa']:016x}",
                        "cpu-index": 0})
                    ident = len(commands)
                    self.transcript.append({"direction": "send", "message": {
                        "execute": command, "arguments": arguments, "id": ident}})
                    if inline_error is not None:
                        self.transcript.append({"direction": "receive", "message": {
                            "error": {"desc": str(inline_error)}, "id": ident}})
                        raise inline_error
                    now[0] += inline_delay
                    raw = report if live_report is None else live_report
                    text = self_test.inline_dump(raw, symbols[fixture.REPORT_SYMBOL]["pa"])
                    if inline_response is not None:
                        text = inline_response(text)
                    self.transcript.append({"direction": "receive", "message": {
                        "return": text, "id": ident}})
                    return text
                if command == "pmemsave":
                    if not self.running and stopped_read_delay:
                        remaining = (stopped_read_delay if self.deadline is None
                                     else min(stopped_read_delay, self.deadline - now[0]))
                        now[0] += remaining
                        if self.deadline is not None and now[0] >= self.deadline:
                            raise TimeoutError("QMP response timeout")
                    if name == fixture.FAILURE_BUDGET_TRACE_FILE:
                        self_test.assertFalse(self.running,
                            "optional failure trace must only be read after QMP stop")
                        if fail_budget_trace:
                            raise OSError("optional budget trace unavailable")
                    if fail_terminal and name.startswith("terminal-"):
                        raise OSError("terminal readback unavailable")
                    if fail_stack and name.startswith("terminal-stack-"):
                        raise OSError("normal stack readback unavailable")
                    if fail_report and name == "report.bin":
                        raise ValueError("protected report capture unavailable")
                    if arguments["val"] == symbols[fixture.REPORT_SYMBOL]["pa"]:
                        raw = (report if self.running else next(stopped_reports,
                               report if stopped_report is None else stopped_report))
                    elif name == fixture.FAILURE_BUDGET_TRACE_FILE:
                        raw = budget_trace[:-8] if short_budget_trace else budget_trace
                    elif name.startswith("terminal-cpu-"):
                        cpu = int(name.removeprefix("terminal-cpu-").removesuffix(".bin"))
                        self_test.assertEqual(arguments["val"],
                            symbols["__exception_scratch"]["pa"] + cpu * 4096 + 400)
                        raw = TerminalDiagnosticTests.fault(cpu)
                        if software_fault and cpu == 2:
                            values = list(struct.unpack("<7Q", raw))
                            values[1] = 16
                            values[2] = base["va"] + 0x70000 + 3 * 0x11000 - 16
                            raw = struct.pack("<7Q", *values)
                    elif name == "terminal-stop.bin":
                        raw = TerminalDiagnosticTests.stop()
                    else:
                        raw = bytes(arguments["size"])
                    if short_terminal and name == "terminal-cpu-0.bin":
                        raw = raw[:-8]
                    Path(arguments["filename"]).write_bytes(raw)
                return {}

        self_test = self
        qmp = Qmp()
        qmp.deadline = initial_qmp_deadline

        def lookup(raw, name, loads):
            if missing_terminal and name in ("__exception_scratch", "__exception_scratch_end", "CYXIA_STOP_EVIDENCE"):
                raise ValueError("missing optional terminal symbol")
            if name not in symbols:
                raise ValueError("missing symbol " + name)
            return symbols[name]

        def shutdown(proc, connection):
            commands.append(("shutdown", None))
            if fail_shutdown:
                raise OSError("synthetic shutdown failure")
            proc.returncode = 0

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            input_dir = root / "fixture"
            catalog = input_dir / "catalog"
            catalog.mkdir(parents=True)
            for name, raw in (("linux-process.elf", b"synthetic-linux"),
                              ("linux-process.sig", b"synthetic-signature"),
                              ("offline-config.bin", b"synthetic-config")):
                (catalog / name).write_bytes(raw)
            kernel, binary = root / "kernel", root / "qemu"
            kernel.write_bytes(b"synthetic-linux synthetic-config" + stack_name
                               + (b"\x00" + business_name.encode() + b"\x00" if business_observations else b""))
            binary.write_bytes(b"not an executable guest")
            source = ROOT / "tools/fixtures/v0303-linux-process.S"
            prepared = {"kind": "ISOLATED_NATIVE_LINUX_PROCESS_TEST_INPUT",
                "source_sha256": {str(source.relative_to(ROOT)): fixture.identity(source)["sha256"]},
                "workload_contract": {"synthetic": True},
                "outputs": {"catalog/" + name: fixture.identity(catalog / name)
                            for name in ("linux-process.elf", "linux-process.sig", "offline-config.bin")}}
            (input_dir / "prepare.json").write_text(json.dumps(prepared))
            for target, replacement in (("decode", lambda raw: parsed),
                    ("symbol", lookup), ("workload_contract", lambda raw, parsed: {"synthetic": True}),
                    ("verify_signature", lambda *args: None)):
                stack.enter_context(patch.object(fixture, target, side_effect=replacement))
            stack.enter_context(patch.object(fixture.genesis, "verify_image", return_value={}))
            stack.enter_context(patch.object(fixture.subprocess, "run", return_value=SimpleNamespace(returncode=0)))
            stack.enter_context(patch.object(fixture.subprocess, "check_output", return_value="synthetic QEMU"))
            stack.enter_context(patch.object(fixture.subprocess, "Popen", return_value=process,
                side_effect=OSError("synthetic start failure") if fail_start else None))
            stack.enter_context(patch("qmp_stdio.PipeTransport", return_value=SimpleNamespace(close=lambda: None)))
            stack.enter_context(patch("run_qemu.Qmp", return_value=qmp))
            stack.enter_context(patch("v020_production_qemu.qemu_args", return_value=["synthetic-qemu"]))
            stack.enter_context(patch("v020_production_qemu.shutdown", side_effect=shutdown))
            stack.enter_context(patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]))
            stack.enter_context(patch.object(fixture.time, "sleep", side_effect=lambda delay: now.__setitem__(0, now[0] + delay)))
            if timing_clock is not None:
                stack.enter_context(patch("qmp_host_timing.time.monotonic_ns", side_effect=timing_clock))
            options = {} if host_qmp_timing is None else {"host_qmp_timing": host_qmp_timing}
            try:
                result = fixture.run(binary, kernel, input_dir, root / "capture", timeout=1, **options)
            finally:
                self.last_qmp_deadline = qmp.deadline
                self.last_qmp_attempts = attempts
                timing_path = root / "capture/qmp-host-timing.jsonl"
                self.last_host_timing = timing_path.read_bytes() if timing_path.exists() else None
                transcript_path = root / "capture/qmp.jsonl"
                self.last_qmp_transcript = transcript_path.read_bytes() if transcript_path.exists() else None
                self.last_report_files = {name: (root / "capture" / name).read_bytes()
                    for name in ("report-latest.bin", "report.bin")
                    if (root / "capture" / name).exists()}
        return result, commands, now[0]

    def test_business_observations_only_after_failure_without_changing_verdict(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=0 a=f u=0\n")
        baseline, _, _ = self.run_fixture([panic])
        result, commands, elapsed = self.run_fixture([panic], business_observations=True)
        for key in ("status", "error", "terminal_failure"):
            self.assertEqual(result[key], baseline[key])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_business_observation_errors"], {})
        for evidence in result["failure_business_observations"].values():
            self.assertTrue(evidence["complete"])
            self.assertFalse(evidence["authoritative"])
            self.assertFalse(evidence["observation"]["recorded"])
        names = [fixture.BUSINESS_RECEIPT_DETAIL_FILE, fixture.BUSINESS_RETIRE_REASON_FILE]
        reads = [(name, deadline, running) for command, name, deadline, _, running in self.last_qmp_attempts
                 if command == "pmemsave" and name in names]
        self.assertEqual(reads, [(name, elapsed + 5.0, False) for name in names])
        self.assertEqual([name for command, name, *_ in self.last_qmp_attempts if command == "pmemsave"][-2:], names)
        self.assertNotIn("cont", [command for command, _ in commands])
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        successful, _, _ = self.run_fixture([control], business_observations=True)
        self.assertEqual(successful["status"], "PASS")
        self.assertNotIn("failure_business_observations", successful)
        self.assertFalse(any(name in names for _, name, *_ in self.last_qmp_attempts))

    def test_role_observations_only_after_failure_without_new_allowance(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=0 a=f u=0\n")
        baseline, _, _ = self.run_fixture([panic])
        result, commands, elapsed = self.run_fixture([panic], role_observations=True)
        for key in ("status", "error", "terminal_failure"):
            self.assertEqual(result[key], baseline[key])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_role_observation_errors"], {})
        names = [fixture.ROLE_FAILURE_FILE, fixture.ROLE_HANDOFF_FILE]
        reads = [(name, deadline, running) for command, name, deadline, _, running
                 in self.last_qmp_attempts if command == "pmemsave" and name in names]
        self.assertEqual(reads, [(name, elapsed + 5.0, False) for name in names])
        self.assertEqual(result["failure_role_observations"][fixture.ROLE_DEADLINE_SYMBOL]["capture_status"],
                         "NOT_LINKED_IN_EXACT_ELF")
        for name in (fixture.ROLE_FAILURE_SYMBOL, fixture.ROLE_HANDOFF_SYMBOL):
            record = result["failure_role_observations"][name]
            self.assertTrue(record["complete"])
            self.assertFalse(record["observation"]["recorded"])
        self.assertNotIn("cont", [command for command, _ in commands])
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        successful, _, _ = self.run_fixture([control], role_observations=True)
        self.assertEqual(successful["status"], "PASS")
        self.assertNotIn("failure_role_observations", successful)
        self.assertFalse(any(name in names for _, name, *_ in self.last_qmp_attempts))

    def test_role_gate_supplement_stopped_failure_only_shared_allowance(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=0 a=f u=0\n")
        baseline, _, _ = self.run_fixture([panic])
        result, commands, elapsed = self.run_fixture(
            [panic], role_observations=True, role_gate_observations=True)
        for key in ("status", "error", "terminal_failure"):
            self.assertEqual(result[key], baseline[key])
        self.assertEqual(result["failure_role_observation_errors"], {})
        names = [fixture.ROLE_DEADLINE_FILE, fixture.ROLE_DEADLINE_GATE_FILE]
        reads = [(name, deadline, running) for command, name, deadline, _, running
                 in self.last_qmp_attempts if command == "pmemsave" and name in names]
        self.assertEqual(reads, [(name, elapsed + 5.0, False) for name in names])
        self.assertEqual(result["failure_role_observations"][fixture.ROLE_DEADLINE_GATE_SYMBOL]
                         ["observation"]["capture_status"], "NO_PUBLISHED_V1")
        self.assertNotIn("cont", [command for command, _ in commands])
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, _, _ = self.run_fixture([control], role_observations=True, role_gate_observations=True)
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("failure_role_observations", result)
        self.assertFalse(any(name in names for _, name, *_ in self.last_qmp_attempts))

    @staticmethod
    def inline_dump(raw, address):
        # Fixed QEMU 10.2.2 physical /96xb output: 12 eight-byte rows and CRLF.
        return "".join(f"{address + offset:016x}:"
                       + "".join(f" 0x{byte:02x}" for byte in raw[offset:offset + 8])
                       + "\r\n" for offset in range(0, len(raw), 8))

    def test_active_report_is_inline_but_stopped_oracle_keeps_exact_pmemsave(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, commands, _ = self.run_fixture([control], host_qmp_timing=True)
        self.assertEqual(result["status"], "PASS")
        inline = [args for command, args in commands if command == "human-monitor-command"]
        self.assertEqual(len(inline), 1)
        self.assertFalse(any(command == "pmemsave" and running
                             for command, _, _, _, running in self.last_qmp_attempts))
        self.assertEqual(self.last_report_files["report-latest.bin"],
                         LinuxProcessEvidenceTests().wire())
        self.assertEqual(self.last_report_files["report-latest.bin"],
                         self.last_report_files["report.bin"])
        stop = [command for command, _ in commands].index("stop")
        self.assertTrue(all(command != "human-monitor-command" for command, _ in commands[stop:]))
        stopped = [args for command, args in commands if command == "pmemsave"
                   and Path(args["filename"]).name == "report.bin"]
        self.assertEqual(len(stopped), 1)
        self.assertEqual(stopped[0]["size"], 96)

    def test_malformed_inline_response_fails_and_retains_raw_without_fallback(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        mutations = {
            "empty": lambda text: "",
            "short": lambda text: text[:-59],
            "extra_line": lambda text: text + text[-59:],
            "wrong_address": lambda text: "0000000040600108" + text[16:],
            "duplicate_address": lambda text: text[:59] + text[:16] + text[75:],
            "bad_byte": lambda text: text.replace("0x31", "0xgg", 1),
            "extra_byte": lambda text: text.replace("\r\n", " 0x00\r\n", 1),
            "no_final_crlf": lambda text: text[:-2],
            "lf_only": lambda text: text.replace("\r\n", "\n"),
            "trailer": lambda text: text + "Cannot access memory\r\n",
            "same_length_garbage": lambda text: "!" + text[1:],
            "non_ascii": lambda text: "Ｘ" + text[1:],
            "not_text": lambda text: {"unexpected": text},
            "null": lambda text: None,
        }
        for name, mutation in mutations.items():
            with self.subTest(case=name):
                result, commands, _ = self.run_fixture([control], inline_response=mutation)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("inline protected report", result["error"])
                self.assertNotIn("report-latest.bin", self.last_report_files)
                self.assertEqual(self.last_report_files["report.bin"],
                                 LinuxProcessEvidenceTests().wire())
                self.assertEqual([command for command, _ in commands].count("stop"), 1)
                self.assertNotIn("cont", [command for command, _ in commands])
                self.assertFalse(any(command == "pmemsave" and running
                                     for command, _, _, _, running in self.last_qmp_attempts))
                transcript = [json.loads(row) for row in self.last_qmp_transcript.splitlines()]
                returns = [row["message"]["return"] for row in transcript
                           if row["direction"] == "receive" and "return" in row["message"]]
                expected = mutation(self.inline_dump(LinuxProcessEvidenceTests().wire(), 0x40600100))
                self.assertEqual(returns, [expected])

    def test_inline_qmp_error_remains_primary_and_captures_stopped_diagnostics(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, commands, _ = self.run_fixture([control],
            inline_error=RuntimeError("synthetic inline QMP error"), fail_report=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "synthetic inline QMP error")
        self.assertEqual(result["terminal_failure_snapshot_error"],
                         "protected report capture unavailable")
        self.assertIn("terminal_observations", result)
        self.assertNotIn("report-latest.bin", self.last_report_files)
        self.assertEqual([name for name, _ in commands].count("stop"), 1)
        self.assertNotIn("cont", [name for name, _ in commands])

    def test_inline_retirement_cannot_override_stopped_identity_or_verdict(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        for changed, message in (({"task_id": 0x103}, "identity/state changed"),
                                 ({"generation": 2}, "identity/state changed"),
                                 ({"state": 3}, "identity/state changed"),
                                 ({"exit_code": 125}, "kernel conservatively closed"),
                                 ({"vm_live_pages": 1}, "retains VM obligations")):
            with self.subTest(changed=changed):
                result, commands, _ = self.run_fixture([control],
                    stopped_report=LinuxProcessEvidenceTests().wire(**changed))
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(message, result["error"])
                self.assertIn("human-monitor-command", [name for name, _ in commands])
                self.assertNotIn("cont", [name for name, _ in commands])

    def test_running_uart_terminal_marker_stops_without_success_or_another_resume(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        frame = LinuxProcessCaptureTests.frame(seq=2)
        banner = (b"V020_STARTUP state=SECURE_DEGRADED "
                  b"reason=signed_roles_fenced command=status\n")
        for marker, terminal, complete in (
            ("SECURE_DEGRADED", LinuxProcessCaptureTests.frame(banner, seq=3), True),
            ("FAIL", LinuxProcessCaptureTests.frame(b"FAIL\n", seq=3), True),
            ("PANIC_STOP", LinuxProcessCaptureTests.frame(b"PANIC_STOP\n", seq=3)[:-2], False),
        ):
            with self.subTest(marker=marker):
                result, commands, _ = self.run_fixture(
                    [control, frame[:22], b"", frame[22:] + terminal])
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(marker, result["error"])
                self.assertEqual(result["terminal_failure"]["phase"], "running_uart_drain")
                self.assertEqual(result["terminal_failure"]["validated_uart_frame"], complete)
                self.assertIn("terminal_observations", result)
                names = [name for name, _ in commands]
                self.assertEqual(names.count("cont"), 1)
                self.assertEqual(names.count("stop"), 2)
                self.assertFalse(any(command == "pmemsave" and running
                                     for command, _, _, _, running in self.last_qmp_attempts))
                self.assertEqual(result["last_report"]["state"], 4)

    def test_running_uart_completion_still_requires_fresh_stopped_identity(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        frame = LinuxProcessCaptureTests.frame(seq=2)
        valid = LinuxProcessEvidenceTests().wire()
        changed = LinuxProcessEvidenceTests().wire(task_id=0x103)
        result, commands, _ = self.run_fixture(
            [control, frame[:22], frame[22:]],
            stopped_reports=(valid, changed), stopped_report=changed)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("identity/state changed", result["error"])
        self.assertEqual([name for name, _ in commands].count("cont"), 1)
        self.assertEqual(result["last_report"]["task_id"], 0x103)
        self.assertNotIn("report", result)

    def test_inline_nonretired_report_keeps_original_deadline_and_no_early_stop(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, commands, elapsed = self.run_fixture([control],
            live_report=LinuxProcessEvidenceTests().wire(state=3))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"],
            "protected Linux process did not retire before the capture deadline")
        self.assertAlmostEqual(elapsed, 1.0)
        names = [name for name, _ in commands]
        self.assertEqual(names.count("human-monitor-command"), 20)
        self.assertEqual(names.count("stop"), 1)
        self.assertNotIn("cont", names)
        self.assertFalse(any(command == "pmemsave" and running
                             for command, _, _, _, running in self.last_qmp_attempts))
        stopped = [attempt for attempt in self.last_qmp_attempts
                   if attempt[0] == "pmemsave" and not attempt[4]]
        self.assertEqual({attempt[2] for attempt in stopped}, {elapsed + 5.0})

    def test_inline_read_finishing_after_deadline_cannot_become_success(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, commands, elapsed = self.run_fixture([control], inline_delay=1.25)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"],
            "complete UART capture did not finish before the capture deadline")
        self.assertEqual(elapsed, 1.25)
        self.assertEqual([name for name, _ in commands].count("stop"), 1)
        self.assertNotIn("cont", [name for name, _ in commands])
        stopped = [attempt for attempt in self.last_qmp_attempts
                   if attempt[0] == "pmemsave" and not attempt[4]]
        self.assertEqual({attempt[2] for attempt in stopped}, {6.25})
        self.assertIsNone(self.last_qmp_deadline)

    def test_timeout_captures_stopped_diagnostics_with_one_shared_allowance(self):
        for observed in (False, True):
            for previous in (None, 90.0):
                with self.subTest(host_qmp_timing=observed, previous=previous):
                    result, commands, elapsed = self.run_fixture([], host_qmp_timing=observed,
                        initial_qmp_deadline=previous)
                    self.assertEqual(result["status"], "FAIL")
                    self.assertEqual(result["error"],
                        "protected Linux process did not retire before the capture deadline")
                    self.assertEqual(set(result["terminal_observations"]),
                        {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})
                    self.assertEqual(result["terminal_observation_capture_errors"], {})
                    self.assertEqual([name for name, _ in commands].count("stop"), 1)
                    self.assertNotIn("cont", [name for name, _ in commands])
                    stopped = [attempt for attempt in self.last_qmp_attempts
                               if attempt[0] == "pmemsave" and not attempt[4]]
                    self.assertEqual(len(stopped), 8)
                    self.assertEqual({attempt[2] for attempt in stopped}, {elapsed + 5.0})
                    self.assertEqual(self.last_qmp_deadline, previous)

    def test_timeout_diagnostics_cannot_renew_allowance_per_read(self):
        result, commands, elapsed = self.run_fixture([], stopped_read_delay=1.0,
            host_qmp_timing=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"],
            "protected Linux process did not retire before the capture deadline")
        stopped = [attempt for attempt in self.last_qmp_attempts
                   if attempt[0] == "pmemsave" and not attempt[4]]
        deadlines = {attempt[2] for attempt in stopped}
        self.assertEqual(len(deadlines), 1)
        self.assertNotIn(None, deadlines)
        end = deadlines.pop()
        self.assertAlmostEqual(end - stopped[0][3], 5.0)
        self.assertAlmostEqual(elapsed, end)
        self.assertEqual(set(result["terminal_observations"]), {"cpu_0"})
        self.assertEqual(set(result["terminal_observation_capture_errors"]),
            {"cpu_1", "cpu_2", "cpu_3", "stop"})
        self.assertEqual([name for name, _ in commands].count("stop"), 1)
        self.assertNotIn("cont", [name for name, _ in commands])
        self.assertIsNone(self.last_qmp_deadline)

    def test_timeout_remains_primary_when_stop_or_base_capture_fails(self):
        for option, message in (("fail_stop", "synthetic stop failure"),
                                ("fail_report", "protected report capture unavailable")):
            with self.subTest(option=option):
                result, commands, _ = self.run_fixture([], **{option: True})
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["error"],
                    "protected Linux process did not retire before the capture deadline")
                self.assertEqual(result["terminal_failure_snapshot_error"], message)
                self.assertEqual([name for name, _ in commands].count("stop"), 1)
                self.assertNotIn("cont", [name for name, _ in commands])
                self.assertIsNone(self.last_qmp_deadline)

    def test_timeout_retains_short_optional_terminal_bytes_without_accepting_them(self):
        result, _, _ = self.run_fixture([], short_terminal=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"],
            "protected Linux process did not retire before the capture deadline")
        self.assertNotIn("cpu_0", result["terminal_observations"])
        raw = TerminalDiagnosticTests.fault(0)[:-8]
        self.assertEqual(result["terminal_raw_evidence"]["cpu_0"]["bytes"], len(raw))
        self.assertEqual(result["terminal_raw_evidence"]["cpu_0"]["sha256"], sha256(raw).hexdigest())
        self.assertEqual(result["terminal_observation_capture_errors"]["cpu_0"],
            "incomplete terminal exception record")

    def test_host_command_timing_is_opt_in_and_does_not_change_panic_or_commands(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        baseline, original_commands, original_elapsed = self.run_fixture([panic])
        self.assertIsNone(self.last_host_timing)
        original_transcript = self.last_qmp_transcript
        observed, commands, elapsed = self.run_fixture([panic], host_qmp_timing=True)
        self.assertEqual(observed["status"], baseline["status"])
        self.assertEqual(observed["error"], baseline["error"])
        self.assertEqual(elapsed, original_elapsed)
        self.assertEqual([name for name, _ in commands], [name for name, _ in original_commands])
        self.assertEqual(self.last_qmp_transcript, original_transcript)
        self.assertIsNotNone(self.last_host_timing)
        self.assertFalse(observed["host_qmp_timing_observation"]["authoritative"])

    def test_host_clock_failure_does_not_change_valid_retirement(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, _, _ = self.run_fixture([control], host_qmp_timing=True,
            timing_clock=OSError("unavailable host clock"))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["host_qmp_timing_observation"]["observer_error"], "clock-unavailable")
        self.assertIsNotNone(self.last_host_timing)

    def test_host_observations_flush_on_early_setup_and_shutdown_failure(self):
        result, _, _ = self.run_fixture([], host_qmp_timing=True, fail_start=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "synthetic start failure")
        self.assertEqual(result["host_qmp_timing_observation"]["recorded"], 0)
        self.assertIsNotNone(self.last_host_timing)
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        with self.assertRaisesRegex(OSError, "synthetic shutdown failure"):
            self.run_fixture([panic], host_qmp_timing=True, fail_shutdown=True)
        self.assertIsNotNone(self.last_host_timing)
        observations = [json.loads(line) for line in self.last_host_timing.splitlines()]
        self.assertGreater(observations[-1]["recorded"], 0)

    def test_panic_stops_immediately_and_captures_the_actual_cpu_slots(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=2 a=f u=0\n")
        result, commands, elapsed = self.run_fixture([panic])
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("PANIC_STOP", result["error"])
        self.assertEqual(result["terminal_failure"]["phase"], "before_linux_retirement")
        self.assertEqual(result["terminal_observations"]["cpu_2"]["elr"], 0x4020123C)
        self.assertEqual(result["terminal_observations"]["stop"]["confirmed_mask"], 15)
        self.assertEqual(elapsed, 0)
        self.assertNotIn("cont", [command for command, _ in commands])

    def test_secure_degraded_retains_validated_resident_witness_without_changing_failure(self):
        frames = [
            LinuxProcessCaptureTests.frame(
                b"V020_SIGNED_RESIDENT_COORD_OVERRUN a=2897599 b=43845747696 c=0\n"),
            LinuxProcessCaptureTests.frame(
                b"unrelated text\n"
                b"V020_STARTUP state=SECURE_DEGRADED "
                b"reason=signed_roles_fenced command=status\n", seq=2),
        ]
        result, commands, _ = self.run_fixture(frames)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["terminal_failure"]["marker"], "SECURE_DEGRADED")
        self.assertEqual(result["terminal_failure"]["phase"], "before_linux_retirement")
        self.assertTrue(result["terminal_failure"]["validated_uart_frame"])
        self.assertEqual(result["terminal_failure"]["validated_uart_detail"], {
            "authoritative": False,
            "reason": "signed_roles_fenced",
            "preceding_signed_resident_witness": {
                "label": "V020_SIGNED_RESIDENT_COORD_OVERRUN",
                "a": 2897599, "b": 43845747696, "c": 0,
            },
        })
        self.assertNotIn("cont", [command for command, _ in commands])

    def test_uart_detail_excludes_unrelated_or_incomplete_lines(self):
        banner = (b"V020_STARTUP state=SECURE_DEGRADED "
                  b"reason=signed_roles_fenced command=status")
        witness = b"V020_SIGNED_RESIDENT_COORD_OVERRUN a=10 b=20 c=0\n"
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "SECURE_DEGRADED", witness + banner), {})
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "PANIC_STOP", witness + banner + b"\n"), {})
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "SECURE_DEGRADED", banner + b"\n" + witness + banner + b"\n"), {})
        known_reason_only = {"authoritative": False, "reason": "signed_roles_fenced"}
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "SECURE_DEGRADED", witness + b"other\n" * 9 + banner + b"\n"),
            known_reason_only)
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "SECURE_DEGRADED",
            b"V020_SIGNED_RESIDENT_FAULT a=18446744073709551616 b=0 c=0\n"
            + banner + b"\n"), known_reason_only)
        self.assertEqual(fixture.terminal_failure_uart_detail(
            "SECURE_DEGRADED", b"application text\n" + banner + b"\n"),
            known_reason_only)

    def test_panic_before_success_or_in_final_drain_rejects_a_valid_protected_report(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=0 a=f u=0\n", seq=2)
        for chunks, phase in (([control, b"", panic], "before_success"),
                              ([control, b"", b"", panic], "final_capture"),
                              ([control, b"", b"", panic[:-2]], "final_capture")):
            with self.subTest(phase=phase, truncated=chunks[-1] != panic):
                result, commands, _ = self.run_fixture(chunks)
                self.assertEqual(result["report"]["status"], "PASS")
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("PANIC_STOP", result["error"])
                self.assertEqual(result["terminal_failure"]["phase"], phase)
                self.assertEqual(result["terminal_failure"]["validated_uart_frame"], chunks[-1] == panic)
                self.assertIn("terminal_observations", result)
                self.assertEqual(commands[-1][0], "shutdown")

    def test_truncated_panic_frame_never_enters_crc_completion_retry(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        for prefix, sequence in (([], 1), ([control], 2)):
            partial = LinuxProcessCaptureTests.frame(b"PANIC_STOP g=1 o=2 a=f u=0\n", seq=sequence)[:-2]
            with self.subTest(during_freeze=bool(prefix)):
                result, commands, elapsed = self.run_fixture([*prefix, partial])
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("PANIC_STOP", result["error"])
                self.assertFalse(result["terminal_failure"]["validated_uart_frame"])
                self.assertGreater(result["transport"]["pending_bytes"], 0)
                self.assertEqual(elapsed, 0)
                self.assertNotIn("cont", [command for command, _ in commands])

    def test_failed_protected_capture_does_not_hide_panic_or_terminal_records(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        result, _, _ = self.run_fixture([panic], fail_report=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("PANIC_STOP", result["error"])
        self.assertIn("protected report", result["terminal_failure_snapshot_error"])
        self.assertEqual(set(result["terminal_observations"]), {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})

    def test_diagnostic_failure_cannot_replace_original_protected_failure(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, _, _ = self.run_fixture([control], fail_terminal=True, exit_code=125)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("kernel conservatively closed", result["error"])
        self.assertEqual(len(result["terminal_observation_capture_errors"]), 5)
        self.assertEqual(result["terminal_observations"], {})

    def test_missing_optional_terminal_symbols_do_not_add_a_success_gate(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        result, _, _ = self.run_fixture([control], missing_terminal=True)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(set(result["terminal_observation_capture_errors"]), {"exception_scratch", "stop"})
        self.assertNotIn("terminal_failure", result)

    def test_software_panic_samples_only_its_normal_stack_and_preserves_failure(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        result, commands, _ = self.run_fixture([panic], software_fault=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("PANIC_STOP", result["error"])
        self.assertEqual(set(result["terminal_stack_samples"]), {"cpu_2"})
        self.assertEqual(result["terminal_stack_samples"]["cpu_2"]["bytes"], 16)
        reads = [args for command, args in commands if command == "pmemsave"
                 and "terminal-stack-" in args["filename"]]
        self.assertEqual(len(reads), 1)
        self.assertEqual(reads[0]["size"], 16)

    def test_failed_software_stack_read_does_not_replace_panic_failure(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        result, _, _ = self.run_fixture([panic], software_fault=True, fail_stack=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("PANIC_STOP", result["error"])
        self.assertEqual(result["terminal_stack_samples"], {})
        self.assertEqual(result["terminal_stack_capture_errors"],
                         {"cpu_2": "normal stack readback unavailable"})

    def test_failure_retains_unsealed_budget_trace_at_exact_linked_extent(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        for extent in (4096, 266240):
            # No valid seal/header: these raw bytes are diagnostic only.
            raw = bytes(extent - 8) + struct.pack("<Q", 10289203840)
            with self.subTest(extent=extent):
                result, commands, elapsed = self.run_fixture([panic], budget_trace=raw)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("PANIC_STOP", result["error"])
                observation = result["failure_budget_trace"]
                self.assertEqual(observation["bytes"], extent)
                self.assertEqual(observation["sha256"], sha256(raw).hexdigest())
                self.assertTrue(observation["complete"])
                self.assertFalse(observation["authoritative"])
                self.assertNotIn("status", observation)
                self.assertEqual(result["failure_budget_trace_capture_errors"], {})
                reads = [args for command, args in commands if command == "pmemsave"
                         and Path(args["filename"]).name == fixture.FAILURE_BUDGET_TRACE_FILE]
                self.assertEqual(len(reads), 1)
                self.assertEqual(reads[0]["val"], observation["location"]["pa"])
                self.assertEqual(reads[0]["size"], extent)
                self.assertEqual(elapsed, 0)
                self.assertNotIn("cont", [command for command, _ in commands])

    def test_failure_budget_trace_absence_read_failure_and_short_read_preserve_failure(self):
        panic = LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        for options, message in (({}, "missing symbol"),
                ({"budget_trace": bytes(4096), "fail_budget_trace": True}, "unavailable"),
                ({"budget_trace": bytes(4096), "short_budget_trace": True}, "partial")):
            with self.subTest(options=tuple(options)):
                result, _, _ = self.run_fixture([panic], **options)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("PANIC_STOP", result["error"])
                self.assertIn(message, result["failure_budget_trace_capture_errors"]["cpu0-budget-trace"])
                self.assertEqual(set(result["terminal_observations"]),
                                 {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})
                if options.get("short_budget_trace"):
                    observation = result["failure_budget_trace"]
                    self.assertFalse(observation["complete"])
                    self.assertEqual(observation["bytes"], 4088)
                    self.assertEqual(observation["sha256"], sha256(bytes(4088)).hexdigest())

    def test_success_does_not_resolve_or_capture_optional_failure_budget_trace(self):
        control = LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        with patch.object(fixture, "capture_failure_budget_trace",
                          side_effect=AssertionError("success must not capture failure evidence")):
            result, commands, _ = self.run_fixture([control], budget_trace=bytes(4096))
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("failure_budget_trace", result)
        self.assertFalse(any(command == "pmemsave"
            and Path(args["filename"]).name == fixture.FAILURE_BUDGET_TRACE_FILE
            for command, args in commands))


class InlinePhysicalReportTests(unittest.TestCase):
    def test_invalid_address_or_extent_never_interpolates_or_sends_hmp(self):
        def forbidden(*args):
            self.fail("invalid report location reached QMP")
        qmp = SimpleNamespace(execute=forbidden)
        for pa in (-1, True, 1.5, "0x40600100; quit", None,
                   (1 << 64) - 95, 1 << 64):
            with self.subTest(pa=pa), self.assertRaisesRegex(
                    ValueError, "inline protected report physical address"):
                fixture.read_active_report(qmp, {"pa": pa, "size": 96})
        for size in (0, 8, 95, 97, 4096, True, "96", 96.0, None):
            with self.subTest(size=size), self.assertRaisesRegex(
                    ValueError, "inline protected report extent"):
                fixture.read_active_report(qmp, {"pa": 0x40600100, "size": size})

    def test_actual_qmp_transport_retains_exact_reply_and_fixed_command(self):
        from run_qemu import Qmp
        for address in (0, 0x40600100, (1 << 64) - 96):
            raw = bytes((index * 37 + 19) & 255 for index in range(96))
            valid = LinuxProcessTerminalRunTests.inline_dump(raw, address)
            for malformed in (False, True):
                with self.subTest(address=address, malformed=malformed):
                    response = valid[:-2] if malformed else valid
                    wire = json.dumps({"return": response, "id": 1}).encode("ascii") + b"\n"
                    reads = iter((wire[:17], wire[17:65], wire[65:]))
                    writes = []
                    sock = SimpleNamespace(settimeout=lambda seconds: None,
                        sendall=writes.append, recv=lambda count: next(reads))
                    qmp = Qmp(sock)
                    if malformed:
                        with self.assertRaisesRegex(ValueError, "inline protected report"):
                            fixture.read_active_report(qmp, {"pa": address, "size": 96})
                    else:
                        self.assertEqual(fixture.read_active_report(qmp,
                            {"pa": address, "size": 96}), raw)
                    self.assertEqual([json.loads(wire) for wire in writes], [{
                        "execute": "human-monitor-command", "id": 1,
                        "arguments": {"command-line": f"xp /96xb 0x{address:016x}",
                                      "cpu-index": 0}}])
                    self.assertEqual(qmp.transcript[-1], {"direction": "receive",
                        "message": {"return": response, "id": 1}})
                    self.assertTrue(all(set(row) == {"direction", "message"}
                                        for row in qmp.transcript))
                    self.assertIsNone(qmp.deadline)


class FailureBudgetTraceBoundsTests(unittest.TestCase):
    def test_invalid_linked_extent_or_mapping_never_reaches_qmp(self):
        for change in ("zero", "over_limit", "partial_page", "unaligned_va",
                       "unaligned_pa", "outside_load", "wrong_pa", "unreadable", "ambiguous"):
            with self.subTest(change=change):
                parsed, _ = TerminalDiagnosticTests.layout()
                load = parsed["segments"][0]
                location = {"va": load["va"] + 0x9000,
                            "pa": load["pa"] + 0x9000, "size": 4096}
                if change == "zero":
                    location["size"] = 0
                elif change == "over_limit":
                    location["size"] = fixture.FAILURE_BUDGET_TRACE_MAX_BYTES + 4096
                elif change == "partial_page":
                    location["size"] = 4097
                elif change == "unaligned_va":
                    location["va"] += 1
                elif change == "unaligned_pa":
                    location["pa"] += 1
                elif change == "outside_load":
                    location["va"] = load["va"] + load["mem"]
                elif change == "wrong_pa":
                    location["pa"] += 4096
                elif change == "unreadable":
                    load["flags"] = 2
                else:
                    parsed["segments"].append(dict(load))
                with patch.object(fixture, "symbol", return_value=location):
                    evidence, errors = fixture.capture_failure_budget_trace(b"exact-kernel", parsed,
                        lambda *args: self.fail("invalid optional extent must not read guest memory"))
                self.assertEqual(evidence, {})
                self.assertIn("cpu0-budget-trace", errors)



class FailureStartupOptionalCoverageTests(unittest.TestCase):
    def test_exact_missing_optional_observers_are_not_capture_errors(self):
        parsed, _ = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        location = {"va": load["va"] + 0x9000, "pa": load["pa"] + 0x9000,
                    "size": 8}
        optional = (fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL,
                    fixture.CONSOLE_TURN_OBSERVATION_SYMBOL)
        captured = []

        def lookup(_elf, name, _loads):
            if name in optional:
                raise ValueError("missing symbol " + name)
            return location

        def capture(filename, mapped):
            captured.append(filename)
            return bytes(mapped["size"])

        with patch.object(fixture, "symbol", side_effect=lookup):
            observations, errors = fixture.capture_failure_startup_observations(
                b"exact-kernel", parsed, capture)
        self.assertEqual(errors, {})
        self.assertEqual(captured, ["failure-startup-wait-trace.bin", "failure-irq-timing.bin"])
        for name in optional:
            self.assertEqual(observations[name], {"authoritative": False,
                "capture_status": "NOT_LINKED_IN_EXACT_ELF"})
        self.assertTrue(observations["V020_SIGNED_STARTUP_WAIT_TRACE"]["complete"])
        self.assertTrue(observations["V020_IRQ_TIMING"]["complete"])

    def test_other_symbol_failure_stays_a_capture_error(self):
        parsed, _ = TerminalDiagnosticTests.layout()
        with patch.object(fixture, "symbol", side_effect=ValueError("malformed exact ELF")):
            observations, errors = fixture.capture_failure_startup_observations(
                b"exact-kernel", parsed, lambda *args: self.fail("unresolved symbol must not read memory"))
        self.assertEqual(observations, {})
        self.assertEqual(len(errors), 4)
        self.assertTrue(all(value == "malformed exact ELF" for value in errors.values()))



class BusinessFailureOptionalCaptureTests(unittest.TestCase):
    linked = "_ZN12cyxia_kernel3smp10production15signed_business29GENERAL_BUDGET_RECEIPT_DETAIL17h0123456789abcdefE"

    def collect(self, change=None):
        parsed, _ = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        detail = {"va": load["va"] + 0x9000, "pa": load["pa"] + 0x9000, "size": 256}
        reason = {"va": load["va"] + 0x9100, "pa": load["pa"] + 0x9100, "size": 32}
        elf = b"exact-kernel\x00" + self.linked.encode() + b"\x00"
        if change == "extent":
            detail["size"] = 248
        elif change == "reason_extent":
            reason["size"] = 24
        elif change == "misaligned":
            detail["va"] += 1
            detail["pa"] += 1
        elif change == "outside":
            detail["va"] = load["va"] + load["mem"]
            detail["pa"] = load["pa"] + load["mem"]
        elif change == "wrong_pa":
            detail["pa"] += 8
        elif change == "readonly":
            load["flags"], load["mem"] = 4, 0x9100
            parsed["segments"].append({"type": 1, "flags": 6, "va": reason["va"],
                                       "pa": reason["pa"], "mem": 32})
        elif change == "ambiguous_load":
            parsed["segments"].append(dict(load, mem=0x9100))
        elif change == "ambiguous_spelling":
            elf += self.linked.replace("0123456789abcdef", "1111111111111111").encode() + b"\x00"
        elif change == "missing":
            elf = b"exact-kernel"
        words = [0] * 32
        words[16:24] = [1, 2, 123456, 3055847, 8643, 3052236, 0, 0]
        if change == "malformed":
            words[22] = 2
        raw = struct.pack("<32Q", *words)
        if change == "short":
            raw = raw[:-8]
        reasons = struct.pack("<4Q", 0, 0, 0x1006, 0)
        if change == "short_reason":
            reasons = reasons[:-8]
        filenames = {fixture.BUSINESS_RECEIPT_DETAIL_FILE: raw,
                     fixture.BUSINESS_RETIRE_REASON_FILE: reasons}
        captures = []

        def lookup(exact, name, loads):
            self.assertEqual(exact, elf)
            self.assertEqual(loads, parsed["segments"])
            if change == "missing":
                raise ValueError("missing symbol " + name)
            if name == self.linked:
                if change == "ambiguous_symbol":
                    raise ValueError("ambiguous symbol " + name)
                return detail
            self.assertEqual(name, fixture.BUSINESS_RETIRE_REASON_SYMBOL)
            return reason

        def capture(filename, mapped):
            captures.append(filename)
            return filenames[filename]

        with patch.object(fixture, "symbol", side_effect=lookup):
            observations, errors = fixture.capture_failure_business_observations(elf, parsed, capture)
        return observations, errors, captures, elf, raw, reasons

    def test_exact_mapped_receipt_and_reason_are_diagnostic_only(self):
        observations, errors, captures, elf, raw, reasons = self.collect()
        self.assertEqual(errors, {})
        self.assertEqual(captures, [fixture.BUSINESS_RECEIPT_DETAIL_FILE, fixture.BUSINESS_RETIRE_REASON_FILE])
        for name, evidence in observations.items():
            self.assertFalse(evidence["authoritative"])
            self.assertTrue(evidence["complete"])
            self.assertEqual(evidence["elf_sha256"], sha256(elf).hexdigest())
            self.assertFalse(evidence["observation"]["authoritative"])
            self.assertEqual(evidence["sha256"], sha256(raw if name == fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL else reasons).hexdigest())
        detail = observations[fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL]["observation"]
        self.assertTrue(detail["snapshot_may_straddle_publication"])
        self.assertEqual(detail["deadline_word_unit"], "SOURCE_DEPENDENT_UNINTERPRETED")
        self.assertEqual(detail["rows"][2]["deadline_word"], 123456)
        self.assertEqual(observations[fixture.BUSINESS_RETIRE_REASON_SYMBOL]["observation"]["rows"][2]["reason_word"], 0x1006)

    def test_bad_receipt_mapping_never_reads_it(self):
        for change in ("extent", "misaligned", "outside", "wrong_pa", "readonly",
                       "ambiguous_load", "ambiguous_spelling", "ambiguous_symbol"):
            with self.subTest(change=change):
                observations, errors, captures, *_ = self.collect(change)
                self.assertNotIn(fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL, observations)
                self.assertIn(fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL, errors)
                self.assertEqual(captures, [fixture.BUSINESS_RETIRE_REASON_FILE])

    def test_reason_extent_or_partial_preserves_receipt_and_raw_short_reason(self):
        for change in ("reason_extent", "short_reason"):
            with self.subTest(change=change):
                observations, errors, captures, _, _, reasons = self.collect(change)
                self.assertTrue(observations[fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL]["complete"])
                self.assertIn(fixture.BUSINESS_RETIRE_REASON_SYMBOL, errors)
                if change == "short_reason":
                    evidence = observations[fixture.BUSINESS_RETIRE_REASON_SYMBOL]
                    self.assertFalse(evidence["complete"])
                    self.assertEqual(evidence["sha256"], sha256(reasons).hexdigest())
                    self.assertNotIn("observation", evidence)
                else:
                    self.assertNotIn(fixture.BUSINESS_RETIRE_REASON_SYMBOL, observations)

    def test_optional_missing_and_bad_raw_stay_non_authoritative(self):
        observations, errors, captures, *_ = self.collect("missing")
        self.assertFalse(errors)
        self.assertFalse(captures)
        self.assertEqual(set(observations), {fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL,
                                             fixture.BUSINESS_RETIRE_REASON_SYMBOL})
        for evidence in observations.values():
            self.assertEqual(evidence, {"authoritative": False, "capture_status": "NOT_LINKED_IN_EXACT_ELF"})
        for change in ("malformed", "short"):
            with self.subTest(change=change):
                observations, errors, captures, _, raw, _ = self.collect(change)
                evidence = observations[fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL]
                self.assertEqual(evidence["complete"], change == "malformed")
                self.assertEqual(evidence["sha256"], sha256(raw).hexdigest())
                self.assertNotIn("observation", evidence)
                self.assertIn(fixture.BUSINESS_RECEIPT_DETAIL_SYMBOL, errors)


class RoleHandoffCaptureTests(unittest.TestCase):
    FAILURE = "V040_ROLE_FAILURE"
    HANDOFF = "V040_ROLE_HANDOFF"

    @staticmethod
    def inputs():
        fail = struct.pack("<4Q", 0, 5, 0, 0)
        count = struct.pack("<35Q", *range(1, 36))
        return fail, count

    def test_role_failure_is_per_slot_reason_not_first_fault_proof(self):
        fail, _ = self.inputs()
        result = fixture.decode_role_failure_observation(fail)
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["first_fault_proof"])
        self.assertTrue(result["recorded"])
        self.assertEqual(result["rows"][1], {"cpu_slot": 1, "reason_word": 5, "label": "Gate"})
        self.assertEqual(result["rows"][0]["label"], "UNRECORDED")
        self.assertFalse(fixture.decode_role_failure_observation(bytes(32))["recorded"])
        with self.assertRaises(ValueError):
            fixture.decode_role_failure_observation(struct.pack("<4Q", 0, 7, 0, 0))

    def test_role_handoff_raw_array_no_consistency_or_runtime_claim(self):
        _, counts = self.inputs()
        result = fixture.decode_role_handoff_observation(counts)
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["consistent_snapshot_proof"])
        self.assertFalse(result["role_handoff_or_qualification_proof"])
        self.assertEqual(result["raw_words"], list(range(1, 36)))
        self.assertEqual(result["published_offers"], 1)
        self.assertEqual(result["architectural_entries_by_slot"], [5, 6, 7, 8])
        self.assertEqual(result["architectural_captures_by_slot"], [9, 10, 11, 12])
        self.assertEqual(result["settled_actor_cpu_ns_by_slot"], [13, 14, 15, 16])
        self.assertEqual(result["local_settled_grants"], 21)
        self.assertEqual(result["remote_context_grants_by_slot"], [22, 23, 24, 25])
        self.assertEqual(result["remote_returns_by_slot"], [26, 27, 28, 29])
        self.assertEqual(result["successful_nonempty_sends_by_slot"], [30, 31, 32, 33])
        self.assertEqual(result["remote_preflight_denials"], 34)
        self.assertFalse(fixture.decode_role_handoff_observation(bytes(280))["recorded"])
        for fn, extent in ((fixture.decode_role_failure_observation, 31),
                           (fixture.decode_role_handoff_observation, 279)):
            with self.assertRaises(ValueError):
                fn(bytes(extent))

    def capture(self, *, missing=None, fail_flags=6, fail_extent=32,
                fail_offset=0xB000, short_handoff=False, bad_failure=False):
        parsed, _ = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        same_va = load["va"]
        same_pa = load["pa"]
        # Separate loads to prove failure record rejection cannot hide handoff.
        parsed["segments"] = [
            {**load, "mem": 0xB100, "flags": fail_flags},
            {**load, "va": same_va + 0xB100, "pa": same_pa + 0xB100, "mem": 0xF00},
        ]
        calls = []
        fail, handoff = self.inputs()
        if bad_failure:
            fail = struct.pack("<4Q", 0, 99, 0, 0)
        def lookup(elf, name, loads):
            if missing == name or name in (fixture.ROLE_DEADLINE_SYMBOL, fixture.ROLE_DEADLINE_GATE_SYMBOL):
                raise ValueError("missing symbol " + name)
            offset = fail_offset if name == self.FAILURE else 0xB200
            return {"va": same_va + offset, "pa": same_pa + offset,
                    "size": fail_extent if name == self.FAILURE else 280}
        def read(filename, mapped):
            calls.append(filename)
            if filename == fixture.ROLE_FAILURE_FILE:
                return fail
            return handoff[:-8] if short_handoff else handoff
        with patch.object(fixture, "symbol", side_effect=lookup):
            observations, errors = fixture.capture_failure_role_observations(
                b"exact-role-elf", parsed, read)
        return observations, errors, calls

    def test_independent_optional_bounds_and_malformed_prefix(self):
        obs, errors, calls = self.capture()
        self.assertEqual(errors, {})
        self.assertEqual(calls, [fixture.ROLE_FAILURE_FILE, fixture.ROLE_HANDOFF_FILE])
        fail, handoff = self.inputs()
        self.assertEqual(obs[self.FAILURE]["sha256"], sha256(fail).hexdigest())
        self.assertEqual(obs[self.HANDOFF]["sha256"], sha256(handoff).hexdigest())
        self.assertEqual(obs[fixture.ROLE_DEADLINE_SYMBOL]["capture_status"], "NOT_LINKED_IN_EXACT_ELF")
        for name in (self.FAILURE, self.HANDOFF):
            record = obs[name]
            self.assertTrue(record["complete"])
            self.assertFalse(record["authoritative"])
            self.assertEqual(record["elf_sha256"], sha256(b"exact-role-elf").hexdigest())
        for kw in ({"fail_flags": 4}, {"fail_extent": 24}, {"fail_offset": 0xB001}):
            with self.subTest(kw=kw):
                obs, errors, calls = self.capture(**kw)
                self.assertIn(self.FAILURE, errors)
                self.assertNotIn(self.FAILURE, obs)
                self.assertEqual(calls, [fixture.ROLE_HANDOFF_FILE])
                self.assertTrue(obs[self.HANDOFF]["complete"])
        obs, errors, calls = self.capture(missing=self.FAILURE)
        self.assertEqual(obs[self.FAILURE]["capture_status"], "NOT_LINKED_IN_EXACT_ELF")
        self.assertEqual(errors, {})
        self.assertEqual(calls, [fixture.ROLE_HANDOFF_FILE])
        obs, errors, calls = self.capture(bad_failure=True, short_handoff=True)
        self.assertEqual(set(errors), {self.FAILURE, self.HANDOFF})
        self.assertTrue(obs[self.FAILURE]["complete"])
        self.assertFalse(obs[self.HANDOFF]["complete"])
        self.assertNotIn("observation", obs[self.FAILURE])
        self.assertNotIn("observation", obs[self.HANDOFF])

    def test_role_deadline_first_latched_record_and_partial_publication(self):
        words = [2, fixture.ROLE_DEADLINE_MAGIC, 1, 1, 4, 12, 77, 9, 1,
                 100, 5100, 5200, 2000, 300]
        pack = lambda row: struct.pack("<14Q", *row)
        result = fixture.decode_role_deadline_observation(pack(words))
        self.assertTrue(result["recorded"])
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["first_fault_proof"])
        self.assertFalse(result["causal_phase_proof"])
        self.assertEqual(result["wall_late_ns"], 100)
        self.assertEqual(result["accepted_actual_cpu_ns"], 300)
        self.assertEqual(result["credit_sequence"], 77)
        self.assertEqual(fixture.decode_role_deadline_observation(bytes(112))["capture_status"],
                         "UNRECORDED")
        incomplete = words.copy(); incomplete[0] = 1
        result = fixture.decode_role_deadline_observation(pack(incomplete))
        self.assertEqual(result["capture_status"], "INCOMPLETE_PUBLICATION")
        self.assertFalse(result["recorded"])
        self.assertNotIn("wall_late_ns", result)
        for index, value in ((0, 0), (0, 3), (1, 0), (2, 2), (3, 0), (3, 4),
                             (9, 5100), (11, 5100), (12, 0), (13, 0), (13, 5101)):
            with self.subTest(index=index, value=value):
                bad = words.copy(); bad[index] = value
                with self.assertRaises(ValueError):
                    fixture.decode_role_deadline_observation(pack(bad))
        with self.assertRaises(ValueError):
            fixture.decode_role_deadline_observation(bytes(111))

    def test_role_deadline_symbol_capture_valid_and_partial_independent(self):
        parsed, _ = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        words = [2, fixture.ROLE_DEADLINE_MAGIC, 1, 1, 4, 12, 77, 9, 1,
                 100, 5100, 5200, 2000, 300]
        raw = struct.pack("<14Q", *words)
        def lookup(elf, name, loads):
            if name != fixture.ROLE_DEADLINE_SYMBOL:
                raise ValueError("missing symbol " + name)
            return {"va": load["va"] + 0xB000, "pa": load["pa"] + 0xB000, "size": 112}
        for data in (raw, raw[:-8]):
            with self.subTest(extent=len(data)), patch.object(fixture, "symbol", side_effect=lookup):
                observations, errors = fixture.capture_failure_role_observations(
                    b"exact-deadline-elf", parsed, lambda filename, location: data)
                record = observations[fixture.ROLE_DEADLINE_SYMBOL]
                self.assertEqual(record["sha256"], sha256(data).hexdigest())
                self.assertEqual(record["complete"], len(data) == 112)
                self.assertEqual(bool(errors), len(data) != 112)
                self.assertEqual("observation" in record, len(data) == 112)


class RoleDeadlineGateObservationTests(unittest.TestCase):
    def parent(self, state=2):
        return struct.pack("<14Q", state, fixture.ROLE_DEADLINE_MAGIC, 1, 1, 4, 12, 77, 9, 1,
                           100, 5100, 5200, 2000, 300)

    def gate(self, count=2, first=101, last=102):
        return struct.pack("<5Q", fixture.ROLE_DEADLINE_GATE_MAGIC, 1, count, first, last)

    def test_exact_v1_publication_and_failed_claim_samples(self):
        parent = fixture.decode_role_deadline_observation(self.parent())
        for count, first, last in ((0, 0, 0), (1, 101, 101), (2, 101, 102), (108, 101, 5099)):
            result = fixture.decode_role_deadline_gate_observation(self.gate(count, first, last), parent)
            self.assertTrue(result["recorded"])
            self.assertFalse(result["authoritative"])
            self.assertFalse(result["causal_phase_proof"])
            self.assertEqual((result["failed_claim_count"], result["first_failed_claim_wall_ns"],
                              result["last_failed_claim_wall_ns"]), (count, first, last))
            self.assertEqual((result["parent_credit_sequence"], result["parent_cpu_slot"]), (77, 1))
        for count, first, last in ((0, 1, 0), (1, 101, 102), (109, 101, 102),
                                    (2, 99, 102), (2, 102, 101), (2, 101, 5100)):
            with self.subTest(words=(count, first, last)), self.assertRaises(ValueError):
                fixture.decode_role_deadline_gate_observation(self.gate(count, first, last), parent)
        for bad in (bytes(40), self.gate()[:-8]):
            with self.assertRaises(ValueError):
                fixture.decode_role_deadline_gate_observation(bad, parent)
        for parent in (None, fixture.decode_role_deadline_observation(self.parent(1))):
            result = fixture.decode_role_deadline_gate_observation(self.gate(), parent)
            self.assertEqual(result["capture_status"], "NO_PUBLISHED_V1")
            self.assertFalse(result["recorded"])
            self.assertNotIn("failed_claim_count", result)
        unrecorded = fixture.decode_role_deadline_observation(bytes(112))
        with self.assertRaises(ValueError):
            fixture.decode_role_deadline_gate_observation(self.gate(), unrecorded)
        self.assertFalse(fixture.decode_role_deadline_gate_observation(bytes(40), unrecorded)["recorded"])

    def test_stopped_exact_mapped_supplement_and_incomplete_parent(self):
        parsed, _ = TerminalDiagnosticTests.layout()
        load = parsed["segments"][0]
        for parent_raw, gate_raw in ((self.parent(), self.gate()),
                                      (self.parent(1), self.gate()),
                                      (self.parent()[:-8], self.gate()),
                                      (self.parent(), self.gate()[:-8])):
            def lookup(elf, name, loads):
                if name == fixture.ROLE_DEADLINE_SYMBOL:
                    offset, size = 0xB000, 112
                elif name == fixture.ROLE_DEADLINE_GATE_SYMBOL:
                    offset, size = 0xB100, 40
                else:
                    raise ValueError("missing symbol " + name)
                return {"va": load["va"] + offset, "pa": load["pa"] + offset, "size": size}
            calls = []
            def read(filename, mapped):
                calls.append(filename)
                return parent_raw if filename == fixture.ROLE_DEADLINE_FILE else gate_raw
            with self.subTest(parent=len(parent_raw), gate=len(gate_raw)), patch.object(fixture, "symbol", side_effect=lookup):
                observations, errors = fixture.capture_failure_role_observations(b"exact-elf", parsed, read)
                self.assertEqual(calls, [fixture.ROLE_DEADLINE_FILE, fixture.ROLE_DEADLINE_GATE_FILE])
                record = observations[fixture.ROLE_DEADLINE_GATE_SYMBOL]
                self.assertEqual(record["sha256"], sha256(gate_raw).hexdigest())
                self.assertEqual(record["complete"], len(gate_raw) == 40)
                if len(gate_raw) != 40:
                    self.assertIn(fixture.ROLE_DEADLINE_GATE_SYMBOL, errors)
                    self.assertNotIn("observation", record)
                else:
                    self.assertEqual(record["observation"]["recorded"], parent_raw == self.parent())




def legacy_retirement_elf(*, flags=6, extent=8, info=0x11, missing=False, duplicate=False, odd=False, alias=False,
        alias_pa=None, duplicate_load=False):
    raw = bytearray(1024)
    names = [b"_ZN12cyxia_kernel3smp10production15signed_business"
             b"13task_services8parallel17legacy_retirement" + field + b"17h0123456789abcdefE.0"
             for field in (b"11GROUP_STATE", b"11CHILD_STATE")]
    strings = b"\0"
    offsets = []
    for name in names:
        offsets.append(len(strings))
        strings += name + b"\0"
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01".ljust(16, b"\0"),
                     2, 183, 1, 0x1000, 64, 768, 0, 64, 56, 2 if alias_pa is not None or duplicate_load else 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    if alias_pa is not None:
        # A second, different virtual mapping overlaps the physical object
        # independently of the symbol's original virtual address.
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, 6, 0, 0x4000, alias_pa, 0, 8, 8)
    elif duplicate_load:
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    count = 1 if missing else 2
    for i in range(count):
        va = 0x1040 + (0 if alias else 8 * i) + (1 if odd else 0)
        struct.pack_into("<IBBHQQ", raw, 216 + 24 * i, offsets[i], info, 0, 1, va, extent)
    if duplicate:
        struct.pack_into("<IBBHQQ", raw, 216 + 24 * count, offsets[0], info, 0, 1, 0x1080, extent)
        count += 1
    raw[320:320 + len(strings)] = strings
    struct.pack_into("<IIQQQQIIQQ", raw, 832, 0, 8, 3, 0x1000, 0, 2048, 0, 0, 8, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 896, 0, 2, 0, 0, 192, 24 * (count + 1), 3, 1, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", raw, 960, 0, 3, 0, 0, 320, len(strings), 0, 0, 1, 0)
    return bytes(raw)



class LegacyRetirementStateObservationTests(unittest.TestCase):
    def test_exact_legacy_case_only(self):
        from legacy_retirement_state_observation import applies
        self.assertTrue(applies(SimpleNamespace(case="runtime-parallel", feature="v0303-group-parallel-trial")))
        for workload in (None, SimpleNamespace(case="runtime-arena", feature="v0303-group-parallel-trial"),
                         SimpleNamespace(case="runtime-parallel", feature="v0303-dynamic-runtime-trial")):
            self.assertFalse(applies(workload))

    def test_defined_identity_and_nonoverlap(self):
        from legacy_retirement_state_observation import discover
        self.assertEqual(set(discover(legacy_retirement_elf())), {"group", "child"})
        for kwargs in ({"flags": 4}, {"flags": 7}, {"extent": 4}, {"info": 0x12},
                       {"missing": True}, {"duplicate": True}, {"odd": True}, {"alias": True},
                       {"alias_pa": 0x2040}, {"duplicate_load": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                discover(legacy_retirement_elf(**kwargs))

    def run_capture(self, values, *, running=False, expired=False):
        from legacy_retirement_state_observation import capture_legacy_retirement_states
        commands, reads = [], []
        qmp = SimpleNamespace(deadline=1 if expired else 100,
                              execute=lambda command: (commands.append(command) or {"running": running}))
        def capture(filename, location):
            self.assertEqual(location["size"], 8)
            value = values[len(reads)]
            reads.append(filename)
            return value if isinstance(value, bytes) else struct.pack("<Q", value)
        original = qmp.deadline
        with patch("legacy_retirement_state_observation.time.monotonic", return_value=2):
            result, errors = capture_legacy_retirement_states(legacy_retirement_elf(), qmp, capture)
        self.assertEqual(qmp.deadline, original)
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["retirement_proof"])
        return result, errors, commands, reads

    def test_stable_valid_states_never_are_retirement_proof(self):
        for group, child in ((0, 0), (2, 1), (3, 3), (4, 4), (6, 6), (7, 0), (8, 6), ((1 << 63) | 4, 6)):
            with self.subTest(group=group, child=child):
                result, errors, commands, reads = self.run_capture((group, child) * 2)
                self.assertEqual(errors, {})
                self.assertEqual(commands, ["query-status"])
                self.assertEqual(len(reads), 4)
                self.assertEqual(result["capture_status"], "STABLE_NON_AUTHORITATIVE_STATES")
                self.assertEqual(result["group"]["raw"], group)
                self.assertEqual(result["child"]["raw"], child)
                self.assertEqual(result["group"]["fenced"], bool(group & (1 << 63)))
                self.assertTrue(all(x["complete"] for x in result["raw"].values()))

    def test_allowance_expires_before_second_read(self):
        from legacy_retirement_state_observation import capture_legacy_retirement_states
        commands, reads = [], []
        qmp = SimpleNamespace(deadline=10, execute=lambda name: (commands.append(name) or {"running": False}))
        def capture(filename, location):
            reads.append(filename)
            return struct.pack("<Q", 2)
        with patch("legacy_retirement_state_observation.time.monotonic", side_effect=[0, 0, 0, 10]):
            result, errors = capture_legacy_retirement_states(legacy_retirement_elf(), qmp, capture)
        self.assertEqual(qmp.deadline, 10)
        self.assertEqual(commands, ["query-status"])
        self.assertEqual(len(reads), 1)
        self.assertEqual(result["capture_status"], "INCOMPLETE")
        self.assertIn("1-group", errors)
        self.assertTrue(result["raw"]["1-group"]["complete"])
        self.assertNotIn("group", result)

    def test_invalid_unstable_partial_and_running_are_not_proof(self):
        for values, kwargs, status in (
            ((1, 2, 1, 2), {}, "UNRECOGNIZED_STABLE_STATES_NOT_PROOF"),
            ((2, 7, 2, 7), {}, "UNRECOGNIZED_STABLE_STATES_NOT_PROOF"),
            ((2, 1, 3, 1), {}, "UNSTABLE_NOT_PROOF"),
            ((2, b"short"), {}, "INCOMPLETE"),
            ((), {"running": True}, "INCOMPLETE"),
            ((), {"expired": True}, "INCOMPLETE"),
        ):
            with self.subTest(values=values, kwargs=kwargs):
                result, errors, commands, reads = self.run_capture(values, **kwargs)
                self.assertEqual(result["capture_status"], status)
                self.assertNotIn("group", result)
                self.assertNotIn("child", result)
                if status == "INCOMPLETE":
                    self.assertTrue(errors)
                if kwargs.get("running") or kwargs.get("expired"):
                    self.assertEqual(reads, [])
                if kwargs.get("expired"):
                    self.assertEqual(commands, [])
                if values == (2, b"short"):
                    self.assertEqual(result["raw"]["1-child"]["bytes"], 5)
                    self.assertFalse(result["raw"]["1-child"]["complete"])


if __name__ == "__main__":
    unittest.main()
