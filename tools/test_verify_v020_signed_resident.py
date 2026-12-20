"""Verify continuous CPU0 counter conservation across resident samples."""
import unittest

from verify_v020_signed_resident import verify_resident_budget


def samples(*rows):
    lines = [f"V020_SIGNED_RESIDENT_CPU a={observed} b={ledger} c={idle}"
             for observed, ledger, idle in rows]
    return verify_resident_budget(lines, [None] * len(rows))


class ResidentBudgetTests(unittest.TestCase):
    def test_recovery_steps_require_complete_paid_rosters(self):
        from verify_v020_signed_resident import (
            RECOVERY_NS, SIGNED_EARLY_TRACE_BYTES, SIGNED_TRACE_BYTES, verify_startup_recovery,
        )
        rows = [(step, 1, RECOVERY_NS) for step in range(16)]
        for total in (14, 15):
            verify_startup_recovery(rows[:total], SIGNED_EARLY_TRACE_BYTES, True)
        for total in (3, 11):
            verify_startup_recovery(rows[:total], SIGNED_EARLY_TRACE_BYTES, False)
            verify_startup_recovery(rows[1:total], SIGNED_TRACE_BYTES, False)
        verify_startup_recovery(rows[1:14], SIGNED_TRACE_BYTES, True)
        for malformed in (rows[:13], rows[:11] + rows[12:15], rows[:14] + rows[13:14],
                          rows[:14] + [(14, RECOVERY_NS + 1, RECOVERY_NS)], rows):
            with self.subTest(rows=malformed), self.assertRaises(ValueError):
                verify_startup_recovery(malformed, SIGNED_EARLY_TRACE_BYTES, True)
        with self.assertRaises(ValueError):
            verify_startup_recovery(rows[:15], SIGNED_EARLY_TRACE_BYTES, False)
        with self.assertRaises(ValueError):
            verify_startup_recovery(rows[1:15], SIGNED_TRACE_BYTES, True)

    def test_valid_partial_and_fully_idle_intervals(self):
        for idle in (150, 200):
            with self.subTest(idle=idle):
                rows = [(1000, 1000, 100), (1100, 1100, idle)]
                self.assertEqual(samples(*rows), rows)

    def test_reject_idle_delta_exceeding_observed_delta(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1100, 900)),
            ((1000, 1000, 100), (1100, 1100, 201)),
            ((1000, 1000, 100), (1100, 1100, 150), (1200, 1200, 251)),
            ((2**64 - 100, 2**64 - 100, 100), (2**64 - 1, 2**64 - 1, 200)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)

    def test_existing_bad_sample_checks_are_retained(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1099, 150)),
            ((1000, 1000, 100), (1000, 1000, 150)),
            ((1000, 1000, 100), (1100, 1100, 99)),
            ((1000, 1000, 100), (1100, 1100, 1100)),
            ((1000, 1000, 100), (2**64, 2**64, 150)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)


class RecoveryBudgetTests(unittest.TestCase):
    @staticmethod
    def trace(rows, counts=(1, 2, 0, 2, 0, 2, 1)):
        # Retain monotone accounting even when all records are emitted outside
        # a role outage. The three STOP/RESTART pairs represent the actual
        # recovery fixture, not synthetic guest timestamps.
        from verify_v020_role_recovery import RESTARTS, STOP, RESTART, RECOVERY
        samples = [f"V020_SIGNED_RESIDENT_CPU a={a} b={b} c={c}" for a, b, c in rows]
        lines, cursor = [], 0
        for i, (role, reason) in enumerate(RESTARTS):
            count = counts[2 * i]
            lines.extend(samples[cursor:cursor + count])
            cursor += count
            lines.append(f"{STOP} a={role} b=1 c={reason}")
            count = counts[2 * i + 1]
            lines.extend(samples[cursor:cursor + count])
            cursor += count
            lines.append(f"{RECOVERY} a=1 b=100 c=8000000")
            lines.append(f"{RESTART} a={role} b=2 c={32 + i}")
        lines.extend(samples[cursor:])
        return lines

    @classmethod
    def verify(cls, rows):
        from verify_v020_role_recovery import verify_recovery_budget
        return verify_recovery_budget(cls.trace(rows))

    def setUp(self):
        self.valid = [(1000 + 100 * i, 1000 + 100 * i, 100 + 50 * i) for i in range(8)]

    def test_valid_recovery_samples_and_fully_idle_interval(self):
        self.assertEqual(self.verify(self.valid), self.valid)
        fully_idle = [(1000 + 100 * i, 1000 + 100 * i, 100 + 100 * i) for i in range(8)]
        self.assertEqual(self.verify(fully_idle), fully_idle)

    def test_reject_accounting_outside_any_role_outage(self):
        from verify_v020_role_recovery import verify_recovery_budget
        for label, counts in (
            ("all before", (8, 0, 0, 0, 0, 0, 0)),
            ("all after", (0, 0, 0, 0, 0, 0, 8)),
            ("before and after", (4, 0, 0, 0, 0, 0, 4)),
            ("role 6 missing", (2, 0, 0, 2, 0, 2, 2)),
            ("role 7 missing", (2, 2, 0, 0, 0, 2, 2)),
            ("role 11 missing", (2, 2, 0, 2, 0, 0, 2)),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                verify_recovery_budget(self.trace(self.valid, counts))

    def test_reject_wrong_or_missing_recovery_pair(self):
        from verify_v020_role_recovery import verify_recovery_budget, STOP, RESTART
        valid = self.trace(self.valid)
        stop = next(i for i, line in enumerate(valid) if line.startswith(STOP + " "))
        restart = next(i for i, line in enumerate(valid) if line.startswith(RESTART + " "))
        for label, lines in (
            ("missing stop", valid[:stop] + valid[stop + 1:]),
            ("missing restart", valid[:restart] + valid[restart + 1:]),
            ("wrong role", valid[:restart] + [f"{RESTART} a=7 b=2 c=32"] + valid[restart + 1:]),
            ("duplicate stop", valid[:stop] + [valid[stop]] + valid[stop:]),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                verify_recovery_budget(lines)

    def test_reject_recovery_cost_not_covered_by_cpu0_accounting(self):
        from verify_v020_role_recovery import verify_recovery_budget, RECOVERY
        valid = self.trace(self.valid)
        debit = f"{RECOVERY} a=1 b=100 c=8000000"
        self.assertEqual(verify_recovery_budget(valid), self.valid)
        for label, lines in (
            ("cost exceeds all CPU", [line.replace(debit, f"{RECOVERY} a=100 b=800000000 c=8000000") for line in valid]),
            ("cost exceeds nonidle CPU", [line.replace(debit, f"{RECOVERY} a=1 b=500 c=8000000") for line in valid]),
            ("no subsequent sample", [line for line in valid if line != debit] + [debit] * 3),
            ("missing debit", [line for line in valid if line != debit]),
            ("unsigned count overflow", [line.replace(debit, f"{RECOVERY} a={2**64} b=100 c=8000000") for line in valid]),
            ("zero used", [line.replace(debit, f"{RECOVERY} a=1 b=0 c=8000000") for line in valid]),
            ("per-batch overrun", [line.replace(debit, f"{RECOVERY} a=1 b=8000001 c=8000000") for line in valid]),
            ("wrong reserve", [line.replace(debit, f"{RECOVERY} a=1 b=100 c=9000000") for line in valid]),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                verify_recovery_budget(lines)

    def test_reject_inconsistent_recovery_idle_deltas(self):
        for label, row in (("overrun", (1100, 1100, 900)),
                           ("regression", (1100, 1100, 99)),
                           ("stalled", (1100, 1100, 100))):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.verify([self.valid[0], row, *self.valid[2:]])

    def test_retain_count_and_counter_checks(self):
        for label, rows in (("too few", self.valid[:-1]),
                            ("ledger mismatch", [*self.valid[:-1], (1700, 1699, 450)]),
                            ("observed regression", [*self.valid[:-1], (1600, 1600, 450)]),
                            ("unsigned overflow", [*self.valid[:-1], (2**64, 2**64, 450)])):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.verify(rows)


class TlsCheckpointRosterTests(unittest.TestCase):
    def test_tls_checkpoint_binds_role_slot_identity_and_generation(self):
        from hashlib import sha256
        import struct
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from v020_g1_genesis import BOOT, SECURITY, BUILTIN_CONFIG, _security_state, _seal
        from v020_snapshot_envelopes import BLOCK_BYTES, crc32c_zeroed
        from verify_v020_role_recovery import ROLES, verify_boot_policy

        policy = BUILTIN_CONFIG.read_bytes()
        epoch = 2
        configuration, _, _, keys = struct.unpack_from("<4Q", policy, 32)
        lines = [f"V020_SEC_N_POLICY_COMMITTED a={configuration} b={keys} c=1"]
        state = bytearray(_security_state(policy))
        struct.pack_into("<Q", state, 64, epoch)
        struct.pack_into("<I", state, 72, crc32c_zeroed(state, 72))
        boot = _seal(struct.pack("<IHH16sQ", 0x43594245, 1, 40, policy[16:32], epoch),
                     BLOCK_BYTES, 32)
        roles = list(zip(range(len(ROLES)), ROLES, [1] * len(ROLES)))
        cases = {
            "wrong role id": [(0, 99, 1), *roles[1:]],
            "duplicate role id": [(0, ROLES[1], 1), *roles[1:]],
            "wrong slot": [(1, ROLES[0], 1), *roles[1:]],
            "swapped roles": [roles[1], roles[0], *roles[2:]],
            "wrong generation": [(0, ROLES[0], 2), *roles[1:]],
            "missing role": roles[:-1],
            "extra role": [*roles, (8, 99, 1)],
        }
        with TemporaryDirectory() as temp:
            disk = Path(temp) / "checkpoint.raw"
            with disk.open("wb") as out:
                out.truncate(512 * 1024 * 1024)
                for offset, data in ((SECURITY * BLOCK_BYTES, state), (BOOT * BLOCK_BYTES, boot),
                                     (3 * BLOCK_BYTES + 64, state), (5 * BLOCK_BYTES + 64, boot)):
                    out.seek(offset)
                    out.write(data)
            self.assertEqual(verify_boot_policy(disk, epoch, roles, policy, lines), sha256(policy).hexdigest())
            for name, invalid in cases.items():
                with self.subTest(case=name), self.assertRaises(ValueError):
                    verify_boot_policy(disk, epoch, invalid, policy, lines)


class FailedLifecycleCaptureTests(unittest.TestCase):
    """Use real UART decoding with a simulated process and diagnostic backend."""

    @staticmethod
    def run_failure(lines, *, budget_trace=True, capture_error=None, epoch=2):
        import io
        import struct
        import zlib
        from contextlib import ExitStack
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock, patch
        import verify_v020_signed_resident as resident

        def frame(seq, line):
            payload = (line + "\n").encode("ascii")
            header = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 7, seq)
            packet = header + payload
            return packet + struct.pack("<I", zlib.crc32(packet))

        chunks = [frame(i, line) for i, line in enumerate(lines, 1)]
        proc = Mock()
        proc.stdin = io.BytesIO()
        proc.stdout = Mock()
        proc.stdout.fileno.return_value = 7
        proc.poll.return_value = None
        events = []
        proc.terminate.side_effect = lambda: events.append("terminate")

        def capture(*args, **kwargs):
            events.append("capture")
            if capture_error:
                raise capture_error
            return {"status": "CAPTURED", "capture_sha256": {}}

        with TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            elf = root / "test.elf"
            elf.write_bytes(b"synthetic ELF for control-flow test")
            stack.enter_context(patch.object(resident, "boot_ram_mib", return_value=256))
            stack.enter_context(patch.object(resident, "symbol", return_value={"size": resident.SIGNED_TRACE_BYTES}))
            stack.enter_context(patch.object(resident.subprocess, "Popen", return_value=proc))
            stack.enter_context(patch.object(resident.select, "select", side_effect=lambda *args: ([proc.stdout] if chunks else [], [], [])))
            stack.enter_context(patch.object(resident.os, "read", side_effect=lambda *args: chunks.pop(0)))
            diagnostic = stack.enter_context(patch.object(resident, "retain_failed_progress_trace", side_effect=capture))
            result = resident.boot("mock-qemu", elf, root / "result", 10, None, epoch, budget_trace=budget_trace)
            return result, diagnostic.call_count, events

    def test_failed_positive_lifecycle_captures_before_termination(self):
        prefix = ["V020_W11_MEDIA_STEP a=4 b=1 c=2", "V020_SIGNED_RESIDENT_BOOT a=2 b=8 c=0"]
        progress = [f"V020_SIGNED_RESIDENT_PROGRESS a={4*i} b=65535 c=34680" for i in range(1, 6)]
        status = ["V020_RESIDENT_STATUS a=15 b=0 c=1", "V020_RESIDENT_STATUS a=15 b=0 c=2"]
        cases = (
            (["V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status"], "did not enter startup"),
            (prefix + progress, "timed out"),
            (prefix + progress + status, "timed out"),
            (prefix + progress + status + ["V020_SIGNED_RESIDENT_PROGRESS a=24 b=0 c=0"], "did not sustain authorized lifecycle progress"),
        )
        for lines, cause in cases:
            with self.subTest(cause=cause, records=len(lines)):
                result, count, events = self.run_failure(lines)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(cause, result["error"])
                self.assertEqual(count, 1)
                self.assertEqual(events, ["capture", "terminate"])
                self.assertEqual(result["failed_progress_budget"]["status"], "CAPTURED")

    def test_refused_startup_rejects_contradictory_ready_witnesses(self):
        from verify_v020_signed_resident import STARTUP
        prefix = ["SMP_BOOT_OK a=4 b=15 c=0"]
        status = "V020_RESIDENT_STATUS a=15 b=0 c=1"
        good, _, _ = self.run_failure(prefix + [STARTUP, status], epoch=None,
                                      budget_trace=False)
        self.assertEqual(good["status"], "PASS", good)
        for witness in ("V020_SIGNED_CONTROL_READY a=2 b=1 c=9",
                        "V020_SIGNED_NET_READY a=2 b=1 c=443",
                        "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0",
                        "V020_SIGNED_RESIDENT_BOOT a=2 b=8 c=0"):
            for events in ([witness, STARTUP], [STARTUP, witness]):
                with self.subTest(witness=witness, events=events):
                    result, count, _ = self.run_failure(prefix + events + [status],
                                                        epoch=None, budget_trace=False)
                    self.assertEqual(result["status"], "FAIL", result)
                    self.assertIn("after refused startup", result["error"])
                    self.assertEqual(count, 0)

    def test_diagnostic_failure_does_not_replace_primary_error(self):
        result, count, events = self.run_failure([], capture_error=RuntimeError("diagnostic failure"))
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("timed out", result["error"])
        self.assertEqual(count, 1)
        self.assertEqual(events, ["capture", "terminate"])
        self.assertEqual(result["failed_progress_budget"]["status"], "CAPTURE_ERROR")

    def test_no_capture_without_qmp_or_for_negative_startup(self):
        for kw in ({"budget_trace": False}, {"epoch": None}):
            with self.subTest(kw=kw):
                result, count, events = self.run_failure([], **kw)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(count, 0)
                self.assertEqual(events, ["terminate"])


class CaptureDeadlineTests(unittest.TestCase):
    def test_capture_does_not_send_after_absolute_deadline(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch, MagicMock
        import verify_v020_signed_resident as resident
        clock = [10.0]
        sent = []
        sock = MagicMock()
        sock.__enter__.return_value = sock
        replies = [b'{"QMP":{}}\n', b'{"id":1,"return":{}}\n']
        def send(raw):
            sent.append(json.loads(raw)["execute"])
            if len(sent) > 1:
                raise AssertionError("sent after capture deadline")
        def recv(_):
            response = replies.pop(0)
            if not replies:
                clock[0] = 15.1
            return response
        sock.sendall.side_effect = send
        sock.recv.side_effect = recv
        with TemporaryDirectory() as tmp, patch.object(resident.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(resident.socket, "socket", return_value=sock), \
                patch.object(resident, "symbol", return_value={"pa":4096,"size":resident.SIGNED_TRACE_BYTES}):
            root = Path(tmp)
            elf = root / "test.elf"
            elf.write_bytes(b"fixture")
            with self.assertRaises(TimeoutError):
                resident.capture_budget_trace(root / "q", elf, root, 15.0)
            self.assertEqual(sent, ["qmp_capabilities"])
            self.assertTrue((root / "budget-qmp.jsonl").is_file())

    def test_expired_capture_never_connects(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import verify_v020_signed_resident as resident
        with TemporaryDirectory() as tmp, patch.object(resident.time, "monotonic", return_value=10.0), \
                patch.object(resident.socket, "socket") as factory, \
                patch.object(resident, "symbol", return_value={"pa":4096,"size":resident.SIGNED_TRACE_BYTES}):
            root = Path(tmp)
            elf = root / "test.elf"
            elf.write_bytes(b"fixture")
            with self.assertRaises(TimeoutError):
                resident.capture_budget_trace(root / "q", elf, root, 10.0)
            factory.assert_not_called()

    def test_qmp_real_socket_obeys_shared_deadline(self):
        import json
        import socket
        import threading
        import time
        from run_qemu import Qmp
        client, server = socket.socketpair()
        stop = threading.Event()
        failures = []
        def responder():
            try:
                with server.makefile("rb") as stream:
                    request = json.loads(stream.readline())
                    server.sendall(json.dumps({"id": request["id"], "return": {}}).encode() + b"\n")
                    json.loads(stream.readline())
                    stop.wait(3)
            except (OSError, ValueError) as error:
                failures.append(str(error))
        thread = threading.Thread(target=responder, daemon=True)
        thread.start()
        try:
            with client:
                started = time.monotonic()
                qmp = Qmp(client, deadline=started + 0.25)
                self.assertEqual(qmp.execute("qmp_capabilities"), {})
                with self.assertRaises(TimeoutError):
                    qmp.execute("query-status")
                self.assertLess(time.monotonic() - started, 2.0)
                with self.assertRaises(TimeoutError):
                    qmp.execute("stop")
                self.assertEqual([entry["message"]["execute"] for entry in qmp.transcript
                                  if entry["direction"] == "send"], ["qmp_capabilities", "query-status"])
        finally:
            stop.set()
            thread.join(4)
            server.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
