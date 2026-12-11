"""Behavioral controls for optional host observations, not guest evidence."""

import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import qmp_host_timing as timing
from run_qemu import Qmp


class ReplyTransport:
    def __init__(self):
        self.sent, self.timeouts, self.replies = [], [], []

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def sendall(self, raw):
        self.sent.append(raw)
        message = json.loads(raw)
        reply = {"id": message["id"]}
        if message["execute"] == "reject":
            reply["error"] = {"class": "GenericError", "desc": "private error payload"}
        else:
            reply["return"] = {"private": "guest response payload"}
        self.replies.append((json.dumps({"event": "TEST"}) + "\n" + json.dumps(reply) + "\n").encode())

    def recv(self, size):
        return self.replies.pop(0)


class HostQmpTimingTests(unittest.TestCase):
    def observe(self, *, enabled, deadline=120):
        transport = ReplyTransport()
        original = Qmp(transport, deadline=deadline)
        timestamps = iter((10, 25, 30, 48, 50, 70))
        observer = timing.HostQmpTiming(clock=lambda: next(timestamps)) if enabled else None
        qmp = observer.wrap(original) if observer is not None else original
        outcomes = []
        with patch("run_qemu.time.monotonic", return_value=100):
            for command, args in (("query-status", None),
                                  ("pmemsave", {"filename": "private-path", "size": 8}),
                                  ("reject", None)):
                try:
                    outcomes.append(("returned", qmp.execute(command, args)))
                except Exception as error:
                    outcomes.append((type(error).__name__, error.args))
        return transport, original, observer, outcomes

    def read(self, observer):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            receipt = observer.save(folder)
            raw = (folder / timing.FILE_NAME).read_bytes()
        return receipt, raw, [json.loads(row) for row in raw.splitlines()]

    def test_real_qmp_commands_async_events_transcript_and_errors_remain_exact(self):
        plain, plain_qmp, _, plain_results = self.observe(enabled=False)
        observed, observed_qmp, observer, results = self.observe(enabled=True)
        self.assertEqual(observed.sent, plain.sent)
        self.assertEqual(observed.timeouts, plain.timeouts)
        self.assertEqual(observed_qmp.transcript, plain_qmp.transcript)
        self.assertEqual(results, plain_results)
        self.assertEqual(observed_qmp.seq, 3)
        receipt, raw, rows = self.read(observer)
        self.assertEqual(receipt["recorded"], 3)
        self.assertFalse(rows[0]["authoritative"])
        self.assertEqual([row["elapsed_ns"] for row in rows[1:-1]], [15, 18, 20])
        self.assertEqual(rows[-2]["exception_type"], "RuntimeError")
        self.assertNotIn(b"private", raw)
        self.assertNotIn(b"guest response payload", raw)
        self.assertEqual(set(plain_qmp.transcript[0]), {"direction", "message"})

    def test_original_deadline_rejection_still_sends_no_command(self):
        plain, plain_qmp, _, expected = self.observe(enabled=False, deadline=99)
        observed, observed_qmp, observer, actual = self.observe(enabled=True, deadline=99)
        self.assertEqual(actual, expected)
        self.assertEqual(plain.sent, [])
        self.assertEqual(observed.sent, [])
        self.assertEqual(observed_qmp.transcript, plain_qmp.transcript)
        self.assertEqual(observed_qmp.seq, 0)
        _, _, rows = self.read(observer)
        self.assertTrue(all(row["exception_type"] == "TimeoutError" for row in rows[1:-1]))

    def test_deadline_and_receive_are_forwarded_without_extra_clock_sampling(self):
        source = SimpleNamespace(deadline=None, transcript=[], receive=lambda value: value)
        clock = unittest.mock.Mock(return_value=4)
        wrapper = timing.HostQmpTiming(clock=clock).wrap(source)
        wrapper.deadline = 12
        self.assertEqual(source.deadline, 12)
        self.assertEqual(wrapper.deadline, 12)
        self.assertIs(wrapper.transcript, source.transcript)
        self.assertEqual(wrapper.receive(3), 3)
        clock.assert_not_called()

    def test_record_limit_preserves_prefix_and_stops_clock_sampling(self):
        ticks = unittest.mock.Mock(side_effect=range(100))
        observer = timing.HostQmpTiming(clock=ticks, max_records=2)
        source = SimpleNamespace(execute=lambda command, args=None: "same result")
        wrapper = observer.wrap(source)
        for _ in range(7):
            self.assertEqual(wrapper.execute("query-status"), "same result")
        self.assertEqual(ticks.call_count, 4)
        receipt, raw, rows = self.read(observer)
        self.assertEqual(receipt["recorded"], 2)
        self.assertEqual(receipt["dropped"], 5)
        self.assertTrue(receipt["limit_reached"])
        self.assertEqual([row["call"] for row in rows[1:-1]], [1, 2])
        self.assertLessEqual(len(raw), timing.MAX_BYTES)

    def test_byte_limit_and_names_are_bounded_without_changing_forwarded_input(self):
        clock = iter(range(1000)).__next__
        observer = timing.HostQmpTiming(clock=clock, max_bytes=4096)
        commands = []
        source = SimpleNamespace(execute=lambda command, args=None: commands.append(command))
        wrapper = observer.wrap(source)
        name = "\N{SNOWMAN}" * 10000
        for _ in range(100):
            wrapper.execute(name)
        receipt, raw, rows = self.read(observer)
        self.assertEqual(commands, [name] * 100)
        self.assertTrue(receipt["limit_reached"])
        self.assertGreater(receipt["dropped"], 0)
        self.assertEqual(receipt["recorded"] + receipt["dropped"], 100)
        self.assertLessEqual(len(raw), 4096)
        self.assertEqual(rows[1]["command"], "?" * 64)

    def test_clock_errors_invalid_values_and_regression_cannot_replace_outcome(self):
        for samples, expected in (([OSError("clock data")], "clock-unavailable"),
                                  ([False], "clock-invalid"), ([-1], "clock-invalid"),
                                  ([1, 0], "clock-regressed"),
                                  ([1, OSError("end failure")], "clock-unavailable")):
            with self.subTest(expected=expected, samples=samples):
                observer = timing.HostQmpTiming(clock=unittest.mock.Mock(side_effect=samples))
                original = RuntimeError("original command failure")
                source = SimpleNamespace(execute=unittest.mock.Mock(side_effect=original))
                wrapper = observer.wrap(source)
                with self.assertRaises(RuntimeError) as raised:
                    wrapper.execute("stop")
                self.assertIs(raised.exception, original)
                receipt, _, rows = self.read(observer)
                self.assertEqual(receipt["observer_error"], expected)
                self.assertEqual(receipt["recorded"], 0)
                self.assertEqual(rows[-1]["dropped"], 1)

    def test_no_disk_write_until_flush_and_save_failure_is_observation_only(self):
        observer = timing.HostQmpTiming(clock=unittest.mock.Mock(side_effect=[1, 2]))
        source = SimpleNamespace(execute=lambda command, args=None: 42)
        with patch.object(Path, "open", side_effect=OSError("unwritable")) as opened:
            self.assertEqual(observer.wrap(source).execute("query-status"), 42)
            opened.assert_not_called()
            receipt = observer.save(Path("unused"))
        self.assertEqual(receipt["capture_error"], "write-unavailable")
        self.assertEqual(receipt["recorded"], 1)

    def test_recording_callback_failure_never_masks_the_original_result_or_exception(self):
        for method in ("begin", "finish"):
            for original in (42, OSError("original I/O failure")):
                with self.subTest(method=method, original=original):
                    observer = timing.HostQmpTiming(clock=unittest.mock.Mock(side_effect=[1, 2]))
                    execute = unittest.mock.Mock(return_value=original)
                    if isinstance(original, Exception):
                        execute.side_effect = original
                    wrapper = observer.wrap(SimpleNamespace(execute=execute))
                    with patch.object(observer, method, side_effect=ValueError("observer failure")):
                        if isinstance(original, Exception):
                            with self.assertRaises(OSError) as raised:
                                wrapper.execute("query-status")
                            self.assertIs(raised.exception, original)
                        else:
                            self.assertEqual(wrapper.execute("query-status"), original)
                    self.assertEqual(observer.observer_error, "record-unavailable")
                    execute.assert_called_once_with("query-status", None)

    def test_existing_sidecar_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            path = folder / timing.FILE_NAME
            path.write_bytes(b"retained observation")
            receipt = timing.HostQmpTiming().save(folder)
            self.assertEqual(receipt["capture_error"], "write-unavailable")
            self.assertEqual(path.read_bytes(), b"retained observation")


class HostQmpTimingCliTests(unittest.TestCase):
    def test_native_guest_flag_is_explicit_and_defaults_off(self):
        import native_owner_native_ci as native
        for enabled in (False, True):
            argv = ["native_owner_native_ci.py", "guest", "--case", "jit",
                    "--qemu", "qemu", "--kernel", "kernel", "--fixture", "fixture",
                    "--output", "output"] + (["--host-qmp-timing"] if enabled else [])
            with self.subTest(enabled=enabled), patch.object(sys, "argv", argv), \
                    patch.object(native.process_fixture, "run", return_value={"status": "PASS"}) as run, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(native.main(), 0)
            self.assertEqual(run.call_args.kwargs["host_qmp_timing"], enabled)

    def test_native_build_driver_accepts_opt_in_without_changing_default(self):
        import native_owner_native_ci as native
        for enabled in (False, True):
            argv = ["native_owner_native_ci.py", "run", "--case", "jit", "--expected-commit", "a" * 40]
            for name in ("output", "target-dir", "rustc", "cargo", "clang", "qemu", "qemu-source"):
                argv.extend(("--" + name, name))
            if enabled:
                argv.append("--host-qmp-timing")
            with self.subTest(enabled=enabled), patch.object(sys, "argv", argv), \
                    patch.object(native, "run", return_value={"status": "PASS"}) as run, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(native.main(), 0)
            self.assertEqual(run.call_args.args[0].host_qmp_timing, enabled)

    def test_timing_sidecar_metadata_cannot_override_native_verdict(self):
        from tests.host.test_native_owner_native_ci import NativeRunIdentityTests
        checks = NativeRunIdentityTests()
        for observation in ({"recorded": 0, "observer_error": "clock-unavailable"},
                            {"authoritative": False, "recorded": 4096, "dropped": 1},
                            {"status": "PASS", "guest_execution": True}):
            with self.subTest(observation=observation):
                args = list(checks.data())
                args[-1]["host_qmp_timing_observation"] = observation
                checks.check(*args)
                args[-1]["status"] = "FAIL"
                with self.assertRaises(ValueError):
                    checks.check(*args)


if __name__ == "__main__":
    unittest.main()
