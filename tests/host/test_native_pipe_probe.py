"""Real host pipe transport checks; these do not establish native execution."""
from pathlib import Path
from contextlib import nullcontext
import hashlib
import json
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_pipe_probe import PipeConsole
import native_pipe_probe


class NativePipeTransportTests(unittest.TestCase):
    def run_tail_fixture(self, temporary, *, late_failure, primary_failure=False):
        """A real Python child supplies UART fixture bytes, never native evidence."""
        directory = Path(temporary)
        build, output = directory / "build", directory / "capture"
        build.mkdir()
        boot = b"host-only transport fixture"
        (build / "boot.bin").write_bytes(boot)
        (build / "build-manifest.json").write_text(json.dumps({
            "status": "BUILT_NOT_RUN", "artifacts": {"boot.bin": hashlib.sha256(boot).hexdigest()},
        }))
        child = r'''
import os, sys
print('cyxia:/> ', end='', flush=True)
pending = bytearray()
while True:
    byte = os.read(0, 1)
    if not byte:
        break
    if byte not in (b'\r', b'\n'):
        pending.extend(byte)
        continue
    line = pending.decode()
    pending.clear()
    if line.startswith('posix exec '):
        print('ELF pid=1 started; HOST_REFERENCE')
        print('HOST_PIPE_PROBE PASS')
        print('USER pid=1 Exited code=0')
        print('cyxia:/> ', end='', flush=True)
    elif line.startswith('TAIL'):
        if sys.argv[1] == 'failure':
            print('X86_FAIL late host fixture', flush=True)
        else:
            os.close(1)
'''

        def after_case(console):
            # Queue the failure only after the runner accepted the case exit.
            # select waits for real pipe bytes (or real EOF), leaving them for
            # the runner's tail drain rather than consuming them in this test.
            console.sock.sendall(b"TAIL\n")
            ready, _, _ = select.select([console.process.stdout], [], [], 2)
            self.assertTrue(ready, "host fixture produced no bounded tail input")
            if primary_failure:
                raise ValueError("primary observation failure")
            return {"evidence_class": "HOST_REFERENCE"}

        argv = [sys.executable, "-u", "-c", child, "failure" if late_failure else "eof"]
        with mock.patch.object(native_pipe_probe, "native_lease", return_value=nullcontext()), \
             mock.patch.object(native_pipe_probe, "idle_native_host"), \
             mock.patch.object(native_pipe_probe.pc, "prepare_native_lock"), \
             mock.patch.object(native_pipe_probe, "create_disk", return_value=directory / "unused.raw"), \
             mock.patch.object(native_pipe_probe.pc, "executable", return_value=sys.executable), \
             mock.patch.object(native_pipe_probe.pc, "qemu_identity", return_value={"kind": "HOST_REFERENCE"}), \
             mock.patch.object(native_pipe_probe.os_x86, "launch_argv", return_value=argv):
            code = native_pipe_probe.stdio_run_probe(
                build, output, "host-fixture", "HOST_PIPE_PROBE", (),
                observe_exit=after_case, probe_timeout=2,
            )
        return code, json.loads((output / "result.json").read_text()), (output / "serial.raw").read_bytes()

    def test_late_failure_on_real_pipe_invalidates_prior_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            code, result, raw = self.run_tail_fixture(temporary, late_failure=True)
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("guest failure", result["tail_error"])
        self.assertIn("guest failure", result["error"])
        self.assertIn(b"X86_FAIL late host fixture", raw)
        self.assertEqual(result["qemu_stop"], "host-terminate-after-capture")

    def test_late_failure_keeps_primary_error_and_reports_tail_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            code, result, _ = self.run_tail_fixture(temporary, late_failure=True, primary_failure=True)
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "primary observation failure")
        self.assertIn("guest failure", result["tail_error"])

    def test_real_pipe_eof_after_case_is_not_a_tail_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            code, result, raw = self.run_tail_fixture(temporary, late_failure=False)
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("tail_error", result)
        self.assertNotIn("error", result)
        self.assertIn(b"HOST_PIPE_PROBE PASS", raw)
        self.assertEqual(result["qemu_stop"], "host-terminate-after-capture")

    def test_real_pipe_bytes_are_captured_without_any_socket(self):
        with tempfile.TemporaryDirectory() as temporary, subprocess.Popen(
            [sys.executable, "-u", "-c",
             "import sys,time; print('READY'); data=sys.stdin.buffer.readline(); "
             "sys.stdout.buffer.write(b'ECHO '+data); sys.stdout.buffer.flush(); time.sleep(5)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        ) as process:
            try:
                path = Path(temporary) / "serial.raw"
                console = PipeConsole(process, path)
                console.until(rb"READY\n", timeout=2)
                console.sock.sendall(b"literal-data\n")
                console.until(rb"ECHO literal-data\n", timeout=2)
                self.assertEqual(path.read_bytes(), bytes(console.raw))
                self.assertEqual(bytes(console.raw), b"READY\nECHO literal-data\n")
            finally:
                process.terminate()
                process.wait(timeout=2)

    def test_oversized_input_is_rejected_before_write(self):
        with tempfile.TemporaryDirectory() as temporary, subprocess.Popen(
            [sys.executable, "-c", "import time;time.sleep(5)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        ) as process:
            try:
                console = PipeConsole(process, Path(temporary) / "serial.raw")
                with self.assertRaises(ValueError):
                    console.sock.sendall(b"x" * 4097)
            finally:
                process.terminate()
                process.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
