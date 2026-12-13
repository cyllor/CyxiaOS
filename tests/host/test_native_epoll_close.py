"""Execute shared-table epoll close/reuse against the actual native owners.

The original Group metadata serializes each explicit interleaving. The tests
link the current POSIX OFD/pipe/epoll library and extract production runtime
methods verbatim; VM copies, authentication and time remain finite host seams.
These tests are not guest scheduling or Linux-kernel measurements.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host import test_native_wait_signal_mask as masks


def source():
    return masks.source() + Path(__file__).with_name("native_epoll_close_harness.rs.in").read_text()


def execute(directory, libraries, case="epoll_close_", content=None):
    path, binary = directory / "epoll-close.rs", directory / "epoll-close"
    path.write_text(source() if content is None else content)
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
               "--cfg", 'feature="v0303-native-ipc-trial"',
               "--extern", "cyxia_posix=" + str(libraries),
               "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture", case],
                         text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    return ran


class NativeEpollCloseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = masks.library()

    def test_registered_wait_keeps_original_ofd_across_shared_close_and_reuse(self):
        with tempfile.TemporaryDirectory(prefix="cyx-epoll-close-") as temporary:
            result = execute(Path(temporary), self.libraries)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("12 passed", result.stdout)
            print(result.stdout)

    def test_compiled_negative_controls_detect_lost_custody_and_rebinding(self):
        original = source()
        finish = masks.block(original, "pub fn runtime_finish_ipc_wait(")
        retained = ("let retained_epoll = input.nr == 22 && self.runtime.contexts[index].poll.as_ref()\n"
                    "                .is_some_and(|wait| wait.retains_epoll(previous.stream));")
        preserve = "if retained_epoll { input.stream = previous.stream; }"
        mutations = [
            (finish, "pub fn runtime_finish_ipc_wait(&mut self,index:usize)->bool { "
             "self.runtime.contexts[index].poll=None;true }",
             "epoll_close_actual_thread_exit_releases_once_after_last_fd"),
            (retained, "let retained_epoll = false;",
             "epoll_close_registered_wait_observes_old_instance_after_integer_reuse"),
            (preserve, "// negative control loses the accepted stream on a busy retry",
             "epoll_close_busy_copy_keeps_one_reference_and_original_input"),
        ]
        for before, after, case in mutations:
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="cyx-epoll-close-negative-") as temporary:
                self.assertEqual(original.count(before), 1)
                result = execute(Path(temporary), self.libraries, case,
                                 original.replace(before, after, 1))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
