"""Real IPC/poll/epoll owners and signal delivery, with explicit VM copy seams.

The production kernel methods are extracted verbatim. The real POSIX OFD,
pipe, epoll and signal implementations are linked from the current Cargo
build. Only authentication, the clock, and stopped user-memory access are
host fixtures; this is not an EL0 or target scheduling measurement.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block


RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
IPC = RUNTIME.with_suffix("") / "ipc.rs"


def source():
    ipc, runtime = IPC.read_text(), RUNTIME.read_text()
    items = "\n".join(block(ipc, name, True) for name in (
        "pub(super) enum Pending<'a> {", "impl<'a> Pending<'a> {", "pub(super) struct Input {",
        "struct CopyProgress {", "impl CopyProgress {"))
    if "pub(super) struct SignalMask {" in ipc:
        items += "\n" + block(ipc, "pub(super) struct SignalMask {", True)
        items += "\n" + block(ipc, "impl SignalMask {", True)
    else:
        # Unused storage in the pre-implementation behavioral RED fixture.
        items += "\nstruct SignalMask { original: u64, interrupted: bool }\n"
    items += "\n#[path = \"" + str(RUNTIME.with_suffix("") / "signal_restart.rs") + "\"] mod signal_restart;\nuse signal_restart::InterruptedSyscall;\n"
    methods = "\n".join(block(ipc, name) for name in (
        "fn runtime_ipc_stream(", "fn runtime_ipc_target(",
        "pub(super) fn runtime_ipc_call(", "pub(super) fn runtime_poll_ready_for(",
        "fn runtime_local_ipc("))
    for name in ("pub(super) fn runtime_finish_wait_mask(", "pub(super) fn runtime_restore_wait_mask(",
                 "pub(super) fn runtime_signal_frame_mask(", "pub(super) fn runtime_signal_mask_delivered(",
                 "pub(super) fn runtime_epoll_threaded(", "pub(super) fn runtime_finish_ipc_wait(",
                 "pub(super) fn runtime_cancel_ipc_wait("):
        if name in ipc:
            methods += "\n" + block(ipc, name)
    methods += "\n" + "\n".join(block(runtime, name) for name in (
        "fn runtime_cancel_wait(", "fn runtime_publish_wait(", "fn runtime_complete_wait(",
        "pub(super) fn runtime_deliver_signal(", "fn runtime_thread_exit("))
    for name in ("fn epoll_begin(", "fn epoll_park(", "fn epoll_terminal("):
        if name in ipc:
            items += "\n" + block(ipc, name)
    template = (Path(__file__).with_name("native_wait_signal_mask_harness.rs.in")).read_text()
    return template.replace("// ACTUAL_TYPES", items.replace("pub(super)", "pub")).replace(
        "// ACTUAL_METHODS", methods.replace("pub(super)", "pub"))


def library():
    cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
    command = [cargo, "build", "--locked", "--offline", "--lib", "-p", "cyxia-posix",
               "--features", "native-ipc-trial", "--config", 'profile.dev.panic="unwind"',
               "--message-format=json"]
    built = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    for line in built.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row.get("target", {}).get("name") == "cyxia_posix":
            paths = [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
            if len(paths) == 1:
                return paths[0]
    raise AssertionError("current native-ipc-trial POSIX artifact missing")


def execute(directory, libraries):
    path, binary = directory / "wait-mask.rs", directory / "wait-mask"
    path.write_text(source())
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
               "--cfg", 'feature="v0303-native-ipc-trial"',
               "--extern", "cyxia_posix=" + str(libraries),
               "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                         text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    return ran


class NativeWaitSignalMaskTests(unittest.TestCase):
    def test_actual_wait_signal_and_shared_descriptor_interleavings(self):
        libraries = library()
        with tempfile.TemporaryDirectory(prefix="cyx-wait-mask-") as temporary:
            result = execute(Path(temporary), libraries)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("10 passed", result.stdout)
            print(result.stdout)


if __name__ == "__main__":
    unittest.main()
