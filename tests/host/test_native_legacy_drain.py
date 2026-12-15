"""Run the production legacy finalizer against real D02/D01 and FD/OFD.

VM/root, user memory and dynamic FILE completion are explicit host seams.
This does not supply native stop/TLB or real-time latency evidence.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration

SERVICES = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services"


def source():
    runtime = (SERVICES / "native_runtime.rs").read_text()
    shutdown = (SERVICES / "native_runtime/legacy_retirement.rs").read_text()
    owner = (SERVICES / "native_owner.rs").read_text()
    services = SERVICES.with_suffix(".rs").read_text()
    actual = {
        "// ACTUAL_LIMITS": "\n".join(declaration(services, name)
                                       for name in ("CHILD_ID", "THREAD_LIFETIMES")),
        "// ACTUAL_DRAIN": shutdown.replace("//!", "//").replace("use super::*;", "", 1)
            .replace("use cyxia_prototype::domains::Error as SchedulerError;", "", 1),
        "// ACTUAL_ADMISSION_RECORD": block(runtime, "struct Admission {", True),
        "// ACTUAL_RUNTIME_METHODS": "\n".join(block(runtime, marker) for marker in (
            "fn runtime_admission_diagnostic(", "fn runtime_admit(",
            "pub(super) fn runtime_release_child(", "fn runtime_drain_creation_step(",
            "fn runtime_thread_exit(", "pub(super) fn runtime_child_retirement_complete(",
            "fn runtime_recycle_thread_slot(", "fn runtime_retire_thread_receipt(",
        )) + "\n" + "\n".join(block(owner, marker) for marker in (
            "pub(super) fn native_owner_legacy_shutdown_complete(",
            "pub(super) fn native_owner_can_recycle_child(",
            "pub(super) fn native_owner_recycle_child(",
        )),
        "// ACTUAL_DIAGNOSTIC": runtime[runtime.index("const ADMISSION_DIAGNOSTIC_MAGIC:"):
                                       runtime.index("\nfn report(")],
    }
    text = Path(__file__).with_name("native_legacy_drain_harness.rs.in").read_text()
    for marker, contents in actual.items():
        text = text.replace(marker, contents.replace("pub(in super::super)", "pub")
                            .replace("pub(super)", "pub"))
    return text


class NativeLegacyDrainTests(unittest.TestCase):
    def test_actual_child_and_group_finalizers(self):
        rustc = os.environ.get("RUSTC", "rustc")
        version = subprocess.run([rustc, "-vV"], check=True, text=True, capture_output=True)
        host = next(line.split(": ", 1)[1] for line in version.stdout.splitlines()
                    if line.startswith("host: "))
        built = subprocess.run([
            os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
            "--config", 'profile.dev.panic="unwind"',
            "-p", "cyxia-kernel-core", "-p", "cyxia-prototype", "-p", "cyxia-posix",
            "--features", "cyxia-kernel-core/v0303-native-owner-trial,"
            "cyxia-posix/native-owner-trial,cyxia-posix/native-owner-metadata-v1",
            "--target", host, "--message-format=json",
        ], cwd=ROOT, capture_output=True, text=True, timeout=180)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        libraries, dependencies = {}, set()
        for line in built.stdout.splitlines():
            item = json.loads(line)
            if item.get("reason") != "compiler-artifact":
                continue
            name = item.get("target", {}).get("name")
            for filename in item.get("filenames", []):
                path = Path(filename)
                if path.suffix == ".rlib" and name in {"cyxia_kernel_core", "cyxia_prototype", "cyxia_posix"}:
                    libraries[name] = path
                if path.suffix in {".rlib", ".rmeta", ".so"}:
                    dependencies.add(path.parent)
                    dependencies.add(path.parent / "deps")
        self.assertEqual(len(libraries), 3)
        with tempfile.TemporaryDirectory(prefix="cyx-legacy-drain-") as directory:
            directory = Path(directory)
            rust, binary = directory / "drain.rs", directory / "drain"
            rust.write_text(source())
            command = [rustc, "--edition=2024", "--test", str(rust), "-o", str(binary),
                       "--cfg", 'feature="v0303-native-fork-vm-trial"',
                       "--cfg", 'feature="v0303-group-parallel-trial"',
                       "--cfg", 'feature="v0303-dynamic-runtime-trial"']
            for name, path in sorted(libraries.items()):
                command += ["--extern", f"{name}={path}"]
            for path in sorted(dependencies):
                command += ["-L", f"dependency={path}"]
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 capture_output=True, text=True, timeout=30)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
