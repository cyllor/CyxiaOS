"""Run the actual native thread recycler against the production D02 owner.

The scheduler gate/absence, resource-retirement inputs and clock are explicit
host seams. The native retirement guards, endpoint replay guards and history
transition execute their production bodies; this is not a guest result.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
ENDPOINT = RUNTIME.parent / "native_owner.rs"
HARNESS = Path(__file__).with_name("native_receipt_retirement_harness.rs.in")


def library():
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    built = subprocess.run([
        os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
        "-p", "cyxia-kernel-core", "--lib", "--target-dir", str(target),
        "--features", "v0303-native-owner-trial",
        "--config", 'profile.dev.panic="unwind"',
    ], cwd=ROOT, text=True, capture_output=True, timeout=180)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    return target / "debug/libcyxia_kernel_core.rlib"


def source(runtime=None, endpoint=None, mutation=None):
    runtime = RUNTIME.read_text() if runtime is None else runtime
    endpoint = ENDPOINT.read_text() if endpoint is None else endpoint
    methods = [block(runtime, name) for name in (
        "pub(super) fn runtime_child_retirement_complete(",
        "fn runtime_recycle_thread_slot(",
    )]
    # Keeping the old dispatcher runnable records a behavioral RED; a missing
    # newly introduced API is not treated as a failing lifecycle experiment.
    for name in ("fn runtime_retire_thread_receipt(",):
        if name in runtime:
            methods.append(block(runtime, name))
    for name in ("pub(super) fn native_owner_can_recycle_child(",
                 "pub(super) fn native_owner_recycle_child("):
        if name in endpoint:
            methods.append(block(endpoint, name))
    actual = "\n".join(methods).replace("pub(super)", "pub")
    if mutation == "skip-receipt-retirement":
        needle = "self.runtime_retire_thread_receipt()?;"
        assert actual.count(needle) == 1
        actual = actual.replace(needle, "/* mutation: retain/forget without confirmation */")
    elif mutation == "skip-retirement-proof":
        needle = "|| self.runtime.child_retired!=Some(self.child.actor)"
        assert actual.count(needle) == 1
        actual = actual.replace(needle, "")
    elif mutation == "uncompressed-fences":
        needle = ".retire_acknowledged_thread(request,actor,"
        assert actual.count(needle) == 1
        actual = actual.replace(needle, ".retire_acknowledged(request,d02::State::Created(actor),")
    elif mutation is not None:
        raise AssertionError(mutation)
    services = RUNTIME.parent.with_suffix(".rs").read_text()
    limits = "\n".join(declaration(services, name) for name in ("CHILD_ID", "THREAD_LIFETIMES"))
    return (HARNESS.read_text().replace("// ACTUAL_METHODS", actual)
            .replace("// ACTUAL_LIMITS", limits.replace("pub(super)", "pub")))


def execute(directory, libraries, runtime=None, endpoint=None, mutation=None, case=None):
    directory.mkdir(parents=True, exist_ok=True)
    path, binary = directory / "lifecycle.rs", directory / "lifecycle"
    path.write_text(source(runtime, endpoint, mutation))
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
               "--extern", "cyxia_kernel_core=" + str(libraries),
               "-L", "dependency=" + str(libraries.parent / "deps"), "-o", str(binary)]
    compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
    if compiled.returncode:
        raise AssertionError(compiled.stdout + compiled.stderr)
    run = [str(binary), "--test-threads=1", "--nocapture"]
    if case is not None:
        run += ["--exact", case]
    result = subprocess.run(run, text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(result.stdout + result.stderr)
    (directory / "source.json").write_text(json.dumps({
        "kind": "ACTUAL_NATIVE_THREAD_RECIPIENT_AND_PRODUCTION_D02_HOST_SEAMS",
        "native_execution": False,
        "runtime_sha256": hashlib.sha256((RUNTIME.read_text() if runtime is None else runtime).encode()).hexdigest(),
        "endpoint_sha256": hashlib.sha256((ENDPOINT.read_text() if endpoint is None else endpoint).encode()).hexdigest(),
        "d02_sha256": hashlib.sha256((ROOT / "crates/kernel-core/src/control_plane/d02_owner_v0199.rs").read_bytes()).hexdigest(),
        "harness_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "mutation": mutation, "compile_command": command, "run_command": run,
        "exit_code": result.returncode,
    }, indent=2) + "\n")
    return result


class NativeReceiptRetirementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = library()
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-receipt-retirement-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_RECEIPT_RETIREMENT_EVIDENCE", cls.temporary.name))

    def test_actual_recipient_requires_complete_retirement(self):
        result = execute(self.directory / "actual", self.libraries)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("8 passed", result.stdout)
        print(result.stdout)

    def test_omitted_acknowledgement_is_detected(self):
        result = execute(self.directory / "skip-receipt-retirement", self.libraries,
                         mutation="skip-receipt-retirement",
                         case="next_native_clone_confirms_exact_retired_thread_without_replaying_old_request")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)

    def test_wider_ids_without_exact_fences_exhaust_at_the_summary_limit(self):
        result = execute(self.directory / "uncompressed-fences", self.libraries,
                         mutation="uncompressed-fences",
                         case="serial_recipient_crosses_both_history_boundaries_and_stops_before_network")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn("prior creation 65", result.stderr)

    def test_scheduler_absence_cannot_replace_full_retirement_proof(self):
        result = execute(self.directory / "skip-retirement-proof", self.libraries,
                         mutation="skip-retirement-proof",
                         case="every_old_obligation_blocks_history_and_identity_reuse")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
