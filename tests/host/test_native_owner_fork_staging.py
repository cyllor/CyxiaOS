"""Execute actual fork/exec memory phases with counted work and admission seams.

Production runtime_launch, exec/fork fixed-page copying and scoped VM lookup are
extracted on every run. VmPool fork/retire are explicit counted seams; their
implementation is tested by the pool suite. This proves retained request/cursor ordering and work
bounds, not that a target turn finishes within its unchanged D01 reservation.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
FORK = RUNTIME.parent.parent / "task_vm/fork.rs"
TEMPLATE = Path(__file__).with_name("native_owner_fork_staging_harness.rs.in")


def source(runtime=None, fork=None):
    runtime = RUNTIME.read_text() if runtime is None else runtime
    fork = FORK.read_text() if fork is None else fork
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    business = (ROOT / "kernel/src/arch/aarch64/production/signed_business.rs").read_text()
    image = (ROOT / "crates/kernel-core/src/control_plane/pie_image_v0199.rs").read_text()
    replacements = {
        "// ACTUAL_GROUP_METHODS": "\n".join(block(runtime, signature) for signature in (
            "pub(super) fn runtime_launch(", "fn runtime_launch_memory_step(", "fn runtime_space_call<",
            "fn runtime_retain_vm_result<",
            "fn runtime_exec_memory_step(", "fn runtime_fixed_writable(",
        )),
        "// ACTUAL_RECORDS": "\n".join(block(runtime, signature, True) for signature in (
            "pub(super) struct Descriptor {", "enum Mode {", "struct Child {", "struct LaunchPreparation {",
            "enum ExecPhase {", "struct ExecPreparation {",
        )),
        "// ACTUAL_CONSTANTS": declaration(business, "IMAGE_BYTES") + "\n"
            + declaration(image, "ROLE_STACK_BYTES") + "\n"
            + "\n".join(declaration(runtime, name) for name in (
                "MAX_DESCRIPTORS", "MAX_ARGUMENTS", "MAX_ENVIRONMENT", "MAX_EXEC_STRINGS", "MAX_ARGUMENT_BYTES", "LAUNCH_COPY_PAGES_PER_TURN"))
            + "\nmod cyxia_posix { pub mod executable { "
            + declaration((ROOT / "crates/posix/src/executable.rs").read_text(), "MAX_ENVIRONMENT") + " }}",
        "// ACTUAL_USER_CONTEXT": block(context, "pub struct Context {", True)
            + "\n" + block(context, "impl Context {"),
        "// ACTUAL_CLONE_CONTEXT": block(runtime, "fn clone_context("),
    }
    result = TEMPLATE.read_text()
    for marker in sorted(replacements, key=len, reverse=True):
        actual = replacements[marker].replace("pub(in super::super)", "pub").replace("pub(super)", "pub")
        result = result.replace(marker, actual)
    return result


class NativeOwnerForkStagingTests(unittest.TestCase):
    def test_actual_fork_staging_and_fixed_page_bounds(self):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-staging-") as directory:
            path, binary = Path(directory) / "fork.rs", Path(directory) / "fork"
            path.write_text(source())
            for profile, options, cases in (
                ("fork-vm", ["--cfg", 'feature="v0303-native-fork-vm-trial"'], 10),
                ("legacy", [], 3),
            ):
                with self.subTest(profile=profile):
                    compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                               *options, str(path), "-o", str(binary)],
                                              text=True, capture_output=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                         capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn(f"{cases} passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
