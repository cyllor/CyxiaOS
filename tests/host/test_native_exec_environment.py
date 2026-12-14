"""Actual native exec input/stack functions; memory and authority are explicit seams."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
TEMPLATE = Path(__file__).with_name("native_exec_environment_harness.rs.in")


def source(runtime=None, extended=True):
    runtime = RUNTIME.read_text() if runtime is None else runtime
    signatures = ["fn runtime_exec(", "fn runtime_exec_snapshot(", "fn runtime_cstring("]
    if extended:
        signatures += ["fn runtime_argument_geometry(", "fn runtime_environment_stack(",
                       "fn runtime_argument_stack(", "fn runtime_build_stack("]
    names = ["MAX_ARGUMENTS", "MAX_ARGUMENT_BYTES", "MAX_COPY", "EXEC_SNAPSHOT_BYTES_PER_TURN"]
    if extended:
        names += ["MAX_ENVIRONMENT", "MAX_EXEC_STRINGS", "SELF_EXEC_PATH"]
    replacements = {
        "// ACTUAL_CONSTANTS": "\n".join(declaration(runtime, name) for name in names)
            + "\n" + declaration((ROOT / "kernel/src/arch/aarch64/production/signed_business.rs").read_text(), "IMAGE_BYTES")
            + "\nmod cyxia_posix { pub mod executable { "
            + declaration((ROOT / "crates/posix/src/executable.rs").read_text(), "MAX_ENVIRONMENT") + " }}",
        "// ACTUAL_RECORDS": "\n".join(block(runtime, signature, True) for signature in
                                      ("enum ExecPhase {", "struct ExecPreparation {")),
        "// ACTUAL_GROUP_METHODS": "\n".join(block(runtime, signature) for signature in signatures),
    }
    result = TEMPLATE.read_text()
    for marker, value in replacements.items():
        result = result.replace(marker, value.replace("pub(super)", "pub"))
    return result


class NativeExecEnvironment(unittest.TestCase):
    def test_actual_exec_snapshot_and_stack(self):
        with tempfile.TemporaryDirectory(prefix="cyx-exec-env-") as temporary:
            path = Path(temporary)
            (path / "test.rs").write_text(source())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    "--cfg", 'feature="exec_environment"', str(path / "test.rs"),
                                    "-o", str(path / "test")], text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(path / "test"), "--nocapture"], text=True,
                                 capture_output=True, timeout=60)
            print(ran.stdout, end="")
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
