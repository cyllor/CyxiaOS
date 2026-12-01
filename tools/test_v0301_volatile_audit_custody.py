"""Build and execute the actual bounded recovery audit custody host probe.

Uses Cargo's artifact metadata, rather than guessing a stale rlib by glob.
This is HOST evidence only; native authenticated copyout is not simulated as proof.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class VolatileAuditCustodyTests(unittest.TestCase):
    def test_actual_recovery_audit_custody(self):
        with tempfile.TemporaryDirectory(prefix="v0301-audit-custody-") as directory:
            env = dict(os.environ)
            env.setdefault("CARGO_TARGET_DIR", str(Path(directory) / "target"))
            env.setdefault("RUST_MIN_STACK", "16777216")
            cmd = ["cargo", "test", "--locked", "--offline", "-p", "cyxia-kernel-core",
                   "--features", "v0301-candidate", "--test", "volatile_control_audit",
                   "--no-run", "--message-format=json"]
            built = subprocess.run(cmd, cwd=ROOT, env=env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            libs = {}
            for line in built.stdout.splitlines():
                item = json.loads(line)
                if item.get("reason") != "compiler-artifact":
                    continue
                name = item.get("target", {}).get("name", "").replace("-", "_")
                if name not in {"cyxia_kernel_core", "sha2"}:
                    continue
                for filename in item.get("filenames", []):
                    if filename.endswith(".rlib"):
                        libs.setdefault(name, set()).add(Path(filename).resolve())
            self.assertEqual(set(libs), {"cyxia_kernel_core", "sha2"})
            self.assertTrue(all(len(paths) == 1 for paths in libs.values()), libs)
            executable = str(Path(directory) / "custody_probe")
            rust = ["rustc", "--edition=2024", "--test",
                    str(ROOT / "tools/v0301_volatile_audit_custody_probe.rs")]
            for name, paths in sorted(libs.items()):
                path = next(iter(paths))
                rust.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
            rust.extend(["-o", executable])
            subprocess.run(rust, cwd=ROOT, env=env, check=True)
            # Keep raw stdout/stderr; propagate actual test failure.
            subprocess.run([executable, "--nocapture", "--test-threads=1"],
                           cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    unittest.main()
