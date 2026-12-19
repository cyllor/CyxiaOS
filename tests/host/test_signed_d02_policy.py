"""The signed D02 SpawnTokens APPLY adapter runs real owner custody.

The harness includes the production `signed_d02.rs` module, drives the real
kernel-core desired bank, PlanV2 wire and d02_owner_v0199 Owner, and supplies
only the host clock / live-generation proof. It is host evidence for the
standalone adapter, not native DOMAIN2 dispatch evidence: `signed_control`
still publishes and applies DOMAIN=1 only.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def program():
    source = Path(__file__).with_name("signed_d02_policy_harness.rs.in").read_text()
    return source.replace(
        "ACTUAL_SIGNED_D02",
        str(ROOT / "kernel/src/arch/aarch64/production/signed_d02.rs"),
    )


class SignedD02Policy(unittest.TestCase):
    def test_protected_d02_adapter_uses_real_owner_and_desired_bank(self):
        with tempfile.TemporaryDirectory(prefix="cyx-d02-policy-") as tmp:
            path = Path(tmp)
            (path / "Cargo.toml").write_text(
                '[package]\nname="signed-d02-policy-host"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[dependencies]\n'
                f'cyxia-kernel-core={{path={json.dumps(str(ROOT / "crates/kernel-core"))}}}\n'
                '[workspace]\n'
            )
            (path / "harness.rs").write_text(program())
            cargo = os.environ.get("CARGO") or "cargo"
            result = subprocess.run(
                [str(cargo), "test", "--offline", "--manifest-path", str(path / "Cargo.toml"),
                 "--", "--test-threads=1"],
                cwd=ROOT, env=os.environ, capture_output=True, text=True, timeout=600,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("test result: ok", result.stdout)
            print(result.stdout, end="")


if __name__ == "__main__":
    unittest.main()
