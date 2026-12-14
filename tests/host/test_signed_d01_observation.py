"""The signed D01 producer reads real Scheduler facts under its owner gate.

The host seams supply clocks, online state and a serialized owner. They do not
model native IRQ timing or attest the production snapshot's execution cost.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def program():
    source = Path(__file__).with_name("signed_d01_observation_harness.rs.in").read_text()
    return source.replace(
        "ACTUAL_SIGNED_D01",
        str(ROOT / "kernel/src/arch/aarch64/production/signed_d01.rs"),
    )


class SignedD01Observation(unittest.TestCase):
    def test_native_producer_uses_measured_group_facts(self):
        with tempfile.TemporaryDirectory(prefix="cyx-d01-observation-") as tmp:
            path = Path(tmp)
            (path / "Cargo.toml").write_text(
                '[package]\nname="signed-d01-observation-host"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[dependencies]\n'
                f'cyxia-prototype={{path={json.dumps(str(ROOT / "crates/prototype"))}}}\n'
                f'cyxia-kernel-core={{path={json.dumps(str(ROOT / "crates/kernel-core"))}}}\n'
                f'cyxia-control-model={{path={json.dumps(str(ROOT / "crates/control-model"))}}}\n'
                '[workspace]\n'
            )
            (path / "harness.rs").write_text(program())
            cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "bin/cargo"
            result = subprocess.run(
                [str(cargo), "test", "--offline", "--manifest-path", str(path / "Cargo.toml"),
                 "--", "--test-threads=1"],
                cwd=ROOT, env=os.environ, capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("test result: ok", result.stdout)
            print(result.stdout, end="")


if __name__ == "__main__":
    unittest.main()
