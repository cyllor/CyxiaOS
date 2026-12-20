"""Route an independent EL0 vector through production signed control methods.

Only the boot roster, clock, address space and serialization primitives are
host inputs. All policy, scheduler, gate, owner and custody checks are real.
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_signed_controller_record import CONFIG, vector
from tests.host.test_signed_startup_wait import function

ROOT = Path(__file__).resolve().parents[2]
PRODUCTION = ROOT / "kernel/src/arch/aarch64/production"


def program():
    source = (PRODUCTION / "signed_control/native.rs").read_text()
    module = Path(__file__).with_name("signed_control_token_route.rs.in").read_text()
    target = 0xd0201
    # One exact ordinary rule, allowing the first two tiers and preferring
    # ordinal zero (one token). No wildcard or cross-group authority.
    rules = (struct.pack("<IHHQIIQ", 0x43595255, 2, 32, 9, 1, 80, 0)
             + struct.pack("<IHHQHHHHII", 1, 2, 1, target, 0, 0, 2, 0, 48, 0)
             + struct.pack("<HHIHHI", 0, 0, 0, 1, 1, 0))
    _, record, wire = vector(0, 0, 2, target, first_boot_rule=rules)
    native = "\n".join([
        source[source.index("use cyxia_control_model::"):source.index("pub(super) const PROTECTED_BYTES:")],
        function(source, "fn binding("), function(source, "fn sha("),
        function(source, "fn rpc_error("), function(source, "fn native_caller("),
        function(source, "impl Setup {"), function(source, "impl Sample {"),
        function(source, "impl Plan {"), function(source, "fn derive_candidates("),
        function(source, "fn register_prepared("), function(source, "pub(super) fn publish(").replace("pub(super) ", ""),
        "impl NativeControl {",
        *[function(source, "fn " + name + "(") for name in
          ("prepare_snapshot", "advance_snapshot", "commit_snapshot", "query_plan")],
        "}",
    ])
    return (module.replace("ACTUAL_PRODUCTION", str(PRODUCTION))
            .replace("/*NATIVE*/", native)
            .replace("/*FIXTURE*/", "\n".join([
                f"const PROFILE:[u8;80]={list(rules)};",
                f"const CATALOG:[u8;32]={list(CONFIG)};",
                f"const RECORD:[u8;256]={record};",
                f"const WIRE:[u8;212]={wire};",
            ])))


class SignedControlTokenRoute(unittest.TestCase):
    def test_group_bound_native_gate_and_owner(self):
        with tempfile.TemporaryDirectory(prefix="cyx-token-route-") as tmp:
            path = Path(tmp)
            (path / "Cargo.toml").write_text(
                '[package]\nname="signed-control-token-route"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[dependencies]\n'
                'sha2={version="=0.10.9",default-features=false}\n'
                + "".join(f'cyxia-{crate}={{path={json.dumps(str(ROOT / "crates" / crate))}}}\n'
                          for crate in ("prototype", "kernel-core", "control-model"))
                + '[workspace]\n'
            )
            (path / "build.rs").write_text(
                'fn main() { println!("cargo:rustc-check-cfg=cfg(cyxia_business_task_services)");'
                'println!("cargo:rustc-cfg=cyxia_business_task_services"); }\n')
            (path / "harness.rs").write_text(program())
            result = subprocess.run(
                [os.environ.get("CARGO", "cargo"), "test", "--offline", "--manifest-path",
                 str(path / "Cargo.toml"), "--", "--test-threads=1"],
                cwd=ROOT, env=os.environ, capture_output=True, text=True, timeout=300,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("test result: ok", result.stdout)
            print(result.stdout, end="")


if __name__ == "__main__":
    unittest.main()
