"""Actual base-worker retirement with the real Scheduler and retained child.

Architecture/root clearing, the final park, and Group shutdown are explicit
host seams. Actual lifecycle/Custody/recovery dependencies are shared with
test_native_fork_recovery; the request is no longer a boolean test substitute.
This does not execute a Guest or prove physical reclamation.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block
from tests.host.test_native_fork_recovery import source as recovery_source

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
TEMPLATE = Path(__file__).with_name("native_fork_supply_harness.rs.in")


def source():
    business = BUSINESS.read_text()
    parallel = (BUSINESS.with_suffix("") / "task_services/parallel.rs").read_text()
    observation = (BUSINESS.with_suffix("") / "task_services/parallel/fork_observation.rs").read_text()
    code = recovery_source().replace("// FORK_SUPPLY_PARALLEL",
        block(parallel, "pub(in super::super) fn clear_parent_root(")
        + "\npub(in super::super) mod fork_observation {\n" + observation + "\n}")
    extra = TEMPLATE.read_text().replace("// ACTUAL_RETIREMENT",
        block(business, "fn observe_fork_retirement(") + "\n"
        + block(business, "fn retire(") + "\n"
        + block(business, "fn retire_common(") + "\n"
        + block(business, "fn business_record(") + "\n"
        + block(business, "fn business_asid("))
    before, closing = code.rsplit("\n}", 1)
    return before + "\n" + extra + "\n}" + closing


class NativeForkSupplyTests(unittest.TestCase):
    def test_retiring_base_never_orphans_accepted_child_supply(self):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-supply-") as folder:
            folder = Path(folder)
            rust, binary = folder / "supply.rs", folder / "supply"
            rust.write_text(source())
            built = subprocess.run([
                os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                "--cfg", 'feature="v0303-group-parallel-trial"',
                "--cfg", 'feature="v0303-native-fork-vm-trial"',
                "--cfg", 'feature="v0303-linux-process-trial"', "--cfg", "cyxia_linux_process",
                "--cfg", "cyxia_business_task_services",
                str(rust), "-o", str(binary),
            ], capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for case in (
                "accepted_child_survives_base_exit_with_an_executor_or_drain_owner",
                "failed_base_settlement_preserves_quarantine_and_transfers_child",
                "base_exit_before_admission_cannot_promise_a_parked_executor",
            ):
                ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture", "--exact",
                    "native::supply_tests::" + case], capture_output=True, text=True, timeout=15)
                print(ran.stdout + ran.stderr, flush=True)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
