"""Run the native console/recovery branches against the real CPU0 ledger.

The clock, UART and business worker are deterministic host seams. Reservation,
gap debit, settlement, console continuation, queue custody and retry control
flow are production source. These tests make no native timing claim.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_recovery_admission import source_program as admission_source
from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
INPUTS = (
    "kernel/src/arch/aarch64/production/signed_resident.rs",
    "kernel/src/arch/aarch64/production/signed_resident/console_turn.rs",
    "kernel/src/arch/aarch64/production/resident.rs",
    "crates/kernel-core/src/control_plane/role_budget_v0199.rs",
    "crates/kernel-core/src/control_plane/role_manifest_v0199.rs",
    "crates/kernel-core/src/control_plane/mod.rs",
    "crates/kernel-core/src/security/mod.rs",
    "crates/kernel-core/src/console.rs",
    "crates/contracts/src/resource.rs",
    "tests/host/test_signed_recovery_admission.py",
    "tests/host/test_signed_startup_wait.py",
    "tests/host/test_signed_console_retry.py",
    "tests/host/signed_console_retry_harness.rs.in",
)


def source_program():
    signed, turn, resident, budget_source, _, _, security, console, *_ = (
        (ROOT / name).read_text() for name in INPUTS)
    ledger = admission_source().split(
        "#[derive(Clone,Copy,Debug,PartialEq,Eq)] struct Sample", 1)[0]
    ledger += ("\nimpl Cpu0BudgetLedger {\n"
               + function(budget_source, "pub fn kernel_coordination_spent(") + "\n}\n")
    constants = "\n".join(re.search(r"const " + name + r":.*?;", signed, re.S)[0]
                          for name in ("CONSOLE_TURN_NS", "CONSOLE_RETRY_NS",
                                       "CONSOLE_GAP_HEADROOM_NS", "MIN_CONSOLE_TURN_NS",
                                       "EVIDENCE_WINDOWS", "DRAIN_CREDIT_MAX",
                                       "SETTLEMENT_CPU_NS", "SETTLEMENT_WALL_NS",
                                       "CONTROL_POLL_NS"))
    run = function(signed, "fn run_tasks(")
    begin = run.index("let mut console_window = next_window;")
    end = run.index("#[cfg(cyxia_business_package)]", begin)
    initialize = run[begin:end]
    begin = run.index("let mut wake = next_boundary(now)?;")
    end = run.index("#[cfg(all(cyxia_file_read_client,", begin)
    iteration = run[begin:end]
    native = "\n".join(function(signed, signature) for signature in (
        "fn next_boundary(", "fn queue_ready(", "fn queue_activity(",
        "fn queue_drain_frame(", "fn settle_pending_business(",
        "fn console_turn_quota("))
    native += "\n" + function(signed, "struct DrainFairness {")
    native += "\n" + function(signed, "impl DrainFairness {")
    native += "\n#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n" + function(signed, "enum EvidenceFrame {")
    native += "\n" + function(console, "pub struct OutputQueue<")
    native += "\n" + function(console, "impl<const N: usize> OutputQueue<N>")
    native += "\nmod security { #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n" + function(security, "pub enum Error {") + "}\n"
    console_constants = "\n".join(re.search(r"const " + name + r":.*?;", resident, re.S)[0]
                                  for name in ("STATUS", "DISCARD_LINE", "STATUS_PENDING",
                                               "RX_BYTES_PER_TURN", "TX_BYTES_PER_TURN"))
    console_native = resident[resident.index("/// Checkpoints identify"):resident.index(
        "\n#[cfg(not(cyxia_signed_resident))]\npub(crate) fn run(")]
    template = Path(__file__).with_name("signed_console_retry_harness.rs.in").read_text()
    return (ledger + constants + native + template
            .replace("// ACTUAL_CONSOLE_CONSTANTS", console_constants)
            .replace("// ACTUAL_CONSOLE", console_native)
            .replace("// ACTUAL_TURN", turn)
            .replace("// ACTUAL_INITIALIZE", initialize)
            .replace("// ACTUAL_ITERATION", iteration))


class SignedConsoleRetryTests(unittest.TestCase):
    def test_actual_admission_continuation_and_accounting(self):
        evidence = os.environ.get("CYXIA_CONSOLE_RETRY_EVIDENCE")
        with tempfile.TemporaryDirectory(prefix="cyx-console-retry-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "console_retry.rs", directory / "console_retry"
            source.write_text(source_program())
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O", "--test",
                       "--cfg", "cyxia_business_package", str(source), "-o", str(binary)]
            built = subprocess.run(command, text=True, capture_output=True, timeout=60)
            ran = None
            if built.returncode == 0:
                ran = subprocess.run([str(binary), "--nocapture", "--test-threads=1"],
                                     text=True, capture_output=True, timeout=20)
            if evidence:
                saved = Path(evidence)
                saved.mkdir(parents=True, exist_ok=True)
                (saved / "console_retry.rs").write_text(source.read_text())
                (saved / "compile.log").write_text(built.stdout + built.stderr)
                (saved / "run.log").write_text("" if ran is None else ran.stdout + ran.stderr)
                (saved / "inputs.json").write_text(json.dumps({
                    "sources": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in INPUTS},
                    "compile_command": command,
                    "compile_exit": built.returncode,
                    "run_command": [str(binary), "--nocapture", "--test-threads=1"],
                    "run_exit": None if ran is None else ran.returncode,
                    "seams": ["deterministic CPU/wall clock", "UART register operations",
                              "business worker/checkpoint", "surrounding control owner"],
                }, indent=2) + "\n")
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
