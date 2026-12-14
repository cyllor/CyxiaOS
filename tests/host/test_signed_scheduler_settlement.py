"""Bounded native settlement over the actual mailbox, adapter and Scheduler.

Only architectural CPU identity, clocks, wake hints and terminal entry are host
seams. The paid-recovery harness checks the actual resident handoff order using
a ledger-effect seam; the native run remains the authority for IRQ/time bounds.
Each Rust case gets a fresh process: retained terminal custody is never reset.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SETTLEMENT = BUSINESS.with_suffix("") / "settlement.rs"
RESIDENT = BUSINESS.parent / "signed_resident.rs"
TEMPLATE = Path(__file__).with_name("native_scheduler_settlement_harness.rs.in")


def source_program():
    business = BUSINESS.read_text()
    gate = "\n".join((
        *(declaration(business, name) for name in ("BUSINESS_FAULT", "SCHEDULER_HELD")),
        declaration(business, "SCHEDULER_GATE", "static"),
        "static mut SCHEDULER: Scheduler = Scheduler::new();",
        *(block(business, signature) for signature in (
            "fn try_claim_settlement_scheduler(", "fn try_claim_scheduler(",
            "pub(super) fn try_scheduler<T>", "fn access_scheduler<T>",
            "fn release_scheduler(", "fn scheduler_terminal_check(",
            "pub(super) fn settlement_pending(", "pub(super) fn settlement_recovery_step(",
            "pub(super) fn settlement_recovery_complete(")),
    ))
    begin = business.index("        let mut request = settlement::Request::new(dispatch, next, entered);")
    end = business.index("if let Some(receipt) = settlement::submit(request)", begin)
    stopped = business[begin:end] + "\nrequest\n"
    resident = RESIDENT.read_text()
    paid = "\n".join((*(declaration(resident, name) for name in
                          ("SETTLEMENT_CPU_NS", "SETTLEMENT_WALL_NS")),
                       block(resident, "fn settle_pending_business(")))
    return (TEMPLATE.read_text().replace("// ACTUAL_SCHEDULER", scheduler_source())
            .replace("// ACTUAL_GATE", gate)
            .replace("ACTUAL_SETTLEMENT_PATH", str(SETTLEMENT))
            .replace("ACTUAL_MAILBOX_PATH", str(SETTLEMENT.with_suffix("") / "mailbox.rs"))
            .replace("ACTUAL_PERMIT_PATH", str(ROOT / "crates/kernel-core/src/control_plane/dispatch.rs"))
            .replace("// ACTUAL_STOPPED_REQUEST", stopped)
            .replace("// ACTUAL_PAID_RECOVERY", paid)
            .replace("// ACTUAL_OWNER_WAKE", block((BUSINESS.with_suffix("") / "file_owner.rs").read_text(),
                                                  "pub(super) fn wake(")))


class SignedSchedulerSettlementTests(unittest.TestCase):
    def test_actual_stopped_dispatch_custody_and_paid_completion(self):
        with tempfile.TemporaryDirectory(prefix="cyx-bounded-settlement-") as temporary:
            folder = Path(temporary)
            source, binary = folder / "settlement.rs", folder / "settlement"
            source.write_text(source_program())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(source), "-o", str(binary)], text=True,
                                   capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            listing = subprocess.check_output([str(binary), "--list"], text=True)
            cases = [line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]
            self.assertGreaterEqual(len(cases), 15)
            for case in cases:
                with self.subTest(case=case):
                    ran = subprocess.run([str(binary), "--exact", case, "--nocapture"],
                                         text=True, capture_output=True, timeout=10)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    print(ran.stdout, end="")

    def test_worker_yields_without_a_masked_wait_and_keeps_its_permit(self):
        business = BUSINESS.read_text()
        settlement = SETTLEMENT.read_text()
        for removed in ("fn settle_scheduler", "fn claim_settlement", "wait_scheduler_event",
                        "pause_contended_settlement", "SCHEDULER_WAITING"):
            self.assertNotIn(removed, business)
        worker = block(business, "pub(crate) fn worker(")
        retained = block(worker, "if pending_permit.is_some() {")
        self.assertIn("settlement::take(slot)", retained)
        self.assertLess(retained.index("settlement::take(slot)"), retained.index("drop(pending_permit.take())"))
        self.assertIn("poll_later();", retained)
        self.assertIn("continue;", retained)
        self.assertEqual(worker.count("settlement::submit(request)"), 3)
        self.assertEqual(worker.count("pending_permit = Some(permit)"), 3)
        self.assertNotIn("timer::cpu_elapsed_ns", settlement)
        self.assertNotIn("loop {", settlement)
        self.assertIn("const CPUS: usize = 4;", settlement)
        resident = RESIDENT.read_text()
        paid = block(resident, "fn settle_pending_business(")
        self.assertLess(paid.index("budget.settle(grant, start, 0)?"),
                        paid.index("signed_business::settlement_recovery_complete(completion)"))
        self.assertIn("signed_business::SETTLEMENT_METADATA_BYTES", resident)
        self.assertIn("settle_pending_business(budget)?;", resident)


if __name__ == "__main__":
    unittest.main()
