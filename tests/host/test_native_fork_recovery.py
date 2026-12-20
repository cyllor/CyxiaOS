"""Execute static fork retirement with production coordinator dependencies.

Lifecycle, Custody, gates, Scheduler, scheduler lock, business recovery and
resident settlement ordering are production source. Group shutdown, native
owner registration, physical root/Context cleanup and CPU0 timing/ledger are
explicit host seams. This is not native VM/TLB reclamation or a Guest result.
Every Rust case gets a fresh process: boot-owned state has no reset API.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source


def source():
    production = ROOT / "kernel/src/arch/aarch64/production"
    business = (production / "signed_business.rs").read_text()
    services_dir = production / "signed_business/task_services"
    services = services_dir.with_suffix(".rs").read_text()
    parallel = (services_dir / "parallel.rs").read_text()
    resident = (production / "signed_resident.rs").read_text()
    budgets = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    limits_at = budgets.index("pub const CLASS_LIMITS:")
    limits = budgets[limits_at:budgets.index("];", limits_at) + 2]
    template = Path(__file__).with_name("native_fork_recovery_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_SCHEDULER": scheduler_source(),
        "ACTUAL_GATE_PATH": str(ROOT / "crates/kernel-core/src/control_plane/dispatch.rs"),
        "ACTUAL_CUSTODY_PATH": str(services_dir / "group_custody.rs"),
        "// ACTUAL_FORK_RETIREMENT": (services_dir / "parallel/fork_retirement.rs").read_text(),
        "// ACTUAL_PREPARED": declaration(services, "GROUP_READY", "static") + "\n"
            + block(services, "pub(super) fn prepared("),
        "// ACTUAL_PARALLEL": "\n".join(block(parallel, marker) for marker in (
            "fn actor(", "fn access<T>(", "fn finish<T>(",
            "pub(in super::super) fn retire(", "pub(in super::super) fn retirement_complete(",
            "pub(in super::super) fn root_retirement_complete(",
        )),
        "// ACTUAL_SCHEDULER_LOCK": "\n".join((
            declaration(business, "SCHEDULER_HELD"), declaration(business, "SCHEDULER_GATE", "static"),
            # These retirement cases begin after delivery; no completion is outstanding.
            "mod settlement { pub fn occupied()->bool{false} pub fn pending()->bool{false} }",
            *(block(business, marker) for marker in ("fn try_claim_scheduler(", "fn try_claim_settlement_scheduler(",
                "pub(super) fn try_scheduler<T>(", "fn access_scheduler<T>(", "fn release_scheduler(")),
        )),
        "// ACTUAL_THREAD": block(business, "fn thread("),
        "// ACTUAL_UNIFIED_SLOTS": (
            '#[path = "'
            + str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs")
            + '"]\nmod unified_slots;'
        ),
        "// ACTUAL_REMOVE_WORKER": block(business, "fn remove_retiring_worker("),
        "// ACTUAL_REPORT_ERROR": block((services_dir / "linux_process.rs").read_text(),
                                       "pub(super) fn retain_arena_exit_error("),
        "// ACTUAL_BUSINESS_RECOVERY": "\n".join(block(business, "pub(super) fn " + name + "(")
            for name in ("arena_recovery_pending", "arena_recovery_step", "arena_recovery_complete",
                         "fork_recovery_settlement_failed")),
        "// ACTUAL_RECOVERY_CONSTANTS": limits + "\n" + block(budgets, "pub enum Class {", True)
            + "\n" + "\n".join(declaration(resident, name) for name in (
                "RECOVERY_NS", "MAX_WALL_NS", "STARTUP_OPERATION_MARGIN_NS")),
        "// ACTUAL_RESIDENT_RECOVERY": block(resident, "fn recover_one_role("),
    }
    # Mirror production ancestry; no visibility or behavior rewriting.
    for marker, actual in sorted(replacements.items(), key=lambda item: -len(item[0])):
        template = template.replace(marker, actual)
    return template


CASES = (
    "normal_owner_completes_before_late_request_without_reopening_cleanup",
    "request_during_normal_owner_drain_keeps_the_original_owner",
    "owner_completion_waits_for_the_racing_failure_latch",
    "request_before_normal_owner_transfers_only_after_paid_settlement",
    "full_u64_epoch_is_authenticated_without_state_tag_truncation",
    "wrong_epoch_cpu_or_registry_cannot_spend_recovery",
    "request_and_gate_close_retain_original_dispatch_loan_and_permit",
    "budget_refusal_retires_active_but_preserves_quarantine_through_drain",
    "range_refusal_retains_active_and_blocks_drain",
    "live_gate_permit_blocks_drain_after_loan_and_dispatch_return",
    "closed_gate_and_settled_dispatch_cannot_discard_a_context_loan",
    "metadata_and_scheduler_contention_retain_pending_without_work",
    "deadline_and_checkpoint_refusal_leave_original_resources_owned",
    "actual_resident_cpu_margin_and_wall_deadline_refuse_before_shutdown",
    "drained_is_not_terminal_before_its_successful_settlement",
    "settled_outer_worker_waits_for_contended_metadata_without_duplicate_removal",
    "failed_settlement_cannot_be_laundered_by_a_fresh_grant",
    "failed_partial_step_settlement_fences_later_cleanup",
    "recovery_respects_original_budget_rotation_and_no_new_business_credit",
)


class NativeForkRecoveryTests(unittest.TestCase):
    def compile_run(self, code, cases, expected=0):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-recovery-") as folder:
            folder = Path(folder)
            rust, binary = folder / "recovery.rs", folder / "recovery"
            rust.write_text(code)
            built = subprocess.run([
                os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                "--cfg", 'feature="v0303-native-fork-vm-trial"',
                "--cfg", 'feature="v0303-group-parallel-trial"',
                "--cfg", 'feature="v0303-linux-process-trial"', "--cfg", "cyxia_linux_process",
                str(rust), "-o", str(binary),
            ], capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for case in cases:
                ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture", "--exact",
                    "native::tests::" + case], capture_output=True, text=True, timeout=15)
                print(ran.stdout + ran.stderr, flush=True)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)

    def test_actual_static_fork_retirement_and_paid_recovery(self):
        self.compile_run(source(), CASES)

    def test_negative_controls_detect_missing_custody_and_terminal_proofs(self):
        actual = source()
        variants = (
            (actual.replace("CUSTODY.outstanding() != 0 || !ready()?", "!ready()?", 1),
             "closed_gate_and_settled_dispatch_cannot_discard_a_context_loan"),
            (actual.replace("signed_business::fork_recovery_settlement_failed();", "", 1),
             "failed_settlement_cannot_be_laundered_by_a_fresh_grant"),
            (actual.replace("finish(|group| group.runtime_fork_effects_retired())",
                            "access(|group| group.runtime_fork_effects_retired()).unwrap_or(false)", 1),
             "settled_outer_worker_waits_for_contended_metadata_without_duplicate_removal"),
        )
        for mutated, case in variants:
            with self.subTest(case=case):
                self.assertNotEqual(mutated, actual)
                self.compile_run(mutated, (case,), expected=101)


if __name__ == "__main__":
    unittest.main()
