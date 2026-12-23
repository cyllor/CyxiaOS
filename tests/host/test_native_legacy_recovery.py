"""Run retained legacy retirement with production Custody, gates and scheduler.

Coordinator, fixed-root authorization and resident grant settlement are actual
source. Group/VM teardown and CPU clocks/ledger are explicit host seams; real
D01/D02/FD cleanup is exercised separately by test_native_legacy_drain. Each
case gets a fresh process because boot-owned state has no reset API.
"""
import os
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import unittest
from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source


def historical_block(name):
    # Frozen original functions, extracted with this harness's existing block
    # helper. CI checkouts need no historical Git objects or network access.
    # Full commit, source path/blob and whole-source hashes are in manifest.json.
    originals = {
        "retire_child": ("retire_child-4cbf7c5a.rs",
            "3c1715a40e901eccd9338b85757b835015581f47e3cb0444d370bdf224032afc"),
        "retirement_complete": ("retirement_complete-aab2b912.rs",
            "5267f16684267d16bd7e3dc2d7739845673e8bbe68276cc9642301f38488f24c"),
    }
    filename, expected = originals[name]
    raw = (Path(__file__).with_name("native_legacy_history") / filename).read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise AssertionError("original retirement control changed: " + filename)
    return raw.decode()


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
    template = Path(__file__).with_name("native_legacy_recovery_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_SCHEDULER": scheduler_source(),
        "// ACTUAL_UNIFIED_SLOTS": (
            '#[path = "'
            + str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs")
            + '"]\nmod unified_slots;'
        ),
        "ACTUAL_GATE_PATH": str(ROOT / "crates/kernel-core/src/control_plane/dispatch.rs"),
        "ACTUAL_CUSTODY_PATH": str(services_dir / "group_custody.rs"),
        "// ACTUAL_LEGACY_RETIREMENT": (services_dir / "parallel/legacy_retirement.rs").read_text(),
        "// ACTUAL_PREPARED": declaration(services, "GROUP_READY", "static") + "\n"
            + block(services, "pub(super) fn prepared("),
        "// ACTUAL_PARALLEL": "\n".join(block(parallel, marker) for marker in (
            "fn actor(", "fn access<T>(", "fn finish<T>(",
            "pub(in super::super) fn retire(", "pub(in super::super) fn retirement_complete(",
        )),
        "// ACTUAL_SCHEDULER_LOCK": "\n".join((
            declaration(business, "SCHEDULER_HELD"), declaration(business, "SCHEDULER_GATE", "static"),
            "mod settlement { pub fn occupied()->bool{false} pub fn pending()->bool{false} }",
            *(block(business, marker) for marker in ("fn try_claim_scheduler(", "fn try_claim_settlement_scheduler(",
                "pub(super) fn try_scheduler<T>(", "fn access_scheduler<T>(", "fn release_scheduler(")),
        )),
        "// ACTUAL_THREAD": block(business, "fn thread("),
        "// ACTUAL_REMOVE_WORKER": block(business, "fn remove_retiring_worker("),
        "// ACTUAL_REPORT_ERROR": block((services_dir / "linux_process.rs").read_text(),
                                       "pub(super) fn retain_arena_exit_error("),
        "// ACTUAL_BUSINESS_RECOVERY": "\n".join(block(business, "pub(super) fn " + name + "(")
            for name in ("arena_recovery_pending", "arena_recovery_step", "arena_recovery_complete",
                         "legacy_recovery_settlement_failed")),
        "// ACTUAL_RECOVERY_CONSTANTS": limits + "\n" + block(budgets, "pub enum Class {", True)
            + "\n" + "\n".join(declaration(resident, name) for name in (
                "RECOVERY_NS", "MAX_WALL_NS", "STARTUP_OPERATION_MARGIN_NS")),
        "// ACTUAL_RESIDENT_RECOVERY": block(resident, "fn recover_one_role("),
    }
    settlement = (production / "signed_business/settlement.rs").read_text()
    finish = (production / "signed_business/settlement_finish.rs").read_text()
    failure_at = finish.index("        if settled.is_err() {", finish.index("        let parent ="))
    replacements["// ACTUAL_FAILED_SETTLEMENT_ADAPTER"] = (
        "mod failed_settlement { use super::*; use crate::domains::Error as ScheduleError;\n"
        + "\n".join(block(settlement, marker, True) for marker in (
            "pub(super) enum Origin {", "pub(super) struct Request {", "impl Request {",
            "pub(super) struct Receipt {"))
        + "\n" + block(settlement, "fn apply(")
        + "\npub(super) fn run(scheduler:&mut Scheduler, dispatch:Dispatch, state:RunState)->Result<(),SchedulerError>{"
          "let mut request=Request::new(dispatch,state,true);request.origin=Origin::Parallel;"
          "request.cost_ns=dispatch.reserved_ns+1;apply(scheduler,request).result}\n}\n")
    replacements["// ACTUAL_POST_SETTLEMENT_FAILURE"] = block(finish[failure_at:], "if settled.is_err() {")
    fixed = (production / "signed_business/fixed_tables.rs").read_text()
    replacements["// ACTUAL_FIXED_IDENTITY"] = "\n".join(block(fixed, marker, True) for marker in (
        "pub(super) struct Binding {", "pub(super) struct Root {",
    )) + "\nimpl Root {\n" + "\n".join(block(fixed, marker) for marker in (
        "pub(super) fn address(", "pub(super) fn asid(", "pub(super) fn bound_to(",
        "fn context(", "pub(super) fn validate_for_enter(",
    )) + "\n}"
    # Mirror production ancestry; no visibility or behavior rewriting.
    for marker, actual in sorted(replacements.items(), key=lambda item: -len(item[0])):
        template = template.replace(marker, actual)
    return template


CASES = (
    "group_worker_confirms_only_after_paid_publication_debit",
    "physical_receipt_survives_worker_stopping_before_acknowledgement",
    "publication_waits_for_its_own_budget_and_free_metadata",
    "publication_debit_failure_preserves_physical_receipt_without_retry",
    "group_publication_ready_state_is_not_a_settled_tombstone",
    "interrupted_publication_is_retained_without_repeating_finish",
    "interrupted_after_finish_before_publication_is_retained_without_repeating_finish",
    "interrupted_before_finish_is_retained_without_publication",
    "worker_acknowledgement_requires_original_cpu_epoch_and_physical_receipt",
    "publication_never_waits_with_metadata_held",
    "child_finalizer_releases_metadata_and_keeps_parent_progress",
    "child_loan_and_exact_dispatch_each_block_cleanup",
    "metadata_and_scheduler_contention_do_zero_backend_work",
    "final_grant_must_settle_before_child_terminal",
    "failed_final_or_partial_debit_fences_the_original_cleanup",
    "closed_group_waits_for_real_gates_loans_and_scheduler",
    "parent_close_after_child_request_preserves_original_child_code",
    "child_return_after_group_close_keeps_original_code_and_late_ack_is_idempotent",
    "failed_child_settlement_preserves_accepted_exit_and_independent_error",
    "failed_child_dispatch_without_exit_retains_original_failure_code",
    "normal_owner_waits_outside_metadata_until_paid_recovery",
    "fixed_cleanup_scope_checks_identity_and_never_authorizes_enter",
    "wrong_generation_cpu_registration_and_deadline_keep_request",
    "original_request_cannot_be_replaced_by_another_code",
    "ordinary_exhaustion_does_not_create_unpaid_cleanup",
    "natural_cpu3_retirement_keeps_accepted_exit_zero",
    "failed_dispatch_still_latches_conservative_exit_125",
    "failed_dispatch_before_exit_zero_keeps_conservative_exit_125",
    "failed_child_dispatch_before_exit_zero_keeps_conservative_exit_125",
)


class NativeLegacyRecoveryTests(unittest.TestCase):
    def compile_run(self, code, cases, expected=0):
        with tempfile.TemporaryDirectory(prefix="cyx-legacy-recovery-") as folder:
            folder = Path(folder)
            rust, binary = folder / "recovery.rs", folder / "recovery"
            rust.write_text(code)
            built = subprocess.run([
                os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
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

    def test_actual_legacy_retirement_and_paid_recovery(self):
        self.compile_run(source(), CASES)

    def test_negative_controls_detect_missing_custody_and_run_authority(self):
        actual = source()
        for before, after, case in (
            ("if shutting_down && (!CUSTODY.closed() || CUSTODY.outstanding() != 0 || !ready()?)",
             "if shutting_down && (!CUSTODY.closed() || !ready()?)",
             "closed_group_waits_for_real_gates_loans_and_scheduler"),
            ("signed_business::legacy_recovery_settlement_failed();", "",
             "failed_final_or_partial_debit_fences_the_original_cleanup"),
            ('return Err(SvcError::Unauthorized);\n        }\n        // Cleanup remains legal',
             'return Ok(());\n        }\n        // Cleanup remains legal',
             "fixed_cleanup_scope_checks_identity_and_never_authorizes_enter"),
            ('// an already accepted Exited(code) after the Permit is released.\n            return;',
             '// an already accepted Exited(code) after the Permit is released.\n            task_services::parallel::retire_child(dispatch.thread,125); return;',
             "failed_child_settlement_preserves_accepted_exit_and_independent_error"),
        ):
            with self.subTest(case=case):
                self.assertIn(before, actual)
                self.compile_run(actual.replace(before, after, 1), (case,), expected=101)

    def test_negative_controls_detect_skipped_tail_and_early_publication_receipt(self):
        actual = source()
        before = "DRAINED => (DRAINED, SETTLED),"
        self.assertIn(before, actual)
        self.compile_run(actual.replace(before, "DRAINED => (DRAINED, WORKER_RETURNED),", 1),
            ("physical_receipt_survives_worker_stopping_before_acknowledgement",), expected=101)
        for before, after, case in (
            ("GROUP_STATE.compare_exchange(WORKER_RETURNED, PUBLISHING,",
             "GROUP_STATE.compare_exchange(WORKER_RETURNED, PUBLISHED,",
             "group_publication_ready_state_is_not_a_settled_tombstone"),
            ("GROUP_STATE.fetch_or(FENCED, Ordering::AcqRel);",
             "GROUP_STATE.store(FENCED, Ordering::Release);",
             "publication_debit_failure_preserves_physical_receipt_without_retry"),
        ):
            with self.subTest(case=case):
                self.assertIn(before, actual)
                self.compile_run(actual.replace(before, after, 1), (case,), expected=101)

    def test_red_original_wrapper_waits_inside_metadata(self):
        actual = source()
        wrapper = historical_block("retire_child")
        # The old wrapper is inserted unchanged in its original ancestry. Its
        # contested backend seam calls poll_later, whose assertion requires a
        # released metadata guard. The new mailbox wrapper does zero work.
        replay = actual.replace("retire_child,root_retirement_complete,fixed_child_finalizer};",
            "root_retirement_complete,fixed_child_finalizer};\n" + wrapper)
        self.assertNotEqual(replay, actual)
        self.compile_run(replay, ("publication_never_waits_with_metadata_held",), expected=101)

    def test_red_original_group_publisher_spends_no_recovery_grant(self):
        actual = source()
        relative = "kernel/src/arch/aarch64/production/signed_business/task_services/parallel.rs"
        marker = "pub(in super::super) fn retirement_complete("
        original = historical_block("retirement_complete")
        current = block((ROOT / relative).read_text(), marker)
        self.assertIn(current, actual)
        replay = actual.replace(current, original, 1)
        self.assertNotEqual(replay, actual)
        self.compile_run(replay, ("original_group_publication_has_no_recovery_grant",), expected=101)


if __name__ == "__main__":
    unittest.main()
