"""Static source contract for the real boot-media Recovery admission.

This checks the signed resident production call sites, not a guest or WCET
proof. Native executor QEMU validation remains a separate required check.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"
SCRATCH = ROOT / "kernel/src/arch/aarch64/scratch_blk.rs"


def section(source, start, end):
    return source.split(start, 1)[1].split(end, 1)[0]


class StartupMediaRecoveryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_text()
        self.next_op = section(self.source, "    fn next_operation(", "    fn checkpoint(")

    def test_boot_uses_full_grant_mode_and_runtime_default_is_unchanged(self):
        self.assertIn("startup_media: false,", self.source)
        self.assertIn("work.startup_media = true;", self.source)
        self.assertEqual(self.source.count("RecoveryBatches::new_startup_media(&mut budget)"), 1)
        boot = section(self.source, "let mut media = RecoveryBatches::new_startup_media", "trace\n                .finish_media")
        self.assertIn("qualify_startup_packages", boot)
        self.assertIn("media_staging::stage_with_policy", boot)
        self.assertIn("media.checkpoint_io()", boot)

    def test_all_partial_paths_exclude_startup_and_full_grant_is_required(self):
        self.assertRegex(self.next_op, r"let media_partial = !self\.startup_media\s*&&")
        self.assertRegex(self.next_op, r"\(!self\.startup_media \|\| grant\.reserved_ns\(\) == RECOVERY_NS\)")
        self.assertRegex(self.next_op, r"if let Some\(deadline\) = _read_pause\s*&& !self\.startup_media")
        media = section(self.next_op, "if !separate\n", "try_reserve_media_recovery(")
        self.assertIn("&& !self.startup_media", media)
        runtime = section(self.next_op, "if can_continue\n", "try_reserve_runtime_recovery(")
        self.assertIn("&& !self.startup_media", runtime)
        # Both runtime partial calls are still present, gated only at boot.
        self.assertIn("try_reserve_media_recovery(start.wall / WINDOW_NS)", self.next_op)
        self.assertIn("try_reserve_runtime_recovery(start.wall / WINDOW_NS)", self.next_op)

    def test_checkpoint_admission_keeps_existing_cpu_wall_and_retry_rules(self):
        self.assertIn("elapsed < grant.reserved_ns() - margin_ns", self.next_op)
        self.assertIn("observed_wall.saturating_add(wall_margin_ns) < grant.deadline_ns()", self.next_op)
        self.assertLess(self.next_op.index("self.settle_batch()?;"),
                        self.next_op.index("self.budget.reserve_recovery()?;"))
        self.assertIn("self.active = Some(active);\n        Ok(())", self.next_op)
        reserve = section(self.source, "    fn reserve_recovery(", "    /// Nonblocking admission")
        self.assertIn("self.ledger.spent(Class::Recovery) != 0", reserve)
        self.assertIn("if next - start.wall < MAX_WALL_NS || recovery_debited", reserve)
        self.assertIn("self.idle_until(next)?;", reserve)
        self.assertRegex(reserve, r"Class::Recovery,\s*RECOVERY_NS,\s*MAX_WALL_NS,")
        self.assertIn("Err(Error::Exhausted) => self.idle_until(next)?", reserve)
        settlement = section(self.source, "    fn settle_observing(", "    fn idle_until(")
        self.assertIn("receipt.actual_ns > grant.reserved_ns()", settlement)
        self.assertIn("receipt.overrun || receipt.crossed_window", settlement)
        self.assertIn("Fault::Budget", settlement)
        self.assertIn("Fault::Deadline", settlement)
        prepay = section(self.source, "    fn prepay(\n", "    fn settle_checked(")
        self.assertIn("self.fault = Some(fault)", prepay)
        self.assertIn("SvcError::Unknown", prepay)


    def test_actual_storage_begin_calls_remain_behind_preflight(self):
        scratch = SCRATCH.read_text()
        transfer = section(scratch, "fn transfer(", "fn issue_flush(")
        issue = section(scratch, "fn issue_flush(", "fn ")
        self.assertLess(transfer.index("checkpoint()?;"),
                        transfer.index(".begin_with_checkpoint("))
        self.assertLess(issue.index("checkpoint()?;"),
                        issue.index(".begin_with_checkpoint("))
        self.assertIn("PollError::Checkpoint(error) => error", transfer)
        self.assertIn("PollError::Checkpoint(error) => error", issue)

if __name__ == "__main__":
    unittest.main()
