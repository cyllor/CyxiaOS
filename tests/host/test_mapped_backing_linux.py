"""Exercise real Linux VM/backing consumers with the native owner's host seams.

Production methods are included verbatim by test_chromium_native_vm. These
additional tests are inserted inside its test module; no production operation
is replaced. Physical bytes, FrameMeta effects, table windows and TLB remain
explicit counted host seams. Guest/hardware acceptance is a separate gate.
"""
from pathlib import Path
import unittest

from tests.host.test_chromium_native_vm import block, execute, harness_source

TEMPLATE = Path(__file__).with_name("mapped_backing_linux_harness.rs.in")

CASES = (
    "backing_linux_snapshot_offset_tail_eof_and_private_isolation",
    "backing_linux_shared_aliases_close_partial_lifetime_and_final_retirement",
    "backing_linux_lease_rollback_and_receipt_replay_are_exact",
    "backing_linux_snapshot_rights_and_closed_descriptor_do_not_change_old_lease",
    "backing_linux_seal_denies_upgrade_and_revocation_allows_none_retirement",
    "backing_linux_pending_upgrade_revalidates_revoke_and_write_seal",
    "backing_linux_private_batch_reclaim_busy_resumes_without_duplicate_release",
    "backing_linux_retire_retains_data_and_owned_frames_until_external_pins_drain",
    "backing_linux_generic_import_keeps_foreign_frame_owner_and_charge",
    "backing_linux_failed_mixed_permission_range_keeps_existing_writer_accounted",
    "backing_linux_failed_commit_or_snapshot_copy_keeps_unpublished_custody",
    "backing_linux_shared_tail_without_data_yields_for_each_source_frame",
    "backing_linux_fcntl_seals_guard_shared_descriptor_writers_and_replay",
    "backing_linux_snapshot_reuses_readers_and_splits_on_write_upgrade",
    "backing_linux_snapshot_revoke_during_upgrade_keeps_old_custody",
    "backing_linux_snapshot_busy_copy_race_and_last_mapping_reclaim",
    "backing_linux_snapshot_shutdown_keeps_pinned_copy_charged_once",
    "backing_linux_snapshot_exclusive_upgrade_reuses_only_an_unreferenced_page",
)


def backing_harness_source():
    source = harness_source()
    test_module = block(source, "    mod tests {")
    extra = TEMPLATE.read_text()
    return source.replace(test_module, test_module[:-1] + extra + "\n    }", 1)


class LinuxMappedBackingConsumerTests(unittest.TestCase):
    def test_actual_linux_backing_consumers(self):
        result = execute(backing_harness_source(), "mapped-backing-linux", ("backing_linux_",),
                         extra_inputs=(Path(__file__), TEMPLATE))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for case in CASES:
            self.assertIn(case + " ... ok", result.stdout)

    def test_browser_geometry_keeps_file_and_shared_faults_single_turn(self):
        source = backing_harness_source()
        setup = block(source, "fn backing_vm(")
        browser = setup.replace("let mut v = vm();",
            "let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);")
        self.assertNotEqual(setup, browser)
        # These fixtures derive their successful leaves from returned VAs.
        # The legacy suite above retains its separate page-zero/guard-layout
        # checks; changing that geometry would not preserve those premises.
        cases = (CASES[0], CASES[1], CASES[10], CASES[11], *CASES[13:])
        result = execute(source.replace(setup, browser, 1), "mapped-backing-linux-browser",
                         cases, extra_inputs=(Path(__file__), TEMPLATE))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for case in cases:
            self.assertIn(case + " ... ok", result.stdout)

    def test_negative_control_backing_no_progress_pending_is_rejected(self):
        source = backing_harness_source()
        original = block(source, "pub(super) fn retire_if_unreferenced_step(")
        changed = original[:original.index("{") + 1] + "\nErr(SvcError::Busy)\n}"
        result = execute(source.replace(original, changed, 1), "negative-unmap-backing-no-progress",
                         ("--exact", "production::tests::" + CASES[1]),
                         extra_inputs=(Path(__file__), TEMPLATE))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Pending must finish one data row, one table path, one backing custody",
                      result.stdout + result.stderr)

    def test_negative_control_unmap_backing_bulk_reclaim_is_rejected(self):
        source = backing_harness_source()
        original = "self.retire_if_unreferenced_inner(ledger, object, true)"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original,
                         "self.retire_if_unreferenced_inner(ledger, object, false)", 1),
                         "negative-unmap-backing-bulk-reclaim",
                         ("--exact", "production::tests::" + CASES[11]),
                         extra_inputs=(Path(__file__), TEMPLATE))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("one unmap must not reclaim a second physical backing frame",
                      result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
