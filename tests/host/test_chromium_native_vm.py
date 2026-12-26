"""Run actual native VM metadata/reserve/map/fault/unmap/retire methods with bounded seams.

The reservation and sparse-page implementation is included from kernel-core.
Native structs, constants and method bodies are extracted verbatim on every run.
FrameMeta allocation/commit/retain, admission, user-copy and leaf publication are counted
facades. Tables is a seam here; test_chromium_page_tables separately exercises
the real table owner with the canonical Ledger. This is not a guest, real
FrameMeta lifecycle or PTE/TLB acceptance test.
Run after installing the pinned Rust toolchain; no Cargo/network fetch is needed.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from doctor import RUST_BIN, env

NATIVE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
SERVICES = NATIVE.with_name("task_services.rs")
BUSINESS = NATIVE.parent.with_suffix(".rs")
CORE = ROOT / "crates/kernel-core/src"
VIRTUAL = CORE / "security/memory/virtual_ranges.rs"
TEMPLATE = Path(__file__).with_name("chromium_native_vm_harness.rs.in")


def block(source, signature, attributes=False):
    """Take a complete braced production item, keeping its body unmodified."""
    start = source.index(signature)
    if attributes:
        # These selected items use adjacent one-line derive/repr attributes.
        line = source.rfind("\n", 0, start) + 1
        while line > 0:
            previous = source.rfind("\n", 0, line - 1) + 1
            if not source[previous:line].strip().startswith("#["):
                break
            line = previous
        start = line
    opening = source.index("{", start)
    depth = 1
    for at in range(opening + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if depth == 0:
            return source[start:at + 1]
    raise ValueError(f"unterminated production item: {signature}")


def declaration(source, name, kind="const"):
    found = re.findall(
        rf"(?m)^(?:pub(?:\([^)]*\))? )?{kind} {name}\b[^;]*;", source)
    if len(found) != 1:
        raise ValueError(f"expected one {kind} declaration for {name}, got {len(found)}")
    return found[0]


def cfg_declaration(source, name, condition):
    """Preserve the production cfg and selected declaration verbatim."""
    found = re.findall(
        rf"(?m)^#\[cfg\({re.escape(condition)}\)\]\nconst {name}\b[^;]*;", source)
    if len(found) != 1:
        raise ValueError(f"expected one cfg({condition}) declaration for {name}")
    return found[0]


def adapt_vm_fixture_source(source):
    """Migrate test setup/observations only; never rewrite production bodies."""
    state = block(NATIVE.read_text(), "pub(super) struct VmState {")
    fields = re.findall(r"(?m)^\s*(\w+):", state)
    source = re.sub(r"\b(v|vm)\.used\s*=\s*(\d+);", r"pool::fill_receipts(&mut \1.receipts, \2);", source)
    source = re.sub(r"\b(v|vm)\.used\b", r"\1.receipts.completed().count()", source)
    source = re.sub(r"\b(v|vm)\.permissions\[([^\]]+)\]", r"\1.regions.permissions(\2)", source)
    source = re.sub(r"\b(v|vm)\.backing_leases\[([^\]]+)\]", r"\1.regions.backing(\2)", source)
    source = re.sub(r"\b(v|vm)\.receipts\[([^\]]+)\]\.unwrap\(\)", r"\1.receipts.completed().nth(\2).unwrap()", source)
    source = re.sub(r"\b(v|vm)\.budget\s*=\s*(VmBudget::new\([\s\S]*?\.unwrap\(\));", r"\1.budget = Box::leak(Box::new(\2));", source)
    source = re.sub(r"\b(v|vm)\.(" + "|".join(fields) + r")\b(?!\s*\()", r"\1.header.\2", source)
    source = re.sub(r"(->\s*\(?\s*)Vm\b(?!<)", r"\1Vm<'static>", source)
    return source


def harness_source():
    native = NATIVE.read_text()
    pool = (NATIVE.parent / "task_vm/pool.rs").read_text()
    services = SERVICES.read_text()
    frame_meta = (CORE / "frame_meta_v0199.rs").read_text()
    geometry = (CORE / "control_plane/pie_image_v0199/placement.rs").read_text()
    methods = (
        "pub(super) fn possesses(", "pub(super) fn contains(", "fn slot(",
        "fn region(", "fn retry(", "fn record(", "fn active_pages(",
        "fn reserve_receipt(", "fn reserve_completion(", "fn available(", "fn choose(",
        "fn cancel_memory_without_custody(",
        "fn subject(", "fn browser_trial(", "fn usage(", "fn usage_observing(", "fn preflight_budget(",
        "fn asid(", "fn live(", "fn acknowledge_targets(",
        "fn begin_execution_fence(", "fn finish_execution_fence(", "fn cancel_unpublished_execution_fence(",
        "fn completion_runs(", "fn check_mapping_range(", "fn reserve_owned(",
        "pub(super) fn reserve(", "pub(super) fn map(",
        "fn mapping(&self,", "fn expected_leaf_table(", "pub(super) fn fault(", "fn populate_data_page(",
        "fn retained_table_pages(&self)",
        "pub(super) fn unmap(", "fn unmap_owned(", "fn begin_unmap_batch(", "fn unmap_request(",
        "pub(super) fn advance_unmap(", "fn advance_unmap_inner(", "fn validate_leaves(", "fn drop_page(",
        "pub(super) fn retire(",
        "pub(super) fn try_retire(", "pub(super) fn try_retire_step(", "fn try_retire_inner(",
    )
    replacements = {
        "// ACTUAL_IDENTITY": "\n".join(block((CORE / "control_plane/mod.rs").read_text(), signature, True)
            for signature in ("pub struct Identity {", "impl Identity {")),
        "// ACTUAL_LINUX_CORE": f"#[path = {json.dumps(str(CORE / 'security/linux_vm.rs'))}] pub mod linux_vm;",
        "// ACTUAL_LINUX_OWNER": "mod linux {\n" + (NATIVE.parent / "task_vm/linux.rs").read_text() + "\n}",
        "// ACTUAL_PROTECT_OWNER": "mod protect {\n" + (NATIVE.parent / "task_vm/protect.rs").read_text() + "\n}",
        "// ACTUAL_BACKING_OWNER": "mod backing {\n" + (NATIVE.parent / "task_vm/backing.rs").read_text() + "\n}",
        "// ACTUAL_SECURITY_ERROR": block(
            (CORE / "security/mod.rs").read_text(), "pub enum Error {", True),
        "// ACTUAL_RPC_ERROR": block(
            (CORE / "control_plane/control_rpc_v1.rs").read_text(), "pub enum Error {", True),
        "// ACTUAL_VIRTUAL_PATH": f"#[path = {json.dumps(str(VIRTUAL.parent))}]",
        "// ACTUAL_APERTURE": "\n".join([
            declaration((CORE / "control_plane/pie_image_v0199.rs").read_text(), "PAGE_BYTES"),
            declaration(geometry, "EL0_LEAF_BYTES"), declaration(geometry, "ANONYMOUS_WINDOW"),
            block(geometry, "pub enum AnonymousGeometry {", True), block(geometry, "impl AnonymousGeometry {"),
            block(geometry, "pub struct AnonymousRegion {", True), block(geometry, "impl AnonymousRegion {"),
        ]),
        "// ACTUAL_CONSTANTS": "\n".join([
            declaration(BUSINESS.read_text(), "PAGE"),
            declaration(services, "OWNED_PAGE_SLOT"),
            *(declaration(native, name) for name in (
                "MAX_PAGES", "CAPACITY_PROFILE", "SPARSE_PAGE_SLOTS", "TABLE_PATH_SLOTS", "PAGE_STATE_BYTES", "METADATA_BYTES", "REGION_SLOTS", "REGION_CAP", "RECEIPTS", "REPLY_BYTES", "VM_METADATA_LIMIT_BYTES", "VM_EXECUTION_CPUS")),
            # This harness exercises the VM owner without enrolling a process.
            # Extract that build's zero continuation charge, not a host guess
            # about the production Process/Context layout or allocation.
            cfg_declaration(native, "CONTINUATION_BYTES",
                            'not(cyxia_linux_process)'),
            cfg_declaration(native, "FORK_METADATA_BYTES",
                            'not(feature = "v0303-native-fork-vm-trial")'),
        ]),
        "// ACTUAL_IDENTITIES": "\n".join(
            block(frame_meta, signature, True) for signature in (
                "pub struct Owner {", "pub struct Handle {", "impl Handle {",
                "pub struct StoredHandle {", "impl From<Handle> for StoredHandle",
                "impl From<StoredHandle> for Handle", "pub enum Reference {")),
        "// ACTUAL_TYPES": "\n".join([
            f'#[path = "{NATIVE.parent / "task_vm/mapping_storage.rs"}"] mod mapping_storage;\nuse mapping_storage::StoredMapping;',
            *(block(native, signature, True) for signature in (
                "struct Frame {", "struct Mapping {", "impl Mapping {", "struct PageState {",
                "enum Operation {", "struct Receipt {", "struct PendingUnmap {", "struct PendingProtect {",
                "pub(super) struct VmState {", "impl VmState {",
                "pub(super) struct ExecutionView<'a> {", "impl ExecutionView<'_> {",
                "pub(super) struct VmHeader {", "pub(super) struct Vm<'a> {")),
            native[native.index("// Pending reservations remain"):native.index("#[derive(Clone, Copy, Default)]\nstruct PageState")],
            declaration(native, "Region", "type"),
            declaration(native, "PageStates", "type"),
        ]),
        "// ACTUAL_HELPERS": "\n".join([
            block(native, "fn managed<"), block(native, "fn frame_for("),
            block(native, "fn initialize_sparse<"),
            block(services, "fn selector("), block(services, "fn check_selector("),
        ]),
        "// ACTUAL_VM_METHODS": "\n".join(block(native, signature) for signature in methods),
        "// ACTUAL_POOL_TYPES": pool[pool.index("use super::*;"):pool.index("pub(in super::super) struct VmPool")]
            .replace("pub(in super::super)", "pub(super)")
            + block(pool, "pub(in super::super) struct VmPool").replace("pub(in super::super)", "pub(super)"),
    }
    result = adapt_vm_fixture_source(TEMPLATE.read_text())
    for marker, replacement in replacements.items():
        if result.count(marker) != 1:
            raise ValueError(f"expected one template marker: {marker}")
        result = result.replace(marker, replacement)
    return result


def execute(source, name, filters=(), features=(), extra_inputs=()):
    rustc = Path(os.environ.get("RUSTC", str(RUST_BIN / "rustc")))
    if not rustc.is_absolute():
        raise ValueError("RUSTC must be one absolute executable path")
    rustc = str(rustc)
    evidence = os.environ.get("CYX_NATIVE_VM_EVIDENCE_DIR")
    with tempfile.TemporaryDirectory(prefix="cyx-native-vm-") as temporary:
        directory = Path(evidence) / name if evidence else Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "harness.rs"
        binary = directory / "harness"
        path.write_text(source)
        version = subprocess.run([rustc, "-vV"], cwd=ROOT, env=env(), capture_output=True,
                                 text=True, timeout=30)
        command = [rustc, "--edition=2024", "--test", str(path), "-o", str(binary)]
        for feature in features:
            command.extend(["--cfg", f'feature="{feature}"'])
        compiled = subprocess.run(command, cwd=ROOT, env=env(), capture_output=True,
                                  text=True, timeout=120)
        run_command = [str(binary), "--test-threads=1", *filters]
        result = None if compiled.returncode else subprocess.run(
            run_command, cwd=ROOT, env=env(), capture_output=True, text=True, timeout=30)
        if evidence:
            (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
            if result is not None:
                (directory / "run.log").write_text(result.stdout + result.stderr)
            inputs = (
                NATIVE, SERVICES, BUSINESS, CORE / "frame_meta_v0199.rs",
                CORE / "security/mod.rs", CORE / "control_plane/control_rpc_v1.rs",
                CORE / "control_plane/pie_image_v0199/placement.rs", CORE / "control_plane/pie_image_v0199.rs", VIRTUAL,
                VIRTUAL.with_suffix("") / "tests.rs", CORE / "security/linux_vm.rs",
                CORE / "security/memory/vm_budget.rs", CORE / "security/memory/browser_layout.rs",
                CORE / "security/memory/transitions.rs", NATIVE.parent / "task_vm/linux.rs", NATIVE.parent / "task_vm/protect.rs",
                NATIVE.parent / "task_vm/mapping_storage.rs",
                CORE / "security/memory/process_owner.rs", CORE / "security/memory/vm_capacity.rs",
                CORE / "security/memory/mapped_backing.rs", NATIVE.parent / "task_vm/backing.rs",
                NATIVE.parent / "task_vm/pool.rs", NATIVE.parent / "task_vm/tables.rs",
                TEMPLATE, Path(__file__), ROOT / "tools/doctor.py",
            ) + tuple(extra_inputs)
            receipt = {
                "kind": "HOST_ACTUAL_NATIVE_VM_WITH_COUNTED_EFFECT_SEAMS",
                "guest_execution": False,
                "real_frame_meta_lifecycle": False,
                "real_pte_tlb_execution": False,
                "real_table_owner_executed": False,
                "real_table_budget_executed": False,
                "prepare_method_executed": False,
                "fixed_root_sealing_executed": False,
                "linux_process_feature_enabled": False,
                "enabled_feature_cfgs": list(features),
                "continuation_metadata_constant_extracted_for_disabled_feature": True,
                "pte_markers_are_sparse_host_seams": True,
                "fault_method_executed_with_counted_seams": result is not None and not filters,
                "unmap_retire_methods_executed": result is not None and not filters,
                "linux_munmap_bounded_cleanup_executed": result is not None and not filters,
                "input_sha256": {str(item.relative_to(ROOT)): hashlib.sha256(item.read_bytes()).hexdigest()
                                 for item in inputs},
                "harness_sha256": hashlib.sha256(source.encode()).hexdigest(),
                "rustc": rustc,
                "rustc_vV": version.stdout + version.stderr,
                "rustc_vV_exit": version.returncode,
                "compile_command": command,
                "compile_exit": compiled.returncode,
                "run_command": None if result is None else run_command,
                "run_exit": None if result is None else result.returncode,
            }
            rendered = json.dumps(receipt, indent=2) + "\n"
            (directory / "receipt.json").write_text(rendered)
            if compiled.returncode:
                # Preserve RED evidence even if the next run uses this directory.
                stem = "compile-failed-" + receipt["harness_sha256"][:12]
                (directory / f"{stem}.log").write_text(compiled.stdout + compiled.stderr)
                (directory / f"{stem}.json").write_text(rendered)
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)
        return result


class ChromiumNativeVmTests(unittest.TestCase):
    def test_capacity_rows_preserve_independent_fork_and_mapping_identities(self):
        # Use the actual V2 storage and conversions. A copy of a pending row
        # must be self-contained even after its source has been retired.
        cases = r"""
        #[test]
        fn capacity_rows_keep_both_handles_and_all_mapping_bits() {
            assert_eq!(SPARSE_PAGE_SLOTS, 2048);
            let mut pending = PendingFrames::empty();
            let mut rows = vec![PageState::default(); SPARSE_PAGE_SLOTS];
            for (i, state) in rows.iter_mut().enumerate() {
                let held = Handle {
                    table: u32::MAX, index: i as u32, generation: u64::MAX - i as u64,
                    owner: Owner { slot: u32::MAX - 1, generation: (1 << 63) + i as u64 },
                };
                let live = Handle { table: 1, index: u32::MAX - i as u32, ..held };
                let address = u64::MAX - i as u64 * 4096;
                state.hold_reserved(Frame { handle: held, address: 0 }, &mut pending);
                state.reserved_committed = true;
                state.set_owned_mapping(Mapping {
                    frame: Frame { handle: live, address }, owned: i & 1 != 0,
                    shared: i & 2 != 0, write: i & 4 != 0, execute: i & 8 != 0,
                    present: i & 16 != 0,
                }, &mut pending);
            }
            for (i, state) in rows.iter_mut().enumerate() {
                let copy = *state;
                state.clear_reserved(&mut pending);
                state.set_mapping(None);
                assert!(!state.has_reserved() && state.mapping().is_none());
                let held = copy.reserved_handle(&pending).unwrap().unwrap();
                assert!(copy.reserved_committed);
                assert_eq!(held, Handle {
                    table: u32::MAX, index: i as u32, generation: u64::MAX - i as u64,
                    owner: Owner { slot: u32::MAX - 1, generation: (1 << 63) + i as u64 },
                });
                let live = copy.mapping().unwrap();
                assert_eq!(live.frame.handle, Handle { table: 1, index: u32::MAX - i as u32, ..held });
                assert_eq!(live.frame.address, u64::MAX - i as u64 * 4096);
                assert_eq!([live.owned, live.shared, live.write, live.execute, live.present],
                           [1, 2, 4, 8, 16].map(|mask| i & mask != 0));
            }
            assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= 88);
        }
        """
        source = harness_source()
        marker = "    mod tests {\n        use super::*;"
        self.assertEqual(source.count(marker), 1)
        result = execute(source.replace(marker, marker + cases), "capacity-row-identities",
                         ("production::tests::capacity_rows_keep_both_handles",),
                         features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)

    def test_actual_metadata_reserve_map_and_core_ranges(self):
        result = execute(harness_source(), "actual")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for case in (
            "region_bounds_and_partial_hole_are_distinguished",
            "selector_binds_epoch_and_retained_region_slot",
            "replay_precedes_capacity_and_keeps_original_identity",
            "replay_rejects_zero_stale_and_conflicting_ids",
            "vacated_va_hole_keeps_region_identity",
            "reserved_completion_capacity_is_retained",
            "lazy_reserve_does_not_create_sparse_frame_obligations",
            "eager_reserve_and_owned_map_retain_both_obligations",
            "map_preflight_failures_leave_no_partial_mapping",
            "post_commit_reply_fault_replays_without_duplicate_reservation",
            "fault_refusals_remove_empty_sparse_rows",
            "fault_commit_refusal_keeps_the_acquired_frame_obligation",
            "trial_plain_reservation_does_not_prepare_paths_or_dense_pte_storage",
            "eager_reserve_prepares_complete_cross_l2_range_with_data_before_recording",
            "owned_map_prepares_whole_range_before_any_leaf_and_budget_denial_is_atomic",
            "lazy_fault_requires_actual_missing_level_and_prepares_one_data_page",
            "eager_fault_reuses_reserved_path_and_rejects_missing_parent_level",
            "retained_table_pages_include_eager_and_mapped_anchor_relative_claims_once",
            "linux_unmap_one_data_page_per_turn_keeps_fence_hole_and_exact_replay",
            "linux_unmap_expired_deadline_has_no_new_effects_and_fresh_resume_progresses",
            "linux_unmap_deadline_expiring_during_ack_keeps_data_custody",
            "linux_unmap_partial_release_busy_retries_without_double_release",
            "linux_unmap_without_data_does_not_create_synthetic_pending",
            "native_unmap_continuation_keeps_legacy_drain_without_linux_deadline",
            "retirement_drains_linux_pending_without_an_expired_user_deadline",
            "linux_large_none_activate_read_fault_and_sparse_unmap_use_native_owner",
            "linux_pending_unmap_keeps_native_request_and_prevents_new_effects",
            "linux_committed_permissions_use_bbm_and_preserve_backing_through_none",
            "linux_permission_pending_keeps_key_pins_and_blocks_other_work",
            "linux_protect_separates_begin_from_settle_for_seventeen_page_loader_gap",
            "linux_protect_without_mappings_completes_without_synthetic_pending",
            "linux_protect_preaccept_refusal_keeps_original_mapping_and_retry_key",
            "linux_hole_noop_receipt_does_not_unmap_later_va_reuse",
            "linux_mprotect_unbacked_subrange_preserves_neighbor_permissions",
            "linux_native_selector_and_foreign_context_cannot_change_permissions",
            "linux_hint_fallback_fixed_collision_and_cross_extent_are_checked_before_effects",
            "linux_fixed_zero_and_unaligned_internal_calls_have_no_effect",
            "browser_guard_checks_cover_native_owned_map_and_linux_activation",
            "browser_virtual_and_real_commitment_limits_remain_independent",
            "native_leaf_correspondence_rejects_missing_mismatched_and_untracked_ptes",
            "native_sparse_retirement_preserves_unexpected_leaf_fail_stop_and_bounded_work",
            "paid_exit_yields_between_private_data_owned_frames_and_tables",
            "paid_exit_preserves_shared_frame_custody_across_busy_without_double_release",
            "paid_exit_keeps_pending_unmap_identity_while_ignoring_its_expired_dispatch",
            "browser_completion_reserve_tracks_extents_and_keeps_final_unmap_capacity",
            "native_owner_budget_denials_precede_admission_and_frame_allocation",
            "linux_mmap_and_protection_changes_consume_native_metadata_admission",
            "linux_decoder_rejections_never_reach_the_native_owner",
            "linux_pending_unmap_retains_request_id_across_retries_and_replay",
        ):
            self.assertIn(f"::{case} ... ok", result.stdout)

    def test_negative_control_protect_cannot_settle_in_its_first_accepted_turn(self):
        source = harness_source()
        protect = block(source, "pub(super) fn protect_owned(")
        boundary = "            Err(Errno::Again)\n        } else {\n            Ok(())"
        self.assertEqual(protect.count(boundary), 1)
        inline = protect.replace(boundary, "            self.advance_protect()\n        } else {\n            Ok(())", 1)
        result = execute(source.replace(protect, inline, 1), "negative-protect-inline-settle", (
            "--exact", "production::tests::linux_protect_separates_begin_from_settle_for_seventeen_page_loader_gap"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("accepted protect must yield before ACK or settlement in its first turn",
                      result.stdout + result.stderr)

    def test_paid_dynamic_exit_separates_leaf_validation_from_release(self):
        result = execute(harness_source(), "dynamic-paid-exit",
                         ("dynamic_exit_defers_ack", "paid_exit_"),
                         features=("v0303-dynamic-runtime-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("dynamic_exit_defers_ack_and_release_after_breaking_a_leaf ... ok", result.stdout)

    def test_negative_control_paid_exit_cannot_reuse_recovery_batch(self):
        source = harness_source()
        original = "self.try_retire_inner(true)"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "self.try_retire_inner(false)"),
                         "negative-paid-exit-batch", ("--exact",
                         "production::tests::paid_exit_yields_between_private_data_owned_frames_and_tables"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("one paid exit must not drain a second sparse row", result.stdout + result.stderr)

    def test_negative_control_paid_exit_backing_cannot_drain_all_frames(self):
        source = harness_source()
        original = "self.retire_all_inner(ledger, holder, true)"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "self.retire_all_inner(ledger, holder, false)"),
                         "negative-paid-exit-backing-batch", ("--exact",
                         "production::tests::paid_exit_preserves_shared_frame_custody_across_busy_without_double_release"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("one paid exit must not reclaim a second physical resource", result.stdout + result.stderr)

    def test_negative_control_dropped_commitment_is_detected(self):
        # Recreate the specific refactor regression: overwrite the independent
        # reserved frame while installing an owned mapping. The actual test
        # must detect the lost obligation rather than merely a source pattern.
        source = harness_source()
        original = "let mut state = self.states.get(index, i).copied().unwrap_or_default();"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "let mut state = PageState::default();")
        result = execute(mutant, "negative-lost-reservation", (
            "--exact", "production::tests::eager_reserve_and_owned_map_retain_both_obligations"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("owned mapping discarded the eager reserved frame", result.stdout + result.stderr)

    def test_negative_control_leaf_correspondence_requires_both_directions(self):
        source = harness_source()
        original = block(source, "fn validate_leaves(&self)")
        coverage = block(original, "if covered != present {")
        self.assertEqual(original.count(coverage), 1)
        image = block(source, "pub(super) fn validate_expected_leaves(")
        comparison = "if actual != wanted {"
        self.assertEqual(image.count(comparison), 1)
        # Keep coverage and recorded-word checks while omitting only the
        # reverse rejection of untracked words. The real Tables owner's same
        # corruption is tested separately in test_chromium_page_tables.
        skipped_zero = image.replace(comparison, "if wanted != 0 && actual != wanted {", 1)
        for direction, changed, message in (
            ("coverage", source.replace(original, original.replace(coverage, "", 1), 1),
             "forward correspondence must detect a missing PTE"),
            ("reverse", source.replace(image, skipped_zero, 1),
             "reverse correspondence must detect an untracked PTE"),
        ):
            with self.subTest(direction=direction):
                result = execute(changed, "negative-leaf-" + direction,
                    ("--exact", "production::tests::native_leaf_correspondence_rejects_missing_mismatched_and_untracked_ptes"))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)

    def test_leaf_table_images_avoid_repeated_sparse_search_and_keep_zero_owners(self):
        source = harness_source()
        # Count the real sparse get predicate and real image-fill iterator.
        # No lookup result, descriptor or ownership decision is substituted.
        virtual = VIRTUAL.read_text()
        get = block(virtual, "pub fn get(&self, region: usize, page: u64)")
        predicate = ".find(|entry| entry.key() == (region, page))"
        self.assertEqual(get.count(predicate), 1)
        counted = get.replace(predicate, ".find(|entry| { "
            "crate::REVIEW_KEY_COMPARISONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed); "
            "entry.key() == (region, page) })")
        virtual = virtual.replace(get, counted, 1)
        self.assertEqual(source.count("pub mod virtual_ranges;"), 1)
        source = source.replace("pub mod virtual_ranges;", "pub mod virtual_ranges {\n" + virtual + "\n}", 1)
        fill = block(source, "fn expected_leaf_table(")
        self.assertEqual(fill.count("self.states.iter()"), 1)
        counted = fill.replace("self.states.iter()", "self.states.iter().inspect(|_| { "
            "crate::REVIEW_STATE_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed); })")
        self.assertEqual(counted.count("self.regions[slot]"), 1)
        counted = counted.replace("self.regions[slot]", "self.regions[{ "
            "crate::REVIEW_REGION_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed); slot }]")
        source = source.replace(fill, counted, 1)
        source += "\nstatic REVIEW_REGION_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
        leaf = "pub(super) fn read_leaf(&self, index: u64) -> Result<u64, SvcError> {"
        self.assertEqual(source.count(leaf), 1)
        source = source.replace(leaf, leaf + "\n"
            "                crate::REVIEW_LEAF_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);", 1)
        source += "\nstatic REVIEW_KEY_COMPARISONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
        source += "static REVIEW_STATE_VISITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
        source += "static REVIEW_LEAF_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
        filters = ("production::tests::leaf_table_", "--nocapture")
        result = execute(source, "leaf-table-image", filters,
                         features=("v0303-browser-capacity-trial", "leaf-validation-cost-probe"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("5 passed; 0 failed", result.stdout)
        self.assertIn("sparse_key_comparisons=0 state_visits=936 leaf_reads=1024", result.stdout)

        # Restore only the previous reverse walk. Real descriptor checks
        # still succeed, but its 468 independent searches must fail the bound.
        validation = block(source, "fn validate_leaves(&self)")
        current = block(validation, "self.tables.validate_expected_leaves(") + ")?;"
        previous = "self.tables.validate_present_leaves(|page| {\n" \
            "            let expected = self.mapping(page).map_or(Ok(0), |mapping| mapping.descriptor())?;\n" \
            "            covered += usize::from(expected != 0);\n" \
            "            Ok(expected)\n        })?;"
        self.assertEqual(source.count(current), 1)
        result = execute(source.replace(current, previous, 1), "negative-leaf-table-search",
                         ("--exact", "production::tests::leaf_table_468_pages_scan_once_per_l3", "--nocapture"),
                         features=("v0303-browser-capacity-trial", "leaf-validation-cost-probe"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("sparse_key_comparisons=109746 state_visits=0", result.stdout)
        self.assertIn("reverse validation must not search sparse ownership per PTE", result.stdout + result.stderr)

        geometry = block(validation, "if self.tables.anonymous_region() != Some(self.header.region) {")
        address = "self.header\n                .region\n                .page_address(page)\n                .ok_or(SvcError::Conflict)?;"
        self.assertEqual(validation.count(address), 1)
        for name, omitted, case, message in (
            ("geometry", geometry, "leaf_table_vm_and_table_apertures_must_match",
             "VM and Tables aperture bases must match before image validation"),
            ("aperture", address, "leaf_table_invalid_offsets_and_missing_regions_are_refused",
             "a region-owned page outside the VM aperture must be refused directly"),
        ):
            with self.subTest(guard=name):
                changed = source.replace(validation, validation.replace(omitted, "", 1), 1)
                result = execute(changed, "negative-leaf-" + name,
                                 ("--exact", "production::tests::" + case),
                                 features=("v0303-browser-capacity-trial", "leaf-validation-cost-probe"))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)

    def test_negative_control_abandoned_fault_row_is_detected(self):
        source = harness_source()
        original = (
            "if !state.has_reserved() && state.mapping().is_none() {\n"
            "            self.states.remove(slot, offset);\n"
            "        }"
        )
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "// negative control: abandoned empty sparse row")
        result = execute(mutant, "negative-abandoned-fault-row", (
            "--exact", "production::tests::fault_refusals_remove_empty_sparse_rows"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("failed fault leaked an empty sparse slot", result.stdout + result.stderr)

    def test_negative_control_linux_fixed_zero_is_detected(self):
        source = harness_source()
        original = (
            "            if hint == 0 || !hint.is_multiple_of(PAGE as u64) {\n"
            "                return Err(LinuxError::Invalid);\n"
            "            }"
        )
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "// removed fixed-address preflight"),
                         "negative-linux-fixed-zero", ("--exact",
                         "production::tests::linux_fixed_zero_and_unaligned_internal_calls_have_no_effect"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("fixed zero/unaligned call must not select a new address", result.stdout + result.stderr)

    def test_negative_control_unmap_data_batch_drain_is_detected(self):
        source = harness_source()
        original = "if bounded {\n                            break;\n                        }"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "// negative control: drain the data batch"),
                         "negative-unmap-data-batch", ("--exact",
                         "production::tests::linux_unmap_one_data_page_per_turn_keeps_fence_hole_and_exact_replay"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("one dispatch must not clean a second data page", result.stdout + result.stderr)

    def test_negative_control_unmap_partial_release_replay_is_detected(self):
        source = harness_source()
        original = "if state.cleanup_stage == 0 {"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "if state.cleanup_stage <= 2 {"),
                         "negative-unmap-double-release", ("--exact",
                         "production::tests::linux_unmap_partial_release_busy_retries_without_double_release"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("partial data cleanup must not release Mapping/Pin twice", result.stdout + result.stderr)

    def test_negative_control_unmap_prune_and_finalize_same_turn_is_detected(self):
        source = harness_source()
        original = "if bounded && pending.offsets.iter().any(Option::is_some) {"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "if false {"),
                         "negative-unmap-prune-finalize-same-turn", ("--exact",
                         "production::tests::linux_unmap_one_data_page_per_turn_keeps_fence_hole_and_exact_replay"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("completed prune must yield before backing release and receipt publication", result.stdout + result.stderr)

    def test_negative_control_unmap_expired_continuation_is_detected(self):
        source = harness_source()
        # rustfmt may wrap this exact expression across lines. Keep a strict
        # one-match check, and mutate only the original deadline condition.
        expired = r"let expired = \|\| check_deadline\s*&&\s*deadline_ns\.is_none_or\(\|deadline\| now_ns\(\) >= deadline\);"
        mutated, count = re.subn(expired, "let expired = || false;", source)
        self.assertEqual(count, 1)
        result = execute(mutated,
                         "negative-unmap-expired-continuation", ("--exact",
                         "production::tests::linux_unmap_expired_deadline_has_no_new_effects_and_fresh_resume_progresses"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("expired continuation performed another data effect", result.stdout + result.stderr)

    def test_negative_control_unmap_no_progress_pending_is_detected(self):
        source = harness_source()
        original = "if bounded && removed_data {"
        self.assertEqual(source.count(original), 1)
        result = execute(source.replace(original, "if bounded {"),
                         "negative-unmap-no-progress", ("--exact",
                         "production::tests::linux_unmap_without_data_does_not_create_synthetic_pending"))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no-data unmap must not create a synthetic Pending", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
