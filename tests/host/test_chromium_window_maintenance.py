"""Execute full native Rust maintenance coordination with a narrow arch seam.

The production Path validator and maintenance module compile without rewrites.
Boot symbol selection, registers and the closed assembly exchange are seams.
Target machine code and hardware translation completion require other evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block
from tests.host import test_chromium_page_tables as tables

ROOT = tables.ROOT
MAINTENANCE = tables.MAINTENANCE
PATH = tables.WINDOW_PATH
ALIASES = tables.ALIASES
TEMPLATE = Path(__file__).with_name("chromium_window_maintenance_harness.rs.in")
PATH_OBSERVER = """
// Explicit boot-symbol selection for host backing; all production Path methods
// above are unchanged. This observer grants no writable access or authority.
pub(super) fn observe_path(pages: [u64; 7]) -> Path {
    let [root, middle, leaf, bridge, maintenance, maintenance_middle, maintenance_leaf] = pages;
    Path { root, middle, leaf, bridge, maintenance, maintenance_middle, maintenance_leaf }
}
pub(super) unsafe fn observe_validate(pages: [u64; 7]) -> Result<(), Error> {
    unsafe { observe_path(pages).validate() }
}
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def input_hashes():
    hashes = tables.input_hashes()
    for path in [Path(__file__), TEMPLATE, ROOT / "crates/arch-aarch64/src/secondary.S"]:
        hashes[str(path.relative_to(ROOT))] = digest(path.read_bytes())
    return dict(sorted(hashes.items()))


def execute(directory, dependencies, *, maintenance_source=None, test=None, variant="actual"):
    directory.mkdir(parents=True, exist_ok=True)
    rustc, environment, libraries, metadata = dependencies
    production = MAINTENANCE.read_text()
    maintenance_source = production if maintenance_source is None else maintenance_source
    maintenance = directory / "actual_window_maintenance.rs"
    maintenance.write_text(maintenance_source)
    path_source = PATH.read_text()
    path = directory / "actual_window_path.rs"
    path.write_text(path_source + PATH_OBSERVER)
    aliases = ALIASES.read_text()
    alias_methods = "\n".join(block(aliases, sig) for sig in (
        "pub(crate) unsafe fn read(self)", "pub(crate) unsafe fn write(self,"))
    source = TEMPLATE.read_text()
    replacements = {
        "// ACTUAL_PATH_MODULE": "#[path = " + json.dumps(str(path)) + "]",
        "// ACTUAL_MAINTENANCE_MODULE": "#[path = " + json.dumps(str(maintenance)) + "]",
        "// ACTUAL_PAGE_ALIASES": block(aliases, "pub(crate) struct PageAliases {", True),
        "// ACTUAL_ALIAS_READ_WRITE": alias_methods,
    }
    for marker, body in replacements.items():
        if source.count(marker + "\n") != 1:
            raise AssertionError("expected unique marker " + marker)
        source = source.replace(marker + "\n", body + "\n")
    harness, binary = directory / "harness.rs", directory / "harness"
    harness.write_text(source)
    hashes = input_hashes()
    command = [str(rustc), "--edition=2024", "--test", str(harness), "-o", str(binary),
               "--cfg", "cyxia_business_package", "--cfg", "cyxia_file_owner_package",
               "--cfg", 'feature="smp-selftest"', "--cfg", 'feature="v020-el1-kaslr"']
    for dependency_dir in sorted({p.parent for p in libraries.values()}):
        command += ["-L", "dependency=" + str(dependency_dir)]
    for name, library in sorted(libraries.items()):
        command += ["--extern", name + "=" + str(library)]
    compiled = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
    (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
    run_command = [str(binary), "--test-threads=1"]
    if test:
        run_command += ["--exact", "machine::tests::" + test]
    result = None if compiled.returncode else subprocess.run(
        run_command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
    if result is not None:
        (directory / "run.log").write_text(result.stdout + result.stderr)
    receipt = {
        "kind": "HOST_ACTUAL_WINDOW_MAINTENANCE_RUST_WITH_CLOSED_ARCH_EXCHANGE_SEAM",
        "variant": variant, "selected_tests": [test] if test else ["ALL"],
        "actual_maintenance_rust_module_compiled_unchanged": maintenance_source == production,
        "actual_maintenance_rust_protocol_executed": result is not None,
        "actual_window_path_module_compiled_unchanged": path_source == PATH.read_text(),
        "actual_window_path_validator_executed": result is not None,
        "actual_page_aliases_read_executed": result is not None,
        "page_aliases_for_page_and_boot_for_cpu_selection_are_seams": True,
        "host_cpu_slots_exercised": [0, 1, 2, 3] if test is None else [2] if test == "actual_callback_error_is_returned_only_after_the_slot_is_closed" else [0],
        "production_boot_array_sizing_is_not_executed_on_host": True,
        "physical_bytes_are_sparse_host_mmap": True,
        "register_context_and_closed_exchange_effects_are_seams": True,
        "host_fail_stop_uses_panic_for_observation_not_production_recovery": True,
        "normal_context_callback_and_return_checks_are_production_code": True,
        "callback_executed": result is not None and (test is None or test == "actual_callback_error_is_returned_only_after_the_slot_is_closed"),
        "actual_closed_observer_executed": result is not None and test is None,
        "native_maintenance_trampoline_executed": False,
        "hardware_page_permission_enforcement": False,
        "hardware_tlb_completion": False,
        "actual_canonical_ledger_lifecycle_executed": False,
        "actual_copy_fragment_or_table_with_descriptors_executed": False,
        "guest_execution": False,
        "input_sha256": hashes,
        "executed_maintenance_sha256": digest(maintenance_source.encode()),
        "executed_window_path_sha256": digest(path_source.encode()),
        "extracted_alias_methods_sha256": digest(alias_methods.encode()),
        "path_observer_sha256": digest(PATH_OBSERVER.encode()),
        "harness_sha256": digest(source.encode()),
        "dependencies": metadata, "compile_command": command,
        "compile_exit": compiled.returncode,
        "run_command": None if result is None else run_command,
        "run_exit": None if result is None else result.returncode,
        "inputs_unchanged_during_execution": hashes == input_hashes(),
    }
    (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if compiled.returncode:
        raise AssertionError(compiled.stdout + compiled.stderr)
    return result


class ChromiumWindowMaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-window-maintenance-")
        cls.folder = Path(os.environ.get("CYX_WINDOW_MAINTENANCE_EVIDENCE_DIR", cls.temporary.name))
        cls.folder.mkdir(parents=True, exist_ok=True)
        cls.dependencies = tables.build_dependencies(cls.folder)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_actual_maintenance_rust_and_full_path_validator(self):
        result = execute(self.folder / "actual", self.dependencies)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for test in (
            "one_full_path_check_per_slot_transition",
            "both_exchange_returns_recheck_context_aliases_paths_and_live_slots",
            "actual_slots_open_and_close_only_the_selected_entry_in_normal_context",
            "actual_callback_error_is_returned_only_after_the_slot_is_closed",
            "actual_wrong_normal_root_is_rejected_before_exchange",
            "actual_invalid_slot_is_rejected_before_exchange",
            "actual_context_requires_registered_cpu_empty_root_masked_daif_and_fixed_tcr",
            "actual_descriptor_rights_and_range_are_checked_before_exchange",
            "actual_busy_slots_are_not_stolen_or_silently_closed",
            "actual_reentry_stops_without_replaying_or_reclaiming_outer_lease",
            "actual_callback_context_or_cpu_change_stops_before_false_retirement",
            "actual_closed_observes_context_paths_and_both_slots_without_repair",
            "actual_all_seven_control_pages_require_both_exact_readonly_aliases",
            "every_single_word_change_outside_the_two_live_slots_is_rejected",
            "dense_common_roots_match_by_position_across_the_two_special_links",
            "paired_descriptor_boundaries_preserve_both_words_and_reject_matching_faults",
            "callback_corruption_stops_before_the_second_exchange",
            "callback_alias_changes_are_detected_with_unchanged_geometry",
            "actual_bridge_and_maintenance_links_reject_extra_or_foreign_paths",
            "actual_maintenance_pages_must_be_distinct_aligned_and_statically_bounded",
        ):
            self.assertIn("machine::tests::" + test + " ... ok", result.stdout)

    def test_negative_control_callback_error_cannot_skip_close(self):
        source = MAINTENANCE.read_text()
        original = "let result = operation();"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, original + "\n    if true { return Ok(result); } // negative: return before close")
        result = execute(self.folder / "negative-skip-close", self.dependencies,
            maintenance_source=mutant, variant="negative-skip-close",
            test="actual_callback_error_is_returned_only_after_the_slot_is_closed")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("callback error must not escape before slot retirement", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_wrong_normal_root_rejection_is_exercised(self):
        source = MAINTENANCE.read_text()
        original = "|| self.ttbr1 != path.root()"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "|| false // negative: omit the normal root identity")
        result = execute(self.folder / "negative-wrong-root", self.dependencies,
            maintenance_source=mutant, variant="negative-wrong-root",
            test="actual_wrong_normal_root_is_rejected_before_exchange")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("wrong normal root must be rejected before exchange", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_invalid_slot_rejection_is_exercised(self):
        source = MAINTENANCE.read_text()
        original = "if index != window_path::COPY_SLOT && index != window_path::TABLE_SLOT {"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "if false { // negative: omit the two-slot bound")
        result = execute(self.folder / "negative-invalid-slot", self.dependencies,
            maintenance_source=mutant, variant="negative-invalid-slot",
            test="actual_invalid_slot_is_rejected_before_exchange")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("invalid maintenance slot must be rejected before exchange", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)


class LinkedNegativeControlIdentityTests(unittest.TestCase):
    def test_exact_control_sets_and_fail_closed_receipts(self):
        from copy import deepcopy
        from tools.chromium_window_maintenance_ci import verify_negative_controls

        base = (
            "readonly-range-omits-last-maintenance-leaf",
            "bridge-array-loses-one-cpu-page", "bootstrap-exceeds-identity-page",
            "ram-mapping-overlaps-maintenance-reservation",
        )
        transition = (
            "missing-entry-tlbi", "missing-exit-tlbi", "missing-local-tlbi-completion",
            "restore-maintenance-instead-of-normal-root", "write-neighbor-descriptor",
            "conflict-branch-skips-cleanup",
        )
        for present in (False, True):
            names = base + (transition if present else ())
            receipt = {
                "transition": {"present": present},
                "negative_controls": {
                    "scope": "ACTUAL_ELF_CHECKER_NEGATIVE_CONTROLS_NOT_GUEST_EXECUTION",
                    "passed": len(names),
                    "cases": [{"name": name, "guest_execution": False,
                               "stale_disassembly_used": False, "rejection": "fixture rejection"}
                              for name in names],
                },
            }
            self.assertEqual(verify_negative_controls(receipt), len(names))
            for variant in ("missing", "duplicate", "unknown", "count", "guest", "stale", "empty", "scope"):
                changed = deepcopy(receipt)
                controls = changed["negative_controls"]
                if variant == "missing":
                    controls["cases"].pop()
                elif variant == "duplicate":
                    controls["cases"][-1] = deepcopy(controls["cases"][0])
                elif variant == "unknown":
                    controls["cases"][-1]["name"] = "unregistered"
                elif variant == "count":
                    controls["passed"] -= 1
                elif variant == "guest":
                    controls["cases"][0]["guest_execution"] = True
                elif variant == "stale":
                    controls["cases"][0]["stale_disassembly_used"] = True
                elif variant == "empty":
                    controls["cases"][0]["rejection"] = ""
                elif variant == "scope":
                    controls["scope"] = "RUNTIME_QEMU"
                with self.subTest(present=present, variant=variant), self.assertRaises(ValueError):
                    verify_negative_controls(changed)


if __name__ == "__main__":
    unittest.main()
