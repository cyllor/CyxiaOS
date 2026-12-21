"""T13 V4 capacity revision model: arithmetic, budget deltas and negative controls.

The model is offline arithmetic only. It must not change a V4 bound, a compiled
profile, a gate or the four residual NATIVE blockers.
"""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import chromium_browser_image as image
from tools import chromium_v4_capacity as model

ROOT = Path(__file__).resolve().parents[2]
LOWER_BOUND = ROOT / "ports/chromium/v4_lower_bound_content_shell.json"


class LowerBoundTests(unittest.TestCase):
    def setUp(self):
        self.doc = model.load(LOWER_BOUND)

    def test_pinned_measurement_is_content_shell_only_and_consistent(self):
        doc = self.doc
        pkg = doc["package"]
        self.assertEqual(doc["status"], "MEASURED_LOWER_BOUND_ONLY")
        self.assertEqual(doc["authority"], "NONE")
        self.assertEqual(doc["provenance"]["full_product_measured"], False)
        self.assertEqual(doc["provenance"]["rss_measured"], False)
        self.assertEqual(doc["provenance"]["closure_sha256"],
                         "516200a8cd09e56ec166ca083c47fd6c5c4651650263764305926295d7a1cd3a")
        # The exact T07/measurements.json content_shell lower bound.
        self.assertEqual(pkg["non_elf_assets"], 10)
        self.assertEqual(pkg["distinct_startup_elf"], 62)
        self.assertEqual(pkg["distinct_startup_bytes"], 554507128)
        self.assertEqual(pkg["entry_load_span_pages"], 86987)
        self.assertEqual(pkg["startup_distinct_load_span_pages"], 93803)
        self.assertEqual(pkg["all_elf_span_pages_path_sum"], 99218)
        self.assertEqual(pkg["entry_leaves_2mib"], 170)
        self.assertEqual(pkg["all_elf_leaves_2mib_upper_bound"], 246)
        self.assertEqual(pkg["verified_paths"], 77)
        self.assertEqual(pkg["package_elf_paths"], 67)
        self.assertEqual(pkg["package_bytes"], 606204847)

    def test_derived_container_manifest_and_table_minimums(self):
        derived = model.derive(self.doc)
        self.assertEqual(derived["parts"],
                         {"entry": 64, "startup": 67, "all_elf": 70, "all_elf_plus_assets": 73})
        self.assertEqual(derived["g1_part_limit_floor"], 73)
        self.assertEqual(derived["g1_file_client_grant_bytes"]["all_elf_plus_assets"], 73 * 64)
        self.assertEqual(derived["manifest_bytes"],
                         {"startup_distinct_elf": 10048, "package_elf_paths": 10848,
                          "elf_plus_asset_records": 12448})
        table = derived["page_table"]
        self.assertEqual(table["entry_leaves_2mib"], 170)
        self.assertEqual(table["all_elf_leaves_2mib_upper_bound"], 246)
        self.assertEqual(table["dynamic_nodes"]["entry_floor"], 171)
        self.assertEqual(table["dynamic_nodes"]["all_elf_floor"], 247)
        self.assertEqual(table["dynamic_nodes"]["all_elf_worst"], 313)
        self.assertEqual(table["owner_table_pages"]["entry_floor"], 176)
        self.assertEqual(table["group_table_pages"]["all_elf_floor"], 257)
        self.assertEqual(table["shortfall"],
                         {"table_path_slots_vs_entry_floor": 53,
                          "page_table_pages_vs_entry_floor": 53,
                          "group_table_pages_vs_all_elf_floor": 129})
        self.assertEqual(derived["region_slots_floor"], 69)
        self.assertEqual(derived["per_object_metadata_bytes"], 2056)
        self.assertEqual(derived["object_floor"], 67)
        self.assertEqual(derived["leases_at_object_floor"], 29488)

    def test_v4_bounds_are_unchanged_and_still_reject_the_lower_bound(self):
        limits = self.doc["v4_limits"]
        self.assertEqual(limits["non_elf_assets"], 0)
        self.assertEqual(limits["distinct_startup_elf"], image.BROWSER_IMAGE_OBJECTS)
        self.assertEqual(limits["distinct_startup_bytes"],
                         image.MAX_FILE_PARTS * image.MAX_CONTAINER_BYTES)
        self.assertEqual(limits["entry_load_span_pages"], image.BROWSER_IMAGE_PAGES)
        # Every measured V4 lower bound still exceeds the unchanged current cap.
        for name in ("non_elf_assets", "distinct_startup_elf",
                     "distinct_startup_bytes", "entry_load_span_pages"):
            self.assertGreater(self.doc["package"][name], limits[name])
        self.assertEqual(self.doc["kernel_baseline"]["layout_exit"], 2)
        self.assertEqual(len(self.doc["kernel_baseline"]["blockers"]), 4)


class BudgetProjectionTests(unittest.TestCase):
    def setUp(self):
        self.doc = model.load(LOWER_BOUND)
        self.result = model.report(self.doc)

    def test_page_state_projection_matches_the_dossier_arithmetic(self):
        rows = {row["page_slots"]: row for row in self.result["page_state_projection"]}
        expected = {
            86987: (3669732, 4246345, 3656521),
            93803: (3969636, 4546249, 3956425),
            99218: (4207896, 4784509, 4194685),
        }
        for slots, (added, used, over) in expected.items():
            row = rows[slots]
            self.assertEqual(row["added_bytes"]["page_states"], added)
            self.assertEqual(row["kernel_metadata_used"], used)
            self.assertEqual(row["over_by_bytes"], over)
            self.assertEqual(row["over_by_bytes"], used - 589824)
            self.assertFalse(row["fits_current_gate"])

    def test_current_headroom_is_only_13211_bytes(self):
        baseline = self.result["baseline_budget"]
        self.assertEqual(baseline["kernel_metadata"]["used"], 576613)
        self.assertEqual(baseline["kernel_metadata"]["limit"], 589824)
        self.assertEqual(baseline["kernel_metadata"]["headroom"], 13211)
        self.assertEqual(baseline["vm_metadata"]["used"], 261320)
        self.assertEqual(baseline["vm_metadata"]["limit"], 458752)
        self.assertEqual(baseline["vm_metadata"]["headroom"], 197432)

    def test_small_table_raise_fits_but_group_budget_still_blocks_it(self):
        rows = {row["label"]: row for row in self.result["table_node_projection"]}
        entry = rows["table_nodes_to_entry_floor"]
        self.assertEqual(entry["table_path_slots"], 171)
        self.assertEqual(entry["added_total_bytes"], 53 * 160)
        self.assertEqual(entry["kernel_metadata_used"], 585093)
        self.assertTrue(entry["fits_current_gate"])
        # ... yet the signed group table budget (128) and owner limit (123) are
        # below the 181/176 pages the entry floor requires, so the slots are
        # unusable until the signed SecurityProfile and table budget change.
        table = self.result["derived_requirements"]["page_table"]
        self.assertLess(table["current"]["group_table_pages"],
                        table["group_table_pages"]["entry_floor"])
        self.assertLess(table["current"]["page_table_pages"],
                        table["owner_table_pages"]["entry_floor"])

    def test_table_and_region_raises_exceed_headroom(self):
        rows = {row["label"]: row for row in self.result["table_node_projection"]}
        all_elf = rows["table_nodes_to_all_elf_floor"]
        self.assertEqual(all_elf["table_path_slots"], 247)
        self.assertEqual(all_elf["added_bytes"]["table_nodes"], (247 - 118) * 160)
        self.assertEqual(all_elf["kernel_metadata_used"], 597253)
        self.assertEqual(all_elf["over_by_bytes"], 7429)
        region = next(row for row in self.result["region_projection"]
                      if row["label"] == "regions_to_floor")
        self.assertEqual(region["region_slots"], 69)
        self.assertEqual(region["added_bytes"]["region_rows"], 5 * 528)
        region128 = next(row for row in self.result["region_projection"]
                         if row["label"] == "regions_to_provisional")
        self.assertEqual(region128["added_bytes"]["region_rows"], 64 * 528)
        self.assertEqual(region128["kernel_metadata_used"], 610405)
        self.assertEqual(region128["over_by_bytes"], 20581)

    def test_object_raise_cost_matches_measured_per_object_bytes(self):
        rows = {row["label"]: row for row in self.result["object_projection"]}
        floor = rows["objects_to_floor"]
        self.assertEqual(floor["object_slots"], 67)
        self.assertEqual(floor["added_bytes"]["object_state"], 59 * 2056)
        self.assertEqual(floor["kernel_metadata_used"], 697917)
        self.assertEqual(floor["over_by_bytes"], 108093)
        self.assertFalse(floor["fits_current_gate"])
        # 8 -> 67 raises the lease guard from 4,096 to at least 29,488 B.
        self.assertEqual(self.result["derived_requirements"]["leases_at_object_floor"], 29488)
        self.assertEqual(self.result["derived_requirements"]["lease_metadata_guard_floor"], 29696)
        self.assertGreater(self.result["derived_requirements"]["lease_metadata_guard_floor"], 4096)

    def test_combined_scenarios_and_verdict(self):
        rows = {row["label"]: row for row in self.result["combined_projection"]}
        entry = rows["content_shell_entry_span_plus_structures_and_objects"]
        self.assertEqual(entry["added_total_bytes"], 3857148)
        self.assertEqual(entry["kernel_metadata_used"], 4433761)
        self.assertEqual(entry["over_by_bytes"], 3843937)
        all_elf = rows["content_shell_all_elf_sum_plus_structures_and_objects"]
        self.assertEqual(all_elf["kernel_metadata_used"], 4971925)
        structural = rows["structural_and_objects_no_page_state_change"]
        self.assertEqual(structural["kernel_metadata_used"], 789637)
        self.assertEqual(structural["over_by_bytes"], 199813)
        verdict = self.result["verdict"]
        self.assertEqual(verdict["code"], "REQUIRES_OWNER_BUDGET_DECISION")
        self.assertEqual(verdict["current_headroom_bytes"], 13211)
        self.assertEqual(verdict["control_pool_reallocation_needed_kib_at_least"], 3754)
        self.assertEqual(verdict["control_pool_reallocation_needed_kib_if_all_elf"], 4280)
        self.assertTrue(verdict["full_chrome_measurement_required_before_final_bounds"])

    def test_provisional_envelope_is_flagged_not_admitted_and_not_applied(self):
        env = self.result["provisional_envelope"]
        self.assertEqual(env["status"], "PROVISIONAL_ROUNDED_LOWER_BOUND_NOT_ADMITTED")
        self.assertFalse(env["admissible"])
        self.assertTrue(env["not_a_substitute_for_full_chrome_measurement"])
        values = env["values"]
        self.assertEqual(values["non_elf_assets"], 16)
        self.assertEqual(values["distinct_startup_elf"], 80)
        self.assertEqual(values["distinct_startup_bytes"], 576 * 1024 * 1024)
        self.assertEqual(values["entry_load_span_pages"], 87040)
        self.assertEqual(values["manifest_vm_pages"], 94208)
        self.assertEqual(values["all_object_span_pages"], 99328)
        self.assertEqual(values["table_path_slots"], 320)
        self.assertEqual(values["page_table_pages"], 325)
        self.assertEqual(values["group_table_pages"], 330)
        self.assertEqual(values["region_slots"], 128)
        self.assertEqual(values["objects"], 80)
        self.assertEqual(values["max_file_parts"], 73)
        # Nothing was written into the actual V4 limits or the compiled profile.
        self.assertEqual(self.result["measured_lower_bound"]["entry_load_span_pages"], 86987)
        self.assertEqual(self.doc["v4_limits"]["distinct_startup_bytes"], 268435456)
        self.assertEqual(self.result["baseline_budget"]["layout_exit"], 2)

    def test_four_native_blockers_stay_residual(self):
        self.assertEqual(self.result["residual_blockers"], [
            "BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND",
            "NATIVE_LINUX_VM_CONTRACT_UNBOUND",
            "NATIVE_PROCESS_SANDBOX_UNBOUND",
            "NATIVE_JIT_PUBLICATION_UNBOUND",
        ])
        self.assertEqual(self.result["status"], "MODEL_ONLY_NOT_ADMISSION")
        self.assertEqual(self.result["authority"], "NONE")


class NegativeControlTests(unittest.TestCase):
    def setUp(self):
        self.doc = model.load(LOWER_BOUND)

    def bad(self, mutate):
        value = deepcopy(self.doc)
        mutate(value)
        with self.assertRaises(model.CapacityModelError):
            model.validate(value)

    def test_inconsistent_measurements_are_rejected(self):
        self.bad(lambda d: d["package"].__setitem__("entry_load_span_pages", 93804))
        self.bad(lambda d: d["package"].__setitem__("entry_leaves_2mib", 169))
        self.bad(lambda d: d["package"].__setitem__("entry_bytes",
                                                    d["package"]["package_bytes"] + 1))
        self.bad(lambda d: d["package"].__setitem__("non_elf_assets", 11))
        self.bad(lambda d: d["package"].__setitem__("distinct_startup_elf", 61))
        self.bad(lambda d: d["measured_struct_bytes"].__setitem__("page_state_row", 43))
        self.bad(lambda d: d["kernel_baseline"].__setitem__("vm_metadata_used", 261319))
        self.bad(lambda d: d["kernel_baseline"].__setitem__("kernel_metadata_used", 589825))
        self.bad(lambda d: d["kernel_baseline"].__setitem__("blockers",
                                                            d["kernel_baseline"]["blockers"][:3]))
        self.bad(lambda d: d["kernel_baseline"].__setitem__("object_limit", 16))
        self.bad(lambda d: d["measured_struct_bytes"].__setitem__("leases_at_8_slots", 3520))

    def test_overclaims_and_type_confusion_are_rejected(self):
        self.bad(lambda d: d["provenance"].__setitem__("full_product_measured", True))
        self.bad(lambda d: d["provenance"].__setitem__("rss_measured", True))
        self.bad(lambda d: d.__setitem__("authority", "OWNER"))
        self.bad(lambda d: d.__setitem__("status", "APPROVED"))
        self.bad(lambda d: d["package"].__setitem__("entry", "/app/out/CyxiaOSArm64/chrome"))
        self.bad(lambda d: d["package"].__setitem__("entry_load_span_pages", True))
        self.bad(lambda d: d["package"].__setitem__("entry_load_span_pages", -1))
        self.bad(lambda d: d["package"].__setitem__("entry_load_span_pages", "86987"))
        self.bad(lambda d: d["package"].__setitem__("entry_load_span_pages", None))


class CliTests(unittest.TestCase):
    def test_check_and_report_cli_are_side_effect_free(self):
        check = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/chromium_v4_capacity.py"), "--check"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(check.stdout, "")
        with tempfile.TemporaryDirectory(prefix="cyx-v4-cap-") as folder:
            output = Path(folder) / "model.json"
            run = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/chromium_v4_capacity.py"),
                 "--output", str(output)],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads(output.read_text())
        self.assertEqual(report["status"], "MODEL_ONLY_NOT_ADMISSION")
        self.assertEqual(report["authority"], "NONE")
        self.assertEqual(report["verdict"]["code"], "REQUIRES_OWNER_BUDGET_DECISION")
        self.assertEqual(len(report["residual_blockers"]), 4)


if __name__ == "__main__":
    unittest.main()
