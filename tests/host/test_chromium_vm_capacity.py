"""Finite VM deployment configuration, independent of browser acceptance."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from tools import chromium_va_layout as layout


ROOT = Path(__file__).resolve().parents[2]


def candidate():
    return json.loads((ROOT / "ports/chromium/vm_capacity.json").read_text())


class CapacityTests(unittest.TestCase):
    def resolved(self, value=None):
        return layout.evaluate_capacity(candidate() if value is None else value,
                                        hardware_pool_pages=256,
                                        actual_metadata_bytes=48 * 1024)

    def test_unbound_runtime_inputs_do_not_become_zero_or_unlimited(self):
        result = layout.evaluate_capacity(candidate())
        self.assertEqual(result["status"], "BLOCKED_RUNTIME_BINDING")
        self.assertEqual(result["unbound"], ["hardware.pool_pages", "actual_metadata_bytes"])
        self.assertFalse(result["native_ready"])

    def test_bound_slice_preserves_independent_supply_for_completion(self):
        result = self.resolved()
        self.assertEqual(result["status"], "BOUNDED_CAPACITY_VALID")
        self.assertEqual(result["ordinary_receipts"], 48)
        self.assertEqual(result["completion_receipts"], 16)
        self.assertEqual(result["deployment"]["vm"]["virtual_pages"], (256 << 30) // 4096)
        self.assertEqual(result["deployment"]["vm"]["committed_pages"], 16)
        self.assertFalse(result["native_ready"])
        self.assertEqual(result["browser_workload_capacity"], "UNBOUND")

    def test_each_dimension_and_each_structural_capacity_is_checked(self):
        for key in ("virtual_pages", "committed_pages", "page_table_pages", "metadata_bytes"):
            with self.subTest(dimension=key):
                value = candidate()
                value["deployment"]["vm"][key] = value["implementation"]["vm"][key] + 1
                with self.assertRaises(layout.LayoutError):
                    self.resolved(value)
        for key in ("region_slots", "sparse_pages", "receipt_slots", "transition_pages",
                    "backing_objects", "mapping_references"):
            with self.subTest(capacity=key):
                value = candidate()
                value["deployment"][key] = value["implementation"][key] + 1
                with self.assertRaises(layout.LayoutError):
                    self.resolved(value)

    def test_completion_supply_and_real_metadata_cannot_be_overcommitted(self):
        for reserve in (0, 7, 64, 65):
            with self.subTest(reserve=reserve):
                value = candidate()
                value["deployment"]["completion_receipts"] = reserve
                with self.assertRaises(layout.LayoutError):
                    self.resolved(value)
        with self.assertRaises(layout.LayoutError):
            layout.evaluate_capacity(candidate(), hardware_pool_pages=256,
                                     actual_metadata_bytes=64 * 1024 + 1)
        with self.assertRaises(layout.LayoutError):
            layout.evaluate_capacity(candidate(), hardware_pool_pages=138,
                                     actual_metadata_bytes=48 * 1024)

    def test_sparse_page_counts_above_u16_are_representable(self):
        # T13 option-A prerequisite: the measured V4 content_shell entry span
        # is 86,987 pages and the startup closure 93,803. A u16 mirror could
        # not name those deployment budgets; the JSON contract now tracks the
        # widened u32 representation without changing any existing profile.
        for pages in (65535, 65536, 86987, 93803, 99218):
            with self.subTest(sparse_pages=pages):
                value = candidate()
                value["implementation"]["sparse_pages"] = pages
                value["deployment"]["sparse_pages"] = pages
                result = self.resolved(value)
                self.assertEqual(result["status"], "BOUNDED_CAPACITY_VALID")
                self.assertEqual(result["deployment"]["sparse_pages"], pages)
        value = candidate()
        value["implementation"]["sparse_pages"] = 1 << 32
        value["deployment"]["sparse_pages"] = 1 << 32
        with self.assertRaises(layout.LayoutError):
            self.resolved(value)

    def test_required_v8_reservation_cannot_be_replaced_by_a_smaller_number(self):
        for required in (0, 128 << 30, 1376 << 30):
            with self.subTest(required=required):
                value = candidate()
                value["deployment"]["required_reservation_bytes"] = required
                with self.assertRaises(layout.LayoutError):
                    self.resolved(value)

    def test_nonfinite_and_ambiguous_values_are_rejected(self):
        for bad in (None, True, -1, 0, 1 << 64, "UNBOUND"):
            with self.subTest(value=bad):
                value = candidate()
                value["deployment"]["vm"]["virtual_pages"] = bad
                with self.assertRaises(layout.LayoutError):
                    self.resolved(value)
        value = candidate()
        value["hardware"]["page_bytes"] = 16384
        with self.assertRaises(layout.LayoutError):
            self.resolved(value)

    def test_input_is_unchanged_and_json_pass_cannot_grant_runtime(self):
        value = candidate()
        before = deepcopy(value)
        self.resolved(value)
        self.assertEqual(value, before)
        value["native_ready"] = True
        with self.assertRaises(layout.LayoutError):
            self.resolved(value)

    def test_capacity_source_must_be_present_and_digest_bound(self):
        with tempfile.TemporaryDirectory(prefix="cyx-vm-capacity-source-") as folder:
            root = Path(folder)
            (root / "capacity.json").write_text(json.dumps(candidate()))
            contract = SimpleNamespace(path=root / "lock.json")
            with self.assertRaisesRegex(layout.LayoutError, "source binding"):
                layout.load_capacity(contract, {})
            with self.assertRaisesRegex(layout.LayoutError, "digest mismatch"):
                layout.load_capacity(contract, {"bounded_vm_capacity": {
                    "path": "capacity.json", "sha256": "0" * 64}})

    def test_actual_rust_capacity_contract_and_json_agree(self):
        core = ROOT / "crates/kernel-core/src/security/memory"
        value = candidate()
        source = '''
#![allow(dead_code)]
mod control_plane {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Identity { pub id: u64, pub generation: u64 }
    impl Identity { pub fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }
}
mod security {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error { Invalid, Unauthorized, Stale, Capacity, Exhausted, Busy, Conflict, Unknown }
    pub mod memory {
        pub const PAGE_SIZE: u64 = 4096;
        #[path = "BUDGET"] pub mod vm_budget;
        #[path = "CAPACITY"] pub mod vm_capacity;
    }
}
'''.replace("BUDGET", str(core / "vm_budget.rs")).replace("CAPACITY", str(core / "vm_capacity.rs"))
        assertions = []
        for field, number in value["deployment"]["vm"].items():
            assertions.append(f"assert_eq!(profile.vm.{field}, {number});")
        for field in ("revision", "region_slots", "sparse_pages", "receipt_slots",
                      "completion_receipts", "transition_pages", "backing_objects",
                      "mapping_references", "required_reservation_bytes"):
            assertions.append(f"assert_eq!(profile.{field}, {value['deployment'][field]});")
        source += '''
#[test]
fn compiled_profile_matches_json() {
    let profile = security::memory::vm_capacity::DeploymentProfile::bounded_trial_v1();
    ASSERTIONS
}
'''.replace("ASSERTIONS", "\n    ".join(assertions))
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-vm-capacity-") as folder:
            path = Path(folder)
            (path / "test.rs").write_text(source)
            build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "test.rs"),
                                    "-o", str(path / "tests")], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(path / "tests"), "--nocapture"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
