"""Bounded browser-layout and four-dimensional native admission contracts.

The Rust tests execute the production no_std modules with only Identity/Error
type seams. They are not target PTE, hardware guard or browser runtime proof.
"""
from copy import deepcopy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import chromium_va_layout as layout
from doctor import RUST_BIN, env


class BrowserLayoutTests(unittest.TestCase):
    def test_complete_trial_partitions_user_space_and_preserves_v8_guards(self):
        report = layout.evaluate_trial_layout(layout.browser_trial_v1())
        self.assertEqual(report["status"], "BOUNDED_TRIAL_LAYOUT_VALID")
        self.assertFalse(report["native_ready"])
        self.assertEqual(report["virtual_reservation_bytes"], 256 << 30)
        self.assertEqual(report["guard_each_bytes"], 64 << 30)
        self.assertEqual(report["pointer_cage_counted_separately"], False)
        self.assertEqual(report["covered_user_va_bytes"], 512 << 30)

    def test_missing_mapping_class_or_overlapping_ranges_are_rejected(self):
        for change in ("missing", "overlap", "gap", "unaligned", "overflow", "guard"):
            with self.subTest(change=change):
                candidate = deepcopy(layout.browser_trial_v1())
                if change == "missing":
                    candidate["regions"].pop(8)
                elif change == "overlap":
                    candidate["regions"][8]["range"][0] -= 4096
                elif change == "gap":
                    candidate["regions"][8]["range"][0] += 4096
                elif change == "unaligned":
                    candidate["regions"][8]["range"][1] -= 1
                elif change == "overflow":
                    candidate["regions"][-1]["range"][1] = 1 << 64
                else:
                    candidate["v8"]["sandbox"][0] -= 4096
                with self.assertRaises(layout.LayoutError):
                    layout.evaluate_trial_layout(candidate)

    def test_trial_is_not_a_production_profile_or_measured_budget(self):
        value = layout.evaluate_trial_layout(layout.browser_trial_v1())
        self.assertEqual(value["aslr"], "FIXED_LAYOUT_FOR_BOUNDED_TRIAL_ONLY")
        self.assertEqual(value["target_runtime"], "NOT_RUN")
        self.assertEqual(value["budget_dimensions"], [
            "virtual_pages", "committed_pages", "page_table_pages", "metadata_bytes"])
        candidate = layout.browser_trial_v1()
        candidate["status"] = "PRODUCTION_READY"
        with self.assertRaises(layout.LayoutError):
            layout.evaluate_trial_layout(candidate)

    def test_actual_core_layout_and_budget_modules(self):
        core = ROOT / "crates/kernel-core/src/security/memory"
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
        #[path = "LAYOUT"] pub mod browser_layout;
        #[path = "BUDGET"] pub mod vm_budget;
    }
}
'''.replace("LAYOUT", str(core / "browser_layout.rs")).replace("BUDGET", str(core / "vm_budget.rs"))
        expected = layout.browser_trial_v1()
        pairs = ",".join(f"({region['range'][0]}u64,{region['range'][1]}u64)"
                         for region in expected["regions"])
        source += '''
#[test]
fn compiled_core_geometry_matches_python_trial() {
    let actual = security::memory::browser_layout::BrowserLayout::trial_v1();
    let expected = [PAIRS];
    for (region, (start, end)) in actual.regions().iter().zip(expected) {
        assert_eq!((region.range.start, region.range.end), (start, end));
    }
}
'''.replace("PAIRS", pairs)
        with tempfile.TemporaryDirectory(prefix="cyx-browser-vm-") as folder:
            path = Path(folder)
            (path / "test.rs").write_text(source)
            rustc = os.environ.get("RUSTC", str(RUST_BIN / "rustc"))
            built = subprocess.run([rustc, "--edition=2024", "--test", str(path / "test.rs"),
                                    "-o", str(path / "tests")], env=env(), capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run = subprocess.run([str(path / "tests"), "--nocapture"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
