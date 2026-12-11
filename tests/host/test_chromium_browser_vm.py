"""Bounded browser-layout and four-dimensional native admission contracts.

The Rust tests execute the production no_std modules with only Identity/Error
type seams. They are not target PTE, hardware guard or browser runtime proof.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import chromium_va_layout as layout
from doctor import RUST_BIN, env
from tests.host.test_chromium_sdk import image


class BrowserLayoutTests(unittest.TestCase):
    def test_real_elf_mapping_geometry_keeps_default_layout_check_status(self):
        command = [sys.executable, str(ROOT / "tools/chromium_port.py"), "layout-check"]
        plain = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(plain.returncode, 2, plain.stderr)
        self.assertNotIn("process_elf_geometry", json.loads(plain.stdout))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arm64.so"
            path.write_bytes(image())
            for role in layout.PROCESS_CLASSES:
                with self.subTest(role=role):
                    result = subprocess.run(command + ["--process-class", role,
                        "--elf-map", "image-loader", hex((16 << 30) - 4096), str(path),
                        "--elf-map", "libc", hex(16 << 30), str(path)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    report = json.loads(result.stdout)
                    geometry = report.pop("process_elf_geometry")
                    self.assertEqual(report, json.loads(plain.stdout))
                    self.assertEqual(geometry["status"], "ELF_GEOMETRY_FITS")
                    self.assertFalse(geometry["native_ready"])
                    self.assertEqual([obj["load_pages"] for obj in geometry["objects"]], [1, 1])

    def test_elf_mapping_rejects_wrong_window_alignment_and_overlapping_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aarch64.elf"
            raw = bytearray(image())
            struct.pack_into("<Q", raw, 64 + 48, 65536)  # First PT_LOAD p_align.
            path.write_bytes(raw)
            valid = ("image-loader", hex(4 << 30), path)
            for mappings, error in [
                ([("libc", hex(4 << 30), path)], "exceeds libc"),
                ([("image-loader", hex(16 << 30), path)], "exceeds image-loader"),
                ([("image-loader", hex((4 << 30) + 1), path)], "page aligned"),
                ([("image-loader", hex((4 << 30) + 4096), path)], "PT_LOAD alignment"),
                ([valid, valid], "Overlapping PT_LOAD pages"),
                ([("reserved", hex(4 << 30), path)], "ELF purpose"),
            ]:
                with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                    layout.check_process_elf_mappings("v8-host", mappings)
            path.write_bytes(image(machine=62))
            with self.assertRaisesRegex(ValueError, "AArch64"):
                layout.check_process_elf_mappings("service", [valid])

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

    def test_compiled_candidate_modules_match_python(self):
        """Compile the real ProcessLayout/ASLR/budget candidates and bind them
        to the Python host checker. Runs the modules' own bounded unit tests as
        well; this is compiled-source evidence, not target PTE/runtime proof."""
        import shutil
        core = ROOT / "crates/kernel-core/src/security/memory"
        placement_dir = ROOT / "crates/kernel-core/src/control_plane/pie_image_v0199"
        # The test functions are appended to `tree`; the module tree itself is
        # materialized as a real directory layout below so file-based submodules
        # (virtual_ranges/tests.rs, placement/geometry_tests.rs) resolve.
        tree = ""

        def pairs(name):
            candidate = layout.process_layout_candidate(name)
            return ",".join(f'("{r["purpose"]}",{r["range"][0]}u64,{r["range"][1]}u64)'
                            for r in candidate["regions"])

        policy = layout.aslr_policy()
        tree += '''
#[test]
fn compiled_process_layout_matches_python_candidate() {
    use security::memory::browser_layout::{ProcessClass, ProcessLayout, Purpose};
    fn name(p: Purpose) -> &'static str {
        match p {
            Purpose::Reserved => "reserved",
            Purpose::ImageLoader => "image-loader",
            Purpose::Libc => "libc",
            Purpose::JitCode => "jit-code",
            Purpose::PointerTables => "pointer-tables",
            Purpose::V8Reservation => "v8-reservation",
            Purpose::Anonymous => "anonymous",
            Purpose::File => "file",
            Purpose::SharedIpc => "shared-ipc",
            Purpose::ThreadStacks => "thread-stacks",
            Purpose::MainStack => "main-stack",
        }
    }
    let host: &[(&str, u64, u64)] = &[HOST_PAIRS];
    let service: &[(&str, u64, u64)] = &[SERVICE_PAIRS];
    for (class, expected) in [(ProcessClass::V8Host, host), (ProcessClass::Service, service)] {
        let actual = ProcessLayout::candidate(class);
        actual.validate().unwrap();
        assert_eq!(actual.regions().len(), expected.len());
        for (region, (purpose, start, end)) in actual.regions().iter().zip(expected) {
            assert_eq!(name(region.purpose), *purpose);
            assert_eq!((region.range.start, region.range.end), (*start, *end));
        }
    }
    assert_eq!(ProcessLayout::candidate(ProcessClass::V8Host).v8(),
               Some(security::memory::browser_layout::BrowserLayout::trial_v1().v8()));
    assert_eq!(ProcessLayout::candidate(ProcessClass::Service).v8(), None);
}

#[test]
fn compiled_aslr_constants_match_python_policy() {
    use security::memory::virtual_ranges as vr;
    use control_plane::pie_image_v0199::placement as pl;
    assert_eq!(vr::MAX_ASLR_ATTEMPTS, PY_MAX);
    assert_eq!(vr::MIN_ASLR_DISTINCT_DRAWS, PY_MIN_DRAW);
    assert_eq!(vr::MIN_ASLR_SLOTS, PY_MIN_SLOTS);
    assert_eq!(pl::MAX_RANDOM_ATTEMPTS, PY_MAX);
    assert_eq!(pl::MIN_ASLR_DISTINCT_DRAWS, PY_MIN_DRAW);
    assert_eq!(pl::MIN_ASLR_PLACEMENT_SLOTS, PY_MIN_SLOTS);
}

#[test]
fn compiled_randomized_fit_fails_closed_and_never_falls_back() {
    use security::memory::virtual_ranges::{first_fit, randomized_fit, VirtualReservation};
    let d = |w: u64| w.to_le_bytes();
    let empty: [Option<VirtualReservation<2>>; 0] = [];
    assert_eq!(randomized_fit(16, 4, 4, &[d(0), d(1)], &empty), Ok(0));
    assert_eq!(randomized_fit(16, 4, 4, &[], &empty), Err(security::Error::Exhausted));
    assert_eq!(randomized_fit(16, 4, 4, &[d(0)], &empty), Err(security::Error::Exhausted));
    assert_eq!(randomized_fit(16, 4, 4, &[d(1); 16], &empty), Err(security::Error::Exhausted));
    assert_eq!(randomized_fit(4, 4, 4, &[d(0), d(1)], &empty), Err(security::Error::Exhausted));
    let regions = [Some(VirtualReservation::<2>::new(0, 8).unwrap())];
    assert_eq!(randomized_fit(16, 4, 4, &[d(0), d(2)], &regions), Ok(8));
    assert_eq!(randomized_fit(16, 4, 4, &[d(0), d(1)], &regions), Err(security::Error::Exhausted));
    assert_eq!(first_fit(16, 4, &empty), Ok(0));
}

#[test]
fn compiled_placement_aslr_fails_closed_on_zero_entropy() {
    use control_plane::pie_image_v0199::placement::{
        select_anonymous_region, select_anonymous_region_aslr, AnonymousGeometry,
    };
    let d = |w: u64| w.to_le_bytes();
    assert_eq!(select_anonymous_region_aslr(&[d(0), d(1)], AnonymousGeometry::BrowserTrial256GiBV1),
               Err(control_plane::Error::Exhausted));
    assert_eq!(select_anonymous_region_aslr(&[], AnonymousGeometry::BrowserTrial256GiBV1),
               Err(control_plane::Error::Exhausted));
    let legacy = select_anonymous_region_aslr(&[d(0), d(1)], AnonymousGeometry::Legacy2MiB).unwrap();
    assert_eq!(legacy.base(), 64u64 << 30);
    assert_eq!(select_anonymous_region_aslr(&[d(0)], AnonymousGeometry::Legacy2MiB),
               Err(control_plane::Error::Exhausted));
    assert!(select_anonymous_region(&[d(0)], AnonymousGeometry::BrowserTrial256GiBV1).is_ok());
}

#[test]
fn compiled_virtual_only_budget_admits_browser_scale_without_physical() {
    use control_plane::Identity;
    use security::memory::vm_budget::{Limits, Usage, VmBudget};
    let owner = Identity { id: 7, generation: 9 };
    let limits = Limits { virtual_pages: (256u64 << 30) / 4096, committed_pages: 16,
                          page_table_pages: 123, metadata_bytes: 32 * 1024 };
    let budget = VmBudget::new(owner, limits).unwrap();
    let current = Usage { virtual_pages: 0, committed_pages: 8, page_table_pages: 5,
                          metadata_bytes: 32 * 1024 };
    let next = budget.preflight(owner, current, Usage::virtual_only((256u64 << 30) / 4096)).unwrap();
    assert_eq!(next.virtual_pages, (256u64 << 30) / 4096);
    assert_eq!(next.committed_pages, 8);
    assert_eq!(next.page_table_pages, 5);
}
'''
        tree = (tree.replace("HOST_PAIRS", pairs("v8-host"))
                    .replace("SERVICE_PAIRS", pairs("service"))
                    .replace("PY_MAX", str(policy["max_attempts"]))
                    .replace("PY_MIN_DRAW", str(policy["min_distinct_draws"]))
                    .replace("PY_MIN_SLOTS", str(policy["min_placement_slots"])))
        with tempfile.TemporaryDirectory(prefix="cyx-browser-candidate-") as folder:
            src = Path(folder) / "src"
            (src / "security" / "memory" / "virtual_ranges").mkdir(parents=True)
            (src / "control_plane" / "pie_image_v0199" / "placement").mkdir(parents=True)
            (src / "security.rs").write_text(
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n"
                "pub enum Error { Invalid, Unauthorized, Stale, Capacity, Exhausted, Busy, Conflict, Unknown }\n"
                "pub mod memory;\n")
            (src / "security" / "memory.rs").write_text(
                "pub const PAGE_SIZE: u64 = 4096;\n"
                "pub mod browser_layout;\npub mod vm_budget;\npub mod virtual_ranges;\n")
            mem = src / "security" / "memory"
            for name in ("browser_layout.rs", "vm_budget.rs", "virtual_ranges.rs"):
                shutil.copy(core / name, mem / name)
            shutil.copy(core / "virtual_ranges" / "tests.rs", mem / "virtual_ranges" / "tests.rs")
            (src / "control_plane.rs").write_text(
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n"
                "pub struct Identity { pub id: u64, pub generation: u64 }\n"
                "impl Identity { pub fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }\n"
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n"
                "pub enum Error { Invalid, Busy, Stale, Expired, Denied, Exhausted, NotReady, Clock }\n"
                "pub mod pie_image_v0199;\n")
            (src / "control_plane" / "pie_image_v0199.rs").write_text(
                "pub use super::Error;\npub const PAGE_BYTES: u64 = 4096;\n"
                "pub const ROLE_STACK_BYTES: usize = 32 * 1024;\npub mod placement;\n")
            pie = src / "control_plane" / "pie_image_v0199"
            shutil.copy(placement_dir / "placement.rs", pie / "placement.rs")
            shutil.copy(placement_dir / "placement" / "geometry_tests.rs",
                        pie / "placement" / "geometry_tests.rs")
            (src / "lib.rs").write_text("#![allow(dead_code)]\nmod control_plane;\nmod security;\n" + tree)
            rustc = os.environ.get("RUSTC", str(RUST_BIN / "rustc"))
            built = subprocess.run([rustc, "--edition=2024", "--test", str(src / "lib.rs"),
                                    "-o", str(Path(folder) / "tests")], env=env(), capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run = subprocess.run([str(Path(folder) / "tests"), "--nocapture"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
