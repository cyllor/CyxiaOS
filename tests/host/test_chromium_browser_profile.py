"""BrowserProfile checks exercise the Rust allocator and the linked kernel profile."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

from tools import chromium_browser_profile as linked
from tools import chromium_port as port
from tools import chromium_va_layout as layout

ROOT = Path(__file__).resolve().parents[2]
GIB = 1 << 30
SMALL = "cyxiaos-arm64-small-va"


class BrowserProfileTests(unittest.TestCase):
    def test_profile_requires_a_linked_browser_kernel(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "kernel"
            fake.write_text('{"status":"PASS","native_ready":true}')
            with self.assertRaises(ValueError):
                layout.report(port.load_contract(), SMALL, browser_kernel=fake)

    def test_scoped_aslr_uses_only_live_extents_and_requires_real_choice(self):
        module = ROOT / "crates/kernel-core/src/security/memory/virtual_ranges.rs"
        source = r'''
#![allow(dead_code)]
mod security {
    #[derive(PartialEq, Eq, Clone, Copy, Debug)]
    pub enum Error { Invalid, Unauthorized, Stale, Conflict, Capacity, Busy, Unknown, Exhausted }
    pub mod memory {
        #[path = "MODULE"] pub mod virtual_ranges;
    }
}
use security::memory::virtual_ranges::{VirtualReservation as R, randomized_fit_regions as fit};
use security::Error::{Invalid, Exhausted};
fn main() {
    let draws = [0_u64, 1, 2, 3, 4, 5, 6].map(u64::to_le_bytes);
    let live = [R::<4>::new(0, 4).unwrap(), R::new(12, 4).unwrap(), R::new(40, 8).unwrap()];
    let choose = |lo, hi, count, alignment, words: &[[u8;8]]|
        fit(48, lo..hi, count, alignment, words, live.iter());
    assert_eq!(choose(9, 28, 4, 4, &draws), Ok(16));
    assert_eq!(choose(9, 28, 4, 4, &draws[2..]), Ok(20));
    assert_eq!(choose(9, 28, 4, 4, &[]), Err(Exhausted));
    assert_eq!(choose(9, 28, 4, 4, &[draws[1]; 16]), Err(Exhausted));
    assert_eq!(choose(9, 28, 4, 4, &[draws[0], draws[4]]), Err(Exhausted));
    assert_eq!(choose(9, 20, 4, 4, &draws), Err(Exhausted)); // one usable slot
    assert_eq!(choose(16, 20, 4, 4, &draws), Err(Exhausted));
    assert_eq!(choose(16, 28, 4, 3, &draws), Err(Invalid));
    assert_eq!(choose(16, 49, 4, 4, &draws), Err(Invalid));
    assert_eq!(choose(16, 28, u64::MAX, 4, &draws), Err(Exhausted));
    let mut late = vec![draws[0]; 16];
    late.extend_from_slice(&draws);
    assert_eq!(choose(9, 28, 4, 4, &late), Err(Exhausted));
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.rs"
            path.write_text(source.replace("MODULE", str(module)))
            result = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", str(path),
                                     "-o", str(path.with_suffix(""))], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            subprocess.run([str(path.with_suffix(""))], check=True)

def sample_kernel(*, flags=4, wrong_source=False, bss=False):
    """Small ELF for parser tests only. No code, guest identity or signature."""
    from struct import pack

    template = layout.process_layout_candidate("v8-host")
    owners = (0, 1, 2, 3, 4, 0, 5, 6, 7, 8, 9, 10, 0)
    regions = tuple(value for owner, row in zip(owners, template["regions"], strict=True)
                    for value in (owner, *row["range"]))
    records = {
        "V0303_BROWSER_SOURCE": bytes(32) if wrong_source else linked.source_digest(),
        "V0303_BROWSER_PROFILE": pack("<22Q", 0x4359584252503031, 1, 512 * GIB, 4096,
            32 * GIB, 384 * GIB, 64 * GIB, 320 * GIB, 64 * GIB, 128 * GIB, 4 * GIB,
            4 * GIB, 524288, 92274688, 3592, 123, 3584, 1, 16, 2, 2, 275624),
        "V0303_BROWSER_REGIONS": pack("<39Q", *regions),
        "V0303_VM_CAPACITY_REPORT": pack("<13Q", 0x435958564D434150, 6, 8, 3584, 64, 128,
            32, 101864, 172032, 1728, 458752, 118, 0),
        "V0303_KERNEL_METADATA_REPORT": pack("<4Q", 0x4359584D45544131, 1, 510605, 589824),
    }
    names, symbols, data = b"\0", bytes(24), b""
    for name, record in records.items():
        symbols += pack("<IBBHQQ", len(names), 17, 0, 1, 4096 + len(data), len(record))
        names += name.encode() + b"\0"
        data += record
    sym = 4096 + len(data)
    header = pack("<16sHHIQQQIHHHHHH", b"\x7fELF\2\1\1", 2, 183, 1, 0, 64, 120, 0,
                  64, 56, 1, 64, 4, 0)
    load = pack("<IIQQQQQQ", 1, flags, 4096, 4096, 4096, len(data) - int(bss), len(data), 4096)
    sections = bytes(64) + pack("<IIQQQQIIQQ", 0, 1, 2, 4096, 4096, len(data), 0, 0, 8, 0)
    sections += pack("<IIQQQQIIQQ", 0, 2, 0, 0, sym, len(symbols), 3, 1, 8, 24)
    sections += pack("<IIQQQQIIQQ", 0, 3, 0, 0, sym + len(symbols), len(names), 0, 0, 1, 0)
    return (header + load + sections).ljust(4096, b"\0") + data + symbols + names


class LinkedProfileTests(unittest.TestCase):
    def setUp(self):
        self.contract = port.load_contract()
        self.dims = layout.load_profiles(self.contract)["profiles"][SMALL]["dimensions"]

    def test_linked_geometry_cannot_grant_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Path(tmp) / "sample.elf"
            kernel.write_bytes(sample_kernel())
            result = layout.report(self.contract, SMALL, browser_kernel=kernel)
            self.assertEqual(result["geometry"]["aligned_candidate_count"], 1)
            self.assertEqual(result["geometry"]["first_candidate_base"], 64 * GIB)
            self.assertEqual(result["current_backend"]["maximum_reserved_bytes"], 352 * GIB)
            self.assertEqual(len(result["bound_layout"]["regions"]), 13)
            self.assertFalse(result["aslr_policy"]["randomized_v8_base"])
            self.assertFalse(result["native_ready"])
            self.assertFalse(result["production_authority"])
            self.assertEqual(result["target_runtime"], "NOT_RUN")
            self.assertEqual(result["blockers"], [
                "BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND",
                "NATIVE_LINUX_VM_CONTRACT_UNBOUND", "NATIVE_PROCESS_SANDBOX_UNBOUND",
                "NATIVE_JIT_PUBLICATION_UNBOUND"])
            plan = port.build_plan(self.contract, browser_kernel=kernel)
            self.assertEqual(plan["sandbox_profile"], SMALL)
            self.assertEqual(plan["layout_check"], result)
            self.assertFalse(plan["ready_to_build"])
            self.assertFalse(plan["commands_executed"])
            with self.assertRaisesRegex(ValueError, "small-VA"):
                layout.report(self.contract, "upstream-linux-arm64", browser_kernel=kernel)
            for args in (dict(browser_capture=tmp), dict(browser_kernel=kernel, browser_fixture=tmp),
                         dict(browser_kernel=kernel, browser_package=tmp),
                         dict(browser_kernel=kernel, closure_sha256="0"*64)):
                with self.assertRaises(ValueError):
                    layout.report(self.contract, SMALL, **args)

    def test_no_stale_or_mutable_observations(self):
        for options in (dict(wrong_source=True), dict(bss=True), dict(flags=6), dict(flags=5)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                linked.observations(sample_kernel(**options))

    def test_each_native_dimension_is_cross_checked(self):
        records = linked.observations(sample_kernel())
        for index, field in ((0, 4), (0, 7), (0, 10), (0, 13), (0, 15), (0, 18), (0, 19),
                             (0, 20), (0, 21), (1, 15), (1, 22), (1, 38), (2, 3), (2, 7),
                             (2, 11), (2, 12), (3, 3)):
            with self.subTest(index=index, field=field):
                changed = [list(row) for row in records]
                changed[index][field] ^= 1
                with self.assertRaises(ValueError):
                    linked.bound_layout(self.dims, tuple(map(tuple, changed)))
        for index, field, value in ((0, 16, 3585), (0, 17, 0), (3, 2, 589825)):
            changed = [list(row) for row in records]
            changed[index][field] = value
            with self.assertRaises(ValueError):
                linked.bound_layout(self.dims, tuple(map(tuple, changed)))
        with self.assertRaises(ValueError):
            linked.bound_layout(dict(self.dims, access_masks=False), records)

    def test_all_v4_rejections_are_computed_from_pinned_files(self):
        from tests.host.test_chromium_browser_image import stage
        with tempfile.TemporaryDirectory() as tmp:
            (_, source, digest, _, _), _ = stage(Path(tmp), libraries=7, asset=True, image_pages=4000)
            result = linked.package_requirements(source, digest)
            self.assertIn("non_elf_assets", result["rejected_by"])
            self.assertIn("distinct_startup_elf", result["rejected_by"])
            self.assertIn("entry_load_span_pages", result["rejected_by"])
            self.assertNotIn("distinct_startup_bytes", result["rejected_by"])
            self.assertFalse(result["rss_measured"])
            with self.assertRaises(ValueError):
                linked.package_requirements(source, "0" * 64)
            (source / "rootfs/app/icudtl.dat").write_bytes(b"fake")
            with self.assertRaises(ValueError):
                linked.package_requirements(source, digest)

    def test_chrome_entry_is_accepted_for_v4_measurement(self):
        from tests.host.test_chromium_sdk import image
        from tools import chromium_runtime_package as package
        loader = "/lib/ld-linux-aarch64.so.1"

        def make_package(root, entry):
            app, runtime, source = (root / n for n in ("app", "sys", "package"))
            (runtime / loader[1:]).parent.mkdir(parents=True)
            (runtime / loader[1:]).write_bytes(image())
            lib = runtime / "lib/aarch64-linux-gnu"
            lib.mkdir(parents=True)
            names = [f"lib{i}.so" for i in range(6)]
            for name in names:
                (lib / name).write_bytes(image(soname=name, entry=0))
            executable = app / entry[5:]
            executable.parent.mkdir(parents=True)
            executable.write_bytes(image(interp=loader, needed=names))
            executable.chmod(0o755)
            (app / "resources.pak").write_bytes(b"data")
            graph = package.package(app, runtime, source, entry, assets=["/app/resources.pak"])
            return source, graph["closure_sha256"]

        with tempfile.TemporaryDirectory() as tmp:
            source, digest = make_package(Path(tmp), "/app/out/CyxiaOSArm64/chrome")
            result = linked.package_requirements(source, digest)
            self.assertEqual(result["target"], "chrome")
            self.assertEqual(result["entry"], "/app/out/CyxiaOSArm64/chrome")
            self.assertEqual(set(result["v4_bounds"]), {
                "non_elf_assets", "distinct_startup_elf", "distinct_startup_bytes",
                "entry_load_span_pages"})
            self.assertIn("non_elf_assets", result["rejected_by"])
            self.assertFalse(result["rss_measured"])
        with tempfile.TemporaryDirectory() as tmp:
            source, digest = make_package(Path(tmp), "/app/out/CyxiaOSArm64/chrome_renderer")
            with self.assertRaisesRegex(ValueError, "content_shell or chrome"):
                linked.package_requirements(source, digest)
