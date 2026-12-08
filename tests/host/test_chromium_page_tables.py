"""Run actual native Tables with canonical FrameMeta Ledger and TableBudget.

Sparse host mmap backs HIGH+PA bytes, never physical allocation authority. CPU
state, direct-alias descriptors and window/TLBI effects are explicit host seams.
The real window predicates and Entry methods execute; native asm does not.
Requires the pinned absolute RUSTC and cached Cargo dependencies; no network.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration

ROOT = Path(__file__).resolve().parents[2]
TABLES = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm/tables.rs"
WINDOW = ROOT / "kernel/src/arch/aarch64/table_window.rs"
NATIVE = TABLES.parent.with_suffix(".rs")
SERVICES = NATIVE.with_name("task_services.rs")
BUSINESS = NATIVE.parent.with_suffix(".rs")
TEMPLATE = Path(__file__).with_name("chromium_page_tables_harness.rs.in")
OBSERVER = """
// Host-test observer only: the production module above is a verbatim snapshot.
// No state change, allocation, authority check or cleanup is replaced here.
pub(super) fn observe_frames(tables: &Tables) -> Vec<Frame> {
    tables.nodes.iter().flatten().map(|node| node.frame).collect()
}
pub(super) fn observe_nodes(tables: &Tables) -> Vec<(u8, u16, u16, Frame)> {
    tables.nodes.iter().flatten().map(|node| match node.key {
        Key::Middle { root } => (2, root, 0, node.frame),
        Key::Leaf { root, middle } => (3, root, middle, node.frame),
    }).collect()
}
"""


def digest(value):
    return hashlib.sha256(value).hexdigest()


def input_hashes():
    files = [TABLES, WINDOW, NATIVE, SERVICES, BUSINESS, TEMPLATE, Path(__file__),
             Path(__file__).with_name("test_chromium_native_vm.py"), ROOT / "Cargo.toml",
             ROOT / "Cargo.lock", ROOT / "rust-toolchain.toml"]
    for name in ("kernel-core", "arch-aarch64", "contracts", "platform-virt", "control-model"):
        folder = ROOT / "crates" / name
        files.extend(folder.rglob("*.rs"))
        files.append(folder / "Cargo.toml")
    return {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in sorted(set(files))}


def harness_source(module_path):
    native, business, services, window = (p.read_text() for p in (NATIVE, BUSINESS, SERVICES, WINDOW))
    replacements = {
        "// ACTUAL_TABLES_PATH": "#[path = " + json.dumps(str(module_path)) + "]",
        "// ACTUAL_PARENT_CONSTANTS": "\n".join([
            *(declaration(business, name) for name in ("PAGE", "CLOSED", "BUSINESS_FAULT")),
            # Only the enclosing host module depth differs for this constant.
            *(declaration(services, name).replace("pub(in super::super) ", "")
              for name in ("GROUP_CPU", "OWNER_ASID")),
            *(declaration(native, name) for name in ("DIRECT_FLAGS", "MAX_PAGES")),
        ]),
        "// ACTUAL_FRAME": block(native, "struct Frame {", True),
        "// ACTUAL_FRAME_FOR": block(native, "fn frame_for("),
        "// ACTUAL_WINDOW_CONSTANTS": "\n".join(
            declaration(window, name) for name in ("PAGE_MASK", "ENTRIES", "NON_GLOBAL", "DAIF_MASK", "TCR_A1")),
        "// ACTUAL_WINDOW_HELPERS_AND_ENTRY": "\n".join([
            *(block(window, sig) for sig in ("fn descriptors(", "fn validate_context(", "fn validate_alias(")),
            block(window, "pub(crate) struct Entry<'a> {"), block(window, "impl Entry<'_> {"),
        ]),
        "// ACTUAL_WINDOW_FUNCTION_SIGNATURE": block(
            window, "pub(crate) unsafe fn with_entry<R>(").split("{", 1)[0].rstrip(),
    }
    source = TEMPLATE.read_text()
    for marker, body in replacements.items():
        if source.count(marker + "\n") != 1:
            raise AssertionError(f"expected unique marker {marker}")
        source = source.replace(marker + "\n", body + "\n")
    return source


def build_dependencies(directory):
    rustc = Path(os.environ["RUSTC"])
    if not rustc.is_absolute() or not rustc.is_file():
        raise AssertionError("RUSTC must be an absolute executable path")
    cargo = Path(os.environ.get("CARGO", str(rustc.with_name("cargo"))))
    environment = dict(os.environ, RUSTC=str(rustc), PATH=str(rustc.parent) + os.pathsep + os.environ.get("PATH", ""))
    version = subprocess.run([str(rustc), "-vV"], capture_output=True, text=True, env=environment, timeout=30)
    if version.returncode or not version.stdout.startswith("rustc 1.95.0 "):
        raise AssertionError("pinned Rust 1.95.0 unavailable: " + version.stdout + version.stderr)
    # This is a host Rust test binary; the native workspace's panic=abort
    # profile cannot link into libtest's unwind runner. Production is unchanged.
    command = [str(cargo), "build", "--config", 'profile.dev.panic="unwind"',
               "--locked", "--offline", "--lib", "-p", "cyxia-kernel-core",
               "-p", "cyxia-arch-aarch64", "-p", "cyxia-platform-virt", "--features",
               "cyxia-kernel-core/v0302-candidate,cyxia-platform-virt/prototype-memory", "--message-format=json"]
    build = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=180)
    (directory / "cargo-build.jsonl").write_text(build.stdout)
    (directory / "cargo-build.log").write_text(build.stderr)
    if build.returncode:
        raise AssertionError(build.stdout + build.stderr)
    targets = {"cyxia_kernel_core", "cyxia_arch_aarch64", "cyxia_platform_virt", "cyxia_contracts"}
    libraries = {}
    for line in build.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") != "compiler-artifact" or row["target"]["name"] not in targets:
            continue
        # Cargo reports hashed metadata for each exact compiler artifact. Its
        # adjacent rlib is that artifact, not a glob-selected cached variant.
        hashed = [Path(p).with_suffix(".rlib") for p in row["filenames"] if p.endswith(".rmeta")]
        candidates = hashed + [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
        library = next((p for p in candidates if p.is_file()), None)
        if library is None:
            raise AssertionError(f"missing rlib for emitted artifact {row['target']['name']}")
        libraries[row["target"]["name"]] = library
    if set(libraries) != targets:
        raise AssertionError(f"missing exact Cargo artifacts: {targets - set(libraries)}")
    metadata = {"cargo_command": command, "cargo_exit": build.returncode,
                "rustc": str(rustc), "rustc_vV": version.stdout, "rustc_vV_exit": version.returncode,
                "rlibs": {name: {"path": str(path), "sha256": digest(path.read_bytes())}
                          for name, path in libraries.items()}}
    (directory / "dependencies.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return rustc, environment, libraries, metadata


def execute(directory, dependencies, table_source, filters=(), variant="actual", *,
            extra_source="", compile_only=False):
    directory.mkdir(parents=True, exist_ok=True)
    rustc, environment, libraries, metadata = dependencies
    module = directory / "actual_tables.rs"
    module.write_text(table_source + OBSERVER)
    source = harness_source(module) + extra_source
    path, binary = directory / "harness.rs", directory / "harness"
    path.write_text(source)
    hashes = input_hashes()
    command = [str(rustc), "--edition=2024", "--test", str(path), "-o", str(binary)]
    for dependency in sorted({p.parent for p in libraries.values()}):
        command += ["-L", "dependency=" + str(dependency)]
    for name, library in sorted(libraries.items()):
        command += ["--extern", name + "=" + str(library)]
    compiled = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
    (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
    run_command = [str(binary), "--test-threads=1", *filters]
    result = None if compiled.returncode or compile_only else subprocess.run(run_command, cwd=ROOT, env=environment,
                capture_output=True, text=True, timeout=60)
    if result is not None:
        (directory / "run.log").write_text(result.stdout + result.stderr)
    receipt = {
        "kind": "HOST_ACTUAL_TABLES_CANONICAL_LEDGER_BOUNDED_HARDWARE_SEAMS", "variant": variant,
        "guest_execution": False, "real_pte_tlb_execution": False, "window_asm_executed": False,
        "real_frame_meta_lifecycle": result is not None, "real_table_owner_executed": result is not None,
        "real_table_budget_executed": result is not None,
        "actual_window_pure_helpers_executed": result is not None and not filters,
        "parent_backing_layout_is_a_seam": True, "physical_bytes_are_sparse_host_mmap": True,
        "input_sha256": hashes, "executed_tables_source_sha256": digest(table_source.encode()),
        "tables_source_matches_current_tree": table_source == TABLES.read_text(),
        "observer_sha256": digest(OBSERVER.encode()), "harness_sha256": digest(source.encode()),
        "dependencies": metadata, "compile_command": command, "compile_exit": compiled.returncode,
        "run_command": None if result is None else run_command, "run_exit": None if result is None else result.returncode,
        "inputs_unchanged_during_execution": hashes == input_hashes(),
    }
    (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if compiled.returncode and not compile_only:
        raise AssertionError(compiled.stdout + compiled.stderr)
    return compiled if compile_only else result


class ChromiumPageTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-page-tables-")
        cls.folder = Path(os.environ.get("CYX_PAGE_TABLE_EVIDENCE_DIR", cls.temporary.name))
        cls.folder.mkdir(parents=True, exist_ok=True)
        cls.dependencies = build_dependencies(cls.folder)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_actual_native_table_owner_and_real_ledger(self):
        result = execute(self.folder / "actual", self.dependencies, TABLES.read_text())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in ("empty_prepare_and_reads_allocate_no_dynamic_tables",
                     "same_owner_crosses_l3_l2_and_charges_only_missing_real_tables",
                     "data_and_tables_share_one_atomic_physical_batch_and_only_tables_charge",
                     "every_initial_table_zero_failure_cleans_full_table_and_data_batch",
                     "actual_pin_is_held_inside_window_and_released_after_both_results",
                     "eager_retained_pages_keep_empty_paths_until_real_claim_is_released",
                     "retire_records_parent_unlink_and_asid_before_each_physical_reclaim"):
            self.assertIn("::" + name + " ... ok", result.stdout)
        self.assertRegex(result.stdout, r"test result: ok\. [1-9][0-9]* passed; 0 failed")

    def test_negative_control_missing_asid_retirement_is_detected(self):
        source = TABLES.read_text()
        original = "invalidate_user_asid(OWNER_ASID);"
        self.assertGreater(source.count(original), 0)
        mutant = source.replace(original, "// negative: missing completed ASID invalidation")
        result = execute(self.folder / "negative-missing-asid", self.dependencies, mutant,
            ("--exact", "production::retire_records_parent_unlink_and_asid_before_each_physical_reclaim"), "negative-missing-asid")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("ASID retirement must precede physical table reclaim", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_pin_release_before_window_is_detected(self):
        source = TABLES.read_text()
        edit = block(source, "fn edit<R>(")
        window = re.search(r"    let result =\s*unsafe \{.*?\};", edit, re.S).group(0)
        release = re.search(r"    ledger\n        \.release_ref\(.*?\n        \.unwrap_or_else\(.*?;", edit, re.S).group(0)
        self.assertEqual(edit.count(window), 1); self.assertEqual(edit.count(release), 1)
        changed = edit.replace(window, "// negative: defer window until after Pin release").replace(release, release + "\n" + window)
        mutant = source.replace(edit, changed)
        result = execute(self.folder / "negative-early-unpin", self.dependencies, mutant,
            ("--exact", "production::actual_pin_is_held_inside_window_and_released_after_both_results"), "negative-early-unpin")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("actual Pin missing while table window is open", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_actual_entry_borrow_cannot_escape_actual_window_signature(self):
        probe = """
#[test]
fn entry_borrow_must_not_escape() {
    let _escaped = unsafe {
        machine::table_window::with_entry(0x45a0_0000, 0, |entry| Ok(entry))
    };
}
"""
        result = execute(self.folder / "compile-fail-entry-escape", self.dependencies,
                         TABLES.read_text(), variant="COMPILE_FAIL_ENTRY_BORROW_ESCAPE",
                         extra_source=probe, compile_only=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lifetime may not live long enough", result.stderr)


if __name__ == "__main__":
    unittest.main()
