"""Exercise actual aggregate fork VM accounting with the fixture's grant bytes.

VmBudget, TableBudget, SparsePages and VirtualReservation are included directly.
Native usage, fork_usage, preflight_budget, grant limits and error mapping are
extracted on every run. The harness supplies existing page/table state, without
claiming physical allocation, a fault/permission decision or guest acceptance.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as native_ci

CORE = ROOT / "crates/kernel-core/src"
NATIVE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
FORK = NATIVE.parent / "task_vm/fork.rs"
BACKING = NATIVE.parent / "task_vm/backing.rs"
TEMPLATE = Path(__file__).with_name("native_owner_fork_budget_harness.rs.in")


def library_module(name):
    path = CORE / "security/memory" / (name + ".rs")
    contents = path.read_text()
    # Preserve library tests too; the extracted module needs their absolute
    # path instead of a path relative to this temporary top-level harness.
    contents = contents.replace("mod tests;",
                                f"#[path = {json.dumps(str(path.with_suffix('') / 'tests.rs'))}] mod tests;")
    return f"pub mod {name} {{\n{contents}\n}}"


def source(native=None, fork=None):
    native = NATIVE.read_text() if native is None else native
    fork = FORK.read_text() if fork is None else fork
    backing = BACKING.read_text()
    identity = (CORE / "control_plane/mod.rs").read_text()
    frames = (CORE / "frame_meta_v0199.rs").read_text()
    owner = (CORE / "security/memory/process_owner.rs").read_text()
    profile = (CORE / "security/startup_catalog_v0199/profile.rs").read_text()
    old_grant = native_ci.process_fixture.native_fixture.TASK_GRANT
    fork_grant = native_ci.NativeWorkload("runtime-fork-vm").task_grant()
    replacements = {
        "// ACTUAL_IDENTITY": "\n".join(block(identity, signature, True) for signature in (
            "pub struct Identity {", "impl Identity {")),
        "// ACTUAL_ERRORS": block((CORE / "security/mod.rs").read_text(), "pub enum Error {", True),
        "// ACTUAL_RPC_ERROR": block((CORE / "control_plane/control_rpc_v1.rs").read_text(),
                                     "pub enum Error {", True),
        "// ACTUAL_LIBRARIES": "\n".join(library_module(name)
            for name in ("vm_budget", "table_budget", "virtual_ranges", "vm_capacity")),
        "// ACTUAL_TABLE_LIMIT": declaration(profile, "PAGE_TABLE_PAGES_PER_GROUP"),
        "// ACTUAL_FRAME_RECORDS": "\n".join(block(frames, signature, True) for signature in (
            "pub struct Owner {", "pub struct Handle {")),
        "// ACTUAL_OWNER_BINDING": block(owner, "pub struct OwnerBinding {", True)
            + "\n" + block(owner, "impl OwnerBinding {"),
        "// ACTUAL_PAGE_RECORDS": "\n".join(block(native, signature, True) for signature in (
            "struct Frame {", "struct Mapping {", "struct PageState {")),
        "// ACTUAL_BACKING_RECORDS": "\n".join(block(backing, signature, True) for signature in (
            "struct SharedFrame {", "enum Content {", "struct Source {")),
        "// ACTUAL_BACKING_USAGE": block(backing, "pub(super) fn committed_pages("),
        "// ACTUAL_NATIVE_METHODS": "\n".join(block(native, signature) for signature in (
            "fn subject(", "fn active_pages(", "fn usage(", "fn preflight_budget(")),
        "// ACTUAL_FORK_USAGE": block(fork, "pub(super) fn fork_usage("),
        "// ACTUAL_SNAPSHOT_SPACE": block(fork, "fn space("),
        "// ACTUAL_MANAGED": block(native, "fn managed<"),
        "// ACTUAL_LIMITS": block(native, "let limits = VmLimits {") + ";",
        "// ACTUAL_CONSTANTS": "\n".join(declaration(native, name) for name in (
            "MAX_PAGES", "CAPACITY_PROFILE", "SPARSE_PAGE_SLOTS", "REGION_SLOTS",
            "FIXED_TABLE_PAGES_PER_SUBJECT", "VM_METADATA_LIMIT_BYTES"))
            + "\n" + declaration(native, "Region", "type")
            + "\n" + declaration(fork, "FORK_PAGE_SLOTS")
            + "\n" + "\n".join(declaration(backing, name) for name in ("MAX_BACKINGS", "MAX_BACKING_PAGES")),
        "// ACTUAL_GRANTS": f"const OLD_GRANT: [u8; 32] = {list(old_grant)};\n"
            f"const FORK_GRANT: [u8; 32] = {list(fork_grant)};",
    }
    result = TEMPLATE.read_text()
    for marker, actual in replacements.items():
        result = result.replace(marker, actual.replace("pub(super)", "pub"))
    return result


class NativeOwnerForkBudgetTests(unittest.TestCase):
    def test_actual_aggregate_budget_with_old_and_fork_grants(self):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-budget-") as directory:
            path, binary = Path(directory) / "budget.rs", Path(directory) / "budget"
            path.write_text(source())
            for profile, options in (
                ("bounded-v1", []),
                ("browser-capacity-v2", ["--cfg", 'feature="v0303-browser-capacity-trial"']),
            ):
                with self.subTest(profile=profile):
                    compiled = subprocess.run([
                        os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                        "--cfg", 'feature="v0303-native-fork-vm-trial"', *options,
                        str(path), "-o", str(binary),
                    ], text=True, capture_output=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    ran = subprocess.run([str(binary), "fork_budget_tests::", "--test-threads=1"],
                                         text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn("3 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
