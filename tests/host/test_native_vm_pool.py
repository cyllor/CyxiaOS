"""Execute the real shared-storage/core account rules without a kernel build."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import block, declaration

CORE = ROOT / "crates/kernel-core/src"
NATIVE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
POOL = NATIVE.parent / "task_vm/pool.rs"
TEMPLATE = Path(__file__).with_name("native_vm_pool_harness.rs.in")


def item(source, marker):
    start = source.index(marker)
    opened = source.index("{", start)
    depth = 1
    for at in range(opened + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if not depth:
            return source[start:at + 1]
    raise AssertionError(marker)


def native_source():
    """Actual shared-pool accounting, key, receipt and copy-loop methods.

    Only physical installation, protected selection and hardware-layout inputs
    are seams. They never stand in for target FrameMeta or TLB acceptance.
    """
    native, pool = NATIVE.read_text(), POOL.read_text()
    fork = (NATIVE.parent / "task_vm/fork.rs").read_text()
    tables = (NATIVE.parent / "task_vm/tables.rs").read_text()
    jit = (NATIVE.parent / "task_vm/jit.rs").read_text()
    frames = (CORE / "frame_meta_v0199.rs").read_text()
    control = (CORE / "control_plane/mod.rs").read_text()
    sys.path.insert(0, str(ROOT / "tools"))
    import native_owner_native_ci as native_ci
    old_grant = native_ci.process_fixture.native_fixture.TASK_GRANT
    fork_grant = native_ci.NativeWorkload("runtime-fork-vm").task_grant()
    libraries = []
    for name in ("virtual_ranges", "table_budget", "vm_budget", "vm_capacity"):
        path = CORE / "security/memory" / (name + ".rs")
        code = path.read_text().replace("mod tests;", f'#[path = "{path.with_suffix("") / "tests.rs"}"] mod tests;')
        libraries.append(f"pub mod {name} {{\n{code}\n}}")
    replacements = {
        "// ACTUAL_IDENTITY": block(control, "pub struct Identity", True) + "\n" + block(control, "impl Identity"),
        "// ACTUAL_ERROR": block((CORE / "security/mod.rs").read_text(), "pub enum Error", True),
        "// ACTUAL_RPC_ERROR": block((CORE / "control_plane/control_rpc_v1.rs").read_text(), "pub enum Error", True),
        "// ACTUAL_LIBRARIES": "\n".join(libraries),
        "// ACTUAL_TABLE_LIMIT": declaration((CORE / "security/startup_catalog_v0199/profile.rs").read_text(), "PAGE_TABLE_PAGES_PER_GROUP"),
        "// ACTUAL_LINUX_VM": f'#[path = "{CORE / "security/linux_vm.rs"}"] mod linux_vm;',
        "// ACTUAL_FRAME_RECORDS": "\n".join(block(frames, marker, True) for marker in (
            "pub struct Owner {", "pub struct Handle {", "pub struct StoredHandle {",
            "impl From<Handle> for StoredHandle", "impl From<StoredHandle> for Handle")),
        "// ACTUAL_OWNER_BINDING": "\n".join(block(
            (CORE / "security/memory/process_owner.rs").read_text(), marker, True)
            for marker in ("pub struct OwnerBinding", "impl OwnerBinding")),
        "// ACTUAL_PAGE_RECORDS": f'#[path = "{NATIVE.parent / "task_vm/mapping_storage.rs"}"] mod mapping_storage;\nuse mapping_storage::StoredMapping;\n'
            + "\n".join(block(native, marker, True) for marker in ("struct Frame", "struct Mapping", "struct PageState", "enum Operation", "struct Receipt")),
        "// ACTUAL_PENDING_FRAMES": declaration(native, "PageStates", "type") + "\n"
            + declaration(native, "Region", "type") + "\n" + native[
            native.index("// Pending reservations remain independent"):
            native.index("\n#[derive(Clone, Copy, Default)]\nstruct PageState")],
        "// ACTUAL_CONSTANTS": "\n".join(declaration(native, name) for name in ("MAX_PAGES", "CAPACITY_PROFILE", "SPARSE_PAGE_SLOTS", "REGION_SLOTS", "RECEIPTS", "TABLE_PATH_SLOTS"))
            + "\n" + declaration(pool, "ADDRESS_SPACES") + "\n" + declaration(pool, "TABLE_ACCOUNTS"),
        "// ACTUAL_KEY": block(pool, "pub(in super::super) struct AddressSpaceKey", True) + "\n" + block(pool, "impl AddressSpaceKey"),
        "// ACTUAL_REGIONS": "\n".join(block(pool, marker) for marker in ("struct RegionRow", "impl RegionRow", "pub(super) struct Regions", "pub(super) struct RegionView", "impl Regions", "impl RegionView", "impl Index<usize> for RegionView", "impl IndexMut<usize> for RegionView")),
        "// ACTUAL_MEMORY_RECEIPTS": "\n".join(block(pool, marker, True) for marker in ("enum MemoryState", "impl MemoryState", "pub(super) struct MemoryReceipts", "pub(super) struct ReceiptView", "impl ReceiptView")),
        "// ACTUAL_JIT_RECORDS": "\n".join(block(jit, marker, True) for marker in ("pub(in super::super::super) struct Ticket", "pub(in super::super::super) enum Command", "pub(in super::super::super) struct Request", "pub(super) struct Receipt")) + "\n" + declaration(jit, "JIT_RECEIPTS"),
        "// ACTUAL_JIT_RECEIPTS": "\n".join(block(pool, marker, True) for marker in ("enum JitState", "pub(super) struct JitReceipts", "pub(super) struct JitReceiptView", "impl JitReceiptView")),
        "// ACTUAL_NODE_RECORDS": "\n".join(block(tables, marker, True) for marker in ("enum Key", "enum Parent", "struct Node", "struct NodeRow", "pub(super) struct Nodes")),
        "// ACTUAL_EMPTY_NODES": block(tables, "pub(super) fn empty_for"),
        "// ACTUAL_FORK_JOB": "\n".join(block(fork, marker, True) for marker in ("pub(super) enum Phase", "pub(super) struct ForkJob", "impl ForkJob", "pub(super) struct ForkPage")) + "\n" + declaration(fork, "COPY_SLOTS"),
        "// ACTUAL_ROOT_CHARGE": block(pool, "pub(in super::super) struct RootDataCharge") + "\n" + block(pool, "impl RootDataCharge"),
        "// ACTUAL_POOL": block(pool, "pub(in super::super) struct VmPool"),
        "// ACTUAL_POOL_METHODS": "\n".join(block(pool, marker) for marker in (
            "fn index(&self, key:", "fn header(", "pub(in super::super) fn space(", "pub(in super::super) fn reserve_key(",
            "pub(in super::super) fn cancel_key(", "fn namespace_empty(", "pub(in super::super) fn reserve_root_data(",
            "pub(in super::super) fn release_root_data(", "fn stored_usage(", "pub(in super::super) fn usage(",
            "pub(in super::super) fn key_for_space(",
            "fn table_promises(", "fn withheld_pages(", "fn completion_debt(", "fn fork_index(",
            "pub(in super::super) fn fork_pending(", "pub(in super::super) fn fork_copy_step(",
            "pub(in super::super) fn fork_copy_step_prepared(", "fn fork_copy_step_scoped(")),
        "// ACTUAL_MANAGED": block(native, "fn managed<"),
        "// ACTUAL_GRANTS": f"const OLD_GRANT: [u8; 32] = {list(old_grant)};\nconst FORK_GRANT: [u8; 32] = {list(fork_grant)};",
        "// ACTUAL_GRANT_LIMITS": block(pool, "let limits = VmLimits {") + ";",
    }
    source = TEMPLATE.read_text()
    prepared = block(pool, "pub(in super::super) fn fork_copy_step_prepared(")
    replacements["// ACTUAL_POOL_METHODS"] = replacements["// ACTUAL_POOL_METHODS"].replace(
        prepared, '#[cfg(feature = "v0303-group-arena-trial")]\n' + prepared)
    for marker in sorted(replacements, key=len, reverse=True):
        actual = replacements[marker]
        for visibility in ("pub(in super::super::super)", "pub(in super::super)", "pub(super)"):
            actual = actual.replace(visibility, "pub")
        source = source.replace(marker, actual)
    return source


class NativeVmPoolTests(unittest.TestCase):
    def test_actual_native_pool_accounting_receipts_and_copy_continuation(self):
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-native-pool-") as folder:
            path = Path(folder)
            (path / "native.rs").write_text(native_source())
            command = [rustc, "--edition=2024", "--test"]
            for feature in ("v0303-group-arena-trial", "v0303-native-fork-vm-trial", "v0303-native-owner-trial", "v0303-browser-capacity-trial"):
                command.extend(["--cfg", f'feature="{feature}"'])
            build = subprocess.run(command + [str(path / "native.rs"), "-o", str(path / "tests")], capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(path / "tests"), "native_pool_tests::", "--nocapture"], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)
            print(run.stdout)

    def test_actual_sparse_namespaces_and_table_slot_lifecycle(self):
        control = (ROOT / "crates/kernel-core/src/control_plane/mod.rs").read_text()
        security = (ROOT / "crates/kernel-core/src/security/mod.rs").read_text()
        memory = ROOT / "crates/kernel-core/src/security/memory"
        source = "#![allow(dead_code)]\nmod control_plane {\n"
        source += "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n"
        source += item(control, "pub struct Identity") + "\n"
        source += item(control, "impl Identity") + "\n}\nmod security {\n"
        source += "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n"
        source += item(security, "pub enum Error") + "\n"
        catalog = (ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs").read_text()
        table_limit = next(line for line in catalog.splitlines()
                           if line.startswith("pub const PAGE_TABLE_PAGES_PER_GROUP:"))
        source += f"pub mod startup_catalog_v0199 {{ {table_limit} }}\npub mod memory {{\n"
        source += "pub const PAGE_SIZE: u64 = 4096;\n"
        for name in ("virtual_ranges", "table_budget", "vm_budget", "vm_capacity"):
            code = (memory / (name + ".rs")).read_text()
            code = "\n".join(line for line in code.splitlines() if not line.startswith("//!"))
            code = code.replace("mod tests;", f'#[path = "{memory / name / "tests.rs"}"] mod tests;')
            source += f'pub mod {name} {{\n{code}\n}}\n'
        source += "}}\n"
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-shared-vm-core-") as folder:
            path = Path(folder)
            (path / "host.rs").write_text(source)
            build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "host.rs"),
                                    "-o", str(path / "tests")], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(path / "tests"), "--nocapture"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)
            print(run.stdout)


if __name__ == "__main__":
    unittest.main()
