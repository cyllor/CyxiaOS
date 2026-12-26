"""Run the actual dynamic stage-6 route, fixed-leaf walker and pool scope.

The initial-stack builder, physical copy window, registration publication and
unused dynamic-VMA storage are explicit host seams. The production stage arm,
Space walk, span/PTE checks, pool with_space/fragment and owner binding gate run
unchanged. This proves routing and retention, not native MMU or ld.so execution.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block
from tests.host.test_native_wait_signal_mask import library

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"
CORE = ROOT / "crates/kernel-core/src"


def source(old_route=False):
    services = (BUSINESS / "task_services.rs").read_text()
    dynamic = (BUSINESS / "task_services/dynamic_runtime.rs").read_text()
    pool = (BUSINESS / "task_vm/pool.rs").read_text()
    native = (BUSINESS / "task_vm.rs").read_text()
    owner = (BUSINESS / "task_services/owner_context.rs").read_text()
    runtime = (BUSINESS / "task_services/native_runtime.rs").read_text()
    mmu = (ROOT / "crates/arch-aarch64/src/mmu.rs").read_text()
    stage = block(block(dynamic, "fn dynamic_boot_step("), "6 => {")
    if old_route:
        # Reproduce the exact previous call while retaining both real walkers.
        start = stage.index("self.vm\n")
        end = stage.index(".map_err(native)?;", start) + len(".map_err(native)?;")
        stage = stage[:start] + (
            "copy_out_pool(space, &self.vm, self.vm.root_key(), base, &state.stack)\n"
            "                    .map_err(native)?;"
        ) + stage[end:]
    replacements = {
        "// ACTUAL_IDENTITY": block((CORE / "control_plane/mod.rs").read_text(), "pub struct Identity", True)
            + "\n" + block((CORE / "control_plane/mod.rs").read_text(), "impl Identity"),
        "// ACTUAL_ERROR": block((CORE / "security/mod.rs").read_text(), "pub enum Error", True),
        "// ACTUAL_ERRNO": block((CORE / "control_plane/control_rpc_v1.rs").read_text(), "pub enum Error", True),
        "// ACTUAL_BINDING": block((CORE / "security/memory/process_owner.rs").read_text(), "pub struct OwnerBinding", True)
            + "\n" + block((CORE / "security/memory/process_owner.rs").read_text(), "impl OwnerBinding"),
        "// ACTUAL_SPAN": block((CORE / "security/memory.rs").read_text(), "pub fn checked_user_span("),
        "// ACTUAL_MMU": "\n".join(block(mmu, marker, marker.startswith("pub enum")) for marker in (
            "pub enum MappingError", "pub fn encode_user_leaf(", "pub fn checked_user_leaf_span(")),
        "// ACTUAL_SPACE": block(services, "struct Space {", True) + "\n" + block(services, "impl Space {")
            + "\n" + block(services, "struct Fragment {"),
        "// ACTUAL_COPY": "\n".join(block(services, marker) for marker in (
            "fn visit_span(", "fn copy_in(", "fn copy_out(", "fn copy_out_tracked(", "fn visit_pool_span(", "fn copy_out_pool(")),
        "// ACTUAL_TASK_REPLY": block(services, "fn check_task_reply("),
        "// ACTUAL_OWNER_BINDING_GATE": block(owner, "pub(in super::super) fn binding("),
        "// ACTUAL_REGISTRATION": block(owner, "pub(in super::super) struct Registration {", True),
        "// ACTUAL_KEY": block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
        "// ACTUAL_POOL": "\n".join(block(pool, marker) for marker in (
            "fn index(&self, key:", "fn header(", "pub(in super::super) const fn root_key(",
            "fn with_bound<T>", "pub(in super::super) fn with_space<", "pub(in super::super) fn fragment(")),
        "// ACTUAL_MANAGED": block(native, "fn managed<"),
        "// ACTUAL_RUNTIME_ERROR": block(runtime, "pub(super) enum RuntimeError {", True)
            + "\n" + block(runtime, "impl From<Errno> for RuntimeError {")
            + "\n" + block(dynamic, "fn posix(") + "\n" + block(dynamic, "fn native("),
        "// ACTUAL_STAGE": stage,
    }
    result = Path(__file__).with_name("native_dynamic_stack_copy_harness.rs.in").read_text()
    for marker, actual in replacements.items():
        # Only visibility changes to place the exact bodies in a host module.
        for visibility in ("pub(in super::super)", "pub(super)"):
            actual = actual.replace(visibility, "pub")
        result = result.replace(marker, actual)
    return result


class NativeDynamicStackCopyTests(unittest.TestCase):
    def test_stage6_actual_route_and_historical_red(self):
        libraries = library()
        dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
        for old_route in (True, False):
            with self.subTest(old_route=old_route), tempfile.TemporaryDirectory(prefix="cyx-sdk-stack-") as directory:
                directory = Path(directory)
                code, binary = directory / "stack.rs", directory / "stack"
                code.write_text(source(old_route))
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "--cfg", 'feature="v0303-native-owner-trial"', str(code), "-o", str(binary),
                    "--extern", "cyxia_posix=" + str(libraries), "-L", "dependency=" + str(dependencies)],
                    text=True, capture_output=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                command = [str(binary), "--test-threads=1", "--nocapture"]
                if old_route:
                    command += ["--exact", "tests::fixed_stack_stage6_copies_both_pages_and_publishes_only_after_copy"]
                ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, 101 if old_route else 0, ran.stdout + ran.stderr)
                if old_route:
                    self.assertIn("1 failed", ran.stdout)
                    self.assertIn("Err(-14)", ran.stderr)
                    print("historical copy_out_pool RED: real fixed-stack route returned EFAULT; no copy")
                else:
                    print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
