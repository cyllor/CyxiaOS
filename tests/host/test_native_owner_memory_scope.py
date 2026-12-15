"""Execute the production memory dispatch and legacy fixed-child identity gate.

The pool, sealed-page validation, physical copy window and user-span walker are
explicit host seams. Production wrapper bodies and fixed Root identity methods
are extracted unchanged. This checks which authority path is selected and that
failed gates never reach a copy; it does not claim native MMU/EL0 execution.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
TEMPLATE = Path(__file__).with_name("native_owner_memory_scope_harness.rs.in")
LEGACY_CFG = '#[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]'


def source():
    runtime = RUNTIME.read_text()
    fixed = (RUNTIME.parent.parent / "fixed_tables.rs").read_text()
    methods = "\n".join(block(runtime, marker, True) for marker in (
        "pub(super) fn runtime_vm_call<", "pub(super) fn runtime_endpoint_space(", "fn runtime_legacy_fixed_child(",
        "fn runtime_space_call<", "fn runtime_fixed_writable(",
        "fn runtime_memory_call<", "fn runtime_user_read(",
        "fn runtime_user_write(", "pub(super) fn runtime_validate_write(",
        "fn runtime_futex_key(", "fn runtime_exec_allowed(",
    ))
    identities = "\n".join(block(fixed, marker, True) for marker in (
        "pub(super) struct Binding {", "pub(super) struct Root {",
    )) + "\nimpl Root {\n" + "\n".join(block(fixed, marker) for marker in (
        "pub(super) fn address(", "pub(super) fn asid(", "pub(super) fn slot(",
        "pub(super) fn epoch(", "pub(super) fn bound_to(",
    )) + "\n}"
    return (TEMPLATE.read_text().replace("// ACTUAL_MEMORY_METHODS", methods)
            .replace("// ACTUAL_FUTEX_KEY", block(runtime, "struct FutexKey {", True))
            .replace("// ACTUAL_FIXED_IDENTITY", identities))


class NativeOwnerMemoryScopeTests(unittest.TestCase):
    def compile_run(self, source, profile, case=None, expected=0):
        flags = ["--cfg", "cyxia_file_owner_package"]
        if profile in ("fork-vm", "arena"):
            flags += ["--cfg", 'feature="v0303-native-fork-vm-trial"']
        if profile == "arena":
            flags += ["--cfg", 'feature="v0303-group-arena-trial"']
        with tempfile.TemporaryDirectory(prefix="cyx-memory-scope-") as directory:
            directory = Path(directory)
            path, binary = directory / "memory.rs", directory / "memory"
            path.write_text(source)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                *flags, str(path), "-o", str(binary)], text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            args = [str(binary), "--test-threads=1", "--nocapture"]
            if case:
                args += ["--exact", "native::tests::" + case]
            ran = subprocess.run(args, text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
            if expected:
                self.assertIn("::" + case + " ... FAILED", ran.stdout)
                print(f"negative-control {profile}/{case}: observed expected exit {expected}")
            else:
                print(profile + ":\n" + ran.stdout)

    def test_actual_memory_authority_by_profile(self):
        actual = source()
        for profile in ("legacy", "fork-vm", "arena"):
            with self.subTest(profile=profile):
                self.compile_run(actual, profile)

    def test_negative_controls_reproduce_missing_route_and_reject_broad_fallback(self):
        actual = source()
        missing = actual.replace("if self.runtime_legacy_fixed_child(space)?", "if false")
        self.assertNotEqual(missing, actual)
        self.compile_run(missing, "legacy", "legacy_child_uses_sealed_fixed_memory_without_pool_key", 101)
        broad = actual.replace(LEGACY_CFG, "")
        self.assertNotEqual(broad, actual)
        self.compile_run(broad, "fork-vm", "registered_profile_never_falls_back_when_child_key_is_missing", 101)
        layout_check = "|| space.layout.image != child.layout.image || space.layout.stack_top != child.layout.stack_top"
        self.assertIn(layout_check, actual)
        relaxed = actual.replace(layout_check, "")
        self.compile_run(relaxed, "legacy", "legacy_child_full_metadata_is_checked_before_any_operation", 101)
        skipped = actual.replace("Ok(true)=>self.owner,Ok(false)=>space,Err(_)=>return false,", "Ok(true)=>return true,Ok(false)=>space,Err(_)=>return false,")
        self.assertNotEqual(skipped, actual)
        self.compile_run(skipped, "legacy", "legacy_child_exec_keeps_parent_vm_guard", 101)
        peer_guard = 'if !owner_context::staging() && cpu::registered_slot() != Some(GROUP_CPU) && !finalizing {\n            return Err(RuntimeError::Retained);\n        }'
        self.assertIn(peer_guard, actual)
        peer = actual.replace(peer_guard, "// negative control: classify a peer wake as the fixed CPU")
        self.compile_run(peer, "legacy", "peer_wake_retains_fixed_memory_until_owner_cpu_without_ledger_access", 101)
        endpoint_fixed = "if self.runtime_legacy_fixed_child(space)? { return Ok(None); }"
        self.assertIn(endpoint_fixed, actual)
        self.compile_run(actual.replace(endpoint_fixed, "// negative control: require a pool key for the fixed child"),
                         "legacy", "legacy_endpoint_none_requires_exact_valid_fixed_identity", 101)
        endpoint_key = "self.vm.key_for_space(space).map(Some).map_err(RuntimeError::from)"
        self.assertIn(endpoint_key, actual)
        self.compile_run(actual.replace(endpoint_key, "self.vm.key_for_space(space).map(Some).or(Ok(None))"),
                         "fork-vm", "registered_endpoint_requires_child_key_and_rejects_stale_identity", 101)


if __name__ == "__main__":
    unittest.main()
