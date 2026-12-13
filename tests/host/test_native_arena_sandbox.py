"""Run the real signed arena release and return-to-user checks on the host.

The qualified catalog, VM pool, scheduler and ABI records have explicit seams.
This is negative-path coverage, without target execution or production authority.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration


def production_source():
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    arena = (directory / "task_services/native_runtime/arena.rs").read_text()
    runtime = (directory / "task_services/native_runtime.rs").read_text()
    catalog = ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/native_owner/group_policy.rs"
    roles = catalog.read_text()
    items = [
        declaration(arena, "SLOTS"),
        block((directory / "task_vm/pool.rs").read_text(), "pub(in super::super) struct AddressSpaceKey {", True),
        block((directory / "task_services.rs").read_text(), "struct ChildReceipt {", True),
        *(declaration(roles, name) for name in ("ROLE_COUNT", "FORK_MODE", "EXEC_MODE")),
        block(roles, "pub struct VerifiedRole {", True),
        block(roles, "impl VerifiedRole {"),
        *(block(runtime, marker, True) for marker in (
            "pub(super) enum RuntimeError {", "enum Mode {", "struct StaticSandbox {",
            "impl StaticSandbox {", "struct Child {")),
        *(block(arena, marker, True) for marker in (
            "pub(in super::super) struct ProcessKey {", "impl ProcessKey {",
            "pub(in super::super) struct ContextKey {", "impl ContextKey {",
            "pub(in super::super) enum Phase {", "pub(in super::super) struct ProcessRecord {",
            "impl ProcessRecord {", "pub(in super::super) struct ContextRecord {",
            "impl ContextRecord {", "enum ConstructionPhase {")),
        "impl Group {",
        *(block(arena, marker) for marker in (
            "pub(super) fn runtime_checked_context(", "pub(super) fn runtime_selected_context(",
            "pub(super) fn runtime_selected_process(",
            "pub(super) fn runtime_arena_authenticate(",
            "fn runtime_sandbox_release_allowed(", "pub(super) fn runtime_arena_release_child(")),
        "}",
    ]
    return "\n".join(items)


class NativeArenaSandboxTests(unittest.TestCase):
    def test_revalidate_signed_roles_before_release_and_entry(self):
        template = Path(__file__).with_name("native_arena_sandbox_harness.rs.in").read_text()
        with tempfile.TemporaryDirectory(prefix="cyx-arena-sandbox-") as folder:
            path, binary = Path(folder) / "sandbox.rs", Path(folder) / "sandbox"
            path.write_text(template.replace("// ACTUAL_ITEMS", production_source()))
            compiled = subprocess.run([
                os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                "--cfg", 'feature="v0303-group-arena-trial"', "-o", str(binary),
            ], capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("4 passed", ran.stdout)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
