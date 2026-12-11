"""Actual boot Context write/transfer/publication order with explicit seams.

The caller supplies an already admitted Context fixture; this does not model
D01 admission, page-table sealing, secondary CPUs or EL0. The three production
handoff methods, Context representation and record/staging predicates execute
without rewriting their bodies.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration


def source_parts():
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    business = directory.with_suffix(".rs").read_text()
    services = (directory / "task_services.rs").read_text()
    arena = (directory / "task_services/native_runtime/arena.rs").read_text()
    runtime = (directory / "task_services/native_runtime.rs").read_text()
    owner = (directory / "task_services/owner_context.rs").read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    records = "\n".join((
        declaration(arena, "SLOTS"),
        block(runtime, "pub(super) enum RuntimeError {", True),
        *(block(arena, marker, True) for marker in (
            "pub(in super::super) struct ProcessKey {", "impl ProcessKey {",
            "pub(in super::super) struct ContextKey {", "impl ContextKey {",
            "pub(in super::super) enum Phase {",
            "pub(in super::super) struct ContextRecord {", "impl ContextRecord {")),
    ))
    harness = Path(__file__).with_name("native_arena_boot_harness.rs.in").read_text()
    harness = harness.replace("// ACTUAL_CONTEXT", block(context, "pub struct Context {", True)
                              + "\n" + block(context, "impl Context {"))
    harness = harness.replace("// ACTUAL_RECORDS", records)
    harness = harness.replace("// ACTUAL_STAGING", block(owner, "pub(in super::super) fn staging("))
    harness = harness.replace("// ACTUAL_INSTALL", block(services, "pub(super) fn install_prepared_root_context("))
    harness = harness.replace("// ACTUAL_RUNTIME_INSTALL", block(arena, "pub(in super::super) fn runtime_install_root_context("))
    return block(business, "fn publish_prepared_context("), harness


class NativeArenaBootTests(unittest.TestCase):
    def test_actual_context_transfer_precedes_release_publication(self):
        actual, harness = source_parts()
        handoff = '#[cfg(feature = "v0303-group-arena-trial")]\n    if slot == GROUP_CPU {\n        task_services::install_prepared_root_context()?;\n    }'
        self.assertIn(handoff, actual)
        early = actual.replace(handoff, "// negative control: handoff moved above the context write")
        early = early.replace("    // SAFETY: CPU0", "    " + handoff + "\n    // SAFETY: CPU0", 1)
        publish = "    PREPARED.fetch_or(bit, Ordering::Release);"
        premature = actual.replace(publish, "    // negative control: release was moved before validation")
        premature = premature.replace("    // SAFETY: CPU0", publish + "\n    // SAFETY: CPU0", 1)
        variants = (
            ("actual", actual, None, 0),
            ("handoff-before-context-write", early,
             "admitted_context_is_moved_in_full_before_publication", 101),
            ("publish-before-context-validation", premature,
             "empty_pc_or_sp_is_rejected_without_publication", 101),
        )
        for name, selected, case, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-arena-boot-") as folder:
                if name != "actual":
                    self.assertNotEqual(selected, actual)
                folder = Path(folder)
                path = folder / "boot.rs"
                path.write_text(harness.replace("// ACTUAL_PUBLISH", selected))
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "--cfg", 'feature="v0303-group-arena-trial"', str(path), "-o", str(folder / "boot")],
                    text=True, capture_output=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                args = [str(folder / "boot"), "--test-threads=1", "--nocapture"]
                if case:
                    args += ["--exact", "boot::tests::" + case]
                ran = subprocess.run(args, text=True, capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                if name == "actual":
                    self.assertIn("6 passed", ran.stdout)
                    print(ran.stdout)
                else:
                    self.assertIn("::" + case + " ... FAILED", ran.stdout)
                    if name == "handoff-before-context-write":
                        self.assertIn("Err(Invalid)", ran.stderr)
                    print(f"negative-control {name}: expected exit {expected}, observed {ran.returncode}")


if __name__ == "__main__":
    unittest.main()
