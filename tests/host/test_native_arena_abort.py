"""Actual constructor abort custody after complete but before pool install.

Process/context transitions, constructor response gating and the sealed lease's
Space reconstruction are extracted from production. Registry, physical VM
retirement and allocation are explicit fail-point seams. The separate actual
root-fence/registry tests cover their physical-retirement authorization gates;
this test makes no Guest or physical reclaim claim.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration


def source():
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    arena = (directory / "task_services/native_runtime/arena.rs").read_text()
    runtime = (directory / "task_services/native_runtime.rs").read_text()
    pool = (directory / "task_vm/pool.rs").read_text()
    roots = (directory / "task_services/managed_roots.rs").read_text()
    items = "\n".join((
        declaration(arena, "SLOTS"),
        block(runtime, "pub(super) enum RuntimeError {", True),
        block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
        "impl AddressSpaceKey {", block(pool, "pub(in super::super) const fn slot("), "}",
        *(block(arena, marker, True) for marker in (
            "pub(in super::super) struct ProcessKey {", "impl ProcessKey {",
            "pub(in super::super) struct ContextKey {", "impl ContextKey {",
            "pub(in super::super) enum Phase {",
            "pub(in super::super) struct ProcessRecord {", "impl ProcessRecord {",
            "pub(in super::super) struct ContextRecord {", "impl ContextRecord {",
            "enum ConstructionPhase {", "pub(in super::super) struct Construction {")),
        "impl ContextRecord {", block(arena, "fn abandon_prepared("), "}",
        block(arena, "fn construction_response("),
        "impl Group {", block(arena, "fn runtime_construction_adopt_for_abort("),
        block(arena, "fn runtime_construction_abort("), "}",
    ))
    root_items = "\n".join((
        block(roots, "enum Phase {", True),
        "impl RootLease {", block(roots, "pub(super) fn token("),
        block(roots, "pub(super) fn space("), "}",
    ))
    return (Path(__file__).with_name("native_arena_abort_harness.rs.in").read_text()
            .replace("// ACTUAL_ITEMS", items).replace("// ACTUAL_ROOT_ITEMS", root_items))


class NativeArenaAbortTests(unittest.TestCase):
    def test_actual_prepared_uninstalled_abort_and_response_custody(self):
        actual = source()
        response = block(actual, "fn construction_response(")
        premature = "fn construction_response(_: &mut Construction, result: Result<u64,RuntimeError>, _: bool) -> Result<u64,RuntimeError> { result }"
        # Mutate only the zero-page adoption argument. Optional browser
        # policy arguments may follow it, including a trailing comma.
        allocate, matches = re.subn(
            r"(self\.vm\.install_space\(\s*txn\.destination,\s*space,\s*None,\s*&mut txn\.lease,\s*)0(?=\s*[,)])",
            r"\g<1>1", actual)
        self.assertEqual(matches, 1, "expected exactly one abort adoption")
        variants = (
            ("actual", actual, None, 0),
            ("missing-prepared-adoption", actual.replace(
                "self.runtime_construction_adopt_for_abort(txn)?;", "// negative control: skip Prepared adoption"),
             "prepared_scope_and_pool_busy_keep_original_noncopy_custody", 101),
            ("early-endpoint-rejection", actual.replace(response, premature),
             "construction_response_retains_original_request_until_abort_is_reclaimed", 101),
            ("allocates-on-abort", allocate,
             "abort_keeps_finalizer_across_retire_finish_and_release_busy", 101),
        )
        for name, selected, case, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-arena-abort-") as folder:
                if name != "actual":
                    self.assertNotEqual(selected, actual, "negative control must change production source")
                folder = Path(folder)
                path = folder / "abort.rs"
                path.write_text(selected)
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    str(path), "-o", str(folder / "abort")], text=True, capture_output=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                args = [str(folder / "abort"), "--test-threads=1", "--nocapture"]
                if case:
                    args += ["--exact", "native::arena::tests::" + case]
                ran = subprocess.run(args, text=True, capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                if name == "actual":
                    self.assertIn("7 passed", ran.stdout)
                    print(ran.stdout)
                else:
                    self.assertIn("::" + case + " ... FAILED", ran.stdout)
                    if name == "missing-prepared-adoption":
                        self.assertIn("called `Option::unwrap()` on a `None` value", ran.stderr)
                    if name == "allocates-on-abort":
                        self.assertIn("abort must not allocate ordinary pages", ran.stderr)
                    print(f"negative-control {name}: expected exit {expected}, observed {ran.returncode}")


if __name__ == "__main__":
    unittest.main()
