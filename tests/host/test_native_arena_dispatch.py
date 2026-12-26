"""Execute the actual arena driver/return ordering with hardware seams.

The production Custody gate and driver bodies run unchanged. Registry, VM and
architectural entry adapters record which authority/borrow is live at every
boundary; they do not establish physical CPU execution or native stop proof.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block


def source_parts():
    services = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services"
    parallel = (services / "parallel.rs").read_text()
    arena = (services / "parallel/arena.rs").read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    items = "\n".join((
        block(services.parent.with_suffix(".rs").read_text(), "fn on_signed_cpu("),
        *(block(parallel, marker) for marker in (
            "fn access<", "fn finish<", "pub(in super::super) struct Turn {", "impl Turn {",
            "fn enter_detached(")),
        block(arena, "fn service_errno("), block(arena, "enum Prepared {"),
        block(arena, "fn drive_context("),
    ))
    # Standalone module routing/visibility only, preserving every driver body.
    items = items.replace("pub(in super::super)", "pub").replace(
        "super::super::super::super::frames::with_business_ledger", "with_business_ledger")
    harness = Path(__file__).with_name("native_arena_dispatch_harness.rs.in").read_text()
    harness = harness.replace("ACTUAL_CUSTODY_PATH", str(services / "group_custody.rs"))
    harness = harness.replace("ACTUAL_SLOTS_PATH", str(services.parent / "unified_slots.rs"))
    harness = harness.replace("// ACTUAL_CONTEXT", block(context, "pub struct Context {", True)
                              + "\n" + block(context, "impl Context {"))
    return items, harness


class NativeArenaDispatchTests(unittest.TestCase):
    def test_actual_entry_return_and_registry_pin_order(self):
        actual, harness = source_parts()
        early_drop = actual.replace("    finish(|group| {", "    drop(active);\n    finish(|group| {", 1)
        early_drop = early_drop.replace("    drop(active);\n    let _active", "    let _active")
        missing_capture = actual.replace(
            "            group.vm.with_execution(as_key, |view| view.observe_stopped(cpu, generation).map_err(service_errno))?;",
            "            // negative control: omit the actual VM stop capture")
        variants = (
            ("actual", actual, (
                "managed_entry_returns_under_its_registry_pin_before_completion",
                "validation_busy_has_no_execution_or_stop_side_effect",
                "entry_gate_busy_has_no_architectural_entry",
                "closing_continuation_never_activates_the_closed_child",
                "mismatched_architectural_root_cannot_write_a_stop_ack",
                "detached_entry_checks_physical_cpu_before_arming_mailboxes",
            ), 0),
            ("drop-pin-before-return", early_drop,
             ("managed_entry_returns_under_its_registry_pin_before_completion",), 101),
            ("omit-vm-stop-capture", missing_capture,
             ("managed_entry_returns_under_its_registry_pin_before_completion",), 101),
        )
        for name, selected, cases, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-arena-dispatch-") as folder:
                if name != "actual":
                    self.assertNotEqual(selected, actual)
                folder = Path(folder)
                path = folder / "dispatch.rs"
                path.write_text(harness.replace("// ACTUAL_DRIVER", selected))
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "--cfg", 'feature="v0303-group-arena-trial"', str(path), "-o", str(folder / "dispatch")],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                # Actual Custody is one-way; each scenario gets a fresh process.
                for case in cases:
                    ran = subprocess.run([str(folder / "dispatch"), "--exact", "dispatch::tests::" + case,
                        "--nocapture"], capture_output=True, text=True, timeout=30)
                    self.assertEqual(ran.returncode, expected, name + ": " + ran.stdout + ran.stderr)
                    self.assertIn("1 passed" if expected == 0 else "1 failed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
