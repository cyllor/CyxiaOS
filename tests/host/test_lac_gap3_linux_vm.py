"""LAC gap3 L7 (LA-T06) mutation negative controls for the Linux VM candidate.

CANDIDATE / NOT_RUN. These prove the new refusals and the break-before-make TLB
ordering are load-bearing: each mutation removes one guard from the ACTUAL
source and the corresponding real test must then fail. No guest boots, no real
FrameMeta/PTE/TLB execution is claimed; the native owner runs through the
documented counted seams of test_chromium_native_vm.

Decoder controls compile crates/kernel-core/src/security/linux_vm.rs standalone
(exactly like test_chromium_linux_vm). Owner controls reuse the native_vm
harness by import so the production task_vm/protect.rs and execution-fence
methods are exercised verbatim. Candidate flag classification remains separate
from the process trial's narrower decoded Backing contract.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = Path(__file__).resolve().parent
sys.path.insert(0, str(HOST))
sys.path.insert(0, str(ROOT / "tools"))
import test_chromium_native_vm as native_vm  # noqa: E402

DECODER = ROOT / "crates/kernel-core/src/security/linux_vm.rs"


def run_decoder_mutant(mutant, exact_test):
    """Compile a mutated decoder standalone and run one test; expect failure."""
    rustc = os.environ.get("RUSTC", "rustc")
    with tempfile.TemporaryDirectory(prefix="cyx-lac-l7-dec-") as directory:
        path = Path(directory) / "linux_vm_mutant.rs"
        path.write_text(mutant)
        executable = str(Path(directory) / "linux-vm-mutant")
        compiled = subprocess.run(
            [rustc, "--edition=2024", "--test", str(path), "-o", executable],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        # A mutant that does not compile is a broken control, not a detected
        # regression: fail loudly instead of letting the run assertion pass.
        if compiled.returncode:
            raise AssertionError("mutant failed to compile:\n" + compiled.stdout + compiled.stderr)
        run = subprocess.run(
            [executable, "--test-threads=1", "--exact", exact_test],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        return run.returncode, run.stdout + run.stderr


class DecoderNegativeControls(unittest.TestCase):
    def test_shared_validate_unknown_bit_guard_is_load_bearing(self):
        source = DECODER.read_text()
        original = (
            "    if kind == MAP_SHARED_VALIDATE && flags & !KNOWN_FLAGS != 0 {\n"
            "        // Linux refuses unknown MAP_SHARED_VALIDATE bits with EOPNOTSUPP.\n"
            "        return Err(Error::NotSupported);\n"
            "    }"
        )
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(
            original,
            "    if kind == MAP_SHARED_VALIDATE && flags & !KNOWN_FLAGS != 0 {\n"
            "        // negative control: validate unknown-bit refusal removed\n"
            "    }",
        )
        # The mutant must still compile, but the real refusal test must fail.
        rc, output = run_decoder_mutant(
            mutant, "tests::shared_validate_unknown_bits_refuse_but_shared_ignores_them")
        self.assertNotEqual(rc, 0, output)
        self.assertIn("shared_validate_unknown_bits_refuse_but_shared_ignores_them", output)

    def test_destructive_map_fixed_guard_is_load_bearing(self):
        source = DECODER.read_text()
        original = (
            "        // Destructive replacement is never served; MAP_FIXED wins over the\n"
            "        // non-destructive NOREPLACE bit even when both are present.\n"
            "        return Err(Error::NotSupported);"
        )
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(
            original, "        // negative control: destructive MAP_FIXED refusal removed")
        rc, output = run_decoder_mutant(mutant, "tests::candidate_classification_rejects_destructive_fixed")
        self.assertNotEqual(rc, 0, output)
        self.assertIn("candidate_classification_rejects_destructive_fixed", output)

    def test_truncation_fault_boundary_is_load_bearing(self):
        source = DECODER.read_text()
        original = "        let bus_page = (accessible_pages < mapped_pages).then_some(accessible_pages);"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "        let bus_page = None;")
        rc, output = run_decoder_mutant(
            mutant, "tests::file_extent_zero_fills_partial_page_and_faults_wholly_beyond_eof")
        self.assertNotEqual(rc, 0, output)
        self.assertIn("file_extent_zero_fills_partial_page_and_faults_wholly_beyond_eof", output)


class OwnerNegativeControls(unittest.TestCase):
    def test_break_tlbi_is_load_bearing(self):
        # Removing actual-target service prevents its TLBI/ACK. The owner must
        # retain PendingProtect instead of publishing the requested permission.
        source = native_vm.harness_source()
        original = "        tlb_requests::service_current();"
        self.assertEqual(source.count(original), 1, "break TLBI anchor must be unique")
        mutant = source.replace(
            original, "        // negative control: actual-target TLBI/ACK service removed")
        result = native_vm.execute(mutant, "lac-l7-negative-dropped-break-tlbi", (
            "--exact",
            "production::tests::linux_committed_permissions_use_bbm_and_preserve_backing_through_none"))
        self.assertIsNotNone(result)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "linux_committed_permissions_use_bbm_and_preserve_backing_through_none",
            result.stdout + result.stderr)

    def test_permission_metadata_sync_is_load_bearing(self):
        # Republishing the leaf without syncing state.mapping.write must be
        # detected: the metadata would still claim the old write permission.
        source = native_vm.harness_source()
        original = "                    self.states.get_mut(slot, offset).unwrap().mapping = Some(mapping.into());"
        self.assertEqual(source.count(original), 1, "metadata-sync anchor must be unique")
        mutant = source.replace(
            original,
            "            // negative control: permission metadata not synced with the leaf")
        result = native_vm.execute(mutant, "lac-l7-negative-desynced-permission-metadata", (
            "--exact",
            "production::tests::linux_committed_permissions_use_bbm_and_preserve_backing_through_none"))
        self.assertIsNotNone(result)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "linux_committed_permissions_use_bbm_and_preserve_backing_through_none",
            result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
