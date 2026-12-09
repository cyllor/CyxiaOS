"""Compile the actual bounded Linux VM decoder and permission intervals.

This checks source-port candidate semantics. It does not enroll a Linux process,
boot a guest, or prove FrameMeta/TLB behavior. Native owner execution is covered
by test_chromium_native_vm using its documented hardware effect seams.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "crates/kernel-core/src/security/linux_vm.rs"


class LinuxVmCoreTests(unittest.TestCase):
    def test_actual_decoder_and_permission_intervals(self):
        # Fail immediately while the implementation is absent (feature RED).
        self.assertTrue(SOURCE.is_file(), "native Linux VM candidate is missing")
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-linux-vm-") as directory:
            executable = str(Path(directory) / "linux-vm")
            compiled = subprocess.run(
                [rustc, "--edition=2024", "--test", str(SOURCE), "-o", executable],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            run = subprocess.run(
                [executable, "--test-threads=1"], cwd=ROOT,
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for name in (
                "linux_numbers_do_not_fall_back_to_native",
                "no_execute_or_unlisted_semantics_from_linux_flags",
                "file_private_and_shared_requests_reach_the_native_object_gate",
                "anonymous_shared_is_a_distinct_native_object_request",
                "file_descriptor_and_offset_width_are_not_capability_casts",
                "permission_split_capacity_failure_is_atomic",
                "sparse_permission_ranges_cover_large_reservations",
                "aggregate_permissions_scan_live_intervals_not_virtual_pages",
            ):
                self.assertIn(name + " ... ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
