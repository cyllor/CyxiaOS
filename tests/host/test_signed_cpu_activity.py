"""Interpret only stopped CPU0 records. Fixtures do not measure guest CPU."""
import struct
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from tools import verify_v0303_realtime_default as verifier


class SignedCpuActivity(unittest.TestCase):
    # Same uncalibrated interval as the native writer's arithmetic vector.
    words = (2, 2, 1, 1, 17, 62_500_000, 100, 150, 40, 17, 14, 9, 0, 1, 1, 1)

    def raw(self, index=None, value=0):
        row = list(self.words)
        if index is not None:
            row[index] = value
        return struct.pack("<16Q", *row)

    def test_grouped_counts_disclose_scope_units_and_absent_calibration(self):
        for virtual, source in ((0, "CNTPCT"), (1, "CNTVCT")):
            row = verifier.decode_cpu_activity(self.raw(12, virtual))
            self.assertEqual(row["scope"], "CPU0")
            self.assertEqual(row["counter"], source)
            self.assertEqual(row["clock_quality"], "UNKNOWN")
            self.assertEqual(row["energy_status"], "NOT_MEASURABLE")
            self.assertEqual(row["activity_quality"], "ESTIMATED")
            self.assertEqual(row["covered_cpu_ns"], row["direct_cpu_ns"]
                             + row["shared_service_cpu_ns"] + row["unattributed_cpu_ns"])
            self.assertFalse(row["authoritative"])
            self.assertNotIn("joules", row)

    def test_missing_or_partial_reports_never_reuse_a_prior_measurement(self):
        for state in (0, 1):
            row = verifier.decode_cpu_activity(self.raw(0, state))
            self.assertNotIn("covered_cpu_ns", row)
        for index, value in ((0, 3), (1, 0), (2, 3), (3, 2), (4, 0), (5, 0), (7, 100),
                             (7, 1_000_000_101), (9, 18), (12, 2), (13, 0), (14, 0), (15, 0)):
            with self.subTest(index=index), self.assertRaises(ValueError):
                verifier.decode_cpu_activity(self.raw(index, value))
        with self.assertRaises(ValueError):
            verifier.decode_cpu_activity(self.raw()[:-1])

    def test_optional_capture_uses_original_paused_vm_allowance(self):
        profile = SimpleNamespace(ROLES=(1, 2, 3, 4, 5, 6, 7, 8), ROLE_BYTES=96, PROBE_OFFSET=0)
        with TemporaryDirectory() as tmp, patch.dict("sys.modules", {"verify_v020_role_recovery": profile}):
            output = Path(tmp)
            image = output / "sample.elf"
            image.write_bytes(b"layout fixture")
            observations = []
            deadline = time.monotonic() + 5

            def execute(command, args=None):
                if command == "query-status":
                    return {"running": False, "status": "paused"}
                self.assertEqual(command, "pmemsave")
                if args["val"] == 8192:
                    observations.append(args["size"])
                    Path(args["filename"]).write_bytes(self.raw())
                else:
                    Path(args["filename"]).write_bytes(bytes(args["size"]))

            def location(_, name, loads):
                if name == verifier.CPU_ACTIVITY:
                    return {"pa": 8192, "size": 128}
                if name == "V020_SIGNED_ROLE_BACKING":
                    return {"pa": 16384, "size": 8 * 96}
                raise ValueError("observation unavailable")

            qmp = SimpleNamespace(execute=execute, deadline=deadline)
            with patch.object(verifier, "decode_elf", return_value={"segments": []}), \
                    patch.object(verifier, "symbol", side_effect=location), \
                    patch.object(verifier, "capture_scratch_error"):
                result = verifier.capture_failure_observations(qmp, image, output)
            self.assertEqual(observations, [128])
            self.assertEqual(qmp.deadline, deadline)
            self.assertEqual(result["cpu_activity"]["covered_cpu_ns"], 40)
            self.assertNotIn("status", result)
