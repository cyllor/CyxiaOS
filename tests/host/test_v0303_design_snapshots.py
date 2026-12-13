"""Regression checks for the reconstructed V0.30.3 design packages."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class DesignSnapshotTests(unittest.TestCase):
    def test_historical_checks_accept_symlinked_temporary_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            (parent / "real").mkdir()
            alias = parent / "alias"
            alias.symlink_to(parent / "real", target_is_directory=True)
            result = subprocess.run(
                [sys.executable, "-B", "tools/verify_v0303_candidate_integration.py", "--self-test"],
                cwd=ROOT, env={**os.environ, "TMPDIR": str(alias)},
                capture_output=True, text=True,
            )

        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        report = json.loads(result.stdout)
        browser = report["self_test"]["historical_browser_controls"]
        self.assertTrue(browser["all_expected_results"])
        self.assertTrue(browser["historical_lac_controls"]["all_expected_results"])


if __name__ == "__main__":
    unittest.main()
