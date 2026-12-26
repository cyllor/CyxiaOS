"""R-15 historical-preservation guard: missing R7.9 input is explicit, never a PASS.

The exact R7.9 extracted design package is not in this worktree, its git
history or the external volume.  ``verify_r710.py`` without that input must
therefore report ``historical_preservation=HISTORICAL_UNAVAILABLE`` and the
manifest / ``r710_static_evidence.json`` declarations must agree with it.
The optional comparison branch is exercised with a synthetic prefix slice of
the current CSVs (sized to the manifest's historical row counts); it is a
code-path fixture only and is NOT evidence about the real R7.9 package.

Offline, host-only and static: no CyxiaOS build, no runtime gate, no formal
promotion.  Run from the worktree root:
    python3 -B -m unittest tests.host.test_r710_historical_guard -v
"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DESIGN = ROOT / "docs/design/v0.4/r7.10"
VERIFY = DESIGN / "verify_r710.py"
MANIFEST = DESIGN / "manifest.json"
STATIC_EVIDENCE = DESIGN / "r710_static_evidence.json"

HISTORICAL_UNAVAILABLE = "HISTORICAL_UNAVAILABLE"
ALL_PRESERVED = "ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED"
BLOCKER = "OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED"
CSV_NAMES = (
    "implementation_map",
    "cross_module_cases",
    "verification_matrix",
    "interface_catalog",
    "profile_parameters",
    "benchmark_profiles",
    "requirements_traceability",
    "audit_closure_matrix",
    "interface_cases",
    "interface_reuse",
)


def run_verify(*args):
    return subprocess.run(
        [sys.executable, "-B", str(VERIFY), *map(str, args)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )


class R710HistoricalGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.evidence_file = json.loads(STATIC_EVIDENCE.read_text(encoding="utf-8"))

    def test_default_self_check_succeeds_but_marks_historical_unavailable(self):
        result = run_verify()
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        evidence = json.loads(result.stdout)
        self.assertEqual(evidence["status"], "STATIC_DESIGN_SELF_CHECK_PASS")
        self.assertEqual(evidence["runtime"], "NOT_RUN")
        self.assertIs(evidence["formal_verdict"], False)
        self.assertEqual(evidence["independent_review"], "PENDING")
        self.assertEqual(evidence["historical_preservation"], HISTORICAL_UNAVAILABLE)
        self.assertEqual(evidence["historical_blocker"], BLOCKER)
        self.assertIsNone(evidence["historical_input"])
        self.assertNotIn("NOT_CHECKED", result.stdout)

    def test_declarations_agree_with_the_unavailable_state(self):
        result = run_verify()
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        evidence = json.loads(result.stdout)
        self.assertEqual(self.evidence_file, evidence)
        summary = self.manifest["r710_static_check"]["summary"]
        for key, value in summary.items():
            self.assertEqual(evidence[key], value, key)
        self.assertEqual(summary["historical_preservation"], HISTORICAL_UNAVAILABLE)
        self.assertEqual(summary["historical_blocker"], BLOCKER)
        # The old unconditional declaration must not linger in either JSON.
        self.assertNotIn(ALL_PRESERVED, STATIC_EVIDENCE.read_text(encoding="utf-8"))
        self.assertNotIn(ALL_PRESERVED, MANIFEST.read_text(encoding="utf-8"))

    def test_manifest_file_hashes_match_all_34_entries(self):
        files = self.manifest["files"]
        self.assertEqual(len(files), 34)
        mismatches = []
        for entry in files:
            data = (DESIGN / entry["path"]).read_bytes()
            if len(data) != entry["bytes"]:
                mismatches.append((entry["path"], "bytes", len(data), entry["bytes"]))
            digest = hashlib.sha256(data).hexdigest()
            if digest != entry["sha256"]:
                mismatches.append((entry["path"], "sha256", digest, entry["sha256"]))
        self.assertEqual(mismatches, [])

    def test_optimized_python_cannot_report_success(self):
        result = subprocess.run(
            [sys.executable, "-O", "-B", str(VERIFY)],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("R710_INPUT_INTEGRITY", result.stderr)
        self.assertNotIn("STATIC_DESIGN_SELF_CHECK_PASS", result.stdout)

    def test_tampered_design_input_is_rejected_before_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "r710"
            shutil.copytree(DESIGN, copied)
            input_path = copied / "README.md"
            with input_path.open("ab") as stream:
                stream.write(b"\n")
            result = subprocess.run(
                [sys.executable, "-B", str(copied / "verify_r710.py")],
                cwd=ROOT, text=True, capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("R710_INPUT_INTEGRITY", result.stderr)
            self.assertIn("README.md", result.stderr)
            self.assertNotIn("STATIC_DESIGN_SELF_CHECK_PASS", result.stdout)

    def test_configuration_stage_matrix_is_complete_and_not_runtime_proof(self):
        result = run_verify()
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        evidence = json.loads(result.stdout)
        schema = json.loads((DESIGN / "r710_schema.json").read_text(encoding="utf-8"))
        n = len(schema["feature_facts"])
        self.assertEqual(evidence["configuration_stage_combinations"], 5 * (1 + n + n * (n - 1) // 2))
        self.assertEqual(evidence["runtime"], "NOT_RUN")
        self.assertIs(evidence["formal_verdict"], False)

    def test_cpu_only_has_no_implicit_platform_io_and_retains_diagnostics(self):
        result = run_verify()
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        cpu = json.loads(result.stdout)["configs"]["CPU-only"]
        self.assertEqual(cpu["exit"], "NOT_RUN")
        self.assertFalse(any(k.startswith("F08-") for k in cpu["selected_slices"]))
        self.assertIn("R7-F08-D1-T02-DEVICE-MISSING", cpu["scope_compatible_atomic_candidates"])
        self.assertIn("R7-F04-D4-T01-QUEUE-RESERVE", cpu["scope_compatible_atomic_candidates"])
        # A target absent from this selection does not waive the source's
        # obligation to establish whether it actually consumes that target.
        self.assertEqual(cpu["unbound_conditional_edges"], [
            [src, dst] for src in ("F05-D1.1", "F05-D4.1") for dst in ("F08-D1.1", "F08-D2.1")
        ])
        saved = json.loads(STATIC_EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(saved["configs"]["CPU-only"], cpu)
        self.assertEqual(self.manifest["r710_static_check"]["configs"]["CPU-only"], {
            "slices": len(cpu["selected_slices"]),
            "required_edges": len(cpu["required_edges"]),
            "conditional_unbound": len(cpu["unbound_conditional_edges"]),
            "scope_compatible_cases": len(cpu["scope_compatible_atomic_candidates"]),
        })

    def test_require_historical_exits_2_when_input_missing(self):
        result = run_verify("--require-historical")
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn(HISTORICAL_UNAVAILABLE, result.stderr)
        evidence = json.loads(result.stdout)
        self.assertEqual(evidence["historical_preservation"], HISTORICAL_UNAVAILABLE)

    def test_current_tree_is_rejected_as_its_own_historical_input(self):
        result = run_verify(DESIGN)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("R7.9 extraction", result.stderr)

    def _write_prefix_fixture(self, target: Path) -> None:
        """Slice current CSVs to the manifest's historical counts.

        Synthetic code-path fixture only: never cite this directory as R7.9.
        """
        expected = self.manifest["r79_static_check"]["historical_rows_preserved"]
        self.assertEqual(set(expected), {name + ".csv" for name in CSV_NAMES})
        for name in CSV_NAMES:
            with (DESIGN / (name + ".csv")).open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle))
            keep = expected[name + ".csv"]
            with (target / (name + ".csv")).open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerow(rows[0])
                writer.writerows(rows[1 : 1 + keep])

    def test_historical_comparison_branch_runs_and_detects_a_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)
            self._write_prefix_fixture(old)
            result = run_verify(old)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            evidence = json.loads(result.stdout)
            self.assertEqual(evidence["historical_preservation"], ALL_PRESERVED)
            self.assertIsNone(evidence["historical_blocker"])
            self.assertEqual(evidence["historical_input"], str(old))

            with (old / "implementation_map.csv").open(
                encoding="utf-8", newline=""
            ) as handle:
                rows = list(csv.reader(handle))
            rows[1][0] = rows[1][0] + "_changed"
            with (old / "implementation_map.csv").open(
                "w", encoding="utf-8", newline=""
            ) as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerows(rows)
            changed = run_verify(old)
            self.assertNotEqual(changed.returncode, 0)


if __name__ == "__main__":
    unittest.main()
