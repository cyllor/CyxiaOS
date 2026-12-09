"""Host tests for the LAC gap3 evidence aggregator.

These exercise the aggregation/judge logic with synthetic fixtures. They never
count as native runtime evidence and never assert a gate PASS: the tool's contract
is that every LA-R/G gate stays NOT_RUN and any input gate claim is a violation.
"""
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import verify_lac_gap3_evidence as v


def write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


def candidate_json(lane="L10", anchors=("LA-T10", "LA-T11", "LA-T12")) -> str:
    return json.dumps(
        {
            "lane": lane,
            "initiative": "lac-gap3",
            "status": "CANDIDATE",
            "anchors": list(anchors),
            "gate_claims": [],
            "evidence": [{"path": "cargo-test.log", "kind": "cargo-test"}],
        }
    )


class MissingLaneTests(unittest.TestCase):
    def test_empty_directory_reports_every_lane_not_run_and_no_gate_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = v.aggregate(Path(tmp))
            self.assertTrue(summary["no_gate_claims"])
            self.assertEqual(summary["totals"]["missing"], 10)
            self.assertEqual(summary["totals"]["candidate"], 0)
            for lane in v.LANES:
                self.assertEqual(summary["lanes"][lane]["status"], "NOT_RUN")
                self.assertFalse(summary["lanes"][lane]["present"])
            for verdict in summary["gates"].values():
                self.assertEqual(verdict, "NOT_RUN")

    def test_gates_cover_all_requirements_and_gate_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = v.aggregate(Path(tmp))
            for name in v.REQUIREMENTS + v.GATES:
                self.assertEqual(summary["gates"][name], "NOT_RUN")


class JsonEvidenceTests(unittest.TestCase):
    def test_candidate_evidence_is_parsed_and_covered(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-evidence.json", candidate_json())
            summary = v.aggregate(directory)
            record = summary["lanes"]["L10"]
            self.assertEqual(record["status"], "CANDIDATE")
            self.assertEqual(record["anchors_candidate"], ["LA-T10", "LA-T11", "LA-T12"])
            self.assertEqual(summary["anchor_coverage"]["LA-T10"], ["L10"])
            self.assertEqual(summary["totals"]["candidate"], 1)
            self.assertEqual(record["source_sha256"],
                             hashlib.sha256((directory / "lane-L10-evidence.json").read_bytes()).hexdigest())

    def test_gate_claim_in_json_is_a_violation_and_never_propagates(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            data = json.loads(candidate_json())
            data["gate_claims"] = ["LA-R04 PASS"]
            write(directory, "lane-L10-evidence.json", json.dumps(data))
            summary = v.aggregate(directory)
            self.assertEqual(summary["lanes"]["L10"]["status"], "INVALID")
            self.assertTrue(any(x["code"] == "gate_claim" for x in summary["violations"]))
            # The gate itself is still NOT_RUN; the claim is not propagated.
            self.assertEqual(summary["gates"]["LA-R04"], "NOT_RUN")

    def test_duplicate_json_keys_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-evidence.json",
                  '{"lane":"L10","status":"CANDIDATE","status":"NOT_RUN"}')
            summary = v.aggregate(directory)
            self.assertEqual(summary["lanes"]["L10"]["status"], "INVALID")
            self.assertTrue(any(x["code"] == "malformed_json" for x in summary["violations"]))

    def test_unknown_anchor_and_illegal_status_are_violations(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            data = json.loads(candidate_json())
            data["anchors"] = ["LA-T99"]
            data["status"] = "PASS"
            write(directory, "lane-L10-evidence.json", json.dumps(data))
            summary = v.aggregate(directory)
            record = summary["lanes"]["L10"]
            self.assertEqual(record["status"], "INVALID")
            codes = {x["code"] for x in summary["violations"]}
            self.assertIn("unknown_anchor", codes)
            self.assertIn("illegal_status", codes)

    def test_json_preferred_over_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-evidence.json", candidate_json())
            write(directory, "lane-L10-report.md", "# L10\nNOT_RUN: LA-T10\n")
            summary = v.aggregate(directory)
            self.assertEqual(summary["lanes"]["L10"]["status"], "CANDIDATE")
            self.assertTrue(summary["lanes"]["L10"]["source"].endswith(".json"))


class MarkdownReportTests(unittest.TestCase):
    def test_candidate_and_not_run_tags_are_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-report.md",
                  "# lane L10\n- CANDIDATE: LA-T10 LA-T12 seccomp\n- NOT_RUN: LA-T11\n")
            summary = v.aggregate(directory)
            record = summary["lanes"]["L10"]
            self.assertEqual(record["status"], "CANDIDATE")
            self.assertEqual(record["anchors_candidate"], ["LA-T10", "LA-T12"])
            self.assertEqual(record["anchors_not_run"], ["LA-T11"])

    def test_gate_pass_line_is_a_violation_but_compliance_phrasing_is_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-report.md",
                  "CANDIDATE: LA-T10\nLA-R04 gate PASS\n")
            summary = v.aggregate(directory)
            self.assertEqual(summary["lanes"]["L10"]["status"], "INVALID")
            self.assertTrue(any(x["code"] == "gate_claim" for x in summary["violations"]))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-report.md",
                  "CANDIDATE: LA-T10\n不宣称 LA-R04 PASS；门保持 NOT_RUN\n")
            summary = v.aggregate(directory)
            self.assertEqual(summary["lanes"]["L10"]["status"], "CANDIDATE")
            self.assertEqual(summary["violations"], [])

    def test_untagged_anchors_are_not_fabricated(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write(directory, "lane-L10-report.md", "讨论 LA-T10 与 LA-T11 的设计。\n")
            summary = v.aggregate(directory)
            record = summary["lanes"]["L10"]
            self.assertEqual(record["status"], "NOT_RUN")
            self.assertEqual(record["anchors_candidate"], [])


class CliTests(unittest.TestCase):
    def test_strict_exit_and_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            out = directory / "summary.json"
            write(directory, "lane-L10-evidence.json", candidate_json())
            code = v.main(["--evidence-dir", str(directory), "--out", str(out), "--strict"])
            self.assertEqual(code, 0)
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["lanes"]["L10"]["status"], "CANDIDATE")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            data = json.loads(candidate_json())
            data["gate_claims"] = ["G1 PASS"]
            write(directory, "lane-L10-evidence.json", json.dumps(data))
            code = v.main(["--evidence-dir", str(directory), "--strict"])
            self.assertEqual(code, 1)

    def test_render_states_no_gate_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = v.aggregate(Path(tmp))
            text = v.render(summary)
            self.assertIn("gate claims: NONE", text)
            self.assertIn("NOT_RUN", text)


if __name__ == "__main__":
    unittest.main()
