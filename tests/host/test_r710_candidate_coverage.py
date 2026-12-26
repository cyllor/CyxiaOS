"""R7.10 candidate-model coverage guard tests (offline, static only).

These tests cover ``tools/verify_r710_candidate_coverage.py`` and the
machine-readable candidate inventory
``docs/implementation/r710_candidate_coverage.csv``.  They enforce that the
inventory covers all 89 catalog interface_ids with readable candidate pointers
and that it can never be mistaken for an implementation binding.

Run from the worktree root:
    python3 -B -m unittest tests.host.test_r710_candidate_coverage -v
"""

from __future__ import annotations

import contextlib
import csv
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/verify_r710_candidate_coverage.py"
CATALOG = ROOT / "docs/design/v0.4/r7.10/interface_catalog.csv"
COVERAGE = ROOT / "docs/implementation/r710_candidate_coverage.csv"


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "verify_r710_candidate_coverage", TOOL
    )
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load %s" % TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOL_MODULE = _load_tool()

CATALOG_FIELDS = ("interface_id", "owner", "candidate_interface")
CATALOG_ROWS = [
    {
        "interface_id": "R2-ICD-001",
        "owner": "F01",
        "candidate_interface": "HAL.CapabilityQuery",
    },
    {
        "interface_id": "R2-ICD-002",
        "owner": "F01",
        "candidate_interface": "HAL.EligibilityView",
    },
    {
        "interface_id": "R2-ICD-003",
        "owner": "F01",
        "candidate_interface": "HAL.TopologyPublish",
    },
]
MODEL_TEXT = (
    "pub struct DemoModel;\n"
    "impl DemoModel {\n"
    "    pub fn query(&self) {}\n"
    "    pub fn publish(&self) {}\n"
    "}\n"
)
TEST_TEXT = "#[test]\nfn demo_model_fixture() {}\n"


def _write_csv(path, fields, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


class R710CandidateCoverageGuard(unittest.TestCase):
    # ---- real repository ---------------------------------------------------
    def test_current_repository_coverage_is_complete_and_not_binding(self):
        report = TOOL_MODULE.check(ROOT)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["status"], "COVERAGE_ONLY_PASS")
        self.assertTrue(report["coverage_only"])
        self.assertEqual(report["implementation_binding"], "NOT_CLAIMED")
        self.assertEqual(report["runtime"], "NOT_RUN")
        self.assertIs(report["formal_verdict"], False)
        self.assertEqual(report["counts"]["interface_catalog"], 89)
        self.assertEqual(report["counts"]["coverage"], 89)
        self.assertEqual(
            report["counts"]["covered"] + report["counts"]["no_model"], 89
        )
        self.assertGreaterEqual(report["counts"]["covered"], 1)

        header, rows = TOOL_MODULE.read_table(COVERAGE)
        self.assertEqual(tuple(header), TOOL_MODULE.COVERAGE_COLUMNS)
        self.assertNotIn("implementation_symbol", header)
        self.assertNotIn("binding_status", header)
        ids = [row["interface_id"] for row in rows]
        self.assertEqual(len(ids), 89)
        self.assertEqual(len(set(ids)), 89)

        _, catalog_rows = TOOL_MODULE.read_table(CATALOG)
        catalog = {row["interface_id"]: row for row in catalog_rows}
        self.assertEqual(set(ids), set(catalog))
        for row in rows:
            self.assertIn(
                row["candidate_status"],
                TOOL_MODULE.CANDIDATE_STATUSES,
                row["interface_id"],
            )
            self.assertEqual(row["owner"], catalog[row["interface_id"]]["owner"])
            self.assertEqual(
                row["candidate_interface"],
                catalog[row["interface_id"]]["candidate_interface"],
            )
            if row["candidate_status"] == "NO_MODEL":
                self.assertEqual(row["candidate_path"], "")
                self.assertEqual(row["candidate_symbols"], "")
                self.assertEqual(row["candidate_tests"], "")
                self.assertTrue(row["notes"].strip())
            else:
                self.assertTrue(row["candidate_path"].strip())
                self.assertTrue(row["candidate_symbols"].strip())
                self.assertTrue((ROOT / row["candidate_path"]).is_file())

    # ---- synthetic fixture -------------------------------------------------
    def _fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        design = root / "design"
        design.mkdir(parents=True)
        (root / "src").mkdir()
        (root / "src/model.rs").write_text(MODEL_TEXT, encoding="utf-8")
        (root / "tests").mkdir()
        (root / "tests/model.rs").write_text(TEST_TEXT, encoding="utf-8")
        coverage = [
            {
                "interface_id": "R2-ICD-001",
                "owner": "F01",
                "candidate_interface": "HAL.CapabilityQuery",
                "candidate_status": "CANDIDATE_UNBOUND",
                "candidate_path": "src/model.rs",
                "candidate_symbols": "DemoModel::query",
                "candidate_tests": "tests/model.rs",
                "notes": "fixture candidate model",
            },
            {
                "interface_id": "R2-ICD-002",
                "owner": "F01",
                "candidate_interface": "HAL.EligibilityView",
                "candidate_status": "CANDIDATE_UNBOUND",
                "candidate_path": "src/model.rs",
                "candidate_symbols": "DemoModel::publish",
                "candidate_tests": "tests/model.rs",
                "notes": "fixture candidate model",
            },
            {
                "interface_id": "R2-ICD-003",
                "owner": "F01",
                "candidate_interface": "HAL.TopologyPublish",
                "candidate_status": "NO_MODEL",
                "candidate_path": "",
                "candidate_symbols": "",
                "candidate_tests": "",
                "notes": "no candidate model in this fixture",
            },
        ]
        fixture = {
            "root": root,
            "design": design,
            "catalog": [dict(row) for row in CATALOG_ROWS],
            "coverage": coverage,
            "header": list(TOOL_MODULE.COVERAGE_COLUMNS),
        }
        fixture["coverage_path"] = root / "coverage.csv"
        self._write(fixture)
        return fixture

    def _write(self, fixture):
        _write_csv(
            fixture["design"] / "interface_catalog.csv",
            CATALOG_FIELDS,
            fixture["catalog"],
        )
        _write_csv(
            fixture["coverage_path"], fixture["header"], fixture["coverage"]
        )

    def _report(self, fixture):
        return TOOL_MODULE.check(
            fixture["root"], fixture["design"], fixture["coverage_path"]
        )

    def _errors(self, fixture):
        report = self._report(fixture)
        self.assertFalse(report["ok"], report)
        return "\n".join(report["errors"])

    def test_fixture_passes(self):
        fixture = self._fixture()
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["status"], "COVERAGE_ONLY_PASS")
        self.assertEqual(
            report["counts"],
            {
                "interface_catalog": 3,
                "coverage": 3,
                "covered": 2,
                "no_model": 1,
                "tests_files": 1,
            },
        )

    # ---- negative: catalog identity and coverage --------------------------
    def test_missing_interface_id_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"].pop()
        self._write(fixture)
        self.assertIn("missing interface_id R2-ICD-003", self._errors(fixture))

    def test_duplicate_interface_id_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"].append(dict(fixture["coverage"][0]))
        self._write(fixture)
        self.assertIn("duplicate interface_id R2-ICD-001", self._errors(fixture))

    def test_unknown_interface_id_is_rejected(self):
        fixture = self._fixture()
        extra = dict(fixture["coverage"][0], interface_id="R2-ICD-999")
        fixture["coverage"].append(extra)
        self._write(fixture)
        self.assertIn("not in interface_catalog", self._errors(fixture))

    def test_owner_must_match_catalog(self):
        fixture = self._fixture()
        fixture["coverage"][0]["owner"] = "F99"
        self._write(fixture)
        self.assertIn("owner=", self._errors(fixture))

        fixture = self._fixture()
        fixture["coverage"][0]["candidate_interface"] = "F99.WrongName"
        self._write(fixture)
        self.assertIn("candidate_interface=", self._errors(fixture))

    # ---- negative: candidate pointers must be real ------------------------
    def test_fake_candidate_path_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"][0]["candidate_path"] = "src/does-not-exist.rs"
        self._write(fixture)
        self.assertIn("candidate_path does not exist", self._errors(fixture))

    def test_absolute_candidate_path_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"][0]["candidate_path"] = "/tmp/model.rs"
        self._write(fixture)
        self.assertIn("must be repo-relative", self._errors(fixture))

    def test_candidate_symbol_must_occur_in_path(self):
        fixture = self._fixture()
        fixture["coverage"][0]["candidate_symbols"] = "DemoModel::not_here"
        self._write(fixture)
        self.assertIn("candidate symbol 'DemoModel::not_here' not found", self._errors(fixture))

        fixture = self._fixture()
        fixture["coverage"][0]["candidate_symbols"] = ""
        self._write(fixture)
        self.assertIn("needs candidate_symbols", self._errors(fixture))

    def test_comment_or_string_mentions_do_not_count_as_candidate_symbols(self):
        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        model.write_text(
            MODEL_TEXT + "// struct CommentOnly;\n// impl DemoModel { fn comment_only() {} }\n",
            encoding="utf-8",
        )
        fixture["coverage"][0]["candidate_symbols"] = "CommentOnly"
        self._write(fixture)
        self.assertIn(
            "candidate symbol 'CommentOnly' not found", self._errors(fixture)
        )

        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        model.write_text(
            MODEL_TEXT + 'const TEXT: &str = "fn StringOnly() {}";\n',
            encoding="utf-8",
        )
        fixture["coverage"][0]["candidate_symbols"] = "StringOnly"
        self._write(fixture)
        self.assertIn(
            "candidate symbol 'StringOnly' not found", self._errors(fixture)
        )

        # A qualified symbol still needs both a declared type and a declared fn.
        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        model.write_text(MODEL_TEXT + "// fn documented_only() {}\n", encoding="utf-8")
        fixture["coverage"][0]["candidate_symbols"] = "DemoModel::documented_only"
        self._write(fixture)
        self.assertIn(
            "candidate symbol 'DemoModel::documented_only' not found",
            self._errors(fixture),
        )

    def test_qualified_symbol_requires_an_impl_for_that_type(self):
        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        model.write_text(
            "pub struct DemoModel;\n"
            "pub struct OtherModel;\n"
            "impl OtherModel {\n"
            "    pub fn query(&self) {}\n"
            "}\n"
            "pub fn publish() {}\n",
            encoding="utf-8",
        )
        fixture["coverage"][0]["candidate_symbols"] = "DemoModel::query"
        fixture["coverage"][1]["candidate_symbols"] = "DemoModel::publish"
        self._write(fixture)
        errors = self._errors(fixture)
        self.assertIn("candidate symbol 'DemoModel::query' not found", errors)
        self.assertIn("candidate symbol 'DemoModel::publish' not found", errors)

    def test_qualified_symbol_requires_the_impl_target_and_top_level_method(self):
        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        # DemoModel is only a trait generic argument: OtherModel owns query.
        model.write_text(
            "pub struct DemoModel;\n"
            "pub struct OtherModel;\n"
            "impl AsRef<DemoModel> for OtherModel {\n"
            "    pub fn query(&self) {}\n"
            "}\n"
            "pub fn publish() {}\n",
            encoding="utf-8",
        )
        fixture["coverage"][0]["candidate_symbols"] = "DemoModel::query"
        self._write(fixture)
        self.assertIn(
            "candidate symbol 'DemoModel::query' not found",
            self._errors(fixture),
        )

        # The outer impl names DemoModel, but query is inside a nested impl
        # of another type, not a top-level method of the DemoModel impl.
        model.write_text(
            "pub struct DemoModel;\n"
            "pub struct OtherModel;\n"
            "impl DemoModel {\n"
            "    pub fn helper(&self) {\n"
            "        impl OtherModel { pub fn query(&self) {} }\n"
            "    }\n"
            "}\n"
            "pub fn publish() {}\n",
            encoding="utf-8",
        )
        self.assertIn(
            "candidate symbol 'DemoModel::query' not found",
            self._errors(fixture),
        )

    def test_qualified_symbol_accepts_a_generic_trait_impl_for_its_type(self):
        fixture = self._fixture()
        model = fixture["root"] / "src/model.rs"
        model.write_text(
            "pub struct DemoModel<T>(T);\n"
            "pub trait DemoQuery { fn query(&self); }\n"
            "impl<T> DemoQuery for DemoModel<T> where T: Clone {\n"
            "    pub fn query(&self) {}\n"
            "}\n"
            "impl DemoModel<u8> { pub fn publish(&self) {} }\n",
            encoding="utf-8",
        )
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])

    def test_fake_candidate_test_path_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"][0]["candidate_tests"] = "tests/no-such-test.rs"
        self._write(fixture)
        self.assertIn("candidate_tests does not exist", self._errors(fixture))

    def test_no_model_cannot_carry_pointers_or_empty_notes(self):
        fixture = self._fixture()
        fixture["coverage"][2]["candidate_path"] = "src/model.rs"
        self._write(fixture)
        self.assertIn("NO_MODEL row must not carry candidate_path", self._errors(fixture))

        fixture = self._fixture()
        fixture["coverage"][2]["notes"] = ""
        self._write(fixture)
        self.assertIn("NO_MODEL row needs a notes reason", self._errors(fixture))

    # ---- negative: a candidate may never pretend to be BOUND --------------
    def test_bound_candidate_status_is_rejected(self):
        fixture = self._fixture()
        fixture["coverage"][0]["candidate_status"] = "BOUND"
        self._write(fixture)
        errors = self._errors(fixture)
        self.assertIn("candidate_status must be CANDIDATE_UNBOUND or NO_MODEL", errors)
        self.assertIn("not an implementation binding", errors)

        fixture = self._fixture()
        fixture["coverage"][0]["candidate_status"] = "IMPLEMENTED"
        self._write(fixture)
        self.assertIn("candidate_status must be", self._errors(fixture))

    def test_implementation_symbol_column_is_rejected(self):
        fixture = self._fixture()
        fixture["header"].append("implementation_symbol")
        for row in fixture["coverage"]:
            row["implementation_symbol"] = ""
        self._write(fixture)
        errors = self._errors(fixture)
        self.assertIn("must not carry implementation-binding columns", errors)
        self.assertIn("implementation_symbol", errors)

    # ---- CLI ---------------------------------------------------------------
    def test_cli_exit_codes_and_json(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = TOOL_MODULE.main(["--repo-root", str(ROOT), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "COVERAGE_ONLY_PASS")
        self.assertEqual(report["implementation_binding"], "NOT_CLAIMED")
        self.assertEqual(report["runtime"], "NOT_RUN")
        self.assertIs(report["formal_verdict"], False)

        fixture = self._fixture()
        fixture["coverage"][0]["candidate_status"] = "BOUND"
        self._write(fixture)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = TOOL_MODULE.main(
                [
                    "--repo-root",
                    str(fixture["root"]),
                    "--design-dir",
                    str(fixture["design"]),
                    "--coverage",
                    str(fixture["coverage_path"]),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("COVERAGE_ONLY_FAIL", out.getvalue())
        self.assertIn("ERROR:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
