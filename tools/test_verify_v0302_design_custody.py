"""Negative custody checks use copies, never modify the repository design."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from tools import verify_v0302_design_custody as v

ROOT = Path(__file__).resolve().parents[1]


class DesignCustody(unittest.TestCase):
    def test_current_exact_design_and_history(self):
        result = v.review(ROOT)
        self.assertEqual(result["G0"], "REVIEW_PENDING")
        self.assertEqual(result["G1"], "NOT_READY")
        self.assertEqual(result["changed_paragraphs"], 857)
        self.assertEqual(result["appended_paragraphs"], 182)
        self.assertEqual(result["stable_test_ids"], 127)
        self.assertEqual(result["new_test_ids"], 32)

    def test_historical_source_bytes_not_replaceable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(ROOT / v.DESIGN, root / v.DESIGN)
            shutil.copytree(ROOT / "docs/design/v0.30.1", root / "docs/design/v0.30.1")
            target = next((root / "docs/design/v0.30.1").glob("*.docx"))
            target.write_bytes(target.read_bytes() + b"changed")
            with self.assertRaisesRegex(ValueError, "historical source digest mismatch"):
                v.review(root)

    def test_manifest_rejects_duplicate_and_traversal(self):
        for raw in (b"a" * 64 + b"  x\n" + b"b" * 64 + b"  x\n",
                    b"a" * 64 + b"  ../x\n", b"a" * 64 + b"  /x\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.parse_manifest(raw)

    def test_changed_mapping_is_rejected(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        manifest = v.parse_manifest((package / v.MANIFEST).read_bytes())
        mapping["documents"][0]["changes"][0]["new"] += "wrong"
        with self.assertRaisesRegex(ValueError, "paragraph mapping mismatch"):
            v.verify_mapping(ROOT, package, mapping, manifest)

    def test_new_matrix_identity_and_assertion_rejected(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        matrix = (package / v.ATTACH / "验收矩阵.md").read_text(encoding="utf-8")
        d = next(d for d in mapping["documents"] if d["module"] == "F15")
        f15, _, _ = v.docx_paragraphs((package / d["docx_path"]).read_bytes())
        expected = v.stable_matrix_rows(ROOT, package, mapping)
        row = next(line for line in matrix.splitlines() if line.startswith("| V302-UT01 |"))
        for altered, reason in ((matrix + "\n" + row, "duplicate V302 test ID"),
                                (matrix.replace(row, row.replace("S、M、Q", "S、Q")),
                                 "F15 V302 assertion mismatch")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                v.verify_matrix(altered, mapping, f15, expected)

    def test_stable_matrix_fields_are_independently_checked(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        matrix = (package / v.ATTACH / "验收矩阵.md").read_text(encoding="utf-8")
        manifest = v.parse_manifest((package / v.MANIFEST).read_bytes())
        modules = v.verify_mapping(ROOT, package, mapping, manifest)
        f15 = modules["F15"][0]
        expected = v.stable_matrix_rows(ROOT, package, mapping)
        rows = [line for line in matrix.splitlines()
                if line.startswith("| ") and line.split("|")[1].strip() in expected]
        self.assertEqual(len(rows), 127)
        v.verify_matrix(matrix, mapping, f15, expected)
        for row in rows:
            cells = row.split("|")
            for index in (2, 3, 5, 6):
                with self.subTest(test_id=cells[1].strip(), field=index):
                    changed = cells.copy()
                    changed[index] = (" 保留断言 " if cells[index].strip() == "修订断言"
                                      else " 修订断言 ") if index == 3 else " altered "
                    altered = matrix.replace(row, "|".join(changed), 1)
                    with self.assertRaisesRegex(ValueError, "stable matrix row mismatch"):
                        v.verify_matrix(altered, mapping, f15, expected)

    def test_new_matrix_topics_and_unknown_rows_are_rejected(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        matrix = (package / v.ATTACH / "验收矩阵.md").read_text(encoding="utf-8")
        d = next(d for d in mapping["documents"] if d["module"] == "F15")
        f15, _, _ = v.docx_paragraphs((package / d["docx_path"]).read_bytes())
        expected = v.stable_matrix_rows(ROOT, package, mapping)
        rows = [line for line in matrix.splitlines() if line.startswith("| V302-")]
        self.assertEqual(len(rows), 32)
        for row in rows:
            cells = row.split("|")
            cells[2] = " altered topic "
            with self.subTest(test_id=cells[1].strip()), self.assertRaises(ValueError):
                v.verify_matrix(matrix.replace(row, "|".join(cells), 1), mapping, f15, expected)
        stable = next(line for line in matrix.splitlines()
                      if line.startswith("| SEC-"))
        for row, invalid_id in [(rows[0], "V302-XX01"), (stable, "SEC-I01"),
                                (stable, "unknown-id"), (rows[0], "V302-UT001")]:
            cells = row.split("|")
            cells[1] = f" {invalid_id} "
            with self.subTest(test_id=invalid_id), self.assertRaises(ValueError):
                v.verify_matrix(matrix.replace(row, row + "\n" + "|".join(cells), 1),
                                mapping, f15, expected)

    def test_extra_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(ROOT / v.DESIGN, root / v.DESIGN)
            (root / v.DESIGN / "unexpected.txt").write_text("extra")
            with self.assertRaisesRegex(ValueError, "closure mismatch"):
                v.review(root)

    def test_payload_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(ROOT / v.DESIGN, root / v.DESIGN)
            p = root / v.DESIGN / "README_设计文档索引.md"
            p.write_bytes(p.read_bytes() + b"changed")
            with self.assertRaisesRegex(ValueError, "payload digest mismatch"):
                v.review(root)


if __name__ == "__main__":
    unittest.main()
