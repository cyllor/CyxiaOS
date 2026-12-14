"""Negative custody checks use copies, never modify the repository design."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from tools import verify_v0302_design_custody as v

ROOT = v.design_archive.archived_root(Path(__file__).resolve().parents[1])


class DesignCustody(unittest.TestCase):
    def test_current_exact_design_and_history(self):
        result = v.review(ROOT)
        self.assertEqual(result["G0"], "REVIEW_PENDING")
        self.assertEqual(result["G1"], "NOT_READY")
        self.assertEqual(result["document_revision"], "attachment-r2")
        self.assertEqual(result["source_commit"], v.SOURCE_COMMIT)
        self.assertEqual(result["initial_design_commit"], v.INITIAL_DESIGN_COMMIT)
        self.assertEqual(result["initial_manifest_sha256"], v.INITIAL_MANIFEST_SHA256)
        self.assertNotIn("design_commit", result)
        self.assertEqual(result["documents"], 16)
        self.assertEqual(result["files"], 44)
        self.assertEqual(result["revision_source_commit"], v.REVISION_SOURCE_COMMIT)
        self.assertEqual(result["revision_source_document_revision"], "attachment-r1")
        self.assertEqual(result["revision_source_manifest_sha256"], v.PREVIOUS_MANIFEST_SHA256)
        self.assertEqual(result["changed_paragraphs"], 201)
        self.assertEqual(result["appended_paragraphs"], 154)
        self.assertEqual(result["stable_test_ids"], 127)
        self.assertEqual(result["stable_revised_rows"], 39)
        self.assertEqual(result["stable_retained_rows"], 88)
        self.assertEqual(result["new_test_ids"], 44)
        self.assertEqual(result["retained_v302_test_ids"], 32)
        self.assertEqual(result["added_attachment_test_ids"], 12)
        self.assertEqual(result["conditional_arch_rows"],
                         ["V302-CP06", "V302-VM03", "V302-VM04"])

    def test_direct_source_reconstructed_from_fixed_history_not_current_file(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        initial = v.initial_mapping(package)
        self.assertEqual(initial["source_commit"], v.V0301_SOURCE_COMMIT)
        d = next(d for d in mapping["documents"] if d["module"] == "F15")
        body = v.direct_source_body(ROOT, package, mapping, d)
        old = ["".join(t.text or "" for t in p.findall(".//w:t", v.NS))
               for p in body.findall(".//w:p", v.NS)]
        current, _, _ = v.docx_paragraphs((package / d["docx_path"]).read_bytes())
        self.assertEqual(len(old), 657)
        self.assertNotEqual(old, current)
        self.assertFalse(any(p.startswith("V302-CP01 ") for p in old))
        self.assertTrue(any(p.startswith("V302-CP01 ") for p in current))
        for change in d["changes"]:
            self.assertEqual(old[change["source_paragraph_id"]], change["old"])
        historical = v.historical_source_path(ROOT, package, mapping, d)
        self.assertEqual(historical, ROOT / "docs/design/v0.30.1" / d["docx_path"])
        expected = v.stable_matrix_rows(ROOT, package, mapping)
        self.assertEqual(expected["A02"][1], "修订断言")

    def test_archived_manifest_and_mapping_have_independent_fixed_anchors(self):
        for filename, reason in [
                ("initial-v0302-SHA256SUMS.txt", "unapproved initial design manifest identity"),
                ("initial-v0302-map.json", "initial mapping digest mismatch"),
                ("initial-v0302-review.md", "initial review digest mismatch")]:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as d:
                package = Path(d) / "package"
                shutil.copytree(ROOT / v.DESIGN, package)
                target = package / v.ATTACH / "history" / filename
                target.write_bytes(target.read_bytes() + b"changed")
                with self.assertRaisesRegex(ValueError, reason):
                    v.initial_mapping(package)

    def test_previous_revision_archives_are_independently_authenticated(self):
        for filename, reason in [
                ("attachment-r1-SHA256SUMS.txt", "unapproved previous design manifest identity"),
                ("attachment-r1-map.json", "previous mapping digest mismatch"),
                ("attachment-r1-review.md", "previous review digest mismatch")]:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as d:
                package = Path(d) / "package"
                shutil.copytree(ROOT / v.DESIGN, package)
                target = package / v.ATTACH / "history" / filename
                target.write_bytes(target.read_bytes() + b"changed")
                with self.assertRaisesRegex(ValueError, reason):
                    v.previous_mapping(package)

    def test_revision_input_identity_and_each_document_digest_are_bound(self):
        package = ROOT / v.DESIGN
        original = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        manifest = v.parse_manifest((package / v.MANIFEST).read_bytes())
        previous = v.previous_mapping(package)
        self.assertEqual(previous["document_revision"], "attachment-r1")
        self.assertEqual(previous["source_commit"], v.SOURCE_COMMIT)
        self.assertNotIn("revision_source", previous)
        for key in v.revision_source_identity():
            with self.subTest(identity=key):
                mapping = copy.deepcopy(original)
                mapping["revision_source"][key] = "unexpected"
                with self.assertRaisesRegex(ValueError, "revision input identity mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)
        for extra in (None, {**original["revision_source"], "unknown": True}):
            with self.subTest(replacement=extra):
                mapping = copy.deepcopy(original)
                if extra is None:
                    del mapping["revision_source"]
                else:
                    mapping["revision_source"] = extra
                with self.assertRaisesRegex(ValueError, "revision input identity mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)
        for index, document in enumerate(original["documents"]):
            with self.subTest(document=document["module"]):
                mapping = copy.deepcopy(original)
                mapping["documents"][index]["revision_source_sha256"] = document["source_sha256"]
                with self.assertRaisesRegex(ValueError, "revision input digest/path mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)

    def test_current_mapping_cannot_redirect_or_relabel_its_source_chain(self):
        package = ROOT / v.DESIGN
        original = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        manifest = v.parse_manifest((package / v.MANIFEST).read_bytes())
        mutations = [
            ("source_commit", "0" * 40),
            ("source_directory", "docs/design/v0.30.1"),
            ("document_revision", "unregistered-revision"),
        ]
        for key, value in mutations:
            with self.subTest(key=key):
                mapping = copy.deepcopy(original)
                mapping[key] = value
                with self.assertRaisesRegex(ValueError, "source chain identity mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)
        for key in ("archived_mapping", "archived_manifest", "initial_v0302_commit"):
            with self.subTest(history=key):
                mapping = copy.deepcopy(original)
                mapping["history"][key] = "unexpected"
                with self.assertRaisesRegex(ValueError, "source chain identity mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)
        for key in ("source_path", "source_sha256"):
            with self.subTest(document=key):
                mapping = copy.deepcopy(original)
                mapping["documents"][0][key] = "unexpected"
                with self.assertRaisesRegex(ValueError, "direct source (path|digest) mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)

    def test_v302_retained_and_added_partitions_cannot_be_rewritten(self):
        package = ROOT / v.DESIGN
        original = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        manifest = v.parse_manifest((package / v.MANIFEST).read_bytes())
        for key in ("retained_v302_test_ids", "added_attachment_test_ids",
                    "original_stable_test_ids"):
            with self.subTest(key=key):
                mapping = copy.deepcopy(original)
                mapping[key][-1] = mapping[key][0]
                with self.assertRaisesRegex(ValueError, "test ID lineage mismatch"):
                    v.verify_mapping(ROOT, package, mapping, manifest)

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
        self.assertEqual(len(rows), 44)
        for row in rows:
            cells = row.split("|")
            cells[2] = " altered topic "
            with self.subTest(test_id=cells[1].strip()), self.assertRaises(ValueError):
                v.verify_matrix(matrix.replace(row, "|".join(cells), 1), mapping, f15, expected)
        stable = next(line for line in matrix.splitlines()
                      if line.startswith("| SEC-"))
        for row, invalid_id in [(rows[0], "V302-XX01"), (stable, "SEC-I01"),
                                (stable, "unknown-id"), (rows[0], "V302-UT001"),
                                (rows[0], "V302-CP001")]:
            cells = row.split("|")
            cells[1] = f" {invalid_id} "
            with self.subTest(test_id=invalid_id), self.assertRaises(ValueError):
                v.verify_matrix(matrix.replace(row, row + "\n" + "|".join(cells), 1),
                                mapping, f15, expected)

    def test_attachment_conditional_proof_is_strict_and_matches_f15(self):
        package = ROOT / v.DESIGN
        mapping = json.loads((package / v.ATTACH / "文档映射.json").read_bytes())
        matrix = (package / v.ATTACH / "验收矩阵.md").read_text(encoding="utf-8")
        d = next(d for d in mapping["documents"] if d["module"] == "F15")
        f15, _, _ = v.docx_paragraphs((package / d["docx_path"]).read_bytes())
        expected = v.stable_matrix_rows(ROOT, package, mapping)
        row = next(line for line in matrix.splitlines() if line.startswith("| V302-CP06 |"))
        for old, new, reason in [
                ("（相关硬件证明适用时）", "（任意情况）", "invalid proof declaration"),
                ("S、M、Q、A", "S、M、Q", "ambiguous conditional proof"),
                ("S、M、Q、A", "S、M、Q、A、A", "duplicate proof class"),
                ("S、M、Q、A", "S、Q、A", "F15 V302 assertion mismatch")]:
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, reason):
                v.verify_matrix(matrix.replace(row, row.replace(old, new)),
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

    def test_rehashed_payload_cannot_replace_the_current_manifest_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(ROOT / v.DESIGN, root / v.DESIGN)
            package = root / v.DESIGN
            target = package / "README_设计文档索引.md"
            target.write_bytes(target.read_bytes() + b"changed")
            rows = v.parse_manifest((package / v.MANIFEST).read_bytes())
            rows[target.relative_to(package).as_posix()] = v.digest(target.read_bytes())
            (package / v.MANIFEST).write_text(
                "".join(f"{value}  {name}\n" for name, value in rows.items()), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unapproved design manifest identity"):
                v.review(root)

    def test_missing_payload_and_symlinks_are_rejected(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                shutil.copytree(ROOT / v.DESIGN, root / v.DESIGN)
                target = root / v.DESIGN / "README_设计文档索引.md"
                target.unlink()
                if symlink:
                    target.symlink_to(ROOT / v.DESIGN / "README_设计文档索引.md")
                with self.assertRaisesRegex(ValueError, "symlink|closure mismatch"):
                    v.review(root)


if __name__ == "__main__":
    unittest.main()
