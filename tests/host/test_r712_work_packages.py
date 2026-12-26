"""Check the development table independently of the design index and runtime gates."""
from hashlib import sha256
import json
import unittest

from tools.r712_work_packages import ROOT, STATES, TABLE, check_rows, title_index


class WorkPackageTests(unittest.TestCase):
    def test_r710_mirror_matches_combined_manifest(self):
        # #447 normalizes Markdown hard breaks at 4bcb46fb. Keep #446
        # verifier and static evidence entries when combining the manifests.
        base = ROOT / "docs/design/v0.4/r7.10"
        manifest = (base / "manifest.json").read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(),
                         "b4e40856b7b7abd7c21fd02ca73fb1feaa408e9106a1d1fa015e7448ba27424c")
        files = json.loads(manifest)["files"]
        paths = {entry["path"] for entry in files}
        self.assertIn("00_Contract.md", paths)
        self.assertEqual({path.relative_to(base).as_posix()
                          for path in (base / "modules").glob("F[01][0-9]_*.md")},
                         {path for path in paths if path.startswith("modules/")})
        for entry in files:
            with self.subTest(source=entry["path"]):
                data = (base / entry["path"]).read_bytes()
                self.assertEqual(len(data), entry["bytes"])
                self.assertEqual(sha256(data).hexdigest(), entry["sha256"])

    @classmethod
    def setUpClass(cls):
        cls.expected = title_index()
        cls.fixture = [
            f"| {key} | {title} | {STATES[i % len(STATES)]} | "
            "[r712_catalog.py](../../tools/r712_catalog.py) | 离线读取设计 | 实体计时待验 |"
            for i, (key, title) in enumerate(cls.expected.items())
        ]

    def test_repository_table(self):
        check_rows(TABLE.read_text(encoding="utf-8").splitlines(), self.expected)

    def test_all_development_states_work_in_any_order(self):
        check_rows(reversed(self.fixture), self.expected)

    def test_reject_missing_duplicate_or_substituted_work_package(self):
        for rows in (self.fixture[:-1], self.fixture + self.fixture[:1],
                     self.fixture[:-1] + self.fixture[:1]):
            with self.subTest(count=len(rows)), self.assertRaises(ValueError):
                check_rows(rows, self.expected)
        self.reject_change("R6-F01-D1", "R6-F16-D1")
        self.reject_change(self.expected["R6-F01-D1"], self.expected["R6-F01-D2"])

    def reject_change(self, before, after):
        self.assertIn(before, self.fixture[0])
        rows = [self.fixture[0].replace(before, after), *self.fixture[1:]]
        with self.subTest(before=before, after=after), self.assertRaises(ValueError):
            check_rows(rows, self.expected)

    def test_reject_missing_evidence_and_promoted_verdict(self):
        for state in ("PASS", "运行通过", "正式验收通过", ""):
            self.reject_change("运行路径", state)
        self.reject_change("离线读取设计", "")
        for empty in ("", "—", "N/A", "PASS"):
            self.reject_change("实体计时待验", empty)
        for path in ("../../tools/missing-r712.py", "../../tools", "/etc/hosts",
                     "../../../outside", "https://example.invalid/package"):
            self.reject_change("../../tools/r712_catalog.py", path)
        self.reject_change("[r712_catalog.py](../../tools/r712_catalog.py)", "r712_catalog.py")


if __name__ == "__main__":
    unittest.main()
