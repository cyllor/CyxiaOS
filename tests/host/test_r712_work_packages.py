"""Check the development table independently of the design index and runtime gates."""
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import unittest

from tools.r712_catalog import checked_inputs, require, unique


ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "docs/implementation/r712-work-packages.md"
STATES = ("运行路径", "选配路径", "候选实现", "验证工具", "待接入")


def check_rows(lines, expected):
    """Verify identity, scope and local source references only. No verdict is inferred."""
    seen = set()
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not re.match(r"\|\s*R6-", line):
            continue
        columns = [cell.strip() for cell in line.split("|")]
        require(len(columns) == 8 and not columns[-1], f"expected six columns at line {number}")
        _, key, title, state, source, implementation, remaining, _ = columns
        require(key not in seen, f"duplicate work package {key}")
        require(expected.get(key) == title, f"unknown work package or changed title at line {number}: {key}")
        require(state in STATES, f"{key} requires a development state, got {state!r}")
        for name, value in (("implementation", implementation), ("remaining scope", remaining)):
            require(value.upper() not in {"", "-", "—", "无", "N/A", "TBD", "PASS", "运行通过", "正式通过"},
                    f"{key} requires explicit {name}")
        link = re.fullmatch(r"\[[^\]]+\]\(([^#()\s]+)(?:#L\d+(?:-L\d+)?)?\)", source)
        require(link and not Path(link[1]).is_absolute(), f"{key} requires a local relative source link")
        path = (TABLE.parent / link[1]).resolve()
        require(path.is_relative_to(ROOT) and path != TABLE and path.is_file(), f"{key} invalid source {source}")
        with path.open("rb") as stream:
            require(stream.read(1), f"{key} empty source {source}")
        seen.add(key)
    require(seen == expected.keys(), f"missing work packages: {sorted(expected.keys() - seen)}")


class WorkPackageTests(unittest.TestCase):
    def test_frozen_r710_baseline_remains_byte_exact(self):
        # The existing implementation ledger references this historical
        # contract. The original Markdown hard breaks are part of its hashes.
        base = ROOT / "docs/design/v0.4/r7.10"
        manifest = (base / "manifest.json").read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(),
                         "1eaa2b083ef4e8bfb2e4ae40b693a6760da40c477598fb311e2588659adaa1aa")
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
        data = checked_inputs(ROOT / "docs/design/v0.4/r7.12")["implementation_map.csv"]
        rows = unique(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")), "work_package")
        require(len(rows) == 60 and all(row["runtime"] == "NOT_RUN" for row in rows.values()),
                "expected the 60 original unexecuted R7.12 design rows")
        cls.expected = {key: row["title"] for key, row in rows.items()}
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
