"""R-14 README count guard: summary table totals must equal current CSV indexes.

The offline design self-check (docs/design/v0.4/r7.10/verify_r710.py) checks
the R7.10 revision tokens and rejects the superseded R7.8 totals, but it does
not parse the human-readable summary table.  This host-only test ties the
three README table totals (README.md:43,46,47) to the actual CSV data-row
counts so that an arbitrary table edit cannot drift silently while the
R7.10 revision line still contains the right tokens.

Static, read-only and host-only: it does not build or run CyxiaOS and does
not promote any design/runtime gate.
"""

from __future__ import annotations

import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DESIGN = ROOT / "docs/design/v0.4/r7.10"

# label in the README summary table -> CSV index whose data rows it summarizes
SUMMARY_ROWS = {
    "跨模块场景注册": "cross_module_cases.csv",
    "需求/原则追溯": "requirements_traceability.csv",
    "审核追溯": "audit_closure_matrix.csv",
}
TABLE_ROW = re.compile(r"^\|\s*([^|]+?)\s*\|\s*(\d+)[^|]*\|\s*$")


def csv_data_rows(path: Path) -> int:
    """Count non-empty csv data rows (excluding the header)."""
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        next(reader)
        return sum(1 for row in reader if any(cell.strip() for cell in row))


def readme_summary_counts(text: str) -> dict[str, int]:
    """Return the three R7.10 summary-table totals from README text."""
    counts: dict[str, int] = {}
    for line in text.splitlines():
        match = TABLE_ROW.match(line)
        if match is None or match.group(1) not in SUMMARY_ROWS:
            continue
        label = match.group(1)
        if label in counts:
            raise AssertionError("duplicate README summary row: %s" % label)
        counts[label] = int(match.group(2))
    return counts


class R710ReadmeCounts(unittest.TestCase):
    def test_readme_summary_totals_equal_csv_data_rows(self):
        text = (DESIGN / "README.md").read_text(encoding="utf-8")
        counts = readme_summary_counts(text)
        self.assertEqual(set(counts), set(SUMMARY_ROWS))
        for label, filename in SUMMARY_ROWS.items():
            self.assertEqual(
                counts[label],
                csv_data_rows(DESIGN / filename),
                "%s must match the %s data rows" % (label, filename),
            )

    def test_readme_summary_parser_rejects_duplicates(self):
        self.assertEqual(
            readme_summary_counts("| 跨模块场景注册 | 1（x） |\n"), {"跨模块场景注册": 1}
        )
        with self.assertRaises(AssertionError):
            readme_summary_counts("| 审核追溯 | 103 |\n| 审核追溯 | 103 |\n")

    def test_readme_summary_parser_reads_table_digits_not_revision_line(self):
        # A wrong table total must not be masked by the correct revision tokens.
        text = "**R7.10 修订**：498跨模块记录。\n\n| 跨模块场景注册 | 499（现行） |\n"
        self.assertEqual(readme_summary_counts(text), {"跨模块场景注册": 499})
        self.assertNotEqual(
            499, csv_data_rows(DESIGN / "cross_module_cases.csv")
        )


if __name__ == "__main__":
    unittest.main()
