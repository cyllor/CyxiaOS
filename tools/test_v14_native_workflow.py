"""Keep engineering checks available after retiring the paired A02 lane."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativeWorkflow(unittest.TestCase):
    def test_paired_a02_lane_is_retired(self):
        self.assertFalse((ROOT / '.github/workflows/v14-native-a02.yml').exists())

    def test_full_engineering_lane_also_tests_exact_head_and_seals_source(self):
        text = (ROOT / '.github/workflows/validate-prototype.yml').read_text()
        self.assertIn('ref: ${{ github.event.pull_request.head.sha || github.sha }}', text)
        self.assertIn('Verify exact head before testing', text)
        self.assertIn('source-tree.txt', text)
        self.assertEqual(text.count('git status --porcelain --untracked-files=all'), 2)
        self.assertIn('${{ github.run_attempt }}', text)


if __name__ == '__main__':
    unittest.main()
