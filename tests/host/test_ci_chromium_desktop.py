import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import ci_chromium_desktop as desktop


class DesktopAcceptance(unittest.TestCase):
    def test_blank_scanout_never_counts_as_a_page_or_desktop(self):
        white = desktop.check.HEADER + b'\xff' * (1024 * 768 * 3)
        self.assertFalse(desktop.ready(white))
        self.assertEqual(desktop.center_white_fraction(white), 1.0)
        for stage in range(3):
            self.assertFalse(desktop.check.diagnose(white, stage)['passed'])
        with self.assertRaises(ValueError):
            desktop.ready(white[:-1])

    def test_browser_must_be_launched_from_dock(self):
        before = b'CHROMIUM_DOCK_READY\nCHROMIUM_DOCK_ACTIVATE\n'
        after = b'V5_BOOT a=2181038080 b=1912602624 c=3221225472\nV5_WL_CONNECT a=258 b=3 c=0\n'
        self.assertTrue(desktop.launched(before + after))
        self.assertFalse(desktop.launched(after + before))
        self.assertFalse(desktop.launched(before + after + after))
        self.assertFalse(desktop.launched(after))

    def test_report_retains_both_keyboard_and_rendering_failures(self):
        result = dict(desktop=True, network=True, surface={'handle': 1}, dock=True,
                      qmp=True, focused_input=False, paints=[{'passed': False}] * 3)
        self.assertEqual(desktop.missing_checks(result), ['focused_input', *desktop.FRAMES])
        result.update(focused_input=True, paints=[{'passed': True}] * 2)
        self.assertEqual(desktop.missing_checks(result), ['key.ppm'])
        result['paints'].append({'passed': True})
        self.assertEqual(desktop.missing_checks(result), [])
