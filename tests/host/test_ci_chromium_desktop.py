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
        result['memfd_exhaustions'] = [('MEMFD_ERROR', 258, 129, 12)]
        self.assertEqual(desktop.missing_checks(result), ['memfd_capacity'])

    def test_resize_requires_latest_ack_and_browser_commit(self):
        def event(name, obj, value):
            return f"V5_WL_{name} a=860 b={obj} c={value}\n".encode()

        initial = b'V5_WL_CONNECT a=258 b=3 c=0\nV5_WL_FD a=258 b=27 c=860\n'
        initial += b''.join(event(*row) for row in [
            ('SURFACE', 38, 4), ('XDG', 44, 38), ('TOP', 45, 44),
            ('CONFIG', 44, 17), ('ACK', 44, 17), ('POOL', 41, 1792000),
            ('BUFFER', 47, 41), ('ATTACH', 38, 47), ('COMMIT', 38, 47)])
        self.assertTrue(desktop.configured(initial))
        resize = initial + event('CONFIG', 44, 18) + event('CONFIG', 44, 20)
        self.assertFalse(desktop.configured(resize + event('ACK', 44, 18) + event('COMMIT', 38, 47)))
        resize += event('ACK', 44, 20)
        self.assertFalse(desktop.configured(resize + event('COMMIT', 35, 47)))
        self.assertTrue(desktop.configured(resize + event('ATTACH', 38, 47) + event('COMMIT', 38, 47)))

    def test_pointer_is_positioned_without_sending_a_button(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        guest = SimpleNamespace(text=b'')
        def poll(guest, _seconds):
            if move.call_count == 3:
                guest.text = b'V5_WL_PTR_ENTER a=860 b=32 c=38\n'
        with patch.object(desktop, 'move') as move, patch.object(desktop, 'pump', side_effect=poll), \
                patch.object(desktop, 'button') as button:
            desktop.Desktop.focus_page(guest)
            self.assertEqual(move.call_count, 3)
            button.assert_not_called()
