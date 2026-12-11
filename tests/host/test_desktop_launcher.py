"""Check the Cargo profiles selected by the AArch64 X11 launcher."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import desktop


class DesktopBuildTests(unittest.TestCase):
    def test_x11_sessions_select_only_their_desktop_profile(self):
        cases = (
            ('twm', 'x11', 'graphics,ported'),
            ('openbox', 'x11', 'graphics,openbox'),
            ('openbox', 'gtk', 'graphics,gtk'),
            ('openbox', 'files', 'graphics,pcmanfm,large-memory'),
            ('openbox', 'desktop', 'graphics,lxpanel,large-memory'),
        )
        for wm, app, features in cases:
            with self.subTest(wm=wm, app=app), \
                    patch.object(Path, 'is_file', return_value=True), \
                    patch.object(desktop.subprocess, 'run', side_effect=OSError('compiler probe')) as cargo:
                with self.assertRaisesRegex(OSError, 'compiler probe'):
                    desktop.build('release', wm, app)
                argv = cargo.call_args.args[0]
                self.assertIn('--no-default-features', argv)
                self.assertEqual(argv[argv.index('--features') + 1], features)
