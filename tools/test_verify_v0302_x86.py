"""Control plane mode receipts must be complete, exact and unique."""
import unittest

from verify_v0302_x86 import verify_control_state


ON = b"CYXIA_CONTROL_PLANE enabled=true attachment=absent"
OFF = b"CYXIA_CONTROL_PLANE enabled=false attachment=absent"


class ControlState(unittest.TestCase):
    def test_boot_and_diagnostic_line_endings(self):
        verify_control_state(b"boot\n" + ON + b"\nprompt", "on")
        verify_control_state(b"status\r\n" + OFF + b"\r\nend", "off")

    def test_old_missing_duplicate_wrong_mode_and_wrong_attachment_fail(self):
        for serial in (b"AI_SYSTEM_END\n", ON, OFF + b"\n" + OFF,
                       OFF + b"\nCYXIA_CONTROL_PLANE", OFF.replace(b" enabled", b"\tenabled"),
                       OFF + b" synthetic=true", OFF.replace(b"absent", b"active")):
            with self.subTest(serial=serial), self.assertRaises(ValueError):
                verify_control_state(serial, "off")


if __name__ == "__main__":
    unittest.main()
