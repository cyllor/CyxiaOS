"""The v2 applet session-bus ceiling is versioned; v1 stays immutable."""
import hashlib
import unittest
import xml.etree.ElementTree as ET

import cosmic_applet_object_profile_v1 as subject

V1_SHA256 = '09effce29b0c28b73f481acaa1d1605f5ca12393c7672cd12fee14e857ea94b7'
V2_SHA256 = '5d058d0ae48d8fb53d7af90084aeec1de6d136719f746a36e9c3b71bdbde9538'
RAISED = ('max_completed_connections', 'max_connections_per_user')


def limits(path):
    root = ET.fromstring(path.read_text())
    return {element.attrib['name']: int(element.text)
            for element in root.findall('limit')}


class SessionBusV2(unittest.TestCase):
    def test_v1_receipt_is_unchanged(self):
        self.assertEqual(hashlib.sha256(subject.BUS_SOURCE.read_bytes()).hexdigest(), V1_SHA256)
        self.assertEqual(limits(subject.BUS_SOURCE)['max_completed_connections'], 32)
        self.assertEqual(limits(subject.BUS_SOURCE)['max_connections_per_user'], 32)

    def test_v2_raises_only_the_two_connection_ceilings(self):
        first, second = limits(subject.BUS_SOURCE), limits(subject.BUS_SOURCE_V2)
        self.assertEqual(set(first), set(second))
        self.assertEqual(second['max_completed_connections'], 48)
        self.assertEqual(second['max_connections_per_user'], 48)
        for name, value in first.items():
            if name not in RAISED:
                self.assertEqual(second[name], value, name)
        self.assertEqual(hashlib.sha256(subject.BUS_SOURCE_V2.read_bytes()).hexdigest(), V2_SHA256)
        self.assertEqual(subject.FIELDS_V2['session_bus_connections'], 48)
        self.assertEqual(subject.NOTIFICATIONS_FIELDS_V2['session_bus_connections'], 48)
        for fields in (subject.FIELDS_V3, subject.NOTIFICATIONS_FIELDS_V3):
            self.assertEqual(fields['session_bus_connections'], 48)
            self.assertIs(subject.PROFILE_BUS_SOURCE[fields['profile']], subject.BUS_SOURCE_V2)
            self.assertEqual((fields['unix_endpoints'], fields['unix_connections']), (160, 80))

    def test_v2_keeps_the_v1_policy_document(self):
        def outside_limits(path):
            root = ET.fromstring(path.read_text())
            return [(element.tag, element.attrib, (element.text or '').strip())
                    for element in root if element.tag != 'limit']
        self.assertEqual(outside_limits(subject.BUS_SOURCE), outside_limits(subject.BUS_SOURCE_V2))


if __name__ == '__main__':
    unittest.main()
