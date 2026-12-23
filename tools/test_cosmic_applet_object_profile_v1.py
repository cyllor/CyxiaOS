"""Synthetic input identities exercise the actual versioned catalog gate."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import cosmic_applet_object_profile_v1 as subject


class NativeHostContract(unittest.TestCase):
    def test_resource_or_host_drift_is_rejected(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as temporary:
            root = Path(temporary); path = root / subject.CONTRACT; path.parent.mkdir(parents=True)
            inputs = {'cosmic-session.elf': '1' * 64, 'cosmic-panel.elf': '2' * 64}
            value = dict(subject.FIELDS, hosts=dict(inputs),
                session_bus_sha256=hashlib.sha256(subject.BUS_SOURCE.read_bytes()).hexdigest(),
                panel_popup_source_policy_sha256=hashlib.sha256(subject.POPUP_POLICY.read_bytes()).hexdigest(),
                host_source_policy_sha256=hashlib.sha256((subject.ROOT / 'ports/cosmic/native-applet-hosts-v1/source-policy.json').read_bytes()).hexdigest())
            inputs[subject.BUS] = value['session_bus_sha256']
            path.write_text(json.dumps(value)); subject.validate(root, inputs)
            with self.assertRaises(ValueError):
                subject.validate(root, inputs, notifications=True)
            notification_profile = {**value, **subject.NOTIFICATIONS_FIELDS}
            path.write_text(json.dumps(notification_profile))
            self.assertEqual(subject.validate(root, inputs, notifications=True)['shared_objects'], 48)
            with self.assertRaises(ValueError):
                subject.validate(root, inputs)
            for change in (dict(fds_per_process=64), dict(shared_objects=16), dict(shared_mappings_per_process=16),
                           dict(session_bus_sha256='0' * 64), dict(session_bus_connections=16),
                           dict(panel_popup_source_policy_sha256='0' * 64),
                           dict(host_source_policy_sha256='0' * 64), dict(fds_per_process=True)):
                path.write_text(json.dumps({**value, **change}))
                with self.subTest(change=change), self.assertRaises(ValueError): subject.validate(root, inputs)
            path.write_text(json.dumps(value))
            with self.assertRaises(ValueError): subject.validate(root, {**inputs, 'cosmic-panel.elf': '3' * 64})
            changed = copy.deepcopy(value); changed['hosts'].pop('cosmic-session.elf')
            path.write_text(json.dumps(changed))
            with self.assertRaises(ValueError): subject.validate(root, inputs)
            path.unlink()
            with self.assertRaises(ValueError): subject.validate(root, inputs)

    def test_v2_profile_is_versioned_and_keeps_v1_valid(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as temporary:
            root = Path(temporary); path = root / subject.CONTRACT; path.parent.mkdir(parents=True)
            hosts = {'cosmic-session.elf': '1' * 64, 'cosmic-panel.elf': '2' * 64}
            common = dict(hosts=dict(hosts),
                panel_popup_source_policy_sha256=hashlib.sha256(subject.POPUP_POLICY.read_bytes()).hexdigest(),
                host_source_policy_sha256=hashlib.sha256((subject.ROOT / 'ports/cosmic/native-applet-hosts-v1/source-policy.json').read_bytes()).hexdigest())
            v1 = hashlib.sha256(subject.BUS_SOURCE.read_bytes()).hexdigest()
            v2 = hashlib.sha256(subject.BUS_SOURCE_V2.read_bytes()).hexdigest()
            self.assertNotEqual(v1, v2)
            self.assertEqual(subject.FIELDS['session_bus_connections'], 32)
            self.assertEqual(subject.NOTIFICATIONS_FIELDS['session_bus_connections'], 32)
            self.assertEqual(subject.FIELDS_V2['session_bus_connections'], 48)
            self.assertEqual(subject.NOTIFICATIONS_FIELDS_V2['session_bus_connections'], 48)
            for notifications, fields in ((False, subject.FIELDS_V2),
                                          (True, subject.NOTIFICATIONS_FIELDS_V2)):
                value = dict(fields, **common, session_bus_sha256=v2)
                inputs = dict(hosts); inputs[subject.BUS] = v2
                path.write_text(json.dumps(value))
                got = subject.validate(root, inputs, notifications=notifications)
                self.assertEqual(got['session_bus_connections'], 48)
                with self.assertRaises(ValueError):
                    subject.validate(root, inputs, notifications=not notifications)
                for change in (dict(session_bus_sha256=v1), dict(session_bus_connections=32)):
                    path.write_text(json.dumps({**value, **change}))
                    with self.subTest(fields=fields['profile'], change=change), self.assertRaises(ValueError):
                        subject.validate(root, inputs, notifications=notifications)
            # The untouched v1 profile/source pair remains accepted.
            value = dict(subject.FIELDS, **common, session_bus_sha256=v1)
            inputs = dict(hosts); inputs[subject.BUS] = v1
            path.write_text(json.dumps(value))
            self.assertEqual(subject.validate(root, inputs)['session_bus_connections'], 32)
            with self.assertRaises(ValueError):
                subject.validate(root, inputs, notifications=True)

    def test_v3_profile_expands_unix_pool_and_keeps_v1_v2_values(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as temporary:
            root = Path(temporary); path = root / subject.CONTRACT; path.parent.mkdir(parents=True)
            hosts = {'cosmic-session.elf': '1' * 64, 'cosmic-panel.elf': '2' * 64}
            common = dict(hosts=dict(hosts),
                panel_popup_source_policy_sha256=hashlib.sha256(subject.POPUP_POLICY.read_bytes()).hexdigest(),
                host_source_policy_sha256=hashlib.sha256((subject.ROOT / 'ports/cosmic/native-applet-hosts-v1/source-policy.json').read_bytes()).hexdigest())
            v2 = hashlib.sha256(subject.BUS_SOURCE_V2.read_bytes()).hexdigest()
            for old in (subject.FIELDS, subject.FIELDS_V2):
                self.assertEqual((old['unix_endpoints'], old['unix_connections']), (128, 64))
            for notifications, fields in ((False, subject.FIELDS_V3),
                                          (True, subject.NOTIFICATIONS_FIELDS_V3)):
                self.assertEqual((fields['unix_endpoints'], fields['unix_connections']), (160, 80))
                self.assertEqual(fields['session_bus_connections'], 48)
                value = dict(fields, **common, session_bus_sha256=v2)
                inputs = dict(hosts); inputs[subject.BUS] = v2
                path.write_text(json.dumps(value))
                got = subject.validate(root, inputs, notifications=notifications)
                self.assertEqual((got['unix_endpoints'], got['unix_connections']), (160, 80))
                with self.assertRaises(ValueError):
                    subject.validate(root, inputs, notifications=not notifications)
                for change in (dict(unix_endpoints=128), dict(unix_connections=64),
                               dict(session_bus_connections=32)):
                    path.write_text(json.dumps({**value, **change}))
                    with self.subTest(fields=fields['profile'], change=change), self.assertRaises(ValueError):
                        subject.validate(root, inputs, notifications=notifications)


if __name__ == '__main__': unittest.main()
