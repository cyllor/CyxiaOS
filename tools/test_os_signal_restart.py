"""Isolated regression of the actual rights_snapshot parser (no Guest/IO)."""
import ast
from pathlib import Path
import re
from types import SimpleNamespace
import unittest

# Full producer field inventory, independently transcribed from user.rs and
# user/ai.rs. Values below are synthetic, not claimed as runtime evidence.
OBJECTS = (b'OFD_OBJECTS live=0 references=0 retired=0 capacity=128 epolls=0 '
           b'watches=0 fd_refs=0 staged_refs=0 inflight_refs=0 staged_messages=0 '
           b'inflight_messages=0 inotify_instances=0 inotify_watches=0 inotify_events=0')
COUNTERS = (b' requests=3 proposals=2 approved=2 denied=0 capacity=0 invalid=1 '
            b'failed=0 committed=2 granted=2 released=2 grant_units=4 release_units=4 '
            b'ai=1 guard=1 cancelled=1 enters=0 returns=0 elapsed_ms=0 last_model=7 '
            b'last_errno=22')
MESSAGES = b'AI_DOMAIN name=ancillary_messages' + COUNTERS
REFERENCES = b'AI_DOMAIN name=ancillary_references' + COUNTERS


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Console:
    def __init__(self, payload):
        # The old command's receipt must not be included in this snapshot.
        previous = OBJECTS.replace(b'live=0', b'live=99') + b'\r\n'
        self.at = len(previous)
        self.raw = previous + payload

    def command(self, command):
        if command != 'ai system':
            raise AssertionError(command)
        return self.at

    def until(self, pattern, at):
        if not re.search(pattern, self.raw[at:]):
            raise AssertionError('fixture must contain a complete snapshot')


class RightsSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).with_name('os_signal_restart.py')
        module = ast.parse(path.read_bytes(), filename=str(path))
        function = next(node for node in module.body
                        if isinstance(node, ast.FunctionDef) and node.name == 'rights_snapshot')
        namespace = {'re': re, 'pc': SimpleNamespace(require=require)}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), 'exec'), namespace)
        cls.snapshot = staticmethod(namespace['rights_snapshot'])

    def parse(self, objects=OBJECTS, messages=MESSAGES, references=REFERENCES, sep=b'\r\n'):
        return self.snapshot(Console(sep.join((b'AI_SYSTEM schema=1', messages, references,
                                              objects, b'AI_SYSTEM_END', b''))))

    def test_complete_producer_fields(self):
        result = self.parse()
        self.assertEqual(result['objects'], dict(live=0, references=0, retired=0,
                         capacity=128, epolls=0, watches=0, fd_refs=0, staged_refs=0,
                         inflight_refs=0, staged_messages=0, inflight_messages=0,
                         inotify_instances=0, inotify_watches=0, inotify_events=0))
        expected = dict(requests=3, proposals=2, approved=2, denied=0, capacity=0,
                        invalid=1, failed=0, committed=2, granted=2, released=2,
                        grant_units=4, release_units=4, ai=1, guard=1, cancelled=1,
                        enters=0, returns=0, elapsed_ms=0, last_model=7, last_errno=22)
        self.assertEqual(result['domains'], dict(ancillary_messages=expected,
                                                ancillary_references=expected))

    def test_lf_and_extra_numeric_field(self):
        result = self.parse(objects=OBJECTS + b' optional_counter=18446744073709551615', sep=b'\n')
        self.assertEqual(result['objects']['optional_counter'], 2**64 - 1)

    def test_conflicting_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=1 live=0'))

    def test_equal_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=0 live=0'))

    def test_numeric_suffix(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=0junk'))

    def test_embedded_key(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'not-live=0'))

    def test_missing_required_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0 ', b''))

    def test_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b'\r\n' + OBJECTS)

    def test_negative_required_value(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=-1'))

    def test_duplicate_optional_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' retired=0')

    def test_malformed_optional_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' extra=-1')

    def test_unparsed_token(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' garbage')

    def test_domain_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(messages=MESSAGES + b' released=2')

    def test_domain_malformed(self):
        with self.assertRaises(ValueError):
            self.parse(references=REFERENCES.replace(b'grant_units=4', b'grant_units=4x'))

    def test_domain_missing(self):
        with self.assertRaises(ValueError):
            self.parse(messages=MESSAGES.replace(b' cancelled=1', b''))

    def test_domain_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(references=REFERENCES + b'\r\n' + REFERENCES)

    def test_empty_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b'\r\nOFD_OBJECTS')

    def test_unrelated_domain_ignored(self):
        result = self.parse(messages=MESSAGES + b'\r\nAI_DOMAIN name=ancillary_messages_other state=off')
        self.assertEqual(result['domains']['ancillary_messages']['granted'], 2)


if __name__ == '__main__':
    unittest.main()
