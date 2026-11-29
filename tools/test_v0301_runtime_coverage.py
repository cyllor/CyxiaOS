"""Synthetic rejection tests for an offline fixture evidence reviewer, not verdicts."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

import v0301_runtime_coverage as r


class TranscriptTests(unittest.TestCase):
    def setUp(self):
        self.cpus = [{'cpu-index': i, 'target': 'aarch64',
                      'qom-type': 'cortex-a53-arm-cpu'} for i in range(4)]
        self.records = [
            {'direction': 'receive', 'message': {'QMP': {'version': {'qemu':
                {'major': 10, 'minor': 2, 'micro': 2}}}}},
        ]
        for i, cmd, args, ret in [
            (1, 'query-cpus-fast', {}, self.cpus),
            (2, 'ringbuf-read', {'device': 'cyxlog', 'format': 'base64', 'size': 1048576},
             base64.b64encode(b'abc').decode()),
            (3, 'stop', {}, {}),
            (4, 'pmemsave', {'val': 4096, 'size': 4096, 'filename': '/tmp/native-page.bin'}, {}),
            (5, 'quit', {}, {}),
        ]:
            self.records.extend([{'direction': 'send', 'message': {'id': i, 'execute': cmd,
                'arguments': args}}, {'direction': 'receive', 'message': {'id': i, 'return': ret}}])

    def replay(self):
        return r.replay_qmp('\n'.join(json.dumps(x) for x in self.records))

    def test_complete(self):
        cpu, serial, pages = self.replay()
        self.assertEqual((cpu, serial, pages), (self.cpus, b'abc', {'native-page.bin': (4096,4096)}))

    def test_mismatched_response(self):
        self.records[4]['message']['id'] = 99
        with self.assertRaises(ValueError): self.replay()

    def test_duplicate_response(self):
        self.records.insert(5, self.records[4])
        with self.assertRaises(ValueError): self.replay()

    def test_missing_stop(self):
        del self.records[5:7]
        with self.assertRaises(ValueError): self.replay()

    def test_duplicate_page(self):
        self.records[9]['message']['execute'] = 'pmemsave'
        self.records[9]['message']['arguments'] = dict(self.records[7]['message']['arguments'])
        with self.assertRaises(ValueError): self.replay()

    def test_wrong_cpu(self):
        self.cpus[3]['cpu-index'] = 2
        with self.assertRaises(ValueError): self.replay()

    def test_missing_response(self):
        self.records.pop()
        with self.assertRaises(ValueError): self.replay()


class FileTests(unittest.TestCase):
    def test_hash_and_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root/'log').write_bytes(b'good')
            r.check_files(root, {'log': r.sha(root/'log')}, {'log'})
            with self.assertRaises(ValueError): r.check_files(root, {'log':'0'*64}, {'log'})
            with self.assertRaises(ValueError): r.check_files(root, {'../log':'0'*64}, {'../log'})
            with self.assertRaises(ValueError): r.check_files(root, {}, {'log'})

    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError): r.strict_json('{"status":"FAIL","status":"PASS"}')

    def test_scope_no_promotion(self):
        self.assertEqual(r.report_scope('diagnostic')['formal_proofs_issued'], 0)
        self.assertEqual(r.report_scope('smp')['formal_proofs_issued'], 0)
        with self.assertRaises(ValueError): r.report_scope('formal')


if __name__ == '__main__': unittest.main()
