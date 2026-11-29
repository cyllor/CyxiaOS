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

    def event(self, name):
        return {'direction': 'receive', 'message': {'event': name}}

    def stopped_replay(self, after_reply=False):
        self.records.insert(7 if after_reply else 6, self.event('STOP'))
        return self.replay()

    def test_complete(self):
        cpu, serial, pages = self.stopped_replay()
        self.assertEqual((cpu, serial, pages), (self.cpus, b'abc', {'native-page.bin': (4096,4096)}))

    def test_stop_event_after_reply(self):
        self.assertEqual(self.stopped_replay(after_reply=True)[2],
                         {'native-page.bin': (4096,4096)})

    def test_missing_stop_event(self):
        with self.assertRaisesRegex(ValueError, 'STOP'):
            self.replay()

    def test_stop_event_before_request(self):
        self.records.insert(5, self.event('STOP'))
        with self.assertRaisesRegex(ValueError, 'STOP'):
            self.replay()

    def test_stop_event_after_readback_request(self):
        self.records.insert(8, self.event('STOP'))
        with self.assertRaisesRegex(ValueError, 'STOP'):
            self.replay()

    def test_duplicate_stop_event(self):
        self.records[6:6] = [self.event('STOP'), self.event('STOP')]
        with self.assertRaisesRegex(ValueError, 'STOP'):
            self.replay()

    def test_resume_after_stop(self):
        self.records[6:6] = [self.event('STOP')]
        self.records.insert(8, self.event('RESUME'))
        with self.assertRaisesRegex(ValueError, 'RESUME'):
            self.replay()

    def test_shutdown_before_readback(self):
        self.records[6:6] = [self.event('STOP')]
        self.records.insert(8, self.event('SHUTDOWN'))
        with self.assertRaisesRegex(ValueError, 'SHUTDOWN'):
            self.replay()

    def test_shutdown_during_quit(self):
        self.records.insert(6, self.event('STOP'))
        self.records.insert(11, self.event('SHUTDOWN'))
        self.assertEqual(self.replay()[2], {'native-page.bin': (4096,4096)})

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
        with self.assertRaisesRegex(ValueError, 'readback'): self.stopped_replay()

    def test_wrong_cpu(self):
        self.cpus[3]['cpu-index'] = 2
        with self.assertRaises(ValueError): self.replay()

    def test_missing_response(self):
        self.records.pop()
        with self.assertRaisesRegex(ValueError, 'incomplete'): self.stopped_replay()


class DiagnosticPromotionTests(unittest.TestCase):
    def test_unsupported_diagnostic_promotions(self):
        summary = dict(status='PASS', scope='native-v020-production-skeleton',
                       model_driven=False, qemu_exit=0)
        for key in ('full_authority', 'real_models', 'authenticated_net_mode',
                    'media_staging_enabled', 'live_control_mode', 'tls_echo_turn_verified',
                    'real_control_services', 'durable_audit_consumer_takeover'):
            summary[key] = False
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for key in ('real_control_services', 'durable_audit_consumer_takeover'):
                for value in (True, 0, None):
                    with self.subTest(key=key, value=value):
                        (root/'summary.json').write_text(json.dumps(dict(summary, **{key:value})))
                        with self.assertRaisesRegex(ValueError, key):
                            r.review('diagnostic', root, root, root, root)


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
