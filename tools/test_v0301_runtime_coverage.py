"""Synthetic rejection tests for an offline fixture evidence reviewer, not verdicts."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

import v0301_runtime_coverage as r


class StrictSummaryValueTests(unittest.TestCase):
    def test_nested_types_must_match(self):
        expected = {"cpu": [{"index": 0, "core": 1}], "frames": 15,
                    "observations": {"full_authority": False, "real_models": False}}
        self.assertTrue(r.same_json_value(expected, json.loads(json.dumps(expected))))
        for field, value in (("index", False), ("core", 1.0)):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(expected))
                changed["cpu"][0][field] = value
                self.assertFalse(r.same_json_value(expected, changed))
        for field, value in (("full_authority", 0), ("real_models", 0)):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(expected))
                changed["observations"][field] = value
                self.assertFalse(r.same_json_value(expected, changed))
        self.assertFalse(r.same_json_value(expected, dict(expected, frames=15.0)))
        self.assertFalse(r.same_json_value(expected, dict(expected, cpu=[])))
        self.assertFalse(r.same_json_value(expected, dict(expected, extra=None)))
        self.assertFalse(r.same_json_value([1, 2], [2, 1]))


class TranscriptTests(unittest.TestCase):
    def setUp(self):
        self.cpus = [{'cpu-index': i, 'target': 'aarch64',
                      'qom-type': 'cortex-a53-arm-cpu', 'thread-id': 10+i,
                      'props': {'core-id': i}} for i in range(4)]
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

    def replay(self, capabilities=True):
        prefix = [
            {'direction': 'send', 'message': {'id': 100, 'execute': 'qmp_capabilities'}},
            {'direction': 'receive', 'message': {'id': 100, 'return': {}}},
        ] if capabilities else []
        records = self.records[:1] + prefix + self.records[1:]
        return r.replay_qmp('\n'.join(json.dumps(x) for x in records))

    def event(self, name):
        message = {'event': name}
        if name == 'SHUTDOWN':
            message['data'] = {'guest': False, 'reason': 'host-qmp-quit'}
        return {'direction': 'receive', 'message': message}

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

    def test_missing_capabilities(self):
        with self.assertRaisesRegex(ValueError, 'capabilities'):
            self.replay(capabilities=False)

    def test_duplicate_capabilities(self):
        self.records[1:1] = [
            {'direction': 'send', 'message': {'id': 101, 'execute': 'qmp_capabilities'}},
            {'direction': 'receive', 'message': {'id': 101, 'return': {}}},
        ]
        with self.assertRaisesRegex(ValueError, 'capabilities'):
            self.replay()

    def test_boolean_response_id(self):
        self.records[2]['message']['id'] = True
        with self.assertRaisesRegex(ValueError, 'response'):
            self.replay()

    def test_duplicate_core_and_thread(self):
        for field in ('props', 'thread-id'):
            with self.subTest(field=field):
                old = self.cpus[3][field]
                self.cpus[3][field] = self.cpus[0][field]
                with self.assertRaisesRegex(ValueError, 'CPU roster'):
                    self.replay()
                self.cpus[3][field] = old

    def test_invalid_stop_return(self):
        self.records[6]['message']['return'] = {'unexpected': True}
        with self.assertRaisesRegex(ValueError, 'command return'):
            self.stopped_replay()

    def test_guest_shutdown(self):
        self.records.insert(6, self.event('STOP'))
        event = self.event('SHUTDOWN')
        event['message']['data'] = {'guest': True, 'reason': 'guest-shutdown'}
        self.records.insert(11, event)
        with self.assertRaisesRegex(ValueError, 'SHUTDOWN origin'):
            self.replay()

    def test_no_argument_commands_reject_unknown_fields(self):
        for command in ('query-cpus-fast', 'stop', 'quit'):
            with self.subTest(command=command):
                msg = next(r['message'] for r in self.records
                           if r['message'].get('execute') == command)
                msg['arguments'] = {'invented': True}
                try:
                    with self.assertRaises(ValueError):
                        self.stopped_replay()
                finally:
                    msg['arguments'] = {}
                    self.records = [r for r in self.records
                                    if r['message'].get('event') != 'STOP']

    def test_exact_integer_qmp_version(self):
        self.records[0]['message']['QMP']['version']['qemu']['major'] = 10.0
        with self.assertRaises(ValueError):
            self.stopped_replay()

    def test_exact_integer_readback_size(self):
        self.records[7]['message']['arguments']['size'] = 4096.0
        with self.assertRaises(ValueError):
            self.stopped_replay()

    def test_exact_readback_arguments(self):
        self.records[7]['message']['arguments']['invented'] = True
        with self.assertRaises(ValueError):
            self.stopped_replay()

    def test_exact_integer_ringbuf_size(self):
        self.records[3]['message']['arguments']['size'] = 1048576.0
        with self.assertRaises(ValueError):
            self.stopped_replay()

    def test_missing_response(self):
        self.records.pop()
        with self.assertRaisesRegex(ValueError, 'incomplete'): self.stopped_replay()


class DiagnosticPromotionTests(unittest.TestCase):
    def test_unsupported_diagnostic_promotions(self):
        producer = r.prod.Production()
        summary = producer.metadata()
        summary.update(producer.success(), status='PASS', model_driven=False, qemu_exit=0)
        r.check_outcome('diagnostic', summary)
        for key, value in summary.items():
            if type(value) is bool:
                for wrong in (not value, int(value), None):
                    with self.subTest(key=key, value=wrong), self.assertRaises(ValueError):
                        r.check_outcome('diagnostic', dict(summary, **{key:wrong}))

    def test_smp_outcome(self):
        summary = dict(status='PASS', scope='native-execution-fixture', model_driven=False,
                       qemu_exit=0, native_smp_mechanism_verified=True, fixture_contract='fixed-cpu0',
                       runtime_truth_attested=False, production_isolation_verified=False,
                       host_physical_isolation_verified=False, native_cluster_verified=False,
                       full_cosmic_port=False)
        r.check_outcome('smp', summary)
        for key, value in [('qemu_exit', False), ('native_smp_mechanism_verified', False),
                           ('fixture_contract', 'legacy-coreset'), ('full_cosmic_port', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_outcome('smp', dict(summary, **{key:value}))


class ConfigDeclarationTests(unittest.TestCase):
    def setUp(self):
        self.transcript = json.dumps({'message': {'QMP': {'version': {'package': 'v10.2.2'}}}})
        self.summary = {
            'argv': ['/tmp/qemu-system-aarch64', '-machine',
                     'virt-10.2,gic-version=2,secure=off,virtualization=off',
                     '-cpu', 'cortex-a53', '-smp', '4', '-m', '256M',
                     '-accel', 'tcg,thread=multi', '-display', 'none', '-monitor', 'none',
                     '-nic', 'none', '-chardev', 'ringbuf,id=cyxlog,size=1048576',
                     '-serial', 'chardev:cyxlog', '-qmp', 'stdio', '-kernel', '/tmp/smp.elf', '-no-reboot'],
            'qmp_transport': 'stdio', 'qemu_version': 'QEMU emulator version 10.2.2 (v10.2.2)\n',
            'qemu_sha256': 'a'*64, 'elapsed_seconds': 0.123,
        }

    def test_both_supported_transport_declarations(self):
        r.check_declared_config('smp', self.summary, self.transcript)
        self.summary['argv'][self.summary['argv'].index('-qmp')+1] = 'unix:/tmp/q.sock,server=on,wait=off'
        self.summary['qmp_transport'] = 'unix'
        r.check_declared_config('smp', self.summary, self.transcript)

    def test_wrong_or_additional_argv(self):
        for flag, value in (('-cpu', 'cortex-a72'), ('-smp', '1'), ('-m', '1024M')):
            with self.subTest(flag=flag):
                args = self.summary['argv'].copy()
                args[args.index(flag)+1] = value
                with self.assertRaisesRegex(ValueError, 'argv'):
                    r.check_declared_config('smp', dict(self.summary, argv=args), self.transcript)
        with self.assertRaisesRegex(ValueError, 'argv'):
            r.check_declared_config('smp', dict(self.summary, argv=self.summary['argv']+['-S']), self.transcript)

    def test_mismatched_declarations(self):
        for field, values in (('qmp_transport', ('tcp', 'unix')), ('qemu_version', ('9.0.0', '')),
                              ('expected_qemu_sha256', ('0'*64, None)),
                              ('elapsed_seconds', (-1, float('nan'), float('inf'), True, None))):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    r.check_declared_config('smp', dict(self.summary, **{field: value}), self.transcript)
        r.check_declared_config('smp', dict(self.summary, expected_qemu_sha256='a'*64), self.transcript)

    def test_diagnostic_local_forward_and_peer(self):
        args = self.summary['argv'].copy(); i = args.index('-nic')
        args[i:i+2] = ['-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:12345-:7',
                       '-device', 'virtio-net-device,netdev=n0,mac=52:54:00:12:34:56',
                       '-global', 'virtio-mmio.force-legacy=false']
        r.check_declared_config('diagnostic', dict(self.summary, argv=args), self.transcript)
        for value in ('user,id=n0,hostfwd=tcp:0.0.0.0:12345-:7',
                      'user,id=n0,hostfwd=tcp:127.0.0.1:65536-:7'):
            wrong = args.copy(); wrong[i+1] = value
            with self.assertRaisesRegex(ValueError, 'host-forward'):
                r.check_declared_config('diagnostic', dict(self.summary, argv=wrong), self.transcript)
        good = {'sent': 512, 'received': 0, 'closed_by_guest': True}
        obs = {'echo_bytes_relayed': 512}
        r.check_peer_declaration({'host_peer':good}, obs)
        for field, value in (('sent', 7), ('received', 1), ('closed_by_guest', 1)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'host peer'):
                r.check_peer_declaration({'host_peer':dict(good, **{field:value})}, obs)
        with self.assertRaisesRegex(ValueError, 'host peer'):
            r.check_peer_declaration({'host_peer':good}, {'echo_bytes_relayed':511})


class FixedPeerDeclarationTests(unittest.TestCase):
    def setUp(self):
        self.digest = 'c9d8e3352f9f790d8b0be13cb1c18ed7963009888be04acc065ee5efbd934076'
        self.witness = dict(scope='host-sendall-only; not wire or guest payload attestation',
                            expected_bytes=512, expected_sha256=self.digest,
                            before_stop=[512, self.digest], after_join=[512, self.digest])

    def test_present_canonical_declaration(self):
        self.assertEqual(r.check_fixed_peer_declaration({'fixed_peer_input': self.witness}),
                         'CONSISTENT_DECLARATION_ONLY')
        self.assertEqual(r.check_fixed_peer_declaration({'fixed_peer_input': self.witness}, required=True),
                         'CONSISTENT_DECLARATION_ONLY')

    def test_legacy_absent_does_not_claim_content(self):
        self.assertEqual(r.check_fixed_peer_declaration({}), 'ABSENT_LEGACY_OR_UNBOUND')
        with self.assertRaises(ValueError):
            r.check_fixed_peer_declaration({}, required=True)

    def test_mutated_declarations_rejected(self):
        for key, value in (
            ('scope', 'guest payload attested'), ('expected_bytes', 512.0),
            ('expected_sha256', '0'*64), ('before_stop', [511, self.digest]),
            ('before_stop', [512, '0'*64]), ('after_join', [512, '0'*64]),
            ('after_join', [512.0, self.digest]), ('after_join', None),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                r.check_fixed_peer_declaration({'fixed_peer_input': dict(self.witness, **{key:value})})
        for key in self.witness:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                r.check_fixed_peer_declaration({'fixed_peer_input': {k:v for k,v in self.witness.items() if k != key}})
        for wrong in (None, [], True, dict(self.witness, proof='PASS')):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                r.check_fixed_peer_declaration({'fixed_peer_input': wrong})


class CurrentCiWitnessTests(unittest.TestCase):
    def test_patched_qemu_requires_strict_offline_declaration(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/v0301-development.yml').read_text()
        step = workflow.split('      - name: Run existing native verifiers (fixture evidence only)\n', 1)[1].split('      - uses:', 1)[0]
        self.assertIn('set -euo pipefail', step)
        self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', step)
        patched = step.split('          else\n', 1)[1].split('          fi\n', 1)[0]
        producer = 'python3 -B tools/verify_v020_production.py --elf artifacts/v0301-arm/diagnostic.elf --output artifacts/v0301-qemu/diagnostic --timeout 120'
        review = 'python3 -B tools/v0301_runtime_coverage.py diagnostic --evidence artifacts/v0301-qemu/diagnostic --source "$GITHUB_WORKSPACE" --elf artifacts/v0301-arm/diagnostic.elf --qemu "$qemu_path" --require-fixed-peer-declaration | tee artifacts/v0301-qemu/diagnostic-offline-review.json'
        self.assertLess(patched.index(producer), patched.index(review))
        self.assertNotIn('v0301_runtime_coverage.py', step.split('          else\n', 1)[0])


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
