"""Runtime adapters are source preparations, never execution/authority receipts."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError

from tools import chromium_runtime as runtime


class RuntimeAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.contract = types.SimpleNamespace(
            lock={'chromium': {'commit': '1' * 40}, 'v8': {'commit': '2' * 40}},
            path=self.root / 'upstream.lock.json')
        self.raw = b'old\n'
        self.patch = b'diff --git a/a.cc b/a.cc\n--- a/a.cc\n+++ b/a.cc\n@@ -1 +1 @@\n-old\n+new\n'
        (self.root / 'adapter.patch').write_bytes(self.patch)
        self.data = {
            'schema_version': 1, 'kind': 'cyxiaos.chromium_runtime_adapter',
            'adapter': 'content_shell', 'chromium_commit': '1' * 40, 'v8_commit': '2' * 40,
            'patch': {'path': 'adapter.patch', 'sha256': runtime.sha256(self.patch)},
            'inputs': [{'repository': 'chromium', 'path': 'a.cc', 'commit': '1' * 40,
                        'bytes': len(self.raw), 'sha256': runtime.sha256(self.raw),
                        'git_blob_sha': hashlib.sha1(b'blob 4\0' + self.raw).hexdigest()}],
            'postimages': [{'repository': 'chromium', 'path': 'a.cc',
                            'bytes': 4, 'sha256': runtime.sha256(b'new\n')}],
            'overlays': [],
        }

    def load(self):
        path = self.root / 'adapter.json'
        path.write_text(json.dumps(self.data))
        return runtime.load_adapter(path, self.contract)

    def fetch_with_responses(self, responses):
        self.contract.entries = {}
        self.contract.lock_sha256 = '3' * 64
        self.contract.inventory_sha256 = '4' * 64
        self.contract.jit_inventory = None
        self.output = self.root / 'fetched'
        with patch.object(runtime.port, 'build_opener') as opener, patch('time.sleep') as self.sleep:
            self.request = opener.return_value.open
            self.request.side_effect = responses
            return runtime.fetch(self.contract, [self.load()], self.output, origin='github-mirror')

    def test_throttled_fetch_waits_and_validates_the_same_source(self):
        busy = HTTPError('url', 429, 'busy', {'Retry-After': '37'}, io.BytesIO())
        report = self.fetch_with_responses([busy, io.BytesIO(self.raw)])
        self.sleep.assert_called_once_with(37)
        self.assertTrue(busy.closed)
        urls = [entry.args[0].full_url for entry in self.request.call_args_list]
        self.assertEqual(len(urls), 2)
        self.assertEqual(urls[0], urls[1])
        self.assertEqual(report['source_origin'], 'github-mirror')
        self.assertEqual((self.output / 'source/chromium/a.cc').read_bytes(), self.raw)

    def test_temporary_source_outages_share_the_same_retry_budget(self):
        errors = [HTTPError('url', status, 'unavailable', headers, io.BytesIO())
                  for status, headers in [(503, {'Retry-After': '8'}), (502, {}), (504, {})]]
        self.fetch_with_responses([*errors, io.BytesIO(self.raw)])
        self.assertEqual(self.sleep.call_args_list, [call(8), call(2), call(4)])
        self.assertTrue(all(error.closed for error in errors))
        self.assertEqual((self.output / 'source/chromium/a.cc').read_bytes(), self.raw)

    def test_repeated_throttling_exhausts_retries_without_publishing(self):
        errors = [HTTPError('url', 429, 'busy', {}, io.BytesIO()) for _ in range(4)]
        with self.assertRaises(HTTPError):
            self.fetch_with_responses(errors)
        self.assertEqual(self.sleep.call_args_list, [call(15), call(30), call(60)])
        self.assertEqual(self.request.call_count, 4)
        self.assertFalse(self.output.exists())

    def test_retry_budget_is_shared_across_files_and_cleans_the_partial_tree(self):
        self.data['inputs'].append({**self.data['inputs'][0], 'path': 'b.cc'})
        busy = [HTTPError('url', 429, 'busy', {'Retry-After': '100'}, io.BytesIO()) for _ in range(2)]
        with self.assertRaises(HTTPError):
            self.fetch_with_responses([busy[0], io.BytesIO(self.raw), busy[1]])
        self.sleep.assert_called_once_with(100)
        self.assertEqual(self.request.call_count, 3)
        self.assertFalse(self.output.exists())
        self.assertEqual({p.name for p in self.root.iterdir()}, {'adapter.json', 'adapter.patch'})

    def test_response_past_the_slice_deadline_is_not_published(self):
        with patch('time.monotonic', side_effect=[0, 595, 601]), self.assertRaisesRegex(
                runtime.RuntimeError, 'deadline'):
            self.fetch_with_responses([io.BytesIO(self.raw)])
        self.assertEqual(self.request.call_args.kwargs['timeout'], 5)
        self.assertFalse(self.output.exists())

    def test_long_cooldown_permanent_error_and_changed_bytes_do_not_retry(self):
        for status in (429, 404):
            with self.subTest(status=status), self.assertRaises(HTTPError):
                self.fetch_with_responses([HTTPError('url', status, 'stop', {'Retry-After': '3600'}, io.BytesIO())])
            self.sleep.assert_not_called()
            self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(runtime.RuntimeError, 'SHA256 mismatch'):
            self.fetch_with_responses([HTTPError('url', 429, 'busy', {}, io.BytesIO()), io.BytesIO(b'bad\n')])
        self.assertEqual(self.request.call_count, 2)
        self.assertFalse(self.output.exists())

    def test_bound_patch_loads_without_runtime_claim(self):
        got = self.load()
        self.assertEqual(got['adapter'], 'content_shell')
        self.assertNotIn('native_ready', got)

    def test_changed_patch_rejected(self):
        (self.root / 'adapter.patch').write_bytes(self.patch + b'\n')
        with self.assertRaises(runtime.RuntimeError):
            self.load()

    def test_other_upstream_commit_rejected(self):
        self.data['inputs'][0]['commit'] = '3' * 40
        with self.assertRaises(runtime.RuntimeError):
            self.load()

    def test_patch_cannot_change_unlisted_file(self):
        self.patch = self.patch.replace(b'a.cc', b'b.cc')
        (self.root / 'adapter.patch').write_bytes(self.patch)
        self.data['patch']['sha256'] = runtime.sha256(self.patch)
        with self.assertRaises(runtime.RuntimeError):
            self.load()

    def test_overlay_cannot_escape_or_overwrite_upstream(self):
        (self.root / 'bridge.h').write_bytes(b'bridge')
        row = {'source': 'bridge.h', 'destination': '../escape.h', 'bytes': 6,
               'sha256': runtime.sha256(b'bridge')}
        self.data['overlays'] = [row]
        with self.assertRaises(runtime.RuntimeError):
            self.load()
        row['destination'] = 'a.cc'
        with self.assertRaises(runtime.RuntimeError):
            self.load()

    def test_overlay_symlink_rejected(self):
        (self.root / 'real.h').write_bytes(b'bridge')
        (self.root / 'bridge.h').symlink_to('real.h')
        self.data['overlays'] = [{'source': 'bridge.h', 'destination': 'cyxiaos/bridge.h',
                                 'bytes': 6, 'sha256': runtime.sha256(b'bridge')}]
        with self.assertRaises(runtime.RuntimeError):
            self.load()

    def test_private_stage_accepts_exact_postimage(self):
        adapter = self.load()
        source = self.root / 'source'
        source.mkdir()
        (source / 'a.cc').write_bytes(self.raw)
        outputs = {'a.cc': self.data['inputs'][0]}
        runtime.apply_adapter(source, adapter, outputs)
        self.assertEqual((source / 'a.cc').read_bytes(), b'new\n')
        self.assertEqual(outputs['a.cc']['sha256'], runtime.sha256(b'new\n'))

    def test_preimage_must_match_prepared_foundation(self):
        self.data['preimages'] = [{**self.data['postimages'][0], 'sha256': '0' * 64}]
        adapter = self.load()
        source = self.root / 'source'
        source.mkdir()
        (source / 'a.cc').write_bytes(self.raw)
        with self.assertRaises(runtime.RuntimeError):
            runtime.apply_adapter(source, adapter, {'a.cc': self.data['inputs'][0]})
        self.assertEqual((source / 'a.cc').read_bytes(), self.raw)

    def test_bad_postimage_fails_even_when_git_apply_succeeds(self):
        self.data['postimages'][0]['sha256'] = '0' * 64
        adapter = self.load()
        source = self.root / 'source'
        source.mkdir()
        (source / 'a.cc').write_bytes(self.raw)
        with self.assertRaises(runtime.RuntimeError):
            runtime.apply_adapter(source, adapter, {'a.cc': self.data['inputs'][0]})

    def test_forged_current_preimage_rejected_before_patch(self):
        adapter = self.load()
        source = self.root / 'source'
        source.mkdir()
        (source / 'a.cc').write_bytes(b'changed\n')
        with self.assertRaises(runtime.RuntimeError):
            runtime.apply_adapter(source, adapter, {'a.cc': self.data['inputs'][0]})
        self.assertEqual((source / 'a.cc').read_bytes(), b'changed\n')

    def test_target_adapter_sets_are_ordered_and_include_chrome(self):
        self.assertEqual(runtime.adapters_for('content_shell'), runtime.DEFAULT_ADAPTERS)
        chrome = runtime.adapters_for('chrome')
        self.assertEqual(len(chrome), 3)
        self.assertEqual(chrome[-1], 'ports/chromium/chrome_adapter.json')
        with self.assertRaises(runtime.RuntimeError):
            runtime.adapters_for('chrome_renderer')

    def test_repository_adapter_manifests_load_for_both_targets(self):
        from tools import chromium_port as port
        contract = port.load_contract()
        names = {}
        for target in ('content_shell', 'chrome'):
            adapters = [runtime.load_adapter(runtime.ROOT / p, contract)
                        for p in runtime.adapters_for(target)]
            names[target] = [a['adapter'] for a in adapters]
            self.assertEqual(names[target], list(runtime.ADAPTER_ORDER[:len(adapters)]))
        self.assertEqual(names, {'content_shell': ['v8_jit', 'content_shell'],
                                 'chrome': ['v8_jit', 'content_shell', 'chrome']})
        chrome = runtime.load_adapter(runtime.ROOT / 'ports/chromium/chrome_adapter.json', contract)
        expected = {'chrome/BUILD.gn', 'chrome/app/chrome_main_delegate.cc'}
        self.assertEqual(set(chrome['_inputs']), expected)
        self.assertEqual(set(chrome['_postimages']), expected)
        self.assertEqual(chrome['_overlays'], [])
        self.assertEqual(chrome['patch']['path'],
                         'patches/chromium/0004-cyxiaos-chrome-native-runtime.patch')


if __name__ == '__main__':
    unittest.main()
