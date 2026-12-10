"""Runtime adapters are source preparations, never execution/authority receipts."""
import hashlib
import json
from pathlib import Path
import tempfile
import types
import unittest

from tools import chromium_runtime as runtime


class RuntimeAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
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


if __name__ == '__main__':
    unittest.main()
