import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tools import ci_pinned_inputs as pins


class PinnedInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.raw = self.root / 'input.zip'
        self.dest = self.root / 'out'
        self.make('dir/data')

    def make(self, name):
        with zipfile.ZipFile(self.raw, 'w') as z:
            z.writestr(name, b'data')
        self.row = dict(bytes=self.raw.stat().st_size,
                        digest='sha256:' + hashlib.sha256(self.raw.read_bytes()).hexdigest())

    def test_pins(self):
        self.assertEqual(set(pins.manifest()), {'shell', 'static', 'evidence'})


    def test_mirror_lookup_accepts_exact_current_and_historical_trusted_branches_only(self):
        def artifact(id, branch, *, expired=False, repo=1431204720, artifact_name=None, size=None):
            return dict(id=id, expired=expired, name=artifact_name or pins.name(self.row),
                        workflow_run=dict(head_branch=branch, head_repository_id=repo),
                        size_in_bytes=self.row['bytes'] if size is None else size,
                        expires_at=f'2099-01-{id:02}T00:00:00Z')
        main = 'work/v0.4.0-20261225'
        rows = [
            artifact(1, pins.BRANCH),
            artifact(2, main),
            artifact(3, main + '-untrusted'),
            artifact(4, main, repo=7),
            artifact(5, main, expired=True),
            artifact(6, main, artifact_name='not-a-pin'),
            artifact(7, main, size=self.row['bytes'] + (2 << 20) + 1),
        ]
        with mock.patch.object(pins.subprocess, 'check_output',
                               return_value=json.dumps(dict(artifacts=rows))):
            self.assertEqual([a['id'] for a in pins.copies(self.row)], [2, 1])
        # Trusted mirror routing must not change the original producer identity.
        self.assertEqual(pins.BRANCH, 'ci/resume-content-shell-3d694279-j10')
        self.assertTrue(all(row['producer']['head_branch'] == pins.BRANCH
                            for row in pins.manifest().values()))
        corrupt_provenance = pins.manifest()
        corrupt_provenance['shell']['producer']['head_branch'] = main
        with mock.patch.object(Path, 'read_text', return_value=json.dumps(corrupt_provenance)):
            with self.assertRaises(ValueError):
                pins.manifest()

    def test_mirror_maintenance_routes_only_to_current_main(self):
        workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/ci-pinned-inputs.yml').read_text()
        self.assertIn("branches: ['work/v0.4.0-20261225']", workflow)
        self.assertIn("if: github.ref == 'refs/heads/work/v0.4.0-20261225'", workflow)
        self.assertNotIn(pins.BRANCH, workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("actions: read", workflow)
        self.assertIn("key: [shell, static, evidence]", workflow)
        development = (Path(__file__).resolve().parents[2] / ".github/workflows/v0302-development.yml").read_text()
        self.assertIn("tests.host.test_ci_pinned_inputs", development)

    def test_original_and_mirror_must_be_byte_identical(self):
        mirror = self.root / 'mirror'
        with zipfile.ZipFile(mirror, 'w') as z:
            z.write(self.raw, 'input.zip')
        restored = self.root / 'restored'
        pins.unwrap(mirror, self.row, restored)
        pins.unpack(restored, self.row, self.dest)
        self.assertEqual((self.dest / 'dir/data').read_bytes(), b'data')
        restored.write_bytes(b'x' * self.row['bytes'])
        with self.assertRaises(ValueError):
            pins.unpack(restored, self.row, self.root / 'bad')
        self.assertFalse((self.root / 'bad').exists())

    def test_mirror_must_contain_only_the_original_zip(self):
        with self.assertRaises(ValueError):
            pins.unwrap(self.raw, self.row, self.dest)

    def test_no_traversal_or_symlinks(self):
        link = zipfile.ZipInfo('link')
        link.external_attr = 0o120777 << 16
        for path in ('../bad', '/tmp/bad', 'x/../data', link):
            self.make(path)
            with self.assertRaises(ValueError):
                pins.unpack(self.raw, self.row, self.dest)
            self.assertFalse(self.dest.exists())

    def test_expiry(self):
        self.assertTrue(pins.renew(None))
        self.assertTrue(pins.renew('2021-01-01T00:00:00Z'))
        self.assertFalse(pins.renew('2099-01-01T00:00:00Z'))

    def test_corrupt_copy_falls_back_to_seed(self):
        producer = dict(id=7, head_branch=pins.BRANCH, head_sha='abc')
        row = dict(self.row, artifact_id=1, name='shell', producer=producer)
        meta = dict(id=1, name='shell', expired=False, workflow_run=producer,
                    digest=row['digest'], size_in_bytes=row['bytes'])
        def download(url, path):
            path.write_bytes(self.raw.read_bytes() if url.endswith('/1/zip') else b'bad')
        with mock.patch.object(pins, 'copies', return_value=[dict(id=2, expires_at='2099-01-01T00:00:00Z')]), \
                mock.patch.object(pins, 'download', side_effect=download), \
                mock.patch.object(pins.subprocess, 'check_output', return_value=json.dumps(meta)):
            origin, expiry = pins.obtain(row, self.dest)
        self.assertEqual(origin, 'seed')
        self.assertIsNone(expiry)
        self.assertEqual(self.dest.read_bytes(), self.raw.read_bytes())

    def test_expired_seed_uses_only_digest_verified_archive(self):
        row = dict(self.row, artifact_id=1)
        def release(command, **kwargs):
            self.assertEqual(command[1:3], ['release', 'download'])
            Path(command[-1]).write_bytes(self.raw.read_bytes())
        with mock.patch.object(pins, 'copies', return_value=[]), \
                mock.patch.object(pins, 'original', side_effect=ValueError('expired')), \
                mock.patch.object(pins.subprocess, 'run', side_effect=release):
            self.assertEqual(pins.obtain(row, self.dest), (pins.ARCHIVE_TAG, None))
            with self.assertRaises(ValueError):
                pins.obtain(dict(row, digest='sha256:' + '1' * 64), self.root / 'bad')
        self.assertFalse((self.root / 'bad').exists())

    def test_valid_mirror_never_needs_original_id(self):
        def mirror(url, path):
            with zipfile.ZipFile(path, 'w') as z:
                z.write(self.raw, 'input.zip')
        expiry = '2099-01-01T00:00:00Z'
        with mock.patch.object(pins, 'copies', return_value=[dict(id=2, expires_at=expiry)]), \
                mock.patch.object(pins, 'download', side_effect=mirror):
            self.assertEqual(pins.obtain(self.row, self.dest), ('mirror-2', expiry))
        self.assertEqual(self.dest.read_bytes(), self.raw.read_bytes())
