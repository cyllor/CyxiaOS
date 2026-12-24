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
