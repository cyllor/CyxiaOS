import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import URLError

from tools import ci_cosmic_sdk as sdk
from tools import desktop_ports as ports


class SDKInputs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cache = Path(directory.name)
        self.data = b'fixture'
        self.package = dict(sdk.packages()[0], expected_sha256=hashlib.sha256(self.data).hexdigest())

    def test_cold_and_offline_reuse(self):
        with mock.patch.object(sdk, 'download', side_effect=[URLError('offline'), URLError('offline'),
                                                            io.BytesIO(self.data)]) as get:
            receipt = sdk.acquire(self.package, self.cache)
            self.assertEqual(get.call_count, 3)
            self.assertIn('sources.buildroot.net/musl/', receipt['url'])
            self.assertEqual(sdk.acquire(self.package, self.cache)['sha256'], self.package['expected_sha256'])
            self.assertEqual(get.call_count, 3)
            (ports.destination(self.cache, self.package) / 'source.archive').write_bytes(b'bad')
            with self.assertRaises(ports.PortError):
                sdk.acquire(self.package, self.cache)
            self.assertEqual(get.call_count, 3)

    def test_mismatch_never_published(self):
        with mock.patch.object(sdk, 'download', return_value=io.BytesIO(b'bad')):
            with self.assertRaises(ports.PortError):
                sdk.acquire(self.package, self.cache)
        self.assertFalse(ports.destination(self.cache, self.package).exists())

    def test_only_pinned_sdk_and_xorg(self):
        self.assertEqual({pkg['name'] for pkg in sdk.packages()},
                         {'musl', 'compiler-rt', 'xorgproto', 'xtrans', 'libXau', 'xcb-proto', 'libxcb', 'libX11'})
