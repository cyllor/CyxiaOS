"""Offline migration must not load historical cluster verification code."""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


class OfflineSignature(unittest.TestCase):
    def test_offline_authority_import_without_cluster_verifier(self):
        code = '''
import sys
from importlib.abc import MetaPathFinder
class DenyCluster(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in ("verify_unified_disk", "cluster_native_journal"):
            raise ImportError("historical cluster verifier forbidden: " + fullname)
sys.meta_path.insert(0, DenyCluster())
import v020_g1_migration_authority
from verify_ed25519 import signature
assert v020_g1_migration_authority.signature is signature
'''
        tools = Path(__file__).resolve().parent
        proc = subprocess.run([sys.executable, '-B', '-c', code], cwd=tools,
                              env=dict(os.environ, PYTHONPATH=str(tools)),
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_historical_alias_and_actual_signature_checks(self):
        from verify_ed25519 import signature
        import verify_unified_disk
        self.assertIs(verify_unified_disk.signature, signature)
        # RFC 8032 section 7.1, test 2: a public, non-secret test vector.
        public = bytes.fromhex('3d4017c3e843895a92b70aa74d1b7ebc'
                               '9c982ccf2ec4968cc0cd55f12af4660c')
        wire = bytes.fromhex('92a009a9f0d4cab8720e820b5f642540'
                             'a2b27b5416503f8fb3762223ebdb69da'
                             '085ac1e43e15996e458f3613d0f11d8c'
                             '387b2eaeb4302aeeb00d291612bb0c00')
        self.assertIsNone(signature(public, b'\x72', wire))
        for key, msg, signed in ((public, b'\x73', wire),
                                 (public, b'\x72', bytes(64)),
                                 (public[:-1], b'\x72', wire),
                                 (public, b'\x72', wire[:-1])):
            with self.subTest(key_len=len(key), msg=msg, sig_len=len(signed)):
                with self.assertRaises(ValueError):
                    signature(key, msg, signed)

    def test_provider_timeout_remains_fail_closed(self):
        import v020_g1_migration_authority as authority
        with patch('subprocess.run', side_effect=subprocess.TimeoutExpired('openssl', 5)):
            with self.assertRaisesRegex(ValueError, 'authority verification timed out'):
                authority.verify_signature(bytes(32), b'message', bytes(64))
        with patch('subprocess.run', side_effect=FileNotFoundError('openssl')):
            with self.assertRaises(FileNotFoundError):
                authority.verify_signature(bytes(32), b'message', bytes(64))
