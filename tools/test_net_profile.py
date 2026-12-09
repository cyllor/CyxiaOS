"""NetworkProfile provisioning tool and launcher NIC option (candidate, G1-pending).

Byte offsets mirror crates/kernel-core/src/security/network/profile.rs.
"""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent / 'net_profile.py'
sys.path.insert(0, str(TOOL.parent))


def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)


class NetProfileTool(unittest.TestCase):
    def generate(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'net-profile.bin'
            result = run(*args, '--out', str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            return out.read_bytes()

    def test_static_profile_layout(self):
        data = self.generate('--ip', '10.0.2.15', '--prefix', '24', '--gateway', '10.0.2.2',
                             '--egress-ip', '10.0.2.2', '--egress-port', '7')
        self.assertEqual(len(data), 64)
        self.assertEqual(data[0:8], b'CYXNP01C')
        self.assertEqual(struct.unpack_from('<Q', data, 8)[0], 1)
        self.assertEqual(data[16:20], bytes([10, 0, 2, 15]))
        self.assertEqual(data[20], 24)
        self.assertEqual(data[21:24], bytes(3))
        self.assertEqual(data[24:28], bytes([10, 0, 2, 2]))
        self.assertEqual(struct.unpack_from('<HHH', data, 28), (16, 4, 32))
        self.assertEqual(data[34:36], bytes(2))
        self.assertEqual(struct.unpack_from('<I', data, 36)[0], 16384)
        self.assertEqual(data[40:44], bytes([10, 0, 2, 2]))
        self.assertEqual(struct.unpack_from('<H', data, 44)[0], 7)
        self.assertEqual(data[46], 0)
        self.assertEqual(data[47:64], bytes(17))

    def test_dhcp_profile_layout(self):
        data = self.generate('--dhcp', '--egress-ip', '10.0.2.2', '--egress-port', '7')
        self.assertEqual(len(data), 64)
        self.assertEqual(data[46], 1)
        self.assertEqual(data[16:28], bytes(12))
        self.assertEqual(data[40:44], bytes([10, 0, 2, 2]))

    def test_dhcp_and_static_are_exclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run('--dhcp', '--ip', '10.0.2.15', '--egress-ip', '10.0.2.2',
                         '--egress-port', '7', '--out', str(Path(tmp) / 'p.bin'))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((Path(tmp) / 'p.bin').exists())

    def test_bad_arguments_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / 'p.bin')
            for args in (
                ['--ip', '10.0.2.15', '--prefix', '31', '--gateway', '10.0.2.2'],
                ['--ip', '10.0.2.255', '--prefix', '24', '--gateway', '10.0.2.2'],
                ['--ip', '10.0.2.15', '--prefix', '24', '--gateway', '10.0.3.2'],
                ['--ip', '10.0.2.15', '--prefix', '24'],
                ['--dhcp', '--active', '17'],
                ['--dhcp', '--sources', '0'],
                ['--dhcp', '--sources', '33'],
                ['--dhcp', '--egress-ip', '10.0.2.2'],
                ['--dhcp', '--egress-ip', '999.0.0.1', '--egress-port', '7'],
            ):
                with self.subTest(args=args):
                    extra = [] if '--egress-ip' in args else ['--egress-ip', '10.0.2.2', '--egress-port', '7']
                    self.assertNotEqual(run(*args, *extra, '--out', out).returncode, 0)

    def test_deny_all_egress_is_allowed(self):
        data = self.generate('--dhcp', '--egress-ip', '0.0.0.0', '--egress-port', '0')
        self.assertEqual(data[40:46], bytes(6))

    def test_lower_d12_source_limit_roundtrips_in_an_app_profile(self):
        from net_profile import Profile
        data = self.generate('--dhcp', '--egress-ip', '0.0.0.0', '--egress-port', '0',
                             '--sources', '1', '--buffer', '64')
        profile = Profile.from_wire(data)
        self.assertEqual((profile.source_limit, profile.conn_buffer_bytes), (1, 64))
        self.assertEqual(profile.to_wire(), data)

    def test_self_test(self):
        result = run('--self-test')
        self.assertEqual(result.returncode, 0, result.stderr)


class LauncherNic(unittest.TestCase):
    def test_default_has_no_nic(self):
        from shell import nic_args
        self.assertEqual(nic_args('none'), ['-nic', 'none'])

    def test_user_net_attaches_virtio_net(self):
        from shell import nic_args
        args = nic_args('user')
        self.assertIn('user,id=net0', args)
        self.assertIn('virtio-net-device,netdev=net0,mac=52:54:00:12:34:56', args)
        self.assertNotIn('-nic', args)

    def test_unknown_mode_rejected(self):
        from shell import nic_args
        with self.assertRaises(ValueError):
            nic_args('tap')


if __name__ == '__main__':
    unittest.main()
