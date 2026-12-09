"""HOST-only negative transcripts for the independent ARM OpenSSH verifier."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from tools import verify_openssh_aarch64 as arm


def transcript(case='fork-exec', status='PASS', error=0, code=0):
    return (b'ELF pid=7 started; ABI=Linux-AArch64-subset image AI_DIRECT model=8195 pages=88\r\n'
            + f'OPENSSH_PROBE case={case} status={status} errno={error}\r\n'.encode()
            + f'EL0 pid=7 Exited code={code} free_pages=64 esr=0x0 far=0x0\r\n'.encode())


class ArmOpenSSHProtocolTests(unittest.TestCase):
    def test_real_arm_identity_and_order_are_required(self):
        raw = transcript()
        self.assertEqual(arm.parse_probe(raw, 'fork-exec')['pid'], 7)
        for changed in (raw.replace(b'AArch64', b'x86_64'),
                        raw.replace(b'EL0 pid=7', b'EL0 pid=8'),
                        raw.replace(b'EL0 pid=7', b'USER pid=7'),
                        raw.replace(b'Exited code=0', b'Fault code=139'),
                        raw.split(b'\r\n', 1)[1],
                        b'\r\n'.join(reversed(raw.split(b'\r\n')))):
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                arm.parse_probe(changed, 'fork-exec')

    def test_true_failure_and_blocked_need_matching_nonzero_exit(self):
        for status, code in (('FAIL', 1), ('BLOCKED', 77)):
            raw = transcript('credentials', status, 38, code).replace(
                b'OPENSSH_PROBE case=', b'OPENSSH_PROBE_DETAIL stage=setgroups\r\nOPENSSH_PROBE case=')
            result = arm.parse_probe(raw, 'credentials')
            self.assertEqual((result['status'], result['exit_code'], result['errno']), (status, code, 38))
            self.assertEqual(result['details'], ['setgroups'])
            with self.assertRaises(ValueError):
                arm.parse_probe(raw.replace(f'Exited code={code}'.encode(), b'Exited code=0'), 'credentials')

    def test_late_duplicate_malformed_or_changed_result_rejected(self):
        raw = transcript()
        for extra in (b'OPENSSH_PROBE case=fork-exec status=FAIL errno=5\r\n',
                      b'OPENSSH_PROBE malformed\r\n', raw,
                      b'EL0 pid=7 Fault code=139\r\n'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                arm.parse_probe(raw + extra, 'fork-exec')
        with self.assertRaises(ValueError):
            arm.parse_probe(transcript(error=38), 'fork-exec')

    def test_upstream_version_is_separate_and_requires_same_pid_zero_exit(self):
        raw = transcript().replace(b'OPENSSH_PROBE case=fork-exec status=PASS errno=0',
                                   b'OpenSSH_10.6p2, OpenSSL 3.5.10 1 Jan 2026')
        self.assertEqual(arm.parse_version(raw)['status'], 'PASS')
        for changed in (raw.replace(b'10.6p2', b'10.6p1'), raw.replace(b'Exited code=0', b'Exited code=1'),
                        raw + b'OpenSSH_10.6p2\r\n'):
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                arm.parse_version(changed)
        summary = arm.summarize([{'case': 'fork-exec', 'status': 'PASS'}])
        self.assertEqual((summary['total'], summary['counts']['NOT_RUN']), (8, 7))
        self.assertEqual(summary['ssh_handshake'], 'NOT_RUN')

    def test_explicit_legacy_build_identity_and_memory_profile(self):
        command = arm.kernel_command('/tool/cargo', 'dev')
        self.assertIn('--no-default-features', command)
        self.assertEqual(command[command.index('--features') + 1], 'ported,large-memory,openssh-server')
        self.assertEqual(command[command.index('--target') + 1], 'aarch64-unknown-none-softfloat')
        self.assertEqual(arm.SCHEMA, 'cyxia-openssh-aarch64-legacy-v1')
        self.assertIn('not unified production', arm.SCOPE)
        arm.require_boot_profile(dict(version=1, ram_mib=512, heap_pages=4096))
        with self.assertRaises(ValueError):
            arm.require_boot_profile(dict(version=1, ram_mib=512, heap_pages=2048))

    def test_service_bash_is_an_actual_read_only_embedded_image(self):
        with tempfile.TemporaryDirectory() as folder:
            catalog = Path(folder)
            names = (*arm.ELFS, 'bash.elf')
            payloads = {name: hashlib.sha256(name.encode()).digest() for name in names}
            for name, payload in payloads.items():
                (catalog / name).write_bytes(payload)
            raw = b''.join(payloads.values())
            layout = dict(loads=[dict(offset=0, size=len(raw), flags=4)])
            self.assertEqual(set(arm.embedded_images(raw, layout, catalog)), set(names))
            for changed, changed_layout in (
                    (raw[:-32], layout), (raw + payloads['bash.elf'], layout),
                    (raw, dict(loads=[dict(offset=0, size=len(raw), flags=6)]))):
                with self.subTest(raw=changed), self.assertRaises(ValueError):
                    arm.embedded_images(changed, changed_layout, catalog)


if __name__ == '__main__':
    unittest.main()
