"""Host-only protocol negatives for the isolated AArch64 Bash guest verifier."""
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from tools import verify_bash_aarch64 as arm


def frame(payload, sequence=1):
    header = struct.pack('<4sBBHQQ', b'CYX1', 1, 0, len(payload), 73, sequence)
    body = header + payload
    return body + struct.pack('<I', zlib.crc32(body))


class ArmGuestProtocolTests(unittest.TestCase):
    def test_arm_probe_requires_ordered_real_launch_same_pid_exit_and_exact_marker(self):
        launch = b'ELF pid=7 started; ABI=Linux-AArch64-subset image AI_DIRECT model=8195 pages=88\r\n'
        stage = b'BASH_PROBE case=fork-wait PASS\r\n'
        end = b'EL0 pid=7 Exited code=0 free_pages=64 esr=0x0 far=0x0\r\n'
        self.assertEqual(arm.validate_probe_transcript(launch + stage + end, 'fork-wait'), 7)
        for raw in (stage, launch + stage, stage + launch + end, launch + stage + stage + end,
                    launch + stage.replace(b'fork-wait', b'exec') + end,
                    launch + stage + end.replace(b'pid=7', b'pid=8'),
                    launch + stage + end.replace(b'code=0', b'code=1'),
                    launch.replace(b'AArch64', b'x86_64') + stage + end):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                arm.validate_probe_transcript(raw, 'fork-wait')

    def pipe_console(self, payload, directory):
        # Actual process pipes exercise the transport; these bytes are explicit
        # synthetic HOST fixtures and are never passed to a native result file.
        program = 'import os; os.write(1, ' + repr(payload) + '); os.read(0, 1)'
        process = subprocess.Popen([sys.executable, '-c', program], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stdin.close)
        self.addCleanup(lambda: process.wait(timeout=5))
        self.addCleanup(process.terminate)
        return arm.ArmPipeConsole(process, directory)

    def test_real_pipe_retains_wire_and_decoded_bytes_separately(self):
        payload = b'fixture only\r\ncyxia:/> '
        wire = frame(payload[:8]) + frame(payload[8:], 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            console = self.pipe_console(wire, root)
            console.until(b'cyxia:/> ', timeout=5)
            self.assertEqual(bytes(console.raw), payload)
            self.assertEqual((root / 'console.txt').read_bytes(), payload)
            self.assertEqual((root / 'serial.raw').read_bytes(), wire)
            self.assertEqual(console.decoder.frames, 2)
            console.require_complete_capture()

    def test_real_pipe_truncated_tail_cannot_hide_a_late_failure(self):
        complete = frame(b'fixture only\r\ncyxia:/> ')
        late = frame(b'BASH_PROBE FAIL tail\r\n', 2)[:-2]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            console = self.pipe_console(complete + late, root)
            console.until(b'cyxia:/> ', timeout=5)
            self.assertEqual(console.decoder.corrupt, 0)
            self.assertEqual(console.decoder.loss, 0)
            self.assertEqual((root / 'serial.raw').read_bytes(), complete + late)
            with self.assertRaisesRegex(ValueError, 'incomplete frames'):
                console.require_complete_capture()

    def test_bad_crc_sequence_loss_and_replay_cannot_produce_accepted_text(self):
        valid = frame(b'fixture only')
        damaged = valid[:-1] + bytes([valid[-1] ^ 1])
        for wire in (damaged, frame(b'fixture only', 2), valid + valid):
            with self.subTest(wire=wire), tempfile.TemporaryDirectory() as tmp:
                console = self.pipe_console(wire, Path(tmp))
                with self.assertRaisesRegex(ValueError, 'frame corruption/loss'):
                    console.until(b'never', timeout=5)

    def test_legacy_build_never_enables_unified_or_default_features(self):
        argv = arm.kernel_command('/tool/cargo', 'dev')
        self.assertIn('--no-default-features', argv)
        self.assertEqual(argv[argv.index('--features') + 1], 'ported,large-memory')
        self.assertEqual(argv[argv.index('--target') + 1], 'aarch64-unknown-none-softfloat')
        self.assertNotIn('v0302-candidate', argv)
        self.assertIn('not unified production', arm.SCOPE)

    def test_registered_large_memory_boot_profile_rejects_old_or_mixed_layouts(self):
        arm.require_boot_profile(dict(version=1, ram_mib=512, heap_pages=4096))
        for boot in (dict(version=1, ram_mib=256, heap_pages=2048),
                     dict(version=1, ram_mib=512, heap_pages=2048),
                     dict(version=1, ram_mib=1024, heap_pages=4096),
                     dict(version=0, ram_mib=512, heap_pages=4096)):
            with self.subTest(boot=boot), self.assertRaisesRegex(ValueError, 'large-memory profile'):
                arm.require_boot_profile(boot)

    def test_exit_checks_current_shared_owner_and_reclamation_not_earlier_status(self):
        # Explicit HOST protocol fixtures exercise the same process/OFD/shared
        # parsers as native capture. They are never written as guest evidence.
        process = (b'UserStatus { pid: 7, state: Exited, code: 0, syscalls: 44, '
                   b'free_pages: 64, heap_pages: 0, image_pages: 0, thread_count: 0, '
                   b'heap_free: 4096, image_free: 4096, heap_allocations: 0, '
                   b'heap_largest_free: 4096, esr: 0, far: 0 }\r\n')
        objects = b'OFD_OBJECTS live=0 references=0 retired=0 capacity=128 epolls=0 watches=0\r\n'
        shared = (b'SHARED_OBJECTS available=true objects=0 pages=0 mappings=0 '
                  b'description_refs=0 mapping_refs=0 free_pages=4096 grant_reserved=0 '
                  b'grant_used=0 metadata_capacity=16 page_capacity=4096 MECHANISM\r\n')

        class FixtureConsole:
            def __init__(self, current):
                self.raw = bytearray(shared)  # Earlier good observation cannot cover a later failure.
                self.commands = []
                self.current = current

            def command(self, command):
                at = len(self.raw)
                self.commands.append(dict(command=command, serial_offset=at))
                self.raw.extend({'posix list': process,
                                 'ai system': objects + self.current + b'AI_SYSTEM_END\r\n'}[command])
                return at

            def until(self, pattern, at):
                match = re.search(pattern, self.raw[at:])
                if match is None:
                    raise ValueError('HOST fixture omitted required status boundary')
                return match

        receipt = arm.observe_exit(FixtureConsole(shared), 7, arm.BOOT_PROFILE)
        self.assertTrue(receipt['shared_memory']['available'])
        self.assertEqual(receipt['shared_memory']['free_pages'], 4096)
        for current in (b'', shared + shared, shared.replace(b'available=true', b'available=false'),
                        shared.replace(b'pages=0 ', b'pages=1 ', 1),
                        shared.replace(b'description_refs=0', b'description_refs=1'),
                        shared.replace(b'grant_used=0', b'grant_used=1'),
                        shared.replace(b'free_pages=4096', b'free_pages=4095')):
            with self.subTest(current=current), self.assertRaises(ValueError):
                arm.observe_exit(FixtureConsole(current), 7, arm.BOOT_PROFILE)


if __name__ == '__main__':
    unittest.main()
