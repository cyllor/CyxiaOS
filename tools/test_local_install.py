"""UEFI installer host checks. The guest smoke test lives in verify_local_install.py."""
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import local_install as install


class InstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_boot_partition(self):
        mbr = install.mbr()
        self.assertEqual(len(mbr), 512)
        self.assertEqual(mbr[-2:], b'\x55\xaa')
        self.assertEqual(mbr[450], 0xef)
        start, size = struct.unpack_from('<II', mbr, 454)
        self.assertEqual(start, 2048)
        self.assertEqual((start + size) * 512, install.DISK_BYTES)
        self.assertEqual(mbr[462:510], bytes(48))

    def test_create_never_overwrites(self):
        disk = self.root / 'local.raw'
        install.create_disk(disk)
        self.assertEqual(disk.stat().st_size, install.DISK_BYTES)
        disk.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            install.create_disk(disk)
        self.assertEqual(disk.read_bytes(), b'keep')

    def test_refuse_alias_and_non_regular_target(self):
        image = self.root / 'install.raw'
        install.create_disk(image)
        alias = self.root / 'alias.raw'
        alias.hardlink_to(image)
        for disk in (image, alias, self.root, Path('/dev/null')):
            with self.assertRaises(ValueError):
                install.qemu_args('firmware', disk, image)

    def test_installed_boot_uses_disk_only(self):
        disk = self.root / 'disk.raw'
        install.create_disk(disk)
        args = install.qemu_args('firmware', disk)
        self.assertNotIn('-kernel', args)
        self.assertNotIn('-initrd', args)
        self.assertEqual(args.count('-device'), 1)
        self.assertIn(str(disk), ' '.join(args))

    def test_bad_elf(self):
        with self.assertRaises(ValueError):
            install.kernel_payload(b'broken')

    def test_check_target_before_attaching_to_vm(self):
        media, disk = self.root / 'media', self.root / 'target'
        install.create_disk(media)
        with self.assertRaises(ValueError):
            install.prepare_target(media, disk)
        self.assertFalse(disk.exists())
        with media.open('r+b') as stream:
            stream.write(install.mbr())
            stream.seek(2048 * 512 + 43)
            stream.write(b'CYXINSTALL ')
        install.prepare_target(media, disk)
        install.prepare_target(media, disk)
        with disk.open('r+b') as stream:
            stream.seek(install.DISK_BYTES - 1)
            stream.write(b'!')
        with self.assertRaisesRegex(ValueError, 'contains data'):
            install.prepare_target(media, disk)
        with disk.open('rb') as stream:
            stream.seek(install.DISK_BYTES - 1)
            self.assertEqual(stream.read(), b'!')
        disk.write_bytes(b'')
        with self.assertRaises(ValueError):
            install.prepare_target(media, disk)

    def test_console_transition_and_bad_checksum(self):
        payload = b'BOOT_ENTRY'
        header = struct.pack('<4sBBHQQ', b'CYX1', 1, 0, len(payload), 1, 1)
        frame = header + payload + struct.pack('<I', zlib.crc32(header + payload))
        for split in range(len(frame) + 1):
            console = install.Console()
            out = console.feed(b'UEFI\r\n' + frame[:split]) + console.feed(frame[split:])
            self.assertEqual(out, b'UEFI\r\n' + payload)
        with self.assertRaises(ValueError):
            install.Console().feed(frame[:-1] + bytes([frame[-1] ^ 1]))


if __name__ == '__main__':
    unittest.main()
