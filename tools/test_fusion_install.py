"""Packaging safeguards for VMware Fusion, without powering on a VM."""
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fusion_install as fusion


class FusionTests(unittest.TestCase):
    def test_start_host_requires_internet_and_a_hostname(self):
        import fusion_cosmic as cosmic
        self.assertEqual(cosmic.start_url(None, False), '')
        self.assertEqual(cosmic.start_url('example.org', True), 'https://example.org/')
        with self.assertRaises(ValueError):
            cosmic.start_url('example.org', False)
        for host in ['--flag', 'example.org/a', 'user@example.org', 'a..org', 'a-.org',
                     'https://example.org', 'example.org:8443', 'a' * 64 + '.org']:
            with self.assertRaises(ValueError):
                cosmic.start_url(host, True)

    def test_wheel_catalog_still_requires_an_exact_digest(self):
        import fusion_cosmic as cosmic
        catalog = Path('catalog-arm')
        with patch('ci_chromium_desktop.tree_digest', return_value=cosmic.WHEEL_CATALOG) as digest, \
                patch.object(cosmic.subprocess, 'run') as build:
            cosmic.build(catalog, True, True)
            self.assertEqual(build.call_args.kwargs['env']['CYXIA_SYSROOT'], str(catalog))
            digest.return_value = '0' * 64
            with self.assertRaises(ValueError):
                cosmic.build(catalog, True, True)
            build.assert_called_once()

    def test_bridged_cosmic_is_explicit(self):
        import fusion_cosmic as cosmic
        self.assertEqual(cosmic.profile(False, False), 'fusion-cosmic')
        self.assertEqual(cosmic.profile(True, False), 'fusion-e1000e')
        self.assertEqual(cosmic.profile(True, True), 'fusion-chromium-internet')
        with self.assertRaises(ValueError):
            cosmic.profile(False, True)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'networking'
            self.assertNotIn('ethernet0', cosmic.vm_config(False, path))
            path.write_text('add_bridge_mapping en7 0\nadd_bridge_mapping en0 3\n')
            config = cosmic.vm_config(True, path)
            self.assertIn('ethernet0.vnet = "vmnet3"', config)
            self.assertIn('ethernet0.bsdName = "en0"', config)
            self.assertIn('ethernet0.virtualDev = "e1000e"', config)
            for invalid in ('', 'add_bridge_mapping en0 bad',
                            'add_bridge_mapping en0 2\nadd_bridge_mapping en0 3',
                            'add_bridge_mapping en0 3\nadd_bridge_mapping en5 3'):
                path.write_text(invalid)
                with self.assertRaises(ValueError):
                    cosmic.vm_config(True, path)

    @unittest.skipUnless(shutil.which('rustc'), 'Rust compiler missing')
    def test_session_usb_completions(self):
        with tempfile.TemporaryDirectory() as folder:
            test = Path(folder) / 'test-xhci'
            subprocess.run(['rustc', '--edition', '2024', '--test',
                            fusion.APP / 'test_xhci.rs', '-o', test], check=True)
            subprocess.run([test], check=True)

    @unittest.skipUnless(shutil.which('cc'), 'C compiler missing')
    def test_firmware_controls_and_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('mouse', 'session_pointer', 'setup', 'script', 'browser_volume', 'native'):
                with self.subTest(name=name):
                    test = Path(folder) / name
                    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                                    fusion.APP / f'test_{name}.c', '-o', test], check=True)
                    subprocess.run([test], cwd=fusion.APP, check=True)

    @unittest.skipUnless(shutil.which('cc'), 'C compiler missing')
    def test_session_board_and_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            test = Path(folder) / 'session-board'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-DFUSION_SESSION', fusion.APP / 'test_native.c',
                            '-o', test], check=True)
            subprocess.run([test], check=True)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-DFUSION_SESSION', '-DFUSION_E1000E', fusion.APP / 'test_native.c',
                            '-o', test], check=True)
            subprocess.run([test], check=True)
        client = fusion.ROOT / 'user/fusion/session.c'
        glyphs = (client.parent / 'glyphs.h').read_text().split('"')[1]
        self.assertLessEqual(0x18c000 + (95 + len(glyphs)) * (577 + 1025), 0x1f0000)
        self.assertTrue(set(c for c in client.read_text() if ord(c) > 127) <= set(glyphs))

    def test_native_elf_isolation(self):
        import fusion_native as native
        from check_elf import inspect_elf, inspect_fusion_cosmic, inspect_fusion_kernel

        def sample(base, flags=5):
            header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01',
                                 2, 183, 1, base, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            return header + struct.pack('<IIQQQQQQ', 1, flags, 120, base, base,
                                        4, 4096, 1) + b'code'

        elf = sample(0x90200000)
        cosmic = sample(0x180200000)
        self.assertEqual(inspect_fusion_cosmic(cosmic)['entry'], 0x180200000)
        with self.assertRaises(ValueError):
            inspect_fusion_kernel(cosmic)
        for image in (elf, sample(0x40200000), sample(0x180200000, 7), cosmic[:-1]):
            with self.assertRaises(ValueError):
                inspect_fusion_cosmic(image)
        font = b'f' * (95 * 577)
        image, pages = native.kernel_image(elf, font)
        self.assertEqual(pages, 513)
        self.assertEqual(image[:len(font)], font)
        self.assertEqual(image[0x200000:], b'code')
        for bad in (b'', bytes(0x18c000), bytes(0x1f0001)):
            with self.assertRaises(ValueError):
                native.kernel_image(elf, font, bad)
        with self.assertRaises(ValueError):
            inspect_elf(elf)
        for invalid in (sample(0x40200000), sample(0x90200000, 7),
                        sample(0x94000000), elf[:-1]):
            with self.assertRaises(ValueError):
                native.kernel_image(invalid, font)
        with self.assertRaises(ValueError):
            native.kernel_image(elf, font[:-1])

    def test_chromium_partition_and_wrong_edition(self):
        browser = fusion.chromium
        entry = browser.partition(browser.IMAGE_BYTES)
        self.assertEqual(entry[4], 0xda)
        start, count = struct.unpack_from('<II', entry, 8)
        self.assertEqual(start * 512, fusion.media.DISK_BYTES)
        self.assertEqual(count * 512, browser.IMAGE_BYTES)
        self.assertLessEqual((start + count) * 512, browser.DISK_BYTES)
        for bad_size in (0, browser.IMAGE_BYTES - 4096, browser.DISK_BYTES):
            with self.assertRaises(ValueError):
                browser.partition(bad_size)
        with tempfile.TemporaryDirectory() as folder:
            vm = Path(folder) / 'Wrong.vmwarevm'
            with self.assertRaises(ValueError):
                fusion.create_vm(vm, Path('unused'), browser=Path(folder))
            self.assertFalse(vm.exists())

    def test_existing_vm_is_untouched(self):
        with tempfile.TemporaryDirectory() as folder:
            vm = Path(folder) / 'Existing.vmwarevm'
            vm.mkdir()
            disk = vm / 'CyxiaOS.vmdk'
            disk.write_bytes(b'keep')
            with patch('fusion_install.subprocess.run') as run:
                with self.assertRaises(FileExistsError):
                    fusion.create_vm(vm, Path('missing'), from_iso=True)
                run.assert_not_called()
            self.assertEqual(disk.read_bytes(), b'keep')

    @unittest.skipUnless(all(shutil.which(tool) for tool in
                             ('mformat', 'mmd', 'mcopy', 'qemu-img')), 'packaging tools missing')
    def test_disk_has_efi_application_and_empty_checkpoint_file(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            app = work / 'sample.efi'
            app.write_bytes(b'fixture')
            raw = fusion.system_image(work, app)
            vm = work / 'New.vmwarevm'
            fusion.create_vm(vm, raw)
            config = (vm / 'CyxiaOS.vmx').read_text()
            self.assertIn('nvme0:0.fileName = "CyxiaOS.vmdk"', config)
            self.assertNotIn('cdrom-image', config)
            for name, expected in [('EFI/BOOT/BOOTAA64.EFI', b'fixture'),
                                   ('CYXDATA.BIN', bytes(1536 * 512))]:
                actual = subprocess.check_output(
                    ['mcopy', '-i', f'{raw}@@1048576', f'::{name}', '-'])
                self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
