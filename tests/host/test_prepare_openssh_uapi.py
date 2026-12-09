"""Bounded Linux UAPI source extraction and header export tests."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tools import prepare_openssh_uapi as uapi


class UapiPreparationTests(unittest.TestCase):
    def archive(self, root, entries):
        archive = root / 'linux.tar.xz'
        with tarfile.open(archive, 'w:xz') as bundle:
            for name, body in entries.items():
                member = tarfile.TarInfo('linux-6.18/' + name)
                member.size = len(body)
                bundle.addfile(member, io.BytesIO(body))
        return archive

    def test_source_scope_includes_only_header_generation_dependencies(self):
        self.assertTrue(uapi.selected_member('linux-6.18/include/uapi/linux/seccomp.h'))
        self.assertTrue(uapi.selected_member('linux-6.18/scripts/headers_install.sh'))
        self.assertTrue(uapi.selected_member('linux-6.18/arch/arm64/include/uapi/asm/unistd.h'))
        self.assertTrue(uapi.selected_member('linux-6.18/Makefile'))
        self.assertFalse(uapi.selected_member('linux-6.18/drivers/net/ethernet/x.c'))
        self.assertFalse(uapi.selected_member('linux-6.18/arch/riscv/kernel/x.c'))
        self.assertFalse(uapi.selected_member('other-6.18/include/uapi/x.h'))

    def test_subset_uses_safe_unpack_and_retains_exact_selected_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.archive(root, {'COPYING': b'GPL-2.0 WITH Linux-syscall-note',
                                         'Makefile': b'all:\n',
                                         'include/uapi/linux/selected.h': b'original',
                                         'drivers/excluded.c': b'excluded'})
            output = uapi.fresh_output(root / 'output')
            source, evidence = uapi.extract_subset(archive, output)
            self.assertEqual((source / 'include/uapi/linux/selected.h').read_bytes(), b'original')
            self.assertFalse((source / 'drivers').exists())
            self.assertEqual(evidence['expanded_bytes'],
                             len(b'GPL-2.0 WITH Linux-syscall-note') + len(b'all:\n') + len(b'original'))

    def test_unsafe_selected_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.archive(root, {'COPYING': b'license',
                                         'include/../../escape.h': b'escape'})
            with self.assertRaises(uapi.BuildError):
                uapi.extract_subset(archive, uapi.fresh_output(root / 'output'))
            self.assertFalse((root / 'escape.h').exists())

    def test_expansion_is_bounded_before_extracting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.archive(root, {'COPYING': b'license', 'include/huge.h': b'x' * 65})
            with patch.object(uapi, 'MAX_EXPANDED_BYTES', 64), self.assertRaises(uapi.BuildError):
                uapi.extract_subset(archive, uapi.fresh_output(root / 'output'))

    def test_only_generated_headers_are_exported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'generated/linux'
            source.mkdir(parents=True)
            (source / 'seccomp.h').write_text('sanitized header')
            (source / '.seccomp.h.cmd').write_text('build bookkeeping')
            files = uapi.export_headers(source.parent, root / 'include')
            self.assertEqual(set(files), {'linux/seccomp.h'})
            self.assertEqual((root / 'include/linux/seccomp.h').read_text(), 'sanitized header')

    def test_generated_headers_cannot_link_to_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'generated'
            source.mkdir()
            (source / 'bad.h').symlink_to('/usr/include/stdio.h')
            with self.assertRaises(uapi.BuildError):
                uapi.export_headers(source, root / 'include')

    def test_wrong_archive_and_links_fail_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'linux-6.18.tar.xz'
            source.write_bytes(b'wrong archive')
            with self.assertRaises(uapi.BuildError):
                uapi.verify_archive(source, uapi.source_pin())
            source.unlink()
            source.symlink_to('/etc/hosts')
            with self.assertRaises(uapi.BuildError):
                uapi.verify_archive(source, uapi.source_pin())


if __name__ == '__main__':
    unittest.main()
