"""Exercise a staged AArch64 rootfs independently of guest execution."""
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tests.host.test_chromium_sdk import image
from tools import chromium_runtime_closure as elf
from tools import chromium_runtime_package as pack


def with_rpath(path, **fields):
    raw = bytearray(image(runpath=path, **fields))
    for offset in range(1024, len(raw), 16):
        tag, _ = struct.unpack_from('<qQ', raw, offset)
        if tag == 29:
            struct.pack_into('<q', raw, offset, 15)
            return raw
    raise AssertionError('fixture lacks DT_RUNPATH')


class RuntimePackageTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.app = self.root / 'src'
        self.build = self.app / 'out/test'
        self.runtime = self.root / 'runtime'
        self.output = self.root / 'package'
        self.build.mkdir(parents=True)
        (self.runtime / 'lib').mkdir(parents=True)
        self.entry = '/app/out/test/main'
        self.main = self.build / 'main'
        self.main.write_bytes(image(interp='/lib/ld-fixture.so', needed=['libone.so']))
        self.main.chmod(0o755)
        (self.runtime / 'lib/ld-fixture.so').symlink_to('/lib/loader.so')
        (self.runtime / 'lib/loader.so').write_bytes(image())
        (self.runtime / 'lib/libone.so').write_bytes(image(soname='libone.so'))

    def test_gn_data_directories_and_actual_elf_dependencies_are_materialized(self):
        locales = self.app / 'resources/locales'
        locales.mkdir(parents=True)
        (locales / 'zh-CN.pak').write_bytes(b'opaque locale bytes')
        (self.build / 'helper.so').write_bytes(image(needed=['libone.so']))
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('./main\nhelper.so\n../../resources/locales/\n')

        graph = pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        installed = self.output / 'rootfs'
        self.assertEqual((installed / 'app/out/test/main').read_bytes(), self.main.read_bytes())
        self.assertEqual((installed / 'app/out/test/main').stat().st_mode & 0o777, 0o755)
        self.assertEqual((installed / 'lib/ld-fixture.so').read_bytes(), image())
        self.assertEqual((installed / 'app/resources/locales/zh-CN.pak').read_bytes(), b'opaque locale bytes')
        self.assertIn('/app/out/test/helper.so', graph['objects'])
        self.assertEqual(graph['runtime_execution'], 'NOT_RUN')
        self.assertEqual(json.loads((self.output / 'closure.json').read_text()), graph)
        independent = elf.closure(installed, installed / 'app', [self.entry],
                                  extra_libraries=graph['explicit_dynamic_libraries'], assets=graph['assets'])
        self.assertEqual(independent, graph)

    def test_devtools_sized_manifest_deduplicates_and_packages_sources_and_generated_data(self):
        # Match the shape and counts of Chromium 158's real content_shell manifest.
        gen = self.build / 'gen/third_party/devtools-frontend/src'
        gen.mkdir(parents=True)
        data = self.root / 'asset'
        data.write_bytes(b'unit-test asset')
        names = []
        for index in range(4682):
            path = gen / (str(index) + ('.js.map' if index % 2 else '.js'))
            os.link(data, path)
            names.append(path.relative_to(self.build).as_posix())
        directories = []
        for name in ('cert_net_fetcher_impl_unittest', 'dns', 'ov_name_constraints',
                     'parse_certificate_unittest', 'ssl', 'url_request_unittest'):
            path = self.app / 'net/data' / name
            path.mkdir(parents=True)
            (path / 'example').write_bytes(name.encode())
            directories.append('../../net/data/' + name + '/')
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('\n'.join(['./main', *names, *names[:3976], *directories]) + '\n')
        self.assertEqual(len(manifest.read_text().splitlines()), 8665)
        self.assertEqual(len(pack.gn_entries(self.entry, manifest)), 4689)
        graph = pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.assertEqual(len(graph['assets']), 4688)
        staged = self.output / 'rootfs'
        self.assertEqual((staged / 'app/net/data/dns/example').read_bytes(), b'dns')
        self.assertEqual((staged / 'app/out/test' / names[-1]).read_bytes(), data.read_bytes())
        with self.assertRaisesRegex(elf.ClosureError, 'Too many explicit runtime inputs'):
            elf.closure(staged, staged / 'app', [self.entry], assets=graph['assets'])
        checked = elf.closure(staged, staged / 'app', [self.entry], assets=graph['assets'],
                              max_package_files=pack.MAX_PACKAGE_FILES, max_package_bytes=pack.MAX_PACKAGE_BYTES)
        self.assertEqual(checked, graph)

    def test_elf_file_total_file_and_aggregate_byte_bounds_and_missing_outputs(self):
        asset = self.build / 'payload'
        asset.write_bytes(b'data')
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('payload\n./payload\n')
        with patch.object(elf, 'MAX_FILES', 2), self.assertRaisesRegex(elf.ClosureError, 'ELF closure'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        with patch.object(pack, 'MAX_PACKAGE_FILES', 3), self.assertRaisesRegex(elf.ClosureError, 'file bound'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        size = sum(p.stat().st_size for p in (self.main, self.runtime / 'lib/libone.so',
                                              self.runtime / 'lib/loader.so', asset))
        with patch.object(pack, 'MAX_PACKAGE_BYTES', size - 1), self.assertRaisesRegex(elf.ClosureError, 'byte bound'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.assertFalse(self.output.exists())
        with patch.object(pack, 'MAX_PACKAGE_BYTES', size), patch.object(pack, 'MAX_PACKAGE_FILES', 4):
            graph = pack.package(self.app, self.runtime, self.root / 'exact', self.entry, runtime_deps=manifest)
        self.assertEqual(len(graph['objects']) + len(graph['assets']), 4)
        manifest.write_text('payload\noutput-that-has-not-been-built\n')
        with self.assertRaisesRegex(elf.ClosureError, 'Missing regular target file'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.assertFalse(self.output.exists())
        with patch.object(pack, 'MAX_GN_MANIFEST_BYTES', 3), self.assertRaisesRegex(elf.ClosureError, 'byte bound'):
            pack.gn_entries(self.entry, manifest)

    def test_directory_contents_are_subject_to_the_file_bound(self):
        directory = self.build / 'data'
        directory.mkdir()
        for name in ('a', 'b', 'c'):
            (directory / name).touch()
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('data/\ndata/a\n')
        with patch.object(pack, 'MAX_PACKAGE_FILES', 2), self.assertRaisesRegex(elf.ClosureError, 'file bound'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.assertFalse(self.output.exists())

    def test_unknown_dependency_or_wrong_architecture_does_not_publish(self):
        provider = self.runtime / 'lib/libone.so'
        for data, failure in ((image(machine=62), 'machine mismatch'), (None, 'Missing DT_NEEDED')):
            with self.subTest(failure=failure):
                if data is None:
                    provider.unlink()
                else:
                    provider.write_bytes(data)
                with self.assertRaisesRegex(elf.ClosureError, failure):
                    pack.package(self.app, self.runtime, self.output, self.entry)
                self.assertFalse(self.output.exists())

    def test_debian_origin_rpath_is_inherited_until_a_requester_has_runpath(self):
        self.main.write_bytes(with_rpath('$ORIGIN', needed=['libmiddle.so']))
        (self.build / 'libmiddle.so').write_bytes(image(needed=['libleaf.so']))
        (self.build / 'libleaf.so').write_bytes(image())
        graph = pack.package(self.app, self.runtime, self.output, self.entry)
        middle = graph['objects']['/app/out/test/libmiddle.so']
        self.assertEqual(middle['resolved_needed']['libleaf.so'], '/app/out/test/libleaf.so')
        with self.assertRaisesRegex(elf.ClosureError, 'Legacy DT_RPATH'):
            elf.inspect_elf(self.main.read_bytes())

        (self.build / 'libmiddle.so').write_bytes(image(needed=['libleaf.so'], runpath='/lib/subdir'))
        with self.assertRaisesRegex(elf.ClosureError, 'Missing DT_NEEDED libleaf'):
            pack.package(self.app, self.runtime, self.root / 'second', self.entry)
        (self.runtime / 'lib/subdir').mkdir()
        (self.runtime / 'lib/subdir/libleaf.so').write_bytes(image())
        graph = pack.package(self.app, self.runtime, self.root / 'second', self.entry)
        middle = graph['objects']['/app/out/test/libmiddle.so']
        self.assertEqual(middle['resolved_needed']['libleaf.so'], '/lib/subdir/libleaf.so')

    def test_uninitialized_tls_does_not_require_file_backing_but_initializers_do(self):
        raw = bytearray(image())
        struct.pack_into('<H', raw, 56, 3)
        offset = 64 + 2 * 56
        struct.pack_into('<IIQQQQQQ', raw, offset, 7, 4, 4096, 8192, 8192, 0, 112, 8)
        self.assertEqual(elf.inspect_elf(raw)['tls'][0]['memory_bytes'], 112)
        struct.pack_into('<Q', raw, offset + 8, 2048)
        struct.pack_into('<Q', raw, offset + 32, 1)
        with self.assertRaisesRegex(elf.ClosureError, 'not backed by one readable'):
            elf.inspect_elf(raw)

    def test_two_inherited_paths_cannot_assign_different_providers_to_one_object(self):
        self.main.write_bytes(image(needed=['left.so', 'right.so'], runpath='$ORIGIN'))
        (self.runtime / 'lib/shared.so').write_bytes(image(needed=['leaf.so']))
        for name in ('left', 'right'):
            (self.build / (name + '.so')).write_bytes(with_rpath('$ORIGIN/' + name, needed=['shared.so']))
            (self.build / name).mkdir()
            (self.build / name / 'leaf.so').write_bytes(image(soname=name + '-provider.so'))
        with self.assertRaisesRegex(elf.ClosureError, 'Conflicting inherited ELF search paths'):
            pack.package(self.app, self.runtime, self.output, self.entry)
        self.assertFalse(self.output.exists())

    def test_escaped_asset_and_existing_output_are_rejected(self):
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('../../../unrelated-data\n')
        with self.assertRaisesRegex(elf.ClosureError, 'outside /app'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.output.mkdir()
        (self.output / 'owned').write_text('keep')
        with self.assertRaisesRegex(elf.ClosureError, 'already exists'):
            pack.package(self.app, self.runtime, self.output, self.entry)
        self.assertEqual((self.output / 'owned').read_text(), 'keep')

    def test_loader_aliases_share_one_staged_file(self):
        graph = pack.package(self.app, self.runtime, self.output, self.entry,
                             extra_libraries=['/lib/loader.so'])
        self.assertIn('/lib/ld-fixture.so', graph['objects'])
        self.assertTrue((self.output / 'rootfs/lib/ld-fixture.so').samefile(
            self.output / 'rootfs/lib/loader.so'))

    def test_gn_directory_cycle_cannot_publish_a_partial_package(self):
        assets = self.build / 'locales'
        assets.mkdir()
        (assets / 'loop').symlink_to('.')
        manifest = self.build / 'main.runtime_deps'
        manifest.write_text('locales/\n')
        with self.assertRaisesRegex(elf.ClosureError, 'directory link cycle'):
            pack.package(self.app, self.runtime, self.output, self.entry, runtime_deps=manifest)
        self.assertFalse(self.output.exists())

    def test_changed_source_is_not_published_and_incomplete_staging_is_removed(self):
        checked_copy = pack.copy_verified

        def change_then_copy(source, destination, expected):
            source.write_bytes(b'changed before copy')
            checked_copy(source, destination, expected)

        with patch.object(pack, 'copy_verified', side_effect=change_then_copy):
            with self.assertRaisesRegex(elf.ClosureError, 'changed during staging'):
                pack.package(self.app, self.runtime, self.output, self.entry)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob('.chromium-runtime-package-*')), [])

    def test_verification_requires_the_saved_manifest_and_every_installed_byte(self):
        graph = pack.package(self.app, self.runtime, self.output, self.entry)
        digest = graph['closure_sha256']
        self.assertEqual(pack.verify_package(self.output, digest)['verified_paths'], 3)
        with self.assertRaisesRegex(elf.ClosureError, 'closure digest mismatch'):
            pack.verify_package(self.output, '0' * 64)
        root = self.output / 'rootfs'
        extra = root / 'lib/not-in-the-package.so'
        extra.symlink_to('libone.so')
        with self.assertRaisesRegex(elf.ClosureError, 'Unregistered or nonregular'):
            pack.verify_package(self.output, digest)
        extra.unlink()
        lib = root / 'lib/libone.so'
        original = lib.read_bytes()
        lib.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaisesRegex(elf.ClosureError, 'Installed digest differs: /lib/libone.so'):
            pack.verify_package(self.output, digest)
        lib.unlink()
        with self.assertRaisesRegex(elf.ClosureError, 'Missing package file: /lib/libone.so'):
            pack.verify_package(self.output, digest)

    def test_changed_destination_is_caught_before_package_publication(self):
        checked_copy = pack.copy_verified

        def corrupt_copy(source, destination, expected):
            checked_copy(source, destination, expected)
            if destination.name == 'main':
                with destination.open('r+b') as stream:
                    stream.write(b'x')

        with patch.object(pack, 'copy_verified', side_effect=corrupt_copy):
            with self.assertRaisesRegex(elf.ClosureError, 'Installed digest differs: /app/out/test/main'):
                pack.package(self.app, self.runtime, self.output, self.entry)
        self.assertFalse(self.output.exists())
