"""Byte-fixture unit tests for the network applet catalog installer.

These exercise only the host-side assembly transaction. They are not executable
or guest evidence.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import assemble_cosmic_network_applet_v1 as subject


class CatalogInstallation(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cyxia-network-install-', dir='/private/tmp')
        self.addCleanup(self.temporary.cleanup)
        root = self.root = Path(self.temporary.name)
        self.build = root / 'build'; (self.build / 'source').mkdir(parents=True)
        self.parent = root / 'parent'; self.parent.mkdir()
        self.prefix = root / 'prefix'; self.prefix.mkdir()
        (self.prefix / 'probe.elf').write_bytes(b'preserved byte fixture, not runnable')
        (self.prefix / 'rootfs').mkdir(); (self.prefix / 'rootfs/old').write_bytes(b'original user data')
        self.original = subject.os_x86.catalog_inputs(self.prefix)
        self.manifest = dict(status='BUILT_NOT_RUN', sysroot=str(self.prefix),
                             external_inputs=self.original, ram_mib=1024)
        (self.parent / 'build-manifest.json').write_text(json.dumps(self.manifest))
        (self.build / 'build-report.json').write_text('fixture receipt, validated separately')
        for source in subject.ASSETS:
            path = self.build / 'source' / source; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('upstream asset byte fixture ' + source).encode())
        for source in subject.EXCLUDED_POLICY:
            path = self.build / 'source' / source; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'<busconfig> upstream system-bus policy fixture </busconfig>')
        libcosmic = root / 'libcosmic'
        for source in subject.COSMIC_NOTICES:
            path = libcosmic / source; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('libcosmic notice fixture ' + source).encode())
        (libcosmic / 'Cargo.toml').write_text('[package]\nname = "libcosmic"\n')
        for program in subject.PROGRAMS:
            (self.build / (program + '.elf')).write_bytes(('applet ELF fixture ' + program).encode())
        policy = subject.base.load_json(subject.ICONS_POLICY)
        app_source = self.build / 'source' / policy['referenced_from']['path']
        app_source.parent.mkdir(parents=True, exist_ok=True)
        app_source.write_text('\n'.join('"' + name + '"' for name in policy['referenced_from']['names']) + '\n')
        fixture_policy = json.loads(json.dumps(policy))
        fixture_policy['referenced_from']['sha256'] = subject.base.digest(app_source)
        self.icons_policy = root / 'icons-policy.json'
        self.icons_policy.write_text(json.dumps(fixture_policy))
        patcher = patch.object(subject, 'ICONS_POLICY', self.icons_policy)
        patcher.start(); self.addCleanup(patcher.stop)
        sdk = root / 'sdk'; sdk.mkdir()
        self.record = dict(sysroot=str(sdk), cargo_dependencies=dict(packages=[
            dict(name='libcosmic', manifest=str(libcosmic / 'Cargo.toml'))]))
        self.output = root / 'output'

    def install(self):
        with patch.object(subject, 'validate', return_value=self.record):
            return subject.assemble(self.build, self.parent, self.output)

    def test_installs_elf_desktop_icon_and_licenses_over_preserved_catalog(self):
        result = self.install()
        self.assertEqual(result['status'], 'GENUINE_NETWORK_APPLET_CATALOG_ASSEMBLED_NOT_RUN')
        self.assertEqual(result['kind'], subject.network.KIND)
        self.assertFalse(result['applet_verified'])
        self.assertFalse(result['cosmic_session_verified'])
        self.assertFalse(result['full_os_verified'])
        self.assertEqual(subject.os_x86.catalog_inputs(self.prefix), self.original)
        for name, digest in self.original.items():
            self.assertEqual(subject.base.digest(self.output / name), digest)
        for program in subject.PROGRAMS:
            path = self.output / (program + '.elf')
            self.assertEqual(path.read_bytes(), ('applet ELF fixture ' + program).encode())
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)
        for source, guest in subject.ASSETS.items():
            self.assertEqual((self.output / 'rootfs' / guest).read_bytes(),
                             ('upstream asset byte fixture ' + source).encode())
            self.assertEqual((self.output / 'rootfs' / guest).stat().st_mode & 0o777, 0o644)
        for source, target in subject.COSMIC_NOTICES.items():
            self.assertEqual(
                (self.output / 'rootfs/usr/share/doc/cosmic-applet-network' / target).read_bytes(),
                ('libcosmic notice fixture ' + source).encode())
        policy = next(iter(subject.EXCLUDED_POLICY))
        self.assertFalse((self.output / 'rootfs/usr/share/dbus-1/system.d' /
                          Path(policy).name).exists())
        self.assertFalse(result['excluded_assets'][policy]['installed'])
        self.assertEqual(result['excluded_assets'][policy]['sha256'],
                         subject.base.digest(self.build / 'source' / policy))
        fixture = subject.base.load_json(self.icons_policy)
        self.assertEqual(len(result['icons']['added']), 15)
        self.assertEqual(result['icons']['commit'], fixture['commit'])
        self.assertEqual([row['name'] for row in result['icons']['missing']], ['network-vpn-symbolic'])
        self.assertEqual(result['icons']['added'],
                         {row['destination']: row['sha256'] for row in fixture['icons']})
        for destination, digest in result['icons']['added'].items():
            self.assertEqual(subject.base.digest(self.output / destination), digest)
            self.assertEqual((self.output / destination).stat().st_mode & 0o777, 0o644)
        self.assertEqual(subject.verify_catalog(self.output)['raw_bytes'], result['raw_bytes'])

    def test_missing_asset_or_budget_failure_never_publishes_partial_catalog(self):
        victim = self.build / 'source' / next(iter(subject.ASSETS))
        victim.unlink()
        with self.assertRaises(FileNotFoundError):
            self.install()
        self.assertFalse(self.output.exists())
        victim.write_bytes(b'restored fixture')
        with patch.object(subject, 'MAX_BYTES', 1), self.assertRaises(subject.base.CosmicBuildError):
            self.install()
        self.assertFalse(self.output.exists())
        with patch.object(subject, 'GUEST_PATH_LIMIT', 40), self.assertRaises(subject.base.CosmicBuildError):
            self.install()
        self.assertFalse(self.output.exists())
        self.assertEqual(subject.os_x86.catalog_inputs(self.prefix), self.original)

    def test_stale_parent_or_existing_output_is_rejected(self):
        (self.prefix / 'probe.elf').write_bytes(b'changed bytes')
        with self.assertRaises(subject.base.CosmicBuildError):
            self.install()
        self.assertFalse(self.output.exists())
        (self.prefix / 'probe.elf').write_bytes(b'preserved byte fixture, not runnable')
        self.original = subject.os_x86.catalog_inputs(self.prefix)
        self.manifest['external_inputs'] = self.original
        (self.parent / 'build-manifest.json').write_text(json.dumps(self.manifest))
        self.output.mkdir(); (self.output / 'user').write_text('preserve')
        with self.assertRaises(subject.base.CosmicBuildError):
            self.install()
        self.assertEqual((self.output / 'user').read_text(), 'preserve')

    def test_missing_base_manifest_is_an_explicit_blocker(self):
        missing = self.root / 'no-base'
        with patch.object(subject, 'validate', return_value=self.record):
            with self.assertRaises(subject.base.CosmicBuildError) as caught:
                subject.assemble(self.build, missing, self.output)
        message = str(caught.exception)
        self.assertIn('base build manifest', message)
        self.assertIn(str(missing / 'build-manifest.json'), message)
        self.assertFalse(self.output.exists())
        with patch.object(subject, 'validate', return_value=self.record):
            with self.assertRaises(subject.base.CosmicBuildError) as caught:
                subject.assemble(self.root / 'no-build', self.parent, self.output)
        self.assertIn('build report', str(caught.exception))

    def test_tampered_installed_file_is_detected_by_verification(self):
        result = self.install()
        target = self.output / 'rootfs' / subject.ASSETS['LICENSE']
        target.write_bytes(b'tampered license')
        with self.assertRaises(subject.base.CosmicBuildError):
            subject.verify_catalog(self.output)
        target.write_bytes(('upstream asset byte fixture ' + 'LICENSE').encode())
        self.assertEqual(subject.verify_catalog(self.output)['raw_bytes'], result['raw_bytes'])

    def test_vendored_icon_must_match_its_cosmic_icons_pin(self):
        import shutil
        source = self.root / 'icons'
        shutil.copytree(subject.ICONS_SOURCE, source)
        first = subject.base.load_json(self.icons_policy)['icons'][0]
        (source / first['source_path']).write_bytes(b'changed icon')
        with patch.object(subject, 'ICONS_SOURCE', source):
            with self.assertRaises(subject.base.CosmicBuildError) as caught:
                self.install()
        self.assertIn('cosmic-icons pin', str(caught.exception))
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
