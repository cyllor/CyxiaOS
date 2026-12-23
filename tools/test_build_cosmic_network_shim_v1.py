"""Host tests for the static x86_64 NetworkManager shim build driver."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

import build_cosmic_network_shim_v1 as subject


def static_elf(machine=subject.MACHINE):
    header = struct.pack('<16sHHIQQQIHHHHHH',
                         b'\x7fELF\x02\x01\x01' + b'\0' * 9, 3, machine, 1, 0,
                         64, 0, 0, 64, 56, 1, 0, 0, 0)
    program = struct.pack('<IIQQQQQQ', 1, 0, 0, 0, 0, 120, 120, 0x1000)
    return header + program


def interpreter_elf():
    payload = b'/lib/ld-musl-x86_64.so.1\0'
    program_count = 2
    phoff = 64
    body_offset = phoff + 56 * program_count
    size = body_offset + len(payload)
    header = struct.pack('<16sHHIQQQIHHHHHH',
                         b'\x7fELF\x02\x01\x01' + b'\0' * 9, 3, subject.MACHINE, 1, 0,
                         phoff, 0, 0, 64, 56, program_count, 0, 0, 0)
    load = struct.pack('<IIQQQQQQ', 1, 0, 0, 0, 0, size, size, 0x1000)
    interp = struct.pack('<IIQQQQQQ', 3, 0, body_offset, 0, 0, len(payload), len(payload), 1)
    return header + load + interp + payload


def needed_elf():
    """Three program headers: LOAD, DYNAMIC with DT_NEEDED, string table."""
    program_count = 2
    phoff = 64
    dynamic_offset = phoff + 56 * program_count
    dynamic_size = 4 * 16
    string_offset = dynamic_offset + dynamic_size
    strings = b'libc.so\0'
    size = string_offset + len(strings)
    base_address = 0x400000
    header = struct.pack('<16sHHIQQQIHHHHHH',
                         b'\x7fELF\x02\x01\x01' + b'\0' * 9, 3, subject.MACHINE, 1, 0,
                         phoff, 0, 0, 64, 56, program_count, 0, 0, 0)
    load = struct.pack('<IIQQQQQQ', 1, 0, 0, base_address, 0, size, size, 0x1000)
    dynamic = struct.pack('<IIQQQQQQ', 2, 0, dynamic_offset, base_address + dynamic_offset,
                          0, dynamic_size, dynamic_size, 8)
    entries = b''.join(struct.pack('<qQ', tag, value) for tag, value in (
        (1, 0), (5, base_address + string_offset), (10, len(strings)), (0, 0)))
    return header + load + dynamic + entries + strings


class NetworkShimBuild(unittest.TestCase):
    def test_recipe_is_only_the_five_pinned_musl_inputs(self):
        recipe = subject.recipe()
        self.assertEqual(recipe['target'], 'x86_64-unknown-linux-musl')
        self.assertEqual(recipe['static_link_inputs'], [])
        self.assertEqual(set(subject.NATIVE_INPUTS), {
            'sysroot/usr/lib/libc.a',
            'sysroot/usr/lib/libclang_rt.builtins-x86_64.a',
            'sysroot/usr/lib/crt1.o',
            'sysroot/usr/lib/crti.o',
            'sysroot/usr/lib/crtn.o',
        })
        for path, digest in subject.NATIVE_INPUTS.items():
            self.assertRegex(digest, r'^[0-9a-f]{64}$')
        # The subset must agree with the network applet's pinned recipe when
        # that sibling port is present (it is part of this worktree slice).
        applet = subject.ROOT / 'ports/cosmic/native-network-applet-v1/native-recipe.json'
        if applet.is_file():
            pinned = {row['path']: row['sha256']
                      for row in json.loads(applet.read_text())['native_inputs']}
            self.assertEqual({p: pinned[p] for p in subject.NATIVE_INPUTS},
                             subject.NATIVE_INPUTS)
        self.assertEqual(recipe['native_sdk_origin'], subject.NATIVE_SDK_ORIGIN)

    def test_cargo_command_is_locked_offline_release_and_musl(self):
        command = subject.cargo_command('/tool/cargo', Path('/fixture/source'), 4)
        self.assertEqual(command[0], '/tool/cargo')
        self.assertIn('build', command)
        for flag in ('--release', '--locked', '--offline'):
            self.assertIn(flag, command)
        self.assertEqual(command[command.index('--target') + 1], 'x86_64-unknown-linux-musl')
        self.assertEqual(command[command.index('--bin') + 1], 'cyxia-nm-shim')
        self.assertEqual(command[command.index('--jobs') + 1], '4')
        self.assertEqual(command[command.index('--manifest-path') + 1], '/fixture/source/Cargo.toml')
        self.assertNotIn('--features', command)

    def test_inspect_static_elf_accepts_static_and_rejects_loader(self):
        info = subject.inspect_static_elf(static_elf())
        self.assertTrue(info['static'])
        self.assertFalse(info['has_interpreter'])
        self.assertEqual(info['needed'], [])
        self.assertEqual(info['type'], 'ET_DYN')
        self.assertEqual(info['e_machine'], 62)

        with self.assertRaises(subject.base.CosmicBuildError):
            subject.inspect_static_elf(static_elf(machine=183))
        with self.assertRaises(subject.base.CosmicBuildError):
            subject.inspect_static_elf(b'not an elf at all')

        interpreter = subject.inspect_static_elf(interpreter_elf())
        self.assertTrue(interpreter['has_interpreter'])
        self.assertFalse(interpreter['static'])

    def test_inspect_static_elf_reads_dt_needed(self):
        info = subject.inspect_static_elf(needed_elf())
        self.assertEqual(info['needed'], ['libc.so'])
        self.assertFalse(info['static'])
        self.assertTrue(info['has_dynamic_segment'])

    def test_validate_source_accepts_the_standalone_lock_and_rejects_drift(self):
        with tempfile.TemporaryDirectory(prefix='cyxia-network-shim-source-', dir='/private/tmp') as temporary:
            root = Path(temporary)
            (root / 'src').mkdir()
            (root / 'src/main.rs').write_text('fn main() {}\n')
            (root / 'Cargo.toml').write_text(
                '[workspace]\n[package]\nname = "cyxia-nm-shim"\n\n'
                '[dependencies]\nzbus = "5.19.0"\n')
            lock = ('[[package]]\nname = "cyxia-nm-shim"\nversion = "0.1.0"\n\n'
                    '[[package]]\nname = "zbus"\nversion = "5.19.0"\n')
            (root / 'Cargo.lock').write_text(lock)
            self.assertEqual(subject.validate_source(root), root.resolve())

            (root / 'Cargo.lock').write_text(lock.replace('5.19.0', '5.20.0'))
            with self.assertRaises(subject.base.CosmicBuildError):
                subject.validate_source(root)

            (root / 'Cargo.lock').write_text(lock.replace('cyxia-nm-shim', 'other'))
            with self.assertRaises(subject.base.CosmicBuildError):
                subject.validate_source(root)

    def test_default_source_is_the_versioned_port_tree(self):
        expected = subject.ROOT / 'ports/cosmic/native-network-applet-v1/nm-shim'
        self.assertEqual(subject.DEFAULT_SOURCE, expected)
        self.assertTrue(expected.is_dir())
        self.assertNotIn('artifacts', expected.relative_to(subject.ROOT).parts)
        self.assertEqual(subject.validate_source(subject.DEFAULT_SOURCE), expected.resolve())
        for relative in ('Cargo.toml', 'Cargo.lock', 'README.md', 'src/main.rs',
                         'fixtures/state-absent.txt', 'fixtures/state-wired-down.txt',
                         'fixtures/state-wired-up.txt'):
            self.assertTrue((expected / relative).is_file(), relative)

    def test_existing_output_is_refused_before_any_build(self):
        with tempfile.TemporaryDirectory(prefix='cyxia-network-shim-output-', dir='/private/tmp') as temporary:
            with self.assertRaises(subject.base.CosmicBuildError) as raised:
                subject.build(Path(temporary))
            self.assertIn('refusing to reuse an existing output', str(raised.exception))
            self.assertTrue(Path(temporary).is_dir())


if __name__ == '__main__':
    unittest.main()
