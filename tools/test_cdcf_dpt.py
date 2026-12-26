"""Exercise the offline driver build boundary with disposable input trees."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

import cdcf_compiler_inputs as compiler_inputs
import cdcf_dpt as dpt


class DriverBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for name in ('Cargo.toml', 'Cargo.lock', dpt.POLICY):
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dpt.ROOT / name, dest)
        for name in ('crates/contracts', 'crates/driver-virtio'):
            shutil.copytree(dpt.ROOT / name, self.root / name)

    def inputs(self):
        return dpt.source_manifest(self.root)

    def test_catalog_and_actual_dependency_closure_bind_native_sources(self):
        before = self.inputs()
        self.assertEqual(set(before['packages']), {'cyxia-driver-virtio', 'cyxia-contracts'})
        self.assertEqual(before['packages']['cyxia-driver-virtio']['dependencies'], ['cyxia-contracts'])
        self.assertEqual({row['driver_id'] for row in before['drivers']},
                         {'cyxia.virtio.' + name for name in ('net', 'block', 'rng', 'gpu', 'input')})
        self.assertEqual(before['linux_compat']['apis'], ['vring_need_event'])
        self.assertEqual(before['port_rust_registration']['driver_id'], 'cyxia.virtio.rng.port-rust')
        file = self.root / 'crates/driver-virtio/src/net.rs'
        file.write_bytes(file.read_bytes() + b'\n// changed local source\n')
        with self.assertRaisesRegex(ValueError, 'review cyxia-driver-virtio inputs'):
            self.inputs()

    def test_unapproved_rust_edits_including_foreign_calls_and_assembly_change_the_protected_pin(self):
        for package, name, addition in [('cyxia-driver-virtio', 'crates/driver-virtio/src/net.rs',
                                       b'\nunsafe extern "C" { fn example(); }\n'),
                                      ('cyxia-contracts', 'crates/contracts/src/resource.rs',
                                       b'\npub fn example() { unsafe { core::arch::asm!("nop") } }\n')]:
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(original + addition)
            with self.subTest(package=package), self.assertRaisesRegex(
                    ValueError, 'review ' + package + r' inputs.*observed [0-9a-f]{64}'):
                self.inputs()
            path.write_bytes(original)

    def test_build_cache_and_production_evidence_bind_the_same_driver_inputs(self):
        import build_sources
        import verify_v020_production
        production = verify_v020_production.source_manifest()
        cache = build_sources.code_source_map(dpt.ROOT)
        inputs = dpt.source_manifest(dpt.ROOT)
        required = {dpt.POLICY, dpt.CATALOG, dpt.COMPAT_CATALOG, 'tools/cdcf_compiler_inputs.py',
                    'tools/cdcf_dpt.py', 'tools/elf64.py', 'kernel/build.rs',
                    dpt.COMPAT + '/profile.json', inputs['linux_compat']['license_notice']}
        required.update({dpt.PORT_CATALOG, 'tools/cdcf_benchmark_source.py', 'tools/build_sources.py',
                         *(dpt.PORT + '/' + n for n in ('profile.json', 'GPL-2.0.txt', 'virtio-rng.c'))})
        for package in inputs['packages'].values():
            required.update(package['sources'])
            required.add(package['path'] + '/Cargo.toml')
        for name in sorted(required):
            with self.subTest(name=name):
                self.assertEqual(cache[name], production[name])

    def test_forged_import_or_modified_adapter_is_not_admitted(self):
        base = self.root / 'crates/driver-virtio/compat/linux-v6.6'
        header = base / 'virtio_ring.h'
        profile = base / 'profile.json'
        original = profile.read_bytes()
        original_header = header.read_bytes()
        header.write_bytes(original_header + b'\n')
        with self.assertRaisesRegex(ValueError, 'upstream'):
            self.inputs()

        forged = json.loads(original)
        forged['upstream_sha256'] = hashlib.sha256(header.read_bytes()).hexdigest()
        profile.write_text(json.dumps(forged))
        with self.assertRaisesRegex(ValueError, 'profile'):
            self.inputs()
        profile.write_bytes(original)
        header.write_bytes(original_header)
        (self.root / forged['implementation']).write_text('pub fn pretend() -> bool { true }')
        with self.assertRaisesRegex(ValueError, 'adapter'):
            self.inputs()

    def test_rust_port_depends_on_fixed_original_and_license_notice(self):
        for name in ('virtio-rng.c', 'GPL-2.0.txt', 'profile.json'):
            path = self.root / dpt.PORT / name
            old = path.read_bytes()
            if name == 'profile.json':
                profile = json.loads(old)
                profile['license'] = 'NOASSERTION'
                path.write_text(json.dumps(profile))
            else:
                path.write_bytes(old + b'\n')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'entropy port inputs'):
                self.inputs()
            path.write_bytes(old)

    def test_unapproved_build_hook_foreign_object_and_dependency_are_rejected(self):
        pkg = self.root / 'crates/driver-virtio'
        for path in ('build.rs', 'src/bypass.c', 'src/bypass.ko'):
            with self.subTest(path=path):
                (pkg / path).write_bytes(b'')
                with self.assertRaises(ValueError):
                    self.inputs()
                (pkg / path).unlink()
        manifest = pkg / 'Cargo.toml'
        manifest.write_text(manifest.read_text().replace('[dependencies]', '[dependencies]\n'
                            'foreign = {path = "../foreign"}', 1))
        with self.assertRaisesRegex(ValueError, 'unregistered dependency'):
            self.inputs()

    def test_cycle_and_duplicate_registration_are_rejected(self):
        dep = self.root / 'crates/contracts/Cargo.toml'
        original = dep.read_bytes()
        dep.write_bytes(original + b'\n[dependencies]\ncyxia-driver-virtio = {path = "../driver-virtio"}\n')
        with self.assertRaisesRegex(ValueError, 'cycle'):
            self.inputs()
        dep.write_bytes(original)
        cat = self.root / dpt.CATALOG
        text = cat.read_text()
        row = next(line for line in text.splitlines() if '(Network,' in line)
        cat.write_text(text.replace(row, row + '\n' + row))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.inputs()

    def test_license_deployment_and_firmware_require_build_policy(self):
        path = self.root / dpt.POLICY
        original = path.read_bytes()
        for field, value in [('source_mode', 'LINUX_KO'), ('protection_domain', 'direct-isolated'),
                             ('distribution_review', 'public-release')]:
            with self.subTest(field=field):
                policy = json.loads(original)
                policy[field] = value
                path.write_text(json.dumps(policy))
                with self.assertRaisesRegex(ValueError, 'unsupported build policy'):
                    self.inputs()
        path.write_bytes(original)
        blob = self.root / 'crates/driver-virtio/firmware/example.bin'
        blob.parent.mkdir()
        blob.write_bytes(b'reviewed bytes')
        with self.assertRaisesRegex(ValueError, 'unapproved or missing firmware'):
            self.inputs()
        policy = json.loads(original)
        key = str(blob.relative_to(self.root))
        policy['firmware'][key] = {'sha256': hashlib.sha256(blob.read_bytes()).hexdigest(),
                                   'license': 'BSD-3-Clause'}
        path.write_text(json.dumps(policy))
        self.assertEqual(self.inputs()['firmware'], policy['firmware'])
        blob.write_bytes(b'other bytes')
        with self.assertRaisesRegex(ValueError, 'firmware digest'):
            self.inputs()

    def test_path_escape_and_symlink_cannot_substitute_an_approved_dependency(self):
        main = self.root / 'crates/driver-virtio/Cargo.toml'
        main.write_text(main.read_text().replace('../contracts', '../../external'))
        with self.assertRaisesRegex(ValueError, 'unapproved dependency source'):
            self.inputs()
        shutil.copyfile(dpt.ROOT / 'crates/driver-virtio/Cargo.toml', main)
        outside = self.root / 'external.rs'
        outside.write_text('pub fn f() {}')
        (self.root / 'crates/contracts/src/foreign.rs').symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'linked driver source'):
            self.inputs()

    def test_cargo_cannot_select_an_alternate_lib_or_silently_drop_the_compatibility_feature(self):
        path = self.root / 'crates/driver-virtio/Cargo.toml'
        original = path.read_text()
        for extra in ('[lib]\npath="../contracts/src/lib.rs"',
                      '[lib]\nproc-macro=true', '[build-dependencies]\ncx="1"'):
            with self.subTest(extra=extra):
                path.write_text(original + '\n' + extra)
                with self.assertRaisesRegex(ValueError, 'unapproved dependency, target or library form'):
                    self.inputs()
        path.write_text(original.replace('["cyxia-contracts/linux-ring-compat"]', '[]'))
        with self.assertRaisesRegex(ValueError, 'feature wiring'):
            self.inputs()

    def test_task_storage_cannot_enable_driver_features(self):
        path = self.root / 'crates/contracts/Cargo.toml'
        path.write_text(path.read_text().replace('task-storage-wide = []',
                                                 'task-storage-wide = ["port-rust-rng"]'))
        with self.assertRaisesRegex(ValueError, 'feature wiring'):
            self.inputs()

    def test_actual_rustc_dep_info_finds_path_modules_and_embedded_files(self):
        src = self.root / 'probe.rs'
        src.write_text('#[path="private.rs"] pub mod component;\n'
                       'pub static PAYLOAD: &[u8] = include_bytes!("undeclared.bin");\n')
        (self.root / 'private.rs').write_text('pub const VALUE: u8 = 1;\n')
        (self.root / 'undeclared.bin').write_bytes(b'x')
        out = self.root / 'probe.d'
        subprocess.run(['rustc', '--crate-name', 'probe', '--crate-type=lib', '--emit',
                        f'dep-info={out},metadata={self.root / "probe.rmeta"}', 'probe.rs'],
                       cwd=self.root, check=True, capture_output=True, timeout=30)
        self.assertEqual(compiler_inputs.inputs_of_unit(self.root, out),
                         ['private.rs', 'probe.rs', 'undeclared.bin'])
        with self.assertRaisesRegex(ValueError, 'source closure differs'):
            compiler_inputs.check_unit(self.root, out, ['probe.rs'], 'probe')

    def test_packaging_selects_exact_cargo_units_and_rejects_unapproved_compiler_inputs(self):
        tc = {'version': 'test compiler', 'sha256': '01' * 32}
        record = dpt.build_manifest(self.inputs(), 'x86_64-unknown-none', tc)
        raw = fixture_elf(bytes.fromhex(dpt.digest(record)))
        elf = self.root / 'target/x86_64-unknown-none/debug/cyxia-kernel'
        deps = elf.parent / 'deps'
        deps.mkdir(parents=True)
        elf.write_bytes(raw)
        events = [dict(reason='compiler-artifact', executable=str(elf),
                       target=dict(name='cyxia-kernel', kind=['bin'], src_path=str(self.root / 'kernel/src/main.rs')))]
        required = compiler_inputs.expected(record, {'linux_ring_compat_compiled': True})
        for name, files in required.items():
            pkg = record['inputs']['packages'][name]
            rust_name = name.replace('-', '_')
            unit = rust_name + '-1234abcd'
            lib = deps / ('lib' + unit + '.rlib')
            dep_info = deps / (unit + '.d')
            lib.touch()
            dep_info.write_text(f'{dep_info}: ' + ' '.join(files) + '\n')
            events.append(dict(reason='compiler-artifact', features=['linux-ring-compat'], filenames=[str(lib)],
                               target=dict(name=rust_name, kind=['lib'], src_path=str(self.root / pkg['path'] / 'src/lib.rs'))))
        log = self.root / 'cargo.jsonl'
        log.write_text(''.join(json.dumps(event) + '\n' for event in events))
        evidence = dpt.package_receipt(raw, self.root, tc, log)
        self.assertEqual(evidence['rustc_inputs'], required)
        dpt.verify_receipt(raw, self.root, tc, evidence)
        dep_info.write_text(dep_info.read_text().rstrip() + ' Cargo.toml\n')
        with self.assertRaisesRegex(ValueError, 'source closure differs'):
            dpt.package_receipt(raw, self.root, tc, log)
        elf.write_bytes(raw + b'x')
        with self.assertRaisesRegex(ValueError, 'kernel artifact differs'):
            dpt.package_receipt(raw, self.root, tc, log)

    def test_linked_evidence_uses_the_readonly_file_backed_stamp_and_whole_elf(self):
        inputs = self.inputs()
        toolchain = {'version': 'test compiler', 'sha256': '01' * 32}
        record = dpt.build_manifest(inputs, 'x86_64-unknown-none', toolchain)
        stamp = bytes.fromhex(dpt.digest(record))
        raw = fixture_elf(stamp)
        receipt = dpt.artifact(raw, self.root, toolchain)
        self.assertEqual(receipt['kernel_elf_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt['build'], record)
        self.assertEqual(receipt['configuration'], {'linux_ring_compat_compiled': True, 'port_rust_rng_compiled': False, 'control_plane': 'off',
                         'compiled_compat_registrations': ['cyxia.virtio.rng.linux-event-idx']})
        port = bytearray(raw)
        port[256] = 2
        self.assertEqual(dpt.artifact(bytes(port), self.root, toolchain)['configuration'],
                         {'linux_ring_compat_compiled': False, 'port_rust_rng_compiled': True,
                          'control_plane': 'off', 'compiled_compat_registrations': ['cyxia.virtio.rng.port-rust']})
        receipt['rustc_inputs'] = compiler_inputs.expected(receipt['build'], receipt['configuration'])
        dpt.verify_receipt(raw, self.root, toolchain, receipt)
        with self.assertRaisesRegex(ValueError, 'control-plane configuration'):
            dpt.artifact(raw, self.root, toolchain, expected_control_plane='on')
        changed = bytearray(raw)
        changed[192] ^= 1
        with self.assertRaisesRegex(ValueError, 'stored driver receipt'):
            dpt.verify_receipt(bytes(changed), self.root, toolchain, receipt)
        wrong_class = bytearray(raw)
        wrong_class[4] = 1
        overlap = bytearray(raw)
        # A second segment remaps just the last stamp byte at another PA.
        phoff = len(overlap)
        overlap.extend(raw[64:176] + bytes(56))
        struct.pack_into('<Q', overlap, 32, phoff)
        struct.pack_into('<H', overlap, 56, 3)
        struct.pack_into('<IIQQQQQQ', overlap, phoff + 112, 1, 6, 380, 0x1021, 0x4000, 1, 1, 1)
        writable_page = bytearray(overlap)
        struct.pack_into('<QQ', writable_page, phoff + 128, 0x4010, 0x1080)
        for given in (fixture_elf(b'x' * 32), fixture_elf(stamp, flags=6),
                      fixture_elf(stamp, file_bytes=0), fixture_elf(stamp, machine=183),
                      fixture_elf(stamp, entry=0x1000), fixture_elf(stamp, kind=1),
                      fixture_elf(stamp, kind=3), bytes(wrong_class), bytes(overlap), bytes(writable_page)):
            with self.subTest(sha=hashlib.sha256(given).hexdigest()):
                with self.assertRaises(ValueError):
                    dpt.artifact(given, self.root, toolchain)


def fixture_elf(stamp, *, flags=4, file_bytes=34, machine=62, entry=0x2000, kind=2):
    """A file-backed entry, a read-only stamp, a string table and a symbol table."""
    data = bytearray(704)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0, ident, kind, machine, 1,
                     entry, 64, 400, 0, 64, 56, 2, 64, 4, 0)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 192, 0x2000, 0x2000, 4, 4, 1)
    struct.pack_into('<IIQQQQQQ', data, 120, 1, flags, 224, 0x1000, 0x1000, file_bytes, 34, 1)
    data[224:256] = stamp
    data[256:258] = bytes([1, 0])
    names = b'\0' + dpt.SYMBOL.encode() + b'\0'
    data[280:280 + len(names)] = names
    struct.pack_into('<IBBHQQ', data, 340, 1, 0x11, 0, 1, 0x1000, 34)
    struct.pack_into('<IIQQQQIIQQ', data, 464, 0, 1, 2, 0x1000, 224, 34, 0, 0, 1, 0)
    struct.pack_into('<IIQQQQIIQQ', data, 528, 0, 3, 0, 0, 280, len(names), 0, 0, 1, 0)
    struct.pack_into('<IIQQQQIIQQ', data, 592, 0, 2, 0, 0, 340, 24, 2, 0, 8, 24)
    return bytes(data)


if __name__ == '__main__':
    unittest.main()
