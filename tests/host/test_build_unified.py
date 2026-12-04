from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
import build_unified as build


class UnifiedBuilder(unittest.TestCase):
    def source_tree(self, entries):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        subprocess.run(['git', 'init', '--quiet', str(root)], check=True)
        sources = {'Cargo.lock': 'lock', 'kernel/src/arch/aarch64/smp.rs': 'smp',
                   'crates/arch-aarch64/src/user.rs': 'user', **entries}
        for name, content in sources.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return root

    def test_code_manifest_retains_build_and_crypto_but_excludes_mutable_evidence(self):
        entries={'Cargo.lock':'a','kernel/build.rs':'b','kernel/src/runtime/cluster/unified.rs':'c','user/prototype-cluster/vendor/ring/build.rs':'d','user/prototype-cluster/vendor/ring/pregenerated/a.S':'e','user/prototype-cluster/tools/build.sh':'f','user/prototype-cluster/vendor/ring/crypto/limbs/limbs.inl':'f1','user/prototype-cluster/vendor/ring/crypto/fipsmodule/ec/ecp_nistz384.inl':'f2','user/custom/model.weights':'f3','.cargo/config.toml':'f4','rust-toolchain.toml':'f5','docs/evidence.md':'g','tools/verify_unified.py':'h','tests/host/test_v13_disk.py':'i','crates/prototype/tests/foo.rs':'j'}
        root = self.source_tree(entries)
        result = build.code_source_map(root)
        self.assertEqual(set(result), set(list(entries)[:11]) |
                         {'kernel/src/arch/aarch64/smp.rs', 'crates/arch-aarch64/src/user.rs'})
        for name, digest in result.items():
            self.assertEqual(digest, hashlib.sha256((root / name).read_bytes()).hexdigest())

    def test_included_crypto_inline_mutation_changes_code_binding(self):
        name='user/prototype-cluster/vendor/ring/crypto/limbs/limbs.inl'
        root = self.source_tree({name: 'before'})
        before = build.code_source_map(root)
        (root / name).write_text('after')
        after = build.code_source_map(root)
        self.assertNotEqual(before,after)
        self.assertNotEqual(before[name], after[name])

    def test_root_vendor_sources_and_nested_test_assets_are_bound(self):
        entries = {'vendor/ring/build.rs': 'build',
                   'vendor/ring/crypto/limbs/limbs.inl': 'inline',
                   'vendor/ring/src/tests/mod.rs': 'test module',
                   'vendor/ring/tests/vector.bin': 'vector',
                   'vendor/ring/target/generated.rs': 'mutable output'}
        root = self.source_tree(entries)
        sources = build.code_source_map(root)
        for name in tuple(entries)[:-1]:
            with self.subTest(name=name):
                self.assertEqual(sources.get(name), hashlib.sha256((root / name).read_bytes()).hexdigest())
        self.assertNotIn('vendor/ring/target/generated.rs', sources)

    def test_root_vendor_mutation_changes_cache_namespace(self):
        name = 'vendor/ring/build.rs'
        root = self.source_tree({name: 'before'})
        before = build.code_source_map(root)
        first = build.build_cache_context(root / 'cache', root, before)
        (root / name).write_text('after')
        after = build.code_source_map(root)
        self.assertNotEqual(before, after)
        self.assertNotEqual(first['namespace_key'], build.build_cache_context(root / 'cache', root, after)['namespace_key'])

    def test_missing_tracked_root_vendor_source_is_rejected(self):
        name = 'vendor/ring/build.rs'
        root = self.source_tree({name: 'build'})
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        (root / name).unlink()
        with self.assertRaisesRegex(ValueError, 'missing, linked, or external'):
            build.code_source_map(root)

    def test_root_vendor_source_symlink_is_rejected(self):
        name = 'vendor/ring/build.rs'
        root = self.source_tree({name: 'build'})
        (root / name).unlink()
        (root / name).symlink_to(root / 'Cargo.lock')
        with self.assertRaisesRegex(ValueError, 'missing, linked, or external'):
            build.code_source_map(root)

    def test_missing_excluded_fixture_does_not_hide_missing_compiled_source(self):
        fixture = 'crates/prototype/tests/fixture.bin'
        compiled = 'user/custom/model.weights'
        root = self.source_tree({fixture: 'test fixture', compiled: 'model'})
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        (root / fixture).unlink()
        self.assertIn(compiled, build.code_source_map(root))
        (root / compiled).unlink()
        with self.assertRaisesRegex(ValueError, 'missing, linked, or external'):
            build.code_source_map(root)

    def test_compiled_source_symlink_is_rejected(self):
        root = self.source_tree({})
        link = root / 'user/model.weights'
        link.parent.mkdir()
        link.symlink_to(root / 'Cargo.lock')
        with self.assertRaisesRegex(ValueError, 'missing, linked, or external'):
            build.code_source_map(root)

    def test_declared_unstaged_rename_binds_replacement_and_migration(self):
        old, new = 'kernel/src/fixture.rs', 'kernel/src/runtime/fixture.rs'
        root = self.source_tree({old: 'before'})
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        (root / new).parent.mkdir(parents=True)
        (root / old).rename(root / new)
        manifest = root / 'kernel/layout-migration.json'
        manifest.write_text(json.dumps(dict(version=1, moves={old: new})))
        sources = build.code_source_map(root)
        self.assertNotIn(old, sources)
        self.assertIn(new, sources)
        self.assertIn('kernel/layout-migration.json', sources)
        (root / new).unlink()
        with self.assertRaisesRegex(ValueError, 'missing kernel migration replacement'):
            build.code_source_map(root)

    def test_migration_cannot_hide_missing_non_kernel_sources_or_ambiguous_moves(self):
        root = self.source_tree({'user/model.weights': 'model'})
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        (root / 'user/model.weights').unlink()
        manifest = root / 'kernel/layout-migration.json'
        manifest.write_text(json.dumps(dict(version=1, moves={'user/model.weights': 'Cargo.lock'})))
        with self.assertRaisesRegex(ValueError, 'escaping kernel migration path'):
            build.code_source_map(root)
        manifest.write_text(json.dumps(dict(version=1, moves={
            'kernel/src/one.rs': 'kernel/src/runtime/new.rs',
            'kernel/src/two.rs': 'kernel/src/runtime/new.rs'})))
        with self.assertRaisesRegex(ValueError, 'ambiguous kernel migration destination'):
            build.code_source_map(root)


    def test_json_messages_select_exact_kernel_artifact_and_actual_task_directory(self):
        messages=[{'reason':'build-script-executed','package_id':'path+file:///repo/kernel#cyxia-kernel@0.1.0','out_dir':'/build/out'}, {'reason':'compiler-artifact','target':{'name':'unrelated'},'executable':'/bad'}, {'reason':'compiler-artifact','target':{'name':'cyxia-kernel'},'executable':'/build/cyxia-kernel'}]
        self.assertEqual(build.parse_cargo_build_messages('\n'.join(map(json.dumps,messages))), (Path('/build/cyxia-kernel'),Path('/build/out')))
        with self.assertRaises(ValueError):build.parse_cargo_build_messages('{}')


if __name__=='__main__':unittest.main()
