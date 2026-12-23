"""Read-only contract tests for the genuine static network applet port."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

import cosmic_network_applet_v1 as subject


class NetworkAppletContract(unittest.TestCase):
    def test_contract_binds_clean_preimages_patch_and_recipe(self):
        policy, recipe, component, profile, again = subject.contract()
        self.assertIs(policy, again)
        self.assertEqual(policy['kind'], 'cosmic-network-applet-v1')
        self.assertEqual(policy['commit'], subject.COMMIT)
        self.assertEqual(recipe['component'], recipe['package'])
        self.assertEqual(recipe['package'], recipe['binary'])
        self.assertEqual(recipe['package'], 'cosmic-applet-network')
        self.assertEqual(recipe['features'], ['cosmic-applet-network/cyxia-native'])
        self.assertTrue(recipe['default_features'])
        self.assertEqual(recipe['resource_profile'], 'time-native-linux-x86_64-full-os-v1')
        self.assertEqual(recipe['patches'], [dict(path='native.patch', sha256=policy['patch_sha256'])])
        self.assertEqual(component, dict(name='cosmic-applet-network', commit=subject.COMMIT,
            repository='https://github.com/pop-os/cosmic-applets'))
        for name, digest in policy['before'].items():
            self.assertEqual(policy['original']['files'][name]['sha256'], digest)
        self.assertEqual(policy['after']['Cargo.toml'], 'a35076042dc2f4a21fbd95e73d97675f406c3ba539c165563147c74806ccf410')
        self.assertEqual(policy['after']['Cargo.lock'], '7902316e6b5ec80ddbb073e435a9207184b63038ed6af4cc87b54de29070b916')
        self.assertEqual(policy['after']['cosmic-applet-network/Cargo.toml'],
                         '1929438b87b641e27cbf87417a3b87ad61e00727daaafde46af1b7b6ce2708e0')
        self.assertEqual(recipe['source_lock_sha256'], policy['before']['Cargo.lock'])
        self.assertEqual(recipe['effective_lock_sha256'], policy['after']['Cargo.lock'])
        self.assertEqual(policy['xkb_patch']['path'], subject.TIME_XKB_PATCH)

    def test_native_input_recipes_are_time_v2_with_documented_restored_sysroot_repin(self):
        policy, recipe, _, profile, _ = subject.contract()
        template = subject.base.load_json(subject.TIME_PORT / 'native-recipe.json')
        repin = policy['restored_sdk_repin']
        template_inputs = {row['path']: row['sha256'] for row in template['native_inputs']}
        network_inputs = {row['path']: row['sha256'] for row in recipe['native_inputs']}
        self.assertEqual(set(network_inputs), set(template_inputs))
        changed = {path for path in template_inputs if network_inputs[path] != template_inputs[path]}
        self.assertEqual(changed, set(repin['native_inputs']))
        for path in changed:
            self.assertEqual(repin['native_inputs'][path]['before'], template_inputs[path])
            self.assertEqual(repin['native_inputs'][path]['after'], network_inputs[path])
        self.assertEqual(recipe['static_link_inputs'], template['static_link_inputs'])
        self.assertEqual(recipe['native_sdk_origin']['path'], template['native_sdk_origin']['path'])
        self.assertEqual(repin['native_sdk_origin_before_sha256'], template['native_sdk_origin']['sha256'])
        self.assertEqual(recipe['native_sdk_origin']['sha256'], repin['native_sdk_origin_after_sha256'])
        self.assertNotIn('additional_native_inputs', recipe)
        self.assertEqual(profile['target_runtime_validated'], False)
        self.assertEqual(profile['timeout_seconds'], 3600)
        self.assertEqual(profile['max_build_bytes'], 3221225472)

    def test_commands_are_locked_offline_and_preserve_gui_features(self):
        _, recipe, _, _, _ = subject.contract()
        metadata, command = subject.commands('/tool/cargo', Path('/fixture/source'), recipe, 2)
        self.assertIsNone(command)
        self.assertEqual(metadata[metadata.index('--features') + 1], 'cosmic-applet-network/cyxia-native')
        _, command = subject.commands('/tool/cargo', Path('/fixture/source'), recipe, 2, 'network#1.10.0')
        for argv in (metadata, command):
            self.assertIn('--locked', argv)
            self.assertIn('--offline', argv)
            self.assertNotIn('--no-default-features', argv)
        self.assertEqual(command[command.index('--package') + 1], 'network#1.10.0')
        self.assertEqual(command[command.index('--bin') + 1], 'cosmic-applet-network')

    def test_binding_tree_filters_appledouble_sidecars(self):
        policy, _, _, _, _ = subject.contract()
        with tempfile.TemporaryDirectory(prefix='cyxia-network-sidecars-', dir='/private/tmp') as temporary:
            root = Path(temporary)
            (root / 'src').mkdir()
            (root / 'src/lib.rs').write_text('genuine\n')
            (root / '._src').write_text('appledouble\n')
            (root / 'src/._lib.rs').write_text('appledouble\n')
            (root / '.DS_Store').write_bytes(b'host metadata')
            tree = subject.binding_tree(root, policy)
            self.assertEqual(set(tree['files']), {'src/lib.rs'})
            self.assertEqual(tree['files']['src/lib.rs']['sha256'],
                             hashlib.sha256(b'genuine\n').hexdigest())

    def test_tampered_recipe_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='cyxia-network-port-', dir='/private/tmp') as temporary:
            port = Path(temporary)
            for name in ('source-policy.json', 'native-recipe.json', 'resource-profile.json', 'native.patch'):
                (port / name).write_bytes((subject.PORT / name).read_bytes())
            value = subject.base.load_json(port / 'native-recipe.json')
            value['features'] = ['cosmic-applet-network/cyxia-native', 'cosmic-applet-time/cyxia-native']
            (port / 'native-recipe.json').write_text(json.dumps(value))
            original = subject.PORT
            try:
                subject.PORT = port
                with self.assertRaises(Exception):
                    subject.contract()
            finally:
                subject.PORT = original

    @unittest.skipUnless((subject.base.ROOT / 'artifacts/cosmic-network-v1/cosmic-sources/cosmic-applets-406d1b7').is_dir()
                         and Path(subject.base.load_json(subject.PORT / 'source-policy.json')
                                  ['native_bindings']['wayland-sys']['path']).is_dir(),
                         'verified clean source or native bindings not mounted')
    def test_real_export_roundtrip_matches_recorded_hashes(self):
        policy, recipe, _, _, _ = subject.contract()
        native = Path(policy['native_bindings']['wayland-sys']['path']).parent
        source = subject.base.ROOT / 'artifacts/cosmic-network-v1/cosmic-sources'
        with tempfile.TemporaryDirectory(prefix='cyxia-network-export-', dir='/private/tmp') as temporary:
            stage = Path(temporary) / 'source'
            # git cyx-run sets umask 077; git apply would then create 0600 files and
            # verify_export (which expects the canonical 0644) would reject them.
            previous_umask = os.umask(0o022)
            try:
                inputs, tree = subject.export(source, native, subject.base.ROOT / 'artifacts/cosmic-comp-cache', stage)
            finally:
                os.umask(previous_umask)
            for name, digest in policy['after'].items():
                self.assertEqual(subject.base.digest(stage / name), digest)
            self.assertEqual(subject.verify_export(stage, inputs), tree)
            self.assertEqual(len(tree['files']), 1296)
            self.assertEqual(subject.original_inputs(source, native,
                             subject.base.ROOT / 'artifacts/cosmic-comp-cache'), inputs)


if __name__ == '__main__':
    unittest.main()
