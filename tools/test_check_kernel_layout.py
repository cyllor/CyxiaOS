import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_sources import working_tree_names
from check_kernel_layout import GUEST_RELEASE, check


class KernelLayoutTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write('kernel/src/main.rs', '')
        self.write('kernel/linker/aarch64.ld', '')
        self.write('kernel/linker/x86_64.ld', '')
        self.migration({})

    def write(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        return path

    def migration(self, moves):
        self.write('kernel/layout-migration.json', json.dumps({'version': 1, 'moves': moves}))

    def test_reports_known_generated_input_on_a_clean_checkout(self):
        producer = 'tools/verify_v020_signer_capacity.py'
        artifact = GUEST_RELEASE + 'cyxia-signer-capacity-verifier'
        self.write(producer, '')
        self.write('kernel/src/main.rs', f'include_bytes!("../../{artifact}");\n')
        self.assertEqual(check(self.root)['generated_inputs'],
                         {artifact: {'producer': producer, 'present': False}})

        self.write('kernel/src/main.rs', f'include_bytes!("../../{artifact}-typo");\n')
        with self.assertRaisesRegex(ValueError, 'missing/escaping'):
            check(self.root)

        self.write('kernel/src/main.rs', f'#[path = "../../{artifact}"]\nmod verifier;\n')
        with self.assertRaisesRegex(ValueError, 'missing/escaping'):
            check(self.root)

    def test_unstaged_second_move_binds_only_the_final_file(self):
        previous = 'kernel/src/runtime/local_store.rs'
        final = 'kernel/src/runtime/files/local_store.rs'
        earlier = 'kernel/src/unified_store.rs'
        self.migration({earlier: previous, previous: final})
        source = self.write(previous, '// store\n')
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True, timeout=10)
        subprocess.run(['git', '-C', str(self.root), 'add', '--', previous], check=True, timeout=10)
        destination = self.root / final
        destination.parent.mkdir()
        source.rename(destination)

        self.assertEqual(check(self.root)['moves'], 2)
        names = working_tree_names(self.root)
        self.assertIn(final, names)
        self.assertNotIn(previous, names)
        self.assertNotIn(earlier, names)

        self.write(previous, '// duplicate\n')
        with self.assertRaisesRegex(ValueError, 'both kernel migration paths exist'):
            working_tree_names(self.root)

    def test_rejects_cyclic_migration_before_inspecting_any_destination(self):
        start = 'kernel/src/runtime/start.rs'
        end = 'kernel/src/runtime/end.rs'
        self.migration({start: end, end: start})
        with self.assertRaisesRegex(ValueError, 'cyclic kernel migration path'):
            check(self.root)
