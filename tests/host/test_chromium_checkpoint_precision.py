"""Exercise actual archive timestamps and Ninja's dependency cache."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import chromium_content_shell_ci as ci


class CheckpointPrecisionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.work = self.root / 'work'
        self.out = self.work / 'build/src' / ci.OUT
        self.out.mkdir(parents=True)
        self.archive = self.root / 'checkpoint'
        self.binding = {'source': {'commit': 'a' * 40}, 'output_directory': ci.OUT}

    def round_trip(self):
        report = ci.save_checkpoint(self.work, self.archive, self.binding)
        shutil.rmtree(self.out)
        ci.restore_checkpoint(self.archive, self.work, self.binding)
        return report

    def test_nanoseconds_survive_the_actual_checkpoint_path(self):
        item = self.out / 'object.o'
        item.write_bytes(b'compiled object fixture')
        stamp = 1_797_206_644_267_210_606
        os.utime(item, ns=(stamp, stamp))
        self.round_trip()
        self.assertEqual(item.stat().st_mtime_ns, stamp)

    def test_restored_checkpoint_does_not_invalidate_real_ninja_dependencies(self):
        ninja = os.environ.get('CYXIA_NINJA_TEST') or shutil.which('ninja')
        if not ninja:
            self.skipTest('Ninja executable unavailable for the host dependency-cache fixture')
        (self.out / 'input.h').write_text('unchanged header fixture\n')
        os.utime(self.out / 'input.h', ns=(1_600_000_000_000_000_000,) * 2)
        compiler = self.out / 'fixture_compiler.py'
        compiler.write_text(
            'from pathlib import Path\nimport os\n'
            'Path("object.o").write_bytes(b"compiled object fixture")\n'
            'Path("object.o.d").write_text("object.o: input.h\\n")\n'
            'os.utime("object.o", ns=(1797206644267210606, 1797206644267210606))\n')
        (self.out / 'build.ninja').write_text(
            'rule compile_fixture\n'
            f'  command = {sys.executable} fixture_compiler.py\n'
            '  depfile = object.o.d\n'
            '  deps = gcc\n'
            'build object.o: compile_fixture input.h\n'
            'default object.o\n')
        subprocess.run([ninja], cwd=self.out, check=True, capture_output=True, text=True)
        before = subprocess.run([ninja, '-n', '-d', 'explain'], cwd=self.out,
                                check=True, capture_output=True, text=True)
        self.assertIn('no work to do', before.stdout)
        expected_deps = (self.out / '.ninja_deps').read_bytes()
        self.round_trip()
        after = subprocess.run([ninja, '-n', '-d', 'explain'], cwd=self.out,
                               check=True, capture_output=True, text=True)
        self.assertIn('no work to do', after.stdout, after.stdout + after.stderr)
        self.assertEqual((self.out / '.ninja_deps').read_bytes(), expected_deps)


if __name__ == '__main__':
    unittest.main()
