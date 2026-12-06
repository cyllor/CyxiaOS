"""Run the pixel-damage tests compiled into the native Wayland client port."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeShmDamage(unittest.TestCase):
    def test_front_back_buffer_damage(self):
        module = ROOT / 'ports/cosmic/native-shm-damage-v1/damage.rs'
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            port = module.parent
            adapted = directory / 'src/wayland/damage.rs'
            adapted.parent.mkdir(parents=True)
            shutil.copyfile(module, adapted)
            subprocess.run(['git', 'apply', '--include=src/wayland/damage.rs',
                            str(port / 'presentation/native.patch')], cwd=directory, check=True)
            source = directory / 'test.rs'
            source.write_text(f'#[path = r#"{adapted}"#] mod damage;\n')
            executable = directory / 'test'
            subprocess.run(['rustc', '--edition=2021', '--test', str(source), '-o', str(executable)],
                           check=True, capture_output=True, timeout=60)
            subprocess.run([str(executable)], check=True, capture_output=True, timeout=20)


if __name__ == '__main__':
    unittest.main()
