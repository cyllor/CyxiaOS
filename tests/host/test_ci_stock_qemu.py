"""Run the cache consumer with a stand-in emulator. No access to remote sources."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class StockQemu(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.cache = self.root / 'stock-qemu-cache'
        self.cache.mkdir()
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        for name, body in (('git', 'echo build-fallback; exit 52'), ('ldd', 'echo linked')):
            self.executable(name, body)
        self.archive = self.cache / 'cyxia-qemu-10.2.2.tar.gz'
        self.assemble()

    def executable(self, name, body):
        path = self.tools / name
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o755)
        return path

    def assemble(self, devices='virtio-net-device virtio-gpu-device'):
        binary = self.executable('qemu-system-aarch64', f"""
echo checked >> "$RUNNER_TEMP/launched"
case "$*" in
    --version) echo 'QEMU emulator version 10.2.2' ;;
    *-netdev*) echo user ;;
    *-device*) echo '{devices}' ;;
    *) exit 2 ;;
esac""")
        with tarfile.open(self.archive, 'w:gz') as tar:
            tar.add(binary, arcname='qemu-tools/bin/qemu-system-aarch64')
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        (self.cache / 'manifest').write_text('recipe ' + digest + '\n')

    def prepare(self, profile='network', recipe='recipe'):
        env = dict(os.environ, PATH=str(self.tools) + ':' + os.environ['PATH'], HIT='true',
                   RUNNER_TEMP=str(self.root), GITHUB_PATH=str(self.root / 'path'),
                   RECIPE=recipe, PROFILE=profile)
        return subprocess.run(['bash', 'tools/ci_stock_qemu.sh', 'prepare'], cwd=ROOT, env=env,
                              timeout=10, capture_output=True, text=True)

    def test_scoped_restore_and_evidence(self):
        run = self.prepare()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertTrue((self.root / 'native-evidence/qemu-archive.sha256').is_file())
        self.assertEqual((self.root / 'path').read_text().strip(), str(self.root / 'qemu-tools/bin'))

    def test_corruption_and_changed_recipe_never_execute(self):
        self.assertEqual(self.prepare(recipe='different').returncode, 52)
        self.archive.write_bytes(b'corrupt')
        self.assertEqual(self.prepare().returncode, 52)
        self.assertFalse((self.root / 'launched').exists())

    def test_missing_network_feature_falls_back(self):
        self.assemble('virtio-gpu-device')
        self.assertEqual(self.prepare().returncode, 52)
        self.assertFalse((self.root / 'qemu-tools').exists())
        self.assertEqual(self.prepare('scanout').returncode, 0)
