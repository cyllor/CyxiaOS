"""The single-machine SEC-D08 judge must not load a cluster runner."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


class LocalQemuAttestation(unittest.TestCase):
    def test_d08_import_without_historical_cluster_runner(self):
        code = '''
import sys
from importlib.abc import MetaPathFinder
class DenyCluster(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in ("verify_unified", "verify_unified_disk", "verify_unified_capture", "build_unified"):
            raise ImportError("historical cluster runner forbidden: " + fullname)
sys.meta_path.insert(0, DenyCluster())
import check_v0199_d08_verdict as judge
import verify_v0199_d08_flush as runner
from verify_qemu_attestation import attest_qemu
assert runner.attest_qemu is attest_qemu
assert "verify_qemu_attestation.py" in judge.SUPPORT_SOURCES
assert "verify_unified.py" not in judge.SUPPORT_SOURCES
'''
        tools = Path(__file__).resolve().parent
        proc = subprocess.run([sys.executable, '-B', '-c', code], cwd=tools,
                              env=dict(os.environ, PYTHONPATH=str(tools)),
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_register_runner_import_without_historical_cluster_verifier(self):
        code = """
import sys
from importlib.abc import MetaPathFinder
class DenyCluster(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in ("verify_unified", "verify_unified_disk", "verify_unified_capture", "cluster_native_journal"):
            raise ImportError("historical cluster verifier forbidden: " + fullname)
sys.meta_path.insert(0, DenyCluster())
import run_v15_registers
from verify_qemu_attestation import attest_qemu
assert run_v15_registers.attest_qemu is attest_qemu
"""
        tools = Path(__file__).resolve().parent
        proc = subprocess.run([sys.executable, '-B', '-c', code], cwd=tools,
                              env=dict(os.environ, PYTHONPATH=str(tools)),
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_legacy_and_local_attestation_are_one_function(self):
        import verify_unified
        import verify_qemu_attestation
        self.assertIs(verify_unified.attest_qemu, verify_qemu_attestation.attest_qemu)
        self.assertIs(verify_unified.PATCHED_QEMU_SOURCE_SHA256,
                      verify_qemu_attestation.PATCHED_QEMU_SOURCE_SHA256)

    def test_formal_workflow_binds_extracted_source(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / '.github/workflows/v20-protected-control-gates.yml').read_text()
        self.assertIn("- 'tools/verify_qemu_attestation.py'", workflow)
        self.assertIn("- 'tools/test_v0301_local_qemu_attestation.py'", workflow)
        digest_step = workflow.split('sha256sum \\\n', 1)[1].split('> "$dir/verdict-tooling-inputs.sha256"', 1)[0]
        self.assertIn('tools/verify_qemu_attestation.py', digest_step)
        self.assertIn('tools/test_v0301_local_qemu_attestation.py', digest_step)
        self.assertIn('test_v0301_local_qemu_attestation', workflow.split('rc=0', 1)[1])
        dev = (root / '.github/workflows/v0301-development.yml').read_text()
        self.assertIn('tools.test_v0301_local_qemu_attestation', dev)
