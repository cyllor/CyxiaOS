"""Run the kernel cache reader and staging backend over actual Memory and owner limits.

The AArch64 direct leaf, gate, clock and I/O are controlled host seams.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .test_governance_billing_priority import function
else:
    from test_governance_billing_priority import function

ROOT = Path(__file__).resolve().parents[2]


class NativeStagingTests(unittest.TestCase):
    def test_cache_read_and_cold_install_share_checked_physical_copy(self):
        source = (ROOT / 'kernel/src/runtime/tasks/domain_tasks/memory.rs').read_text()
        harness = Path(__file__).with_name('f03_runtime_memory.rs.in').read_text()
        harness = harness.replace('// PAGES', '\n'.join(function(source, sig) for sig in (
            'fn frame_error(', 'fn frame_owner(', 'fn direct_data_frame(', 'fn direct_leaf(',
            "impl StagedPageBackend for Pages<'_>", "impl MemoryBackend for Pages<'_>",
            'pub(super) fn fault_page(', 'pub(super) fn synchronize_cache(',
            'pub fn invalidate_file(', 'fn copy_cached(', 'pub fn cache_read(',
        )))
        harness = harness.replace('// POOL', function(source, 'fn frames('))
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / 'Cargo.toml').write_text(
                '[package]\nname="f03-runtime-pages"\nversion="0.0.1"\nedition="2024"\n'
                '[lib]\npath="harness.rs"\n[dependencies]\n'
                + ''.join('cyxia-' + name + '={path=' + json.dumps(str(ROOT / 'crates' / name))
                          + '}\n' for name in ('prototype', 'kernel-core', 'contracts', 'arch-aarch64'))
                + '[workspace]\n')
            (directory / 'harness.rs').write_text(harness)
            env = dict(os.environ)
            env.setdefault('CARGO_TARGET_DIR', str(ROOT / 'target/host-f03-runtime-memory'))
            result = subprocess.run(['cargo', 'test', '--offline', '-j1', '--lib',
                                     '--manifest-path', str(directory / 'Cargo.toml'),
                                     '--', '--test-threads=1'],
                                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('4 passed; 0 failed', result.stdout)


if __name__ == '__main__':
    unittest.main()
