"""Retained local TaskGuard cleanup, scheduler settlement and bounded unmap."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from doctor import RUST_BIN, env
from test_governance_billing_priority import function


def program():
    paths = ROOT / 'kernel/src/runtime/tasks'
    task = (paths / 'domain_tasks.rs').read_text()
    execution = (paths / 'domain_tasks/execution.rs').read_text()
    pieces = [
        f'#[path={json.dumps(str(paths / "domain_tasks" / name))}] mod {Path(name).stem};'
        for name in ('owner_gate.rs', 'measured_interval.rs', 'service_authority.rs', 'lifecycle.rs')
    ]
    pieces += [function(task, signature) for signature in (
        'struct Guard', 'impl Guard', 'impl Drop for Guard', 'fn acquire_guard()',
        'fn locked<R>', 'fn locked_with_guard<R>', 'pub struct Credit', 'fn admit_service(',
        'pub fn begin_service_segment()', 'fn revalidate_unstarted(', 'pub fn revalidate_service_segment()',
        'pub(crate) struct PaidServiceWitness', 'fn service_witness_locked(',
        'pub(crate) fn finish_cpu_interval(', 'pub fn complete_builtin(',
        'pub fn complete_service(', 'pub fn service_segment<R>',
    )]
    pieces.append(function(task, 'fn complete_locked(').replace('fn complete_locked(', 'fn complete_actual_locked(', 1))
    pieces += [function(execution, signature) for signature in (
        'fn lifecycle_turn(', 'fn lifecycle_piece(', 'fn capture_task_identity(',
        'fn cleanup(', 'fn cleanup_inner(',
    )]
    for declaration, derive in (
        ('enum Life', 'Clone, Copy, PartialEq, Eq'), ('struct Task {', 'Clone, Copy'),
        ('struct ExitRecord', 'Clone, Copy'),
    ):
        pieces.append(f'#[derive({derive})]\n' + function(task, declaration))
    pieces.append(function(task, 'impl Task'))
    fixture = (ROOT / 'tests/host/paid_lifecycle_support.rs').read_text()
    return fixture.replace('// PRODUCTION_BODIES', '\n'.join(pieces)).replace(
        '// MEASUREMENT_FACADE', (ROOT / 'tests/host/capture_identity_facade.rs').read_text())


class PaidLifecycleProgress(unittest.TestCase):
    def test_actual_local_service_segment_releases_resources_before_exit(self):
        code = program()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            rust = directory / 'harness.rs'
            (directory / 'Cargo.toml').write_text(
                '[package]\nname="paid-lifecycle"\nversion="0.1.0"\nedition="2024"\n'
                '[lib]\npath="harness.rs"\n[dependencies]\ncyxia-prototype={path='
                + json.dumps(str(ROOT / 'crates/prototype')) + '}\n[workspace]\n')
            command = [str(RUST_BIN / 'cargo'), 'test', '--offline', '--lib', '--manifest-path',
                       str(directory / 'Cargo.toml'), '--target-dir', str(ROOT / 'target/host-paid-lifecycle'),
                       '--', '--test-threads=1']
            def run(source, name=None):
                rust.write_text(source)
                return subprocess.run(command + (['--exact', name] if name else []), cwd=ROOT,
                                      env=env(), capture_output=True, text=True, timeout=120)
            result = run(code)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('3 passed; 0 failed', result.stdout)
            hook = '        lifecycle_turn(s);'
            self.assertEqual(code.count(hook), 1)
            for replacement, name, failure in [
                ('', 'lifecycle_custody_settles_the_original_dispatch_before_cleanup',
                 'settlement did not clear the original dispatch'),
                ('        lifecycle_turn(s); lifecycle_turn(s);',
                 'lifecycle_custody_selects_only_one_and_rotates_past_busy',
                 'one service segment processed two items'),
            ]:
                negative = run(code.replace(hook, replacement), name)
                self.assertNotEqual(negative.returncode, 0, negative.stdout + negative.stderr)
                self.assertNotIn('could not compile', negative.stdout + negative.stderr)
                self.assertIn(failure, negative.stdout + negative.stderr)


if __name__ == '__main__':
    unittest.main()
