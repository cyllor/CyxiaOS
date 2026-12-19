"""Execute actual console checkpoints, PL011, suffix queue and CPU0 ledger.

MMIO uses an aligned RAM register page and clocks are explicit host seams.
The tests establish continuation and accounting behavior, not native WCET.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration


def source(historical=False):
    production = ROOT / 'kernel/src/arch/aarch64/production'
    resident = (production / 'resident.rs').read_text()
    constants = '\n'.join(declaration(resident, name) for name in (
        'STATUS', 'DISCARD_LINE', 'STATUS_PENDING', 'RX_BYTES_PER_TURN', 'TX_BYTES_PER_TURN'))
    console = resident[resident.index('/// Checkpoints identify'):resident.index(
        '\n#[cfg(not(cyxia_signed_resident))]\npub(crate) fn run(')]
    if historical:
        previous = subprocess.run(['git', 'show', '4cbf7c5a:kernel/src/arch/aarch64/production/resident.rs'],
                                  cwd=ROOT, text=True, capture_output=True, check=True).stdout
        current = block(console, 'pub(super) fn drain_console_before(')
        old = block(previous, 'pub(super) fn drain_console(')
        console = console.replace(current, '''pub(super) fn drain_console_before(
            uart:&mut Pl011, pending:&mut OutputQueue<128>,
            _permitted:&mut impl FnMut(ConsoleStep)->bool,
        ) { historical_drain_console(uart,pending); }
        ''' + old.replace('fn drain_console(', 'fn historical_drain_console(', 1))
    template = Path(__file__).with_name('signed_console_turn_harness.rs.in').read_text()
    return (template.replace('// ACTUAL_CONSTANTS', constants)
            .replace('// ACTUAL_CONSOLE', console)
            .replace('// ACTUAL_TURN', (production / 'signed_resident/console_turn.rs').read_text()))


def build_dependencies():
    result = subprocess.run([os.environ.get('CARGO', 'cargo'), 'build', '--locked', '--offline',
        '--lib', '-p', 'cyxia-kernel-core', '-p', 'cyxia-driver-pl011',
        '--config', 'profile.dev.panic="unwind"', '--message-format=json'],
        cwd=ROOT, text=True, capture_output=True, timeout=180)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)
    libraries = {}
    for line in result.stdout.splitlines():
        row = json.loads(line)
        name = row.get('target', {}).get('name')
        if row.get('reason') == 'compiler-artifact' and name in (
                'cyxia_kernel_core', 'cyxia_driver_pl011', 'cyxia_contracts'):
            files = [Path(p) for p in row['filenames'] if p.endswith('.rlib')]
            if len(files) == 1:
                path = files[0]
                deps = path.parent if path.parent.name == 'deps' else path.parent / 'deps'
                exact = [p for p in deps.glob('lib' + name + '-*.rlib') if p.samefile(path)]
                if len(exact) != 1:
                    # Cargo may copy rather than hardlink the uplifted rlib
                    # (external volumes), so samefile cannot bind it. Match the
                    # exact bytes of the just-built artifact instead.
                    raw = path.read_bytes()
                    exact = [p for p in deps.glob('lib' + name + '-*.rlib')
                             if p.read_bytes() == raw]
                if len(exact) != 1:
                    raise AssertionError('missing exact current library ' + name)
                libraries[name] = exact[0]
    if len(libraries) != 3:
        raise AssertionError('missing current console dependencies')
    return libraries


class SignedConsoleTurnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = build_dependencies()

    def execute(self, historical=False, selected=(), dynamic=False):
        with tempfile.TemporaryDirectory(prefix='cyx-console-turn-') as temporary:
            directory = Path(temporary)
            code, binary = directory / 'console.rs', directory / 'console'
            code.write_text(source(historical))
            command = [os.environ.get('RUSTC', 'rustc'), '--edition=2024', '--test', str(code),
                       '--cfg', 'feature="v0303-group-parallel-trial"', '-o', str(binary)]
            if dynamic:
                command.extend(['--cfg', 'feature="v0303-dynamic-runtime-trial"'])
            for name, library in self.libraries.items():
                command += ['--extern', name + '=' + str(library), '-L', 'dependency=' + str(library.parent)]
            built = subprocess.run(command, text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run([str(binary), '--test-threads=1', '--nocapture', *selected],
                                    text=True, capture_output=True, timeout=30)
            print(result.stdout + result.stderr, flush=True)
            return result

    def test_actual_partial_console_and_original_budget(self):
        for dynamic in (False, True):
            result = self.execute(dynamic=dynamic)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_historical_drain_does_not_observe_remaining_turn(self):
        result = self.execute(historical=True, selected=(
            'production::tests::actual_transmit_retains_exact_suffix_at_budget_boundary',))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn('unwritten suffix must remain', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
