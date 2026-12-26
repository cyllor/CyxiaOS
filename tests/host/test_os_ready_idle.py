"""Execute the real OS idle boundary and x86 sleep primitive with IRQ fixtures.

The fixture clocks/interrupts expose unnecessary scheduler sleeps and the
check-to-HLT race. They do not replace guest timing or hardware IRQ validation.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from doctor import RUST_BIN, env
from desktop_test_support import process_identity, thread_capacity
from test_governance_billing_priority import function


class ReadyIdle(unittest.TestCase):
    def test_actual_readiness_checks_selected_and_parked_threads(self):
        threads = (ROOT / 'kernel/src/desktop/user/threads.rs').read_text()
        supervisor = (ROOT / 'kernel/src/desktop/user.rs').read_text()
        policy = ROOT / 'crates/ai-runtime/src'
        methods = (function(threads, 'fn thread_slots(')
                   + '\nimpl Group {\n' + function(threads, '    fn parked_slots(')
                   + '\n' + function(threads, '    fn sync_parked_slot(') + '\n}\n'
                   + 'impl Thread {\n' + function(threads, '    fn runnable(') + '\n}\n'
                   + 'impl Runner {\n' + function(supervisor, '    fn dispatch_quantum(') + '\n'
                   + function(threads, '    pub(super) fn has_runnable_sibling(')
                   .replace('pub(super)', 'pub') + '\n'
                   + function(threads, '    pub(super) fn has_runnable_thread(')
                   .replace('pub(super)', 'pub') + '\n}\n')
        capacity = thread_capacity(threads).replace('pub(super)', 'pub')
        quantum = function((policy / 'lib.rs').read_text(), 'pub fn user_cpu_policy(')
        weights = json.dumps(str(policy / 'weights.rs'))
        source = '#![allow(dead_code)]\n' + process_identity() + capacity + f'''
extern crate self as cyxia_ai_runtime;
#[path = {weights}] mod weights;
#[derive(Debug)]
pub enum Error {{ Invalid }}
{quantum}
''' + '''
#[derive(Clone, Copy)]
struct Thread { active: bool, waiting: Option<()>, cpu_bound: bool }
struct Shared { job: process_identity::JobControl, parked_active: u16 }
struct Group { parked: [Thread; MAX_THREADS - 1], shared: Shared }
struct Runner { thread: Thread, threads: Group }
''' + methods + '''
#[test]
fn readiness_tracks_every_live_thread_without_running_waiters() {
    let inactive = Thread { active: false, waiting: None, cpu_bound: true };
    let mut runner = Runner { thread: inactive, threads: Group {
        parked: [inactive; MAX_THREADS - 1], shared: Shared { job: process_identity::JobControl::new(), parked_active: 0 }
    } };
    assert!(!runner.has_runnable_thread());
    runner.thread.active = true;
    assert!(runner.has_runnable_thread());
    assert!(!runner.has_runnable_sibling());
    let isolated = if cfg!(feature = "cosmic-session") { 32 } else { 4 };
    assert_eq!(runner.dispatch_quantum(0), (isolated, 12290));
    assert_eq!(runner.dispatch_quantum(1), (1, 12290));
    assert_eq!(runner.dispatch_quantum(39), (1, 12290));
    runner.thread.waiting = Some(());
    assert!(!runner.has_runnable_thread());
    for index in 0..MAX_THREADS - 1 {
        runner.threads.parked[index] = Thread { active: true, waiting: None, cpu_bound: true };
        runner.threads.sync_parked_slot(index);
        assert!(runner.has_runnable_sibling());
        runner.thread.waiting = None;
        let shared = if cfg!(feature = "cosmic-session") { 1 } else { 4 };
        assert_eq!(runner.dispatch_quantum(0), (shared, 12290));
        runner.thread.waiting = Some(());
        assert_eq!(runner.has_runnable_thread(), cfg!(feature = "ported"));
        runner.threads.shared.job.stop(19).unwrap();
        assert!(!runner.has_runnable_thread());
        runner.threads.shared.job.resume();
        runner.threads.parked[index].waiting = Some(());
        assert!(!runner.has_runnable_sibling());
        assert!(!runner.has_runnable_thread());
        runner.thread.waiting = None;
        assert_eq!(runner.dispatch_quantum(0), (isolated, 12290));
        runner.thread.waiting = Some(());
        runner.threads.parked[index] = inactive;
        runner.threads.sync_parked_slot(index);
    }
}
'''
        with tempfile.TemporaryDirectory(prefix='cyxia-thread-readiness-') as directory:
            directory = Path(directory)
            rust = directory / 'ready.rs'
            rust.write_text(source)
            for ported, full_os in ((False, False), (True, False), (True, True)):
                binary = directory / f'ready-{ported}-{full_os}'
                command = [str(RUST_BIN / 'rustc'), '--edition=2024', '--test', '-Dwarnings', str(rust), '-o', str(binary)]
                if ported:
                    command += ['--cfg', 'feature="ported"']
                if full_os:
                    command += ['--cfg', 'feature="full-os"', '--cfg', 'feature="cosmic-session"']
                compiled = subprocess.run(command, env=env(), capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_ready_work_never_pays_an_idle_tick(self):
        runtime = (ROOT / 'kernel/src/arch/x86_64/runtime.rs').read_text()
        os = (ROOT / 'kernel/src/runtime/os.rs').read_text()
        primitive = function(runtime, 'pub fn idle_until(')
        if 'pub fn idle_until_while(' in runtime:
            primitive += '\n' + function(runtime, 'pub fn idle_until_while(')
        template = (ROOT / 'tests/host/os_ready_idle_harness.rs').read_text()
        rust = template.replace('// PRODUCTION_IDLE', function(os, 'fn idle(')).replace(
            '// PRODUCTION_PRIMITIVE', primitive)
        with tempfile.TemporaryDirectory(prefix='cyxia-ready-idle-') as directory:
            directory = Path(directory)
            source = directory / 'idle.rs'
            binary = directory / 'idle'
            source.write_text(rust)
            compiled = subprocess.run([str(RUST_BIN / 'rustc'), '--edition=2024', '--test',
                '-Dwarnings', str(source), '-o', str(binary)], env=env(),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), '--test-threads=1'], capture_output=True,
                                 text=True, timeout=10)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn('4 passed; 0 failed', ran.stdout)


if __name__ == '__main__':
    unittest.main()
