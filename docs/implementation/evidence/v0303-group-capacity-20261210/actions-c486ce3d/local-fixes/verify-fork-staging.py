"""Record exact-source host executions and in-memory negative controls."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile

ROOT = Path('/workspace/scratch/a1c55827eee0/CyxiaOS')
OUT = Path('/workspace/scratch/a1c55827eee0/capacity-validation')
RUSTC = '/workspace/scratch/9091a09814a8/toolchain/bin/rustc'
sys.path.insert(0, str(ROOT / 'tests/host'))
import test_native_owner_fork_staging as staging
import test_native_owner_launch_custody as custody

runtime = staging.RUNTIME.read_text()
fork = staging.FORK.read_text()
cfg = ['--cfg', 'feature="v0303-native-fork-vm-trial"']
results = []
log = []

def run(name, source, options, expected, test=None):
    with tempfile.TemporaryDirectory(prefix='cyx-fork-evidence-') as directory:
        path, binary = Path(directory) / 'source.rs', Path(directory) / 'cases'
        path.write_text(source)
        command = [RUSTC, '--edition=2024', '--test', *options, str(path), '-o', str(binary)]
        compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)
        command = [str(binary), '--test-threads=1'] + ([test, '--exact'] if test else [])
        ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
        log.append(name + '\n' + ran.stdout + ran.stderr)
        assert ran.returncode == expected, log[-1]
        if expected:
            assert '1 failed' in ran.stdout, log[-1]
        results.append({'name': name, 'exit_code': ran.returncode,
                        'expected_exit_code': expected,
                        'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
                        'cfg': options, 'test_filter': test})

run('fork-vm actual methods: 9 Rust tests', staging.source(runtime, fork), cfg, 0)
run('legacy actual methods: 3 Rust tests', staging.source(runtime, fork), [], 0)
run('launch custody actual caller: 5 Rust tests', custody.source(runtime), [], 0)

construction = '''            #[cfg(feature = "v0303-native-fork-vm-trial")]
            if fork {
                // The copied endpoint request now owns this private context
                // and its descriptors. Start snapshot validation on a fresh
                // charged turn instead of using the original EL0 turn's tail.
                return Err(RuntimeError::Retained);
            }
'''
assert runtime.count(construction) == 1
run('negative: remove private-construction yield',
    staging.source(runtime.replace(construction, ''), fork), cfg, 101,
    'construction_snapshot_and_page_batches_have_distinct_unadmitted_turns')

snapshot = '''        // This turn completed snapshot validation and retained the execution
        // stop. Yield before copying fixed image/stack pages; the same request
        // observes Copying above on its next charged owner turn.
        Ok(false)'''
assert fork.count(snapshot) == 1
run('negative: remove first-Copying yield',
    staging.source(runtime, fork.replace(snapshot, '        Ok(true)')), cfg, 101,
    'construction_snapshot_and_page_batches_have_distinct_unadmitted_turns')

memory = staging.block(runtime, 'fn runtime_launch_memory_step(')
old_counter = memory.replace('let mut inspected=0;', 'let mut copied=0;')
old_counter = old_counter.replace('inspected<LAUNCH_COPY_PAGES_PER_TURN', 'copied<LAUNCH_COPY_PAGES_PER_TURN')
old_counter = old_counter.replace('            inspected+=1;\n', '')
copy_commit = '''            self.runtime_user_write(self.child,address,&bytes).map_err(|_|RuntimeError::Retained)?;
            preparation.page+=1;self.runtime.launch=Some(preparation);'''
assert old_counter.count(copy_commit) == 1
old_counter = old_counter.replace(copy_commit, copy_commit.replace('preparation.page+=1;',
                                                                 'preparation.page+=1;copied+=1;'))
assert old_counter != memory
run('negative: skipped slots do not consume scan budget',
    staging.source(runtime.replace(memory, old_counter), fork), cfg, 101,
    'immutable_pages_count_toward_the_same_scan_bound')

classified = '''            if offset<IMAGE_BYTES && !self.runtime_space_call(self.child, ||
                Ok(self.child.fragment(None,address,PAGE,true).is_ok()))?{'''
merged_errors = '''            if offset<IMAGE_BYTES && self.runtime_space_call(self.child, ||
                self.child.fragment(None,address,PAGE,true).map_err(RuntimeError::from)).is_err(){'''
assert runtime.count(classified) == 1
run('negative: registration pause is mistaken for an immutable page',
    staging.source(runtime.replace(classified, merged_errors), fork), cfg, 101,
    'registration_pause_keeps_copy_cursor_until_the_same_request_can_resume')

exec_memory = staging.block(runtime, 'fn runtime_exec_memory_step(')
exec_old_counter = exec_memory.replace('let mut inspected=0;', 'let mut copied=0;')
exec_old_counter = exec_old_counter.replace('inspected<LAUNCH_COPY_PAGES_PER_TURN', 'copied<LAUNCH_COPY_PAGES_PER_TURN')
exec_old_counter = exec_old_counter.replace('            inspected+=1;\n', '')
exec_old_counter = exec_old_counter.replace('            preparation.page+=1;\n',
                                           '            preparation.page+=1;copied+=1;\n')
assert exec_old_counter != exec_memory
run('negative: exec skipped slots do not consume scan budget',
    staging.source(runtime.replace(exec_memory, exec_old_counter), fork), cfg, 101,
    'exec_immutable_slots_are_bounded_before_advancing_to_arguments')
exec_classified = '''            if offset<IMAGE_BYTES && !self.runtime_space_call(space, ||
                Ok(space.fragment(None,address,PAGE,true).is_ok()))?{'''
exec_merged_errors = '''            if offset<IMAGE_BYTES && self.runtime_space_call(space, ||
                space.fragment(None,address,PAGE,true).map_err(RuntimeError::from)).is_err(){'''
assert runtime.count(exec_classified) == 1
run('negative: exec registration pause is mistaken for an immutable page',
    staging.source(runtime.replace(exec_classified, exec_merged_errors), fork), cfg, 101,
    'exec_registration_pause_keeps_memory_phase_and_exact_preparation')

inputs = [staging.RUNTIME, staging.FORK, staging.TEMPLATE, Path(staging.__file__), Path(custody.__file__),
          ROOT / 'tests/host/test_chromium_native_vm.py',
          custody.OWNER,
          ROOT / 'kernel/src/arch/aarch64/production/signed_business.rs',
          ROOT / 'crates/arch-aarch64/src/user.rs',
          ROOT / 'crates/kernel-core/src/control_plane/pie_image_v0199.rs']
receipt = {'kind': 'actual-source host state/work-bound verification',
           'limits': 'Owner registration entry, policy, hardware copy windows, dynamic snapshot copy, retirement internals and D02 admission use explicit seams. No Guest duration or 2 ms compliance claim.',
           'python_cases': 2, 'passing_rust_cases': 17, 'negative_controls': 6,
           'rustc': subprocess.check_output([RUSTC, '--version'], text=True).strip(),
           'source_inputs': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs},
           'runs': results}
(OUT / 'fork-staging-rust.log').write_text('\n'.join(log))
(OUT / 'fork-staging-verification.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps({'passing_rust_cases': 17, 'negative_controls': 6,
                  'log': str(OUT / 'fork-staging-rust.log'),
                  'receipt': str(OUT / 'fork-staging-verification.json')}))
