#!/usr/bin/env python3
"""Reproduce the recorded combined linked layout without guest execution."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import time

ROOT = Path('/workspace/scratch/a1c55827eee0/CyxiaOS')
OUT = Path('/workspace/scratch/a1c55827eee0/capacity-validation')
PREVIOUS = OUT / 'final-layout-v6-inputs.json'
INPUTS = OUT / 'final-layout-v7-inputs.json'
REPORT = OUT / 'final-layout-v7.json'
LOG = OUT / 'final-combined-build-v7.log'
sys.path.insert(0, str(ROOT / 'tools'))
from check_elf import inspect_linked_kernel
from elf64 import decode, symbol
from v0303_linux_process_fixture import terminal_report_locations, terminal_stack_bounds
import check_v13_preparation_stack as stack_reader


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def now():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def catalogue(directory):
    return {path.name: digest(path) for path in sorted(directory.iterdir()) if path.is_file()}


previous = json.loads(PREVIOUS.read_text())
source_before = {name: digest(ROOT / name) for name in previous['source_input_sha256']}
source_diff = {name: {'previous_sha256': previous['source_input_sha256'][name], 'sha256': value}
               for name, value in source_before.items() if previous['source_input_sha256'][name] != value}
prefix = 'kernel/src/arch/aarch64/production/signed_business/'
frozen = {
    prefix + 'task_services.rs': 'f93663bee9530eefb9f65c1dc74067aabfa93bac92382e1d46237ab031df6bbf',
    prefix + 'task_services/native_runtime.rs': '96e0a8580d63e2e62de7aa9b030c34550c56900b6a9ec59cffc27c5d5f8b3e3f',
}
assert {name: item['sha256'] for name, item in source_diff.items()} == frozen
catalog = Path(previous['environment']['CYXIA_STARTUP_CATALOG_DIR'])
catalog_before = catalogue(catalog)
assert catalog_before == previous['catalog_input_sha256']
env = os.environ.copy()
for name in list(env):
    if name.startswith(('CYXIA_', 'CARGO_PROFILE_')) or name in (
            'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(name)
env.update(previous['environment'])
assert env['CARGO_INCREMENTAL'] == '0'
assert Path(env['CARGO_TARGET_DIR']).is_dir()
rustc_version = subprocess.check_output([env['RUSTC'], '-vV'], text=True, env=env)
clang_version = subprocess.check_output([env['CYXIA_CC'], '--version'], text=True, env=env)
assert rustc_version == previous['rustc_vV'] and clang_version == previous['clang_version']
cargo_version = subprocess.check_output([previous['build_command'][0], '--version'], text=True, env=env)
assert cargo_version.startswith('cargo 1.95.0 ')
inputs = {key: previous[key] for key in (
    'schema_version', 'kind', 'guest_execution', 'host_tests_executed', 'root', 'target',
    'profile', 'features', 'environment', 'build_command')}
inputs.update(head_before=git('rev-parse', 'HEAD'),
    git_status_before=git('status', '--short'),
    inherited_rustflags=env.get('RUSTFLAGS'), inherited_encoded_rustflags=env.get('CARGO_ENCODED_RUSTFLAGS'),
    rustc_vV=rustc_version, cargo_version=cargo_version, clang_version=clang_version,
    catalog_input_sha256=catalog_before, source_input_sha256=source_before,
    source_diff_from_v6=source_diff, comparison_input=str(PREVIOUS),
    comparison_input_sha256=digest(PREVIOUS), recorded_at_utc=now(),
    measurement_script=str(Path(__file__).resolve()), measurement_script_sha256=digest(__file__),
    filesystem_free_bytes_at_start=shutil.disk_usage(OUT).free)
assert inputs['filesystem_free_bytes_at_start'] >= 96 * 1024 * 1024
write(INPUTS, inputs)
minimum_free = inputs['filesystem_free_bytes_at_start']
started = time.monotonic()
with LOG.open('xb') as log:
    proc = subprocess.Popen(inputs['build_command'], cwd=ROOT, env=env, stdout=log,
                            stderr=subprocess.STDOUT, start_new_session=True)
    while proc.poll() is None:
        minimum_free = min(minimum_free, shutil.disk_usage(OUT).free)
        if minimum_free < 32 * 1024 * 1024 or time.monotonic() - started > 180:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)
            raise RuntimeError('build stopped at the reserved disk/time boundary; no layout claimed')
        try:
            proc.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            pass
report = dict(inputs)
report.update(build_exit=proc.returncode, build_duration_seconds=round(time.monotonic()-started, 3),
    build_log=str(LOG), build_log_sha256=digest(LOG), inputs_sha256=digest(INPUTS),
    filesystem_minimum_free_bytes_observed=minimum_free,
    filesystem_free_bytes_after=shutil.disk_usage(OUT).free,
    head_after=git('rev-parse', 'HEAD'), git_status_after=git('status', '--short'),
    source_input_sha256_after={name: digest(ROOT / name) for name in source_before},
    qualification='LINKED_LAYOUT_ONLY; no Guest or host test execution')
report['source_inputs_unchanged'] = source_before == report['source_input_sha256_after']
report['catalog_inputs_unchanged'] = catalog_before == catalogue(catalog)
if proc.returncode:
    write(REPORT, report)
    raise SystemExit(proc.returncode)
assert report['source_inputs_unchanged'] and report['catalog_inputs_unchanged']
elf = Path(env['CARGO_TARGET_DIR']) / inputs['target'] / 'release/cyxia-kernel'
raw = elf.read_bytes()
loads = inspect_linked_kernel(raw)['loads']
report.update(elf=str(elf), elf_sha256=sha256(raw).hexdigest(), elf_bytes=len(raw), symbols={})
locations, location_errors = terminal_report_locations(raw, decode(raw))
report['terminal_mapping_validation'] = {'locations': locations, 'errors': location_errors,
    'guest_memory_read': False, 'qualification': 'ELF symbol/PT_LOAD extent validation only'}
assert not location_errors and set(locations) == {'cpu_0', 'cpu_1', 'cpu_2', 'cpu_3', 'stop'}
normal_bounds, normal_bound_errors = terminal_stack_bounds(raw, decode(raw))
report['normal_stack_mapping_validation'] = {'bounds': normal_bounds, 'errors': normal_bound_errors,
    'guest_memory_read': False, 'qualification': 'ELF normal EL1 stack geometry only; no software panic execution'}
assert not normal_bound_errors and set(normal_bounds) == {'cpu_0', 'cpu_1', 'cpu_2', 'cpu_3'}
for name, count in (('V0303_KERNEL_METADATA_REPORT', 4), ('V0303_VM_CAPACITY_REPORT', 13)):
    location = symbol(raw, name, loads)
    assert location['size'] == count * 8
    backing = [load for load in loads if load['va'] <= location['va']
               and location['va'] + location['size'] <= load['va'] + load['size']]
    assert len(backing) == 1
    start = backing[0]['offset'] + location['va'] - backing[0]['va']
    values = list(struct.unpack_from('<' + 'Q' * count, raw, start))
    report['symbols'][name] = {'address': hex(location['va']), 'bytes': location['size'], 'values': values}
global_values = report['symbols']['V0303_KERNEL_METADATA_REPORT']['values']
vm = report['symbols']['V0303_VM_CAPACITY_REPORT']['values']
assert global_values[:2] == [0x4359584d45544131, 1]
assert vm[:2] == [0x435958564d434150, 2]
nm = '/workspace/scratch/9091a09814a8/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-nm'
nm_command = [nm, '-S', '--defined-only', str(elf)]
nm_output = subprocess.check_output(nm_command, text=True)
for field, marker in (('STATE', '5STATE17h'), ('OBJECTS', '7OBJECTS17h')):
    rows = [line.split(maxsplit=3) for line in nm_output.splitlines()
            if '14native_runtime' in line and marker in line]
    assert len(rows) == 1
    address, extent, _, name = rows[0]
    location = symbol(raw, name, loads)
    assert (location['va'], location['size']) == (int(address, 16), int(extent, 16))
    report['symbols'][name] = {'address': hex(location['va']), 'bytes': location['size']}
report['measurements'] = {
    'kernel_metadata_bytes': global_values[2], 'kernel_metadata_limit_bytes': global_values[3],
    'kernel_metadata_headroom_bytes': global_values[3] - global_values[2],
    'kernel_metadata_fits': global_values[2] <= global_values[3],
    'vm_metadata_bytes': vm[7] + vm[8] + vm[9] + vm[12],
    'vm_object_bytes': vm[7], 'sparse_array_bytes': vm[8], 'continuation_bytes': vm[9],
    'fork_bytes': vm[12], 'sparse_slots': vm[3], 'batch_pages': vm[2], 'region_slots': vm[4],
    'receipt_slots': vm[5], 'completion_reserve': vm[6], 'dynamic_table_paths': vm[11],
}
report['layout_symbol_command'] = nm_command
objdump = stack_reader.objdump_metadata(str(Path(nm).with_name('llvm-objdump')), env)
objdump_command = [objdump['path'], '--demangle', '--no-show-raw-insn', '-d', str(elf)]
disassembly = stack_reader._run(objdump_command, env)
assert digest(elf) == report['elf_sha256'] and digest(objdump['path']) == objdump['sha256']
prefixes = {
    'resident_run': 'cyxia_kernel::smp::production::signed_resident::run::',
    'prepare_business': 'cyxia_kernel::smp::production::signed_resident::prepare_business::',
    'prepare_group': 'cyxia_kernel::smp::production::signed_business::task_services::prepare::',
    'prepare_vm_in_place': 'cyxia_kernel::smp::production::signed_business::task_services::vm::Vm::prepare_in_place::',
    'prepare_tables': 'cyxia_kernel::smp::production::signed_business::task_services::vm::tables::Tables::prepare::',
    'prepare_native_runtime': 'cyxia_kernel::smp::production::signed_business::task_services::native_runtime::prepare::',
}
selected = {}
for (address, name), code in stack_reader.instructions(disassembly).items():
    for key, prefix in prefixes.items():
        if re.fullmatch(re.escape(prefix) + r'h[0-9a-f]+', name):
            assert key not in selected
            selected[key] = {'address': hex(address), 'symbol': name,
                             'frame_bytes': stack_reader.frame_size(code), 'code': code}
assert set(selected) == set(prefixes)
addresses = {int(item['address'], 16): key for key, item in selected.items()}
for item in selected.values():
    calls = []
    for at, opcode, operands in item.pop('code'):
        if opcode not in ('bl', 'b'):
            continue
        destination = re.match(r'0x([0-9a-f]+)', operands)
        target = addresses.get(int(destination[1], 16)) if destination else None
        if target:
            calls.append({'at': hex(at), 'target': target, 'opcode': opcode})
    item['direct_calls'] = calls
paths = []


def visit(key, path, extent):
    assert key not in path, 'recursive selected preparation chain'
    path = path + [key]
    extent += selected[key]['frame_bytes']
    paths.append({'path': path, 'bytes': extent})
    for child in sorted({call['target'] for call in selected[key]['direct_calls']}):
        visit(child, path, extent)


visit('resident_run', [], 0)
assert any('prepare_vm_in_place' in path['path'] for path in paths)
stack_symbols = {name: symbol(raw, name, loads) for name in ('__stack_base', '__stack_top')}
stack_bytes = stack_symbols['__stack_top']['va'] - stack_symbols['__stack_base']['va']
assert stack_bytes > 0 and stack_bytes == stack_symbols['__stack_top']['pa'] - stack_symbols['__stack_base']['pa']
peak = max(paths, key=lambda item: item['bytes'])
startup_stack = {'elf': str(elf), 'elf_sha256': report['elf_sha256'],
    'stack_bytes': stack_bytes, 'stack_symbols': stack_symbols,
    'functions': selected, 'paths': paths, 'largest_selected_path': peak,
    'selected_path_within_stack': peak['bytes'] <= stack_bytes,
    'remaining_bytes_before_unmodeled_calls': stack_bytes - peak['bytes'],
    'scope': 'selected actual linked direct calls; tail branches retain their frame conservatively; '
             'not a complete interrupt/callback or caller stack proof',
    'objdump': objdump, 'objdump_command': objdump_command,
    'decoder_sha256': digest(ROOT / 'tools/check_v13_preparation_stack.py'),
    'guest_execution': False}
stack_report = OUT / 'final-startup-stack-v7.json'
write(stack_report, startup_stack)
report['startup_stack'] = startup_stack
report['startup_stack_report'] = str(stack_report)
report['startup_stack_report_sha256'] = digest(stack_report)
check_command = ['python3', '-B', 'tools/check_kernel_layout.py']
checked = subprocess.run(check_command, cwd=ROOT, capture_output=True, text=True)
report['source_layout_check'] = {'command': check_command, 'exit': checked.returncode,
    'result': json.loads(checked.stdout) if checked.returncode == 0 else checked.stderr}
report['layout_reader_source_sha256'] = {name: digest(ROOT / name) for name in (
    'tools/check_kernel_layout.py', 'tools/elf64.py', 'tools/check_elf.py',
    'tools/v0303_linux_process_fixture.py', 'tools/check_v13_preparation_stack.py')}
report['inspected_at_utc'] = now()
write(REPORT, report)
assert checked.returncode == 0
print(json.dumps({'report': str(REPORT), 'report_sha256': digest(REPORT),
    'inputs_sha256': digest(INPUTS), 'log_sha256': digest(LOG), 'elf_sha256': report['elf_sha256'],
    'build_duration_seconds': report['build_duration_seconds'],
    'minimum_free_MiB': round(minimum_free / 1024 / 1024, 2),
    'measurements': report['measurements'], 'startup_peak': peak,
    'stack_bytes': stack_bytes, 'terminal_mapping_errors': location_errors,
    'normal_stack_mapping_errors': normal_bound_errors}, indent=2))
