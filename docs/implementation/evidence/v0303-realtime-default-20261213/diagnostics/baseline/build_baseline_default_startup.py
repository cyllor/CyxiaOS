"""Build one unmodified PR332 baseline with the exact 02 periodic-off input."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

BASE = Path('/workspace/scratch/e6d5d3d36ad5/rt-tools')
ROOT = BASE / 'baseline-source'
INPUT = BASE / 'default-rt-native-20261213-02/periodic-off'
OUTPUT = BASE / 'baseline-default-startup-20261213-01'
TARGET = 'aarch64-unknown-none-softfloat'
COMMIT = '3d2f35b40d1e32f5396dcdae1a8c90c47ce70108'
sys.path.insert(0, str(ROOT / 'tools'))
from v0303_linux_process_fixture import sign_lifecycle

def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()

def save(name, value):
    (OUTPUT / name).write_text(json.dumps(value, indent=2) + '\n')

def sources():
    paths = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    return {name: sha(ROOT / name) for name in paths if name and (ROOT / name).is_file()}

def catalog(path):
    return {p.name: sha(p) for p in sorted(path.iterdir()) if p.is_file()}

assert git('rev-parse', 'HEAD') == COMMIT
assert git('status', '--short') == ''
OUTPUT.mkdir()
fixture = OUTPUT / 'fixture'
shutil.copytree(INPUT / 'fixture', fixture, ignore=shutil.ignore_patterns('seed.raw'))
shutil.copy2(fixture / 'lifecycle.json', OUTPUT / 'input-lifecycle.json')
before_catalog = catalog(fixture / 'catalog')
removed = ('business-realtime.bin', 'business-realtime.sig', 'lifecycle-packages.sig')
for name in removed:
    (fixture / 'catalog' / name).unlink()
subprocess.run(['cp', '--sparse=always', '--reflink=auto', '--no-clobber',
                str(INPUT / 'fixture/seed.raw'), str(fixture / 'seed.raw')], check=True)
seed = sha(fixture / 'seed.raw')
assert seed == '4fde734d80ff9e993b530422efe533881833fb3312a4a054a4a17f6ad812bde8'
assert sha(INPUT / 'fixture/seed.raw') == seed
before = sources()
save('source.json', {'commit': COMMIT, 'tree': git('rev-parse', 'HEAD^{tree}'),
                     'dirty': git('status', '--short'), 'sha256': before})
cargo = BASE / 'cargo/bin/cargo'
rustc = BASE / 'cargo/bin/rustc'
target = OUTPUT / 'target'
env = {name: value for name, value in os.environ.items()
       if not name.startswith(('CYXIA_', 'CARGO_PROFILE_')) and name not in
       {'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'}}
env.update(RUSTUP_HOME=str(BASE / 'rustup'), CARGO_HOME=str(BASE / 'cargo'),
           RUSTUP_TOOLCHAIN='1.95.0', RUSTC=str(rustc), CARGO_INCREMENTAL='0',
           CYXIA_STARTUP_CATALOG_DIR=str(fixture / 'catalog'), CARGO_TARGET_DIR=str(target),
           CYXIA_CONTROL_PLANE='off')
env['PATH'] = str(BASE / 'cargo/bin') + ':' + env['PATH']
command = [str(cargo), 'build', '--locked', '--offline', '--release', '--target', TARGET,
           '-p', 'cyxia-kernel', '--message-format=json-render-diagnostics']
plan = {'kind': 'BASELINE_STARTUP_COMPARISON_DIAGNOSTIC_ONLY', 'guest_execution': False,
        'source_commit': COMMIT, 'source_tree': git('rev-parse', 'HEAD^{tree}'),
        'input': str(INPUT), 'output': str(OUTPUT), 'command': command,
        'builds': ['unsigned', 'signed'], 'control_plane': 'off',
        'rustc_version': subprocess.check_output([str(rustc), '-vV'], env=env, text=True),
        'input_catalog_sha256': before_catalog, 'removed_before_unsigned_build': list(removed),
        'initial_seed_sha256': seed, 'qemu_receipt': json.loads((BASE / 'qemu-production-tool-receipt.json').read_text()),
        'guest_boots_planned': 1, 'guest_timeout_seconds': 90,
        'hardware_qualification': False, 'rt_verdict': 'NOT_ASSESSED'}
save('build-plan.json', plan)
records = []
for stage, signed in [('unsigned', False), ('signed', True)]:
    started = time.monotonic()
    messages = OUTPUT / (stage + '-cargo.jsonl')
    with messages.open('wb') as stdout, (OUTPUT / (stage + '-build.log')).open('wb') as stderr:
        completed = subprocess.run(command, cwd=ROOT, env=env, stdout=stdout, stderr=stderr, timeout=600)
    assert completed.returncode == 0, stage + ' baseline build failed'
    rows = [json.loads(line) for line in messages.read_text().splitlines() if line]
    kernels = [r for r in rows if r.get('reason') == 'compiler-artifact'
               and r.get('target', {}).get('name') == 'cyxia-kernel' and r.get('executable')]
    assert len(kernels) == 1
    kernel = kernels[0]
    assert Path(kernel['manifest_path']).resolve() == ROOT / 'kernel/Cargo.toml'
    executable = target / TARGET / 'release/cyxia-kernel'
    assert Path(kernel['executable']).resolve() == executable
    features = set(kernel['features'])
    assert features == {'default', 'legacy-desktop', 'selftest', 'smp-selftest',
                        'v0199-local-native', 'v020-production'}
    scripts = [r for r in rows if r.get('reason') == 'build-script-executed'
               and r.get('package_id') == kernel['package_id']]
    assert len(scripts) == 1
    script = scripts[0]
    cfgs = set(script['cfgs'])
    expected = {'cyxia_business_package', 'cyxia_control_plane_disabled',
                'cyxia_signed_resident', 'cyxia_startup_catalog'}
    if signed:
        expected.add('cyxia_lifecycle_package_signature')
    assert cfgs == expected, cfgs
    out_dir = Path(script['out_dir']).resolve()
    assert out_dir.is_relative_to(target / TARGET / 'release/build')
    message = out_dir / 'startup-catalog/lifecycle-packages-to-sign.bin'
    assert message.is_file()
    record = {'stage': stage, 'exit_code': completed.returncode,
              'elapsed_seconds': time.monotonic() - started,
              'executable': str(executable), 'package_id': kernel['package_id'],
              'features': sorted(features), 'cfgs': sorted(cfgs),
              'message': str(message), 'message_sha256': sha(message), 'elf_sha256': sha(executable)}
    records.append(record)
    shutil.copy2(executable, OUTPUT / (stage + '-kernel.elf'))
    shutil.copy2(message, OUTPUT / (stage + '-lifecycle-packages-to-sign.bin'))
    print(json.dumps(record), flush=True)
    if not signed:
        sign_lifecycle(fixture, message)
assert records[0]['message_sha256'] == records[1]['message_sha256']
assert records[0]['elf_sha256'] != records[1]['elf_sha256']
signature = (fixture / 'catalog/lifecycle-packages.sig').read_bytes()
image = (OUTPUT / 'signed-kernel.elf').read_bytes()
assert len(signature) == 64 and signature in image
for name in ('business-package.elf', 'business-package.sig'):
    assert (fixture / 'catalog' / name).read_bytes() in image
    assert sha(fixture / 'catalog' / name) == before_catalog[name]
shutil.copy2(OUTPUT / 'signed-kernel.elf', OUTPUT / 'kernel.elf')
after_catalog = catalog(fixture / 'catalog')
diff = {name: {'before': before_catalog.get(name), 'after': after_catalog.get(name)}
        for name in before_catalog.keys() | after_catalog.keys()
        if before_catalog.get(name) != after_catalog.get(name)}
assert set(diff) <= set(removed)
assert sources() == before and git('status', '--short') == ''
result = {'kind': plan['kind'], 'status': 'BUILT_NOT_RUN', 'guest_execution': False,
          'command': command, 'records': records, 'kernel_sha256': sha(OUTPUT / 'kernel.elf'),
          'initial_seed_sha256': seed, 'catalog_diff': diff,
          'lifecycle_signature_sha256': sha(fixture / 'catalog/lifecycle-packages.sig'),
          'source_unchanged': True, 'test_signing_key': 'PUBLIC_RFC8032_VECTOR_1',
          'rt_verdict': 'NOT_ASSESSED', 'hardware_qualification': False}
save('build.json', result)
print(json.dumps(result, indent=2), flush=True)
