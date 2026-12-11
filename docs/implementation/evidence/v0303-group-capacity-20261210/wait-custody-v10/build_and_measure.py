"""Build the resumed wait-custody source and inspect its real linked layout."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

ROOT = Path('/workspace/scratch/a1c55827eee0/CyxiaOS')
OLD = Path('/workspace/scratch/a1c55827eee0/capacity-validation')
OUT = Path('/tmp/cyxiaos-v10')
sys.path.insert(0, str(ROOT / 'tools'))
from check_elf import inspect_linked_kernel
from elf64 import symbol
from v0303_linux_process_fixture import PUBLIC_KEY, TASK_SERVICES_LABEL, verify_signature

def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()

def snapshot():
    names = git('ls-files').splitlines()
    return {n: digest(ROOT / n) for n in names if (ROOT / n).is_file()}

previous = json.loads((OLD / 'final-layout-v9-inputs.json').read_text())
target = OUT / 'target'
shutil.copytree(OLD / 'target', target, dirs_exist_ok=True)
env = os.environ.copy()
for name in list(env):
    if name.startswith(('CYXIA_', 'CARGO_PROFILE_')) or name in (
        'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(name)
env.update(previous['environment'])
env['CARGO_TARGET_DIR'] = str(target)
catalog = Path(env['CYXIA_STARTUP_CATALOG_DIR'])
catalog_before = {p.name: digest(p) for p in sorted(catalog.iterdir()) if p.is_file()}
assert catalog_before == previous['catalog_input_sha256']
grant = (catalog / 'business-task-services.bin').read_bytes()
assert struct.unpack('<IIQQHHI', grant)[-2:] == (1, 4)
binding = sha256((catalog / 'offline-config.bin').read_bytes()).digest()
binding += sha256((catalog / 'linux-process.elf').read_bytes()).digest()
verify_signature(PUBLIC_KEY, TASK_SERVICES_LABEL + binding + grant,
                 (catalog / 'business-task-services.sig').read_bytes())
compiler = subprocess.check_output([env['RUSTC'], '-vV'], text=True, env=env)
assert compiler == previous['rustc_vV']
sources = snapshot()
inputs = dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),
    head=git('rev-parse', 'HEAD'), tree=git('rev-parse', 'HEAD^{tree}'),
    status=git('status', '--short'), sources=sources, catalog=catalog_before,
    build_command=previous['build_command'], compiler=compiler,
    environment={k:env[k] for k in previous['environment']},
    scope='COMPILE_AND_LINKED_LAYOUT_ONLY; runtime-thread signed grant owned1/vm4; no Guest',
    grant_signature_verified=True, guest_execution=False)
(OUT / 'build-inputs.json').write_text(json.dumps(inputs, indent=2)+'\n')
start = time.monotonic()
with (OUT / 'build.log').open('wb') as log:
    done = subprocess.run(previous['build_command'], cwd=ROOT, env=env,
        stdout=log, stderr=subprocess.STDOUT, timeout=240)
report = dict(exit_code=done.returncode, seconds=round(time.monotonic()-start, 3),
    source_inputs_unchanged=(sources == snapshot()),
    catalog_inputs_unchanged=(catalog_before == {p.name:digest(p) for p in catalog.iterdir() if p.is_file()}),
    build_inputs_sha256=digest(OUT/'build-inputs.json'), build_log_sha256=digest(OUT/'build.log'),
    guest_execution=False)
if done.returncode == 0:
    elf = target / 'aarch64-unknown-none-softfloat/release/cyxia-kernel'
    raw = elf.read_bytes()
    loads = inspect_linked_kernel(raw)['loads']
    report.update(elf=str(elf), elf_bytes=len(raw), elf_sha256=digest(elf), symbols={})
    for name, count in [('V0303_KERNEL_METADATA_REPORT',4),('V0303_VM_CAPACITY_REPORT',13),
                        ('V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC',32)]:
        loc = symbol(raw, name, loads)
        assert loc['size'] == count * 8, (name, loc)
        report['symbols'][name] = loc
        if name.endswith('_REPORT'):
            backing = [v for v in loads if v['va'] <= loc['va'] and loc['va']+loc['size'] <= v['va']+v['size']]
            assert len(backing) == 1
            offset = backing[0]['offset'] + loc['va'] - backing[0]['va']
            report['symbols'][name]['values'] = list(struct.unpack_from('<'+'Q'*count,raw,offset))
    metadata = report['symbols']['V0303_KERNEL_METADATA_REPORT']['values']
    assert metadata[:2] == [0x4359584d45544131,1]
    assert metadata[3] == 524288 and metadata[2] <= metadata[3]
    report['metadata_bytes'] = metadata[2]
    report['metadata_limit'] = metadata[3]
    report['metadata_headroom'] = metadata[3]-metadata[2]
    report['wait_diagnostic_bytes'] = report['symbols']['V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC']['size']
(OUT / 'build-report.json').write_text(json.dumps(report, indent=2)+'\n')
print(json.dumps(report, indent=2))
assert report['source_inputs_unchanged'] and report['catalog_inputs_unchanged']
raise SystemExit(done.returncode)
