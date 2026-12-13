"""One stopped-failure observation of an unchanged registered production ELF."""
from pathlib import Path
import base64
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import time

ROOT = Path('/workspace/scratch/e6d5d3d36ad5/rt-tools/baseline-source')
sys.path.insert(0, str(ROOT / 'tools'))
from elf64 import decode, symbol
from qmp_stdio import PipeTransport
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import qemu_args, shutdown
from verify_smp import boot_ram_mib
import linux_process_native_ci as production

BASE = ROOT.parent
INPUT = BASE / 'baseline-default-startup-20261213-01'
OUTPUT = INPUT / 'capture'
KERNEL = INPUT / 'kernel.elf'
QEMU_SOURCE = BASE / 'qemu-production-source'
QEMU = QEMU_SOURCE / 'build/qemu-system-aarch64'
TIMEOUT = 90

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save(name, value):
    (OUTPUT / name).write_text(json.dumps(value, indent=2) + '\n')


def source_inputs():
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    return {name: sha(ROOT / name) for name in names if name and (ROOT / name).is_file()}

def attest_production_qemu(binary, source):
    identity = production.qemu_identity(source, binary)
    receipt = json.loads((BASE / 'qemu-production-tool-receipt.json').read_text())
    for name in ('upstream', 'patches', 'changed_source_sha256', 'binary_sha256'):
        assert identity[name] == receipt[name], name
    version = subprocess.check_output([str(binary), '--version'], text=True, timeout=10)
    assert version.splitlines()[0] == 'QEMU emulator version 10.2.2 (v10.2.2-dirty)'
    return {**identity, 'version': version, 'profile': 'PRODUCTION_PMU_CNTPCT'}

OUTPUT.mkdir()
raw_elf = KERNEL.read_bytes()
loads = [row for row in decode(raw_elf)['segments'] if row['type'] == 1]
locations = {name: symbol(raw_elf, name, loads) for name in
             ('V020_SIGNED_CPU_BUDGET_TRACE', 'V020_SIGNED_STARTUP_WAIT_TRACE')}
assert locations['V020_SIGNED_CPU_BUDGET_TRACE']['size'] == 266240
assert locations['V020_SIGNED_STARTUP_WAIT_TRACE']['size'] == 424
before = source_inputs()
plan = {'kind': 'DIAGNOSTIC_ONLY_NO_PASS_VERDICT', 'boots': 1, 'guest_timeout_seconds': TIMEOUT,
        'stopped_observation_seconds': 5, 'kernel': str(KERNEL), 'kernel_sha256': sha(KERNEL),
        'qemu': attest_production_qemu(QEMU, QEMU_SOURCE), 'source_sha256': before,
        'locations': locations, 'stop_on': ['FIRST_VALIDATED_FAILURE', 'TIMEOUT'],
        'seed': json.loads((INPUT / 'fixture/prepare.json').read_text())['genesis']}
plan.update(source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            build_receipt_sha256=sha(INPUT / 'build.json'), rt_verdict='NOT_ASSESSED',
            diagnostic_helper_sha256=sha(Path(__file__)),
            original_diagnostic_helper_sha256=sha(BASE / 'diagnose_default_rt_startup.py'),
            fixture_seed_sha256=sha(INPUT / 'fixture/seed.raw'))
assert plan['source_commit'] == '3d2f35b40d1e32f5396dcdae1a8c90c47ce70108'
assert plan['fixture_seed_sha256'] == '4fde734d80ff9e993b530422efe533881833fb3312a4a054a4a17f6ad812bde8'
assert before == json.loads((INPUT / 'source.json').read_text())['sha256']
save('plan.json', plan)
disk = OUTPUT / 'disposable.raw'
subprocess.run(['cp', '--sparse=always', '--reflink=auto', '--no-clobber',
                str(INPUT / 'fixture/seed.raw'), str(disk)], check=True)
command = qemu_args(str(QEMU), '', KERNEL, 0, scratch=disk, nic=False, rng=True, qmp_stdio=True)
command[command.index('-m') + 1] = str(boot_ram_mib(raw_elf)) + 'M'
command += ['-L', str(QEMU_SOURCE / 'pc-bios')]
assert sha(disk) == plan['fixture_seed_sha256']
result = {'rt_verdict': 'NOT_ASSESSED', 'kind': plan['kind'], 'status': 'DIAGNOSTIC_ONLY', 'guest_execution': False,
          'command': command, 'kernel_sha256': plan['kernel_sha256'], 'observations': {}}
raw, text = bytearray(), bytearray()
decoder = FrameDecoder()
qmp = transport = proc = None

def read_serial():
    chunk = base64.b64decode(qmp.execute('ringbuf-read', {
        'device': 'cyxlog', 'size': 1048576, 'format': 'base64'}), validate=True)
    raw.extend(chunk)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError('diagnostic UART bound')
    for payload in decoder.feed(chunk):
        text.extend(payload + b'\n')

with (OUTPUT / 'qemu-stderr.log').open('wb') as stderr:
    try:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=stderr, bufsize=0)
        started_monotonic = time.monotonic()
        deadline = started_monotonic + TIMEOUT
        transport = PipeTransport(proc)
        qmp = Qmp(transport, deadline=deadline)
        assert 'QMP' in qmp.receive(deadline)
        qmp.execute('qmp_capabilities')
        result['guest_execution'] = True
        while time.monotonic() < deadline:
            read_serial()
            if any(word in text for word in (b'SECURE_DEGRADED', b'PANIC_STOP', b'FAIL')):
                result['stop_reason'] = 'VALIDATED_GUEST_FAILURE'
                break
            if proc.poll() is not None:
                result['stop_reason'] = 'QEMU_EXIT'
                break
            time.sleep(0.05)
        else:
            result['stop_reason'] = 'TIMEOUT'
        result['guest_observation_seconds'] = time.monotonic() - started_monotonic
        qmp.deadline = time.monotonic() + 5
        qmp.execute('stop')
        result['qmp_status'] = qmp.execute('query-status')
        assert result['qmp_status'].get('running') is False
        for name, location in locations.items():
            path = OUTPUT / (name + '.bin')
            qmp.execute('pmemsave', {'val': location['pa'], 'size': location['size'],
                                    'filename': str(path)})
            value = path.read_bytes()
            result['observations'][name] = {'bytes': len(value), 'sha256': sha(path),
                                             'complete': len(value) == location['size']}
            assert len(value) == location['size']
        read_serial()
    except (OSError, ValueError, RuntimeError, AssertionError) as error:
        result['capture_error'] = str(error)
    finally:
        if qmp:
            qmp.deadline = None
        if proc:
            shutdown(proc, qmp)
            result['qemu_exit'] = proc.returncode
        if transport:
            transport.close()
        if qmp:
            (OUTPUT / 'qmp.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in qmp.transcript))
(OUTPUT / 'serial.bin').write_bytes(raw)
(OUTPUT / 'serial.txt').write_bytes(text)
result['source_unchanged'] = source_inputs() == before
result['kernel_unchanged'] = sha(KERNEL) == plan['kernel_sha256']
result['initial_seed_unchanged'] = sha(INPUT / 'fixture/seed.raw') == plan['fixture_seed_sha256']
result['qemu_unchanged'] = sha(QEMU) == plan['qemu']['binary_sha256']
result['serial_sha256'] = sha(OUTPUT / 'serial.bin')
result['failure_lines'] = [line.decode('ascii', errors='replace') for line in text.splitlines()
                           if any(word in line for word in (b'FAULT', b'FENCE', b'SECURE_DEGRADED', b'PANIC_STOP', b'FAIL'))]
result['business_progress_seen'] = b'V020_SIGNED_BUSINESS_PROGRESS' in text
result['rt_admission_seen'] = b'RT_ADMIT' in text
result['transport'] = {'frames': decoder.frames, 'lost': decoder.loss,
                       'corrupt': decoder.corrupt, 'pending_bytes': len(decoder.buffer)}
save('result.json', result)
print(json.dumps(result, indent=2))
