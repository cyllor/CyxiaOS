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

ROOT = Path('/workspace/scratch/e6d5d3d36ad5/CyxiaOS')
sys.path.insert(0, str(ROOT / 'tools'))
from elf64 import decode, symbol
from qmp_stdio import PipeTransport
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import qemu_args, shutdown
from verify_smp import boot_ram_mib
from verify_v0303_realtime_default import attest_production_qemu, source_inputs

BASE = ROOT.parent / 'rt-tools'
INPUT = BASE / 'default-rt-native-20261213-02/periodic-off'
OUTPUT = BASE / 'default-rt-startup-diagnostic-tmpfs-01'
KERNEL = INPUT / 'kernel.elf'
QEMU_SOURCE = BASE / 'qemu-production-source'
QEMU = QEMU_SOURCE / 'build/qemu-system-aarch64'
TIMEOUT = 90

def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()

def save(name, value):
    (OUTPUT / name).write_text(json.dumps(value, indent=2) + '\n')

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
        'locations': locations, 'stop_on': ['FIRST_VALIDATED_FAILURE', 'FIRST_RT_ADMISSION', 'TIMEOUT'],
        'seed': json.loads((INPUT / 'fixture/prepare.json').read_text())['genesis']}
backing = Path('/tmp/cyxia-rt-startup-tmpfs-01')
backing.mkdir()
disk = backing / 'disposable.raw'
subprocess.run(['cp', '--sparse=always', '--reflink=auto', '--no-clobber',
                str(INPUT / 'fixture/seed.raw'), str(disk)], check=True)
filesystem = subprocess.check_output(['stat', '-f', '-c', '%T', str(backing)], text=True).strip()
assert filesystem == 'tmpfs', 'the registered host backing must actually be tmpfs'
initial = sha(disk)
assert initial == plan['seed']['image_sha256']
plan['single_changed_variable'] = 'HOST_DISPOSABLE_DISK_BACKING_EXT4_TO_TMPFS'
plan['host_backing'] = {'path': str(disk), 'filesystem': filesystem,
                        'initial_sha256': initial, 'cache': 'none',
                        'physical_durability_qualification': False}
save('plan.json', plan)
command = qemu_args(str(QEMU), '', KERNEL, 0, scratch=disk, nic=False, rng=True, qmp_stdio=True)
command[command.index('-m') + 1] = str(boot_ram_mib(raw_elf)) + 'M'
command += ['-L', str(QEMU_SOURCE / 'pc-bios')]
result = {'kind': plan['kind'], 'status': 'DIAGNOSTIC_ONLY', 'guest_execution': False,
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
        deadline = time.monotonic() + TIMEOUT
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
            if b'RT_ADMIT' in text:
                result['stop_reason'] = 'RT_ADMISSION_OBSERVED_NOT_ASSESSED'
                break
            if proc.poll() is not None:
                result['stop_reason'] = 'QEMU_EXIT'
                break
            time.sleep(0.05)
        else:
            result['stop_reason'] = 'TIMEOUT'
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
result['transport'] = {'frames': decoder.frames, 'lost': decoder.loss,
                       'corrupt': decoder.corrupt, 'pending_bytes': len(decoder.buffer)}
result['host_backing'] = {**plan['host_backing'], 'final_sha256': sha(disk)}
save('result.json', result)
print(json.dumps(result, indent=2))
