#!/usr/bin/env python3
"""Cold-boot the native two-slot checkpoint after NBD cache loss and torn sectors."""
import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

import check_v13_fault_disk as wire
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
import os_smoke
import os_x86
from storage import create_disk
from v13_fault_disk import Backend, Server
from verify_cdcf_pci_recovery import (
    OLD, NEW, SLOT, SECTOR, guest, require_pinned_qemu_version, show_file, snapshot, stats,
)
import x86_64 as pc


def torn_sector(old, new):
    pc.require(len(old) == len(new) == SECTOR, 'expected one complete sector from each medium')
    mixed = new[:SECTOR // 2] + old[SECTOR // 2:]
    pc.require(mixed != old and mixed != new, 'torn sector must contain both old and new data')
    return mixed


def check_schedule(mutations, length):
    sectors = (length + SECTOR - 1) // SECTOR
    writes = [(1, SLOT + (i + 1) * SECTOR, SECTOR) for i in range(sectors)]
    expected = writes + [(3, 0, 0), (1, SLOT, SECTOR), (3, 0, 0)]
    # QEMU can flush during close after the two guest-confirmed barriers.
    pc.require(length > 0 and mutations[:len(expected)] == expected
               and all(op == (3, 0, 0) for op in mutations[len(expected):]),
               'unexpected production checkpoint write/FLUSH ordering')
    return [sectors + 1, sectors + 3]


def second_checkpoint(console):
    console.until(rb'STORAGE_RECOVERED generation=1 slot=0 BOOTSTRAP')
    show_file(console, OLD)
    console.command('write /cdcf-state ' + NEW)
    # Multiple full payload sectors make dropping half a sector observable.
    for index in range(8):
        console.command(f'write /cdcf-pad{index} ' + chr(ord('A') + index) * 52)
    show_file(console, NEW)


def wait_for_cut(console, backend):
    started_ns = time.monotonic_ns()
    selected = backend.cut_event.wait(10)
    ended_ns = time.monotonic_ns()
    if not selected:
        # Diagnostic capture only: a late cut must not change the wait result.
        before = len(console.raw)
        observation = 'OBSERVED'
        try:
            console.pump(require_running=False)
        except Exception as error:
            observation = f'UNKNOWN: {type(error).__name__}: {error}'
        print(f'CDCF cut wait failed: host_monotonic_ns={started_ns}..{ended_ns} '
              f'serial_bytes={before}..{len(console.raw)} observation={observation}',
              file=sys.stderr)
    pc.require(selected, 'selected NBD mutation never reached')


def capture_nbd(build, qemu, directory, seed, *, cut=0, phase='before'):
    directory.mkdir()
    disk = directory / 'disk.raw'
    shutil.copyfile(seed, disk)
    inputs = directory / 'inputs.json'
    pc.write_json(inputs, dict(seed_sha256=pc.sha(seed), mutation=cut, phase=phase,
                               build_manifest_sha256=pc.sha(build / 'build-manifest.json')))
    backend = Backend(disk, directory / 'nbd', cut=cut, phase=phase, unflushed='drop',
                      event_clock='host-monotonic-ns-v1', arm_input_sha256=pc.sha(inputs))
    with tempfile.TemporaryDirectory(prefix='cdcf-nbd-') as temp:
        server = Server(backend, Path(temp) / 'b.sock')
        try:
            with guest(directory / 'guest', build, disk, qemu, nbd_socket=server.path) as (console, qmp):
                second_checkpoint(console)
                backend.arm()
                if cut:
                    start = len(console.raw)
                    console.commands.append(dict(command='storage checkpoint', serial_offset=start))
                    console.sock.sendall(b'storage checkpoint\r')
                    wait_for_cut(console, backend)
                    # The NBD peer has dropped its volatile cache and closed the
                    # transport. Stopping QEMU here cannot flush the discarded data.
                    qmp.execute('stop')
                    pc.require(qmp.execute('query-status')['running'] is False, 'guest still running')
                    while True:
                        try:
                            chunk = console.sock.recv(65536)
                        except BlockingIOError:
                            break
                        if not chunk:
                            break
                        console.raw.extend(chunk)
                        with console.capture_path.open('ab') as capture:
                            capture.write(chunk)
                    pc.require(b'STORAGE_CHECKPOINT_BEGIN generation=2 ' in console.raw[start:],
                               'cut outside second guest checkpoint')
                    if phase == 'before':
                        pc.require(b'STORAGE_DURABLE generation=2 ' not in console.raw[start:],
                                   'guest declared incomplete checkpoint durable')
                else:
                    receipt = os_smoke.storage_checkpoint(console)
                    pc.require(receipt == dict(generation=2, flushes=2, reused=False),
                               'missing two guest-confirmed FLUSH operations')
                    usage = stats(qmp)
                    pc.require(usage['flush_operations'] == 2 and usage['failed_flush_operations'] == 0,
                               'guest block accounting differs from the acknowledged barriers')
        finally:
            server.close()
    pc.require(server.error is None, f'NBD serving failed {server.error}')
    proof = wire.inspect(seed, disk, directory / 'nbd')
    rows = wire.read_events(directory / 'nbd')
    ops = [(r['kind'], r['offset'], r['length']) for r in rows if r['event'] == 'request'
           and r['scope'] == 'armed' and r['kind'] in (1, 3)]
    pc.require(proof['mutation_scope'] == 'post-arm-v1' and
               ((proof['cut'] is None) if not cut else
                (proof['cut']['mutation'] == cut and proof['cut']['phase'] == phase)),
               'independent replay did not witness the selected request boundary')
    return disk, proof, ops


def cold_read(build, qemu, directory, disk, generation):
    value, slot = (OLD, 0) if generation == 1 else (NEW, 1)
    before = pc.sha(disk)
    with guest(directory, build, disk, qemu, diagnose_early_uart=True) as (console, qmp):
        console.until(f'STORAGE_RECOVERED generation={generation} slot={slot} BOOTSTRAP'.encode())
        show_file(console, value)
        usage = stats(qmp)
        pc.require(usage['rd_operations'] >= 3 and all(value == 0 for key, value in usage.items()
                   if key != 'rd_operations'), 'cold verification wrote the disk or failed I/O')
    pc.require(before == pc.sha(disk), 'cold boot modified the disk')
    return dict(generation=generation, slot=slot, disk_sha256=before, qmp=usage)


RECOVERY_TERMINAL = rb'^STORAGE_RECOVERY_REQUIRED EIO normal_service=blocked diagnostic=unavailable\r?\n'


def require_torn_recovery(raw, reason):
    reasons = list(re.finditer(
        rb'^STORAGE_RECOVERY_REQUIRED reason=([a-z_]+) EIO normal_service=blocked\r?\n',
        raw, re.MULTILINE))
    terminals = list(re.finditer(RECOVERY_TERMINAL, raw, re.MULTILINE))
    pc.require([match[1] for match in reasons] == [reason.encode()],
               'missing or wrong storage recovery reason')
    pc.require(len(terminals) == 1 and reasons[0].end() <= terminals[0].start(),
               'missing, ambiguous or unordered terminal recovery evidence')
    pc.require(not re.search(os_smoke.PROMPT, raw) and b'STORAGE_RECOVERED ' not in raw
               and b'STORAGE_EMPTY ' not in raw,
               'ordinary service entered despite torn checkpoint')


def cold_recovery_required(build, qemu, directory, disk, reason, min_reads):
    before = pc.sha(disk)
    with guest(directory, build, disk, qemu, diagnose_early_uart=True,
               startup_pattern=RECOVERY_TERMINAL) as (console, qmp):
        require_torn_recovery(bytes(console.raw), reason)
        usage = stats(qmp)
        pc.require(usage['rd_operations'] >= min_reads and all(value == 0 for key, value in usage.items()
                   if key != 'rd_operations'), 'recovery verification wrote the disk or failed I/O')
        pc.require(not console.commands, 'unexpected recovery guest command')
    pc.require(before == pc.sha(disk), 'recovery-required boot modified the disk')
    return dict(state='RECOVERY_REQUIRED', reason=reason, disk_sha256=before, qmp=usage)


def observe_seed_stats(qmp, result, stage):
    """Retain diagnostic counters; unavailable observation is not completion."""
    try:
        observation = dict(status='OBSERVED', counters=stats(qmp))
    except Exception as error:
        observation = dict(status='UNKNOWN', error=f'{type(error).__name__}: {error}')
    result.setdefault('seed_blockstats', {})[stage] = observation


def observe_seed_image(path, result):
    """Bind the observed seed bytes after the guest context has exited."""
    try:
        observation = dict(status='OBSERVED', bytes=path.stat().st_size, sha256=pc.sha(path))
    except Exception as error:
        observation = dict(status='UNKNOWN', error=f'{type(error).__name__}: {error}')
    result['seed_image_observed'] = observation


def run(build, output, qemu):
    build = Path(build).resolve(strict=True)
    manifest = os_x86.validate_build(build)
    pc.require('graphics' in manifest['features'], 'desktop storage image required')
    qemu = pc.executable(qemu)
    identity = pc.qemu_identity(qemu)
    require_pinned_qemu_version(identity['version'])
    output = pc.fresh_output(Path(output).resolve())
    result = dict(status='FAIL', scope='native desktop checkpoint, simulated volatile NBD and torn media',
                  physical_power_loss_verified=False, formal_verdict=False, cases={},
                  source_sha256=manifest['source_sha256'], control_plane=manifest['control_plane'],
                  build_manifest_sha256=pc.sha(build / 'build-manifest.json'),
                  kernel_sha256=pc.sha(build / 'kernel.elf'), qemu=identity,
                  producer_inputs=os_x86.producer_sources(__file__))
    try:
        with native_lease(DEFAULT_NATIVE_LOCK):
            idle_native_host()
            seed = create_disk(output / 'committed.raw')
            with guest(output / 'seed', build, seed, qemu) as (console, qmp):
                console.until(rb'STORAGE_EMPTY BOOTSTRAP')
                console.command('write /cdcf-state ' + OLD)
                observe_seed_stats(qmp, result, 'before_checkpoint')
                stage = 'after_failure'
                try:
                    pc.require(os_smoke.storage_checkpoint(console) ==
                               dict(generation=1, flushes=2, reused=False), 'seed not durable')
                    stage = 'after_success'
                finally:
                    observe_seed_stats(qmp, result, stage)
            old = snapshot(seed, 1, 0)
            stable, full, schedule = capture_nbd(build, qemu, output / 'complete', seed)
            new = snapshot(stable, 2, 1, expected=NEW, excluded=OLD)
            pc.require(snapshot(stable, 1, 0) == old, 'completed second commit changed prior slot')
            first, last = check_schedule(schedule, new['length'])
            result.update(seed=old, second=new, clean_trace=full, mutations=schedule)
            for name, ordinal, phase, expected in [
                    ('before-payload-flush', first, 'before', 1),
                    ('before-header-flush', last, 'before', 1),
                    ('after-header-flush-ack', last, 'after-ack', 2)]:
                directory = output / name
                disk, proof, actual = capture_nbd(build, qemu, directory, seed, cut=ordinal, phase=phase)
                pc.require(actual == schedule[:ordinal] and actual[-1] == (3, 0, 0),
                           'cut request differs from the original checkpoint')
                pc.require(proof['cut']['discarded_sectors'] ==
                           (first - 1 if ordinal == first else 1 if phase == 'before' else 0)
                           and snapshot(disk, 1, 0) == old, 'wrong volatile loss or prior slot')
                cold = cold_read(build, qemu, directory / 'reboot', disk, expected)
                result['cases'][name] = dict(wire=proof, cold=cold)
            preimage, completed = seed.read_bytes(), stable.read_bytes()
            for name, offset in [('torn-header', SLOT), ('torn-payload', SLOT + SECTOR)]:
                directory = output / name
                directory.mkdir()
                disk = directory / 'disk.raw'
                mixed = torn_sector(preimage[offset:offset + SECTOR], completed[offset:offset + SECTOR])
                with disk.open('xb') as stream:
                    stream.write(completed[:offset] + mixed + completed[offset + SECTOR:])
                pc.require(snapshot(disk, 1, 0) == old, 'tear changed old slot')
                try:
                    snapshot(disk, 2, 1, expected=NEW, excluded=OLD)
                except ValueError:
                    pass
                else:
                    raise ValueError('torn second generation still validates')
                reason = 'header_relation' if name == 'torn-header' else 'payload_crc'
                # Two header reads, plus at least one payload read for CRC.
                min_reads = 2 if name == 'torn-header' else 3
                cold = cold_recovery_required(build, qemu, directory / 'reboot',
                                              disk, reason, min_reads)
                result['cases'][name] = dict(offset=offset, new_prefix_bytes=SECTOR // 2,
                                             torn_sector_sha256=pc.sha_bytes(mixed), cold=cold)
            pc.require(seed.read_bytes() == preimage and stable.read_bytes() == completed, 'reference images changed')
            result.update(status='PASS', seed_disk_sha256=pc.sha(seed), stable_disk_sha256=pc.sha(stable))
    except Exception as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        observe_seed_image(output / 'committed.raw', result)
        result['evidence_sha256'] = {str(p.relative_to(output)): pc.sha(p) for p in sorted(output.rglob('*'))
                                     if p.is_file() and p.name not in ('disk.raw', 'committed.raw')}
        pc.write_json(output / 'summary.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    args = parser.parse_args()
    try:
        print(run(args.build, args.output, args.qemu)['status'])
    except (ValueError, OSError, RuntimeError, TimeoutError, KeyError) as error:
        sys.exit(str(error))
