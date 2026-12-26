#!/usr/bin/env python3
"""Exercise the native x86 CDI block recovery across a single reported FLUSH error."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import os_smoke
import os_x86
import x86_64 as pc
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
from run_qemu import Qmp
from storage import create_disk


OLD = 'cdcf-prior-committed'
NEW = 'cdcf-second-uncommitted'
SECTOR = 512
SLOT = 768 * SECTOR
DISK_NODE = 'cdcf-disk'
FAULT = '''[set-state]
event = "write_aio"
state = "1"
new_state = "2"
[inject-error]
event = "flush_to_disk"
state = "2"
iotype = "flush"
errno = "5"
once = "on"
'''
COUNTERS = ('rd_operations', 'wr_operations', 'wr_bytes', 'flush_operations',
            'failed_rd_operations', 'failed_wr_operations', 'failed_flush_operations')


def require_pinned_qemu_version(version):
    """Accept the exact upstream release banner, with or without its release tag."""
    lines = version.splitlines()
    pc.require(bool(lines) and lines[0] in (
        'QEMU emulator version 10.2.2',
        'QEMU emulator version 10.2.2 (v10.2.2)',
    ), 'requires QEMU 10.2.2')


def verify_block_stats(before, verified, rejected, attempted_length, committed_length):
    """Compare guest block accounting at the backend, across both queue generations."""
    delta = {key: verified[key] - before[key] for key in COUNTERS}
    sectors = (attempted_length + SECTOR - 1) // SECTOR
    previous_sectors = (committed_length + SECTOR - 1) // SECTOR
    pc.require(attempted_length > 0 and committed_length > 0, 'missing checkpoint payload')
    pc.require(delta['wr_operations'] == sectors and delta['wr_bytes'] == sectors * SECTOR,
               'unexpected write or duplicated payload before read-only recovery')
    pc.require(delta['failed_flush_operations'] == 1 and delta['flush_operations'] == 0
               and delta['failed_wr_operations'] == delta['failed_rd_operations'] == 0,
               'expected exactly one failed FLUSH and no retry')
    pc.require(delta['rd_operations'] == 2 + previous_sectors,
               'verification must read both headers and the entire prior payload')
    pc.require(rejected == verified, 'read-only checkpoint issued block I/O')


def snapshot(path, generation, slot, *, expected=OLD, excluded=NEW):
    """Decode the committed header independently and retain the entire original slot."""
    raw = path.read_bytes()[slot * SLOT:(slot + 1) * SLOT]
    header = raw[:SECTOR]
    pc.require(len(raw) == SLOT and header[:8] == b'CYXSNAP1', 'disk slot identity')
    fmt, sector, observed, length, payload_crc = struct.unpack_from('<IIQII', header, 8)
    pc.require((fmt, sector, observed) == (1, SECTOR, generation) and 0 < length <= SLOT - SECTOR
               and header[32:508] == bytes(476)
               and zlib.crc32(header[:508]) == int.from_bytes(header[508:], 'little'),
               'disk generation or header checksum')
    payload = raw[SECTOR:SECTOR + length]
    pc.require(zlib.crc32(payload) == payload_crc and expected.encode() in payload
               and excluded.encode() not in payload, 'file sentinel or payload checksum')
    return dict(generation=observed, slot=slot, length=length, slot_sha256=pc.sha_bytes(raw),
                payload_sha256=pc.sha_bytes(payload))


def stats(qmp):
    rows = [row for row in qmp.execute('query-blockstats') if row.get('node-name') == DISK_NODE]
    pc.require(len(rows) == 1, 'ambiguous block statistics')
    values = rows[0]['stats']
    pc.require(values['account_failed'] is True, 'failed operations not accounted')
    return {key: values[key] for key in COUNTERS}


def observe_early_uart_failure(directory, console, qmp, error):
    """Capture only post-timeout diagnostics; never wait again for the prompt."""
    started_ns = time.monotonic_ns()
    raw = bytes(console.raw)
    observation = dict(
        status='DIAGNOSTIC_ONLY', prompt_timeout=str(error),
        host_monotonic_started_ns=started_ns,
        serial_bytes_at_timeout=len(raw), serial_sha256_at_timeout=pc.sha_bytes(raw),
        queries={},
    )
    original_deadline = qmp.deadline
    original_timeout = qmp.sock.gettimeout()
    deadline = time.monotonic() + 3
    qmp.deadline = deadline if original_deadline is None else min(original_deadline, deadline)
    try:
        for command in ('query-status', 'query-cpus-fast', 'query-blockstats'):
            try:
                observation['queries'][command] = dict(status='OBSERVED', result=qmp.execute(command))
            except Exception as query_error:
                observation['queries'][command] = dict(
                    status='UNKNOWN', error=f'{type(query_error).__name__}: {query_error}')
    finally:
        qmp.deadline = original_deadline
        qmp.sock.settimeout(original_timeout)
    observation['host_monotonic_ended_ns'] = time.monotonic_ns()
    pc.write_json(directory / 'early-uart-failure.json', observation)


@contextmanager
def guest(directory, build, disk, qemu, *, fault=False, nbd_socket=None,
          diagnose_early_uart=False, startup_pattern=os_smoke.PROMPT):
    directory.mkdir()
    with tempfile.TemporaryDirectory(prefix='cdcf-pci-') as temp, (
            directory / 'qemu-stderr.log').open('wb') as stderr:
        sockets = Path(temp)
        argv = os_x86.launch_argv(qemu, build / 'boot.bin', qmp=sockets / 'q.sock', ram_mib=256)
        index = argv.index('-serial')
        argv[index:index + 2] = ['-chardev', f'socket,id=console,path={sockets / "s.sock"},server=on,wait=on',
                                '-serial', 'chardev:console']
        image = (dict(driver='file', filename=str(disk)) if nbd_socket is None else
                 dict(driver='nbd', server=dict(type='unix', path=str(nbd_socket))))
        nodes = [dict(image, **{'node-name': 'cdcf-image'})]
        backing = 'cdcf-image'
        if fault:
            config = directory / 'blkdebug.ini'
            config.write_text(FAULT)
            backing = 'cdcf-fault'
            nodes.append(dict(driver='blkdebug', config=str(config), image='cdcf-image',
                              **{'node-name': backing}))
        nodes.append(dict(driver='raw', file=backing, **{'node-name': DISK_NODE}))
        for node in nodes:
            argv += ['-blockdev', json.dumps(node)]
        argv += ['-device', f'virtio-blk-pci,id=cdcf-pci,drive={DISK_NODE},disable-legacy=on,'
                 'rerror=report,werror=report,account-failed=on']
        pc.write_json(directory / 'argv.json', argv)
        process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr, env=pc.env())
        qmp = console = None
        try:
            console = os_smoke.Console(os_smoke.connect(sockets / 's.sock', process), process,
                                       directory / 'serial.raw')
            qmp = Qmp(os_smoke.connect(sockets / 'q.sock', process))
            pc.require('QMP' in qmp.receive(time.monotonic() + 10), 'missing QMP greeting')
            qmp.execute('qmp_capabilities')
            try:
                console.until(startup_pattern)
            except TimeoutError as error:
                if diagnose_early_uart:
                    try:
                        observe_early_uart_failure(directory, console, qmp, error)
                    except Exception as diagnostic_error:
                        print(f'CDCF early UART observation unavailable: {diagnostic_error}',
                              file=sys.stderr)
                raise
            yield console, qmp
        finally:
            try:
                if qmp and process.poll() is None:
                    qmp.execute('quit')
            finally:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
                if console:
                    console.sock.close()
                    pc.write_json(directory / 'commands.json', console.commands)
                if qmp:
                    qmp.sock.close()
                    pc.write_json(directory / 'qmp.json', qmp.transcript)


def show_file(console, value):
    console.command('cat /cdcf-state', [b'^' + value.encode() + rb'\r?$'])


def run(build, output, qemu):
    build = Path(build).resolve(strict=True)
    manifest = os_x86.validate_build(build)
    pc.require('graphics' in manifest['features'], 'desktop storage image required')
    qemu = pc.executable(qemu)
    identity = pc.qemu_identity(qemu)
    require_pinned_qemu_version(identity['version'])
    output = pc.fresh_output(Path(output).resolve())
    result = dict(status='FAIL', scope='reported QEMU FLUSH error and cold guest restart',
                  physical_power_loss_verified=False, formal_verdict=False,
                  build_manifest_sha256=pc.sha(build / 'build-manifest.json'),
                  source_sha256=manifest['source_sha256'], control_plane=manifest['control_plane'],
                  kernel_sha256=pc.sha(build / 'kernel.elf'), qemu=identity,
                  producer_inputs=os_x86.producer_sources(__file__))
    try:
        with native_lease(DEFAULT_NATIVE_LOCK):
            idle_native_host()
            seed = create_disk(output / 'committed.raw')
            with guest(output / 'seed', build, seed, qemu) as (console, qmp):
                console.until(rb'STORAGE_EMPTY BOOTSTRAP')
                console.command('write /cdcf-state ' + OLD)
                show_file(console, OLD)
                receipt = os_smoke.storage_checkpoint(console)
                pc.require(receipt == dict(generation=1, flushes=2, reused=False), 'seed durability')
                initial_stats = stats(qmp)
                pc.require(initial_stats['flush_operations'] == 2
                           and initial_stats['failed_flush_operations'] == 0, 'seed backend flushes')
            original = snapshot(seed, 1, 0)
            result.update(committed=original, seed_stats=initial_stats)
            disk = output / 'fault.raw'
            shutil.copyfile(seed, disk)
            with guest(output / 'fault', build, disk, qemu, fault=True) as (console, qmp):
                console.until(rb'STORAGE_RECOVERED generation=1 slot=0 BOOTSTRAP')
                show_file(console, OLD)
                console.command('write /cdcf-state ' + NEW)
                show_file(console, NEW)
                before = stats(qmp)
                start = console.command('storage checkpoint')
                begin = console.until(rb'STORAGE_CHECKPOINT_BEGIN generation=2 bytes=(\d+) ', start)
                stopped = console.until(rb'STORAGE_RECOVERY operation=Flush result=unknown '
                                        rb'dma_stop=Ok\((\d+)\) backend=ModernPci\r?$', start + begin.end())
                at = start + begin.end() + stopped.end()
                rebound = console.until(rb'STORAGE_REBIND mode=read-only\r?$', at)
                console.until(rb'STORAGE_VERIFIED_READ_ONLY generation=1 slot=0\r?$', at + rebound.end())
                verified = stats(qmp)
                show_file(console, NEW)
                console.command('storage checkpoint', [rb'STORAGE_CHECKPOINT_REJECT read-only or absent'])
                rejected = stats(qmp)
                verify_block_stats(before, verified, rejected, int(begin[1]), original['length'])
                events = [row['message']['data'] for row in qmp.transcript
                          if row['direction'] == 'receive' and row['message'].get('event') == 'BLOCK_IO_ERROR']
                pc.require(len(events) == 1 and events[0]['node-name'] == DISK_NODE
                           and events[0]['operation'] == 'write' and events[0]['action'] == 'report',
                           'missing independent backend write-side error event')
                pc.require(b'STORAGE_DURABLE ' not in console.raw[start:], 'uncertain generation marked durable')
                result.update(before=before, verified=verified, rejected=rejected, block_io_error=events[0],
                              reset_observed_ns=int(stopped[1]), attempted_bytes=int(begin[1]))
            pc.require(snapshot(disk, 1, 0) == original, 'prior slot changed during fault recovery')
            raw = disk.read_bytes()
            pc.require(raw[SLOT:SLOT + SECTOR] == bytes(SECTOR) and NEW.encode() in raw[SLOT + SECTOR:2 * SLOT],
                       'inactive payload was not written without a commit header')
            before_restart = pc.sha_bytes(raw)
            with guest(output / 'reboot', build, disk, qemu) as (console, qmp):
                console.until(rb'STORAGE_RECOVERED generation=1 slot=0 BOOTSTRAP')
                show_file(console, OLD)
                final_stats = stats(qmp)
                pc.require(all(final_stats[key] == 0 for key in COUNTERS if key != 'rd_operations'),
                           'cold verification changed disk')
            pc.require(pc.sha(disk) == before_restart, 'disk changed across read-only cold verification')
            result.update(status='PASS', reboot_stats=final_stats, seed_disk_sha256=pc.sha(seed),
                          final_disk_sha256=before_restart)
    except Exception as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        result['evidence_sha256'] = {str(p.relative_to(output)): pc.sha(p) for p in sorted(output.glob('*/*'))
                                     if p.is_file()}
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
