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


def observe_seed_stats(qmp, result, stage, *, reader, required=False):
    """Retain diagnostic counters; unavailable observation is not completion."""
    try:
        observation = dict(status='OBSERVED', counters=reader(qmp))
    except Exception as error:
        observation = dict(status='UNKNOWN', error=f'{type(error).__name__}: {error}')
        result.setdefault('seed_blockstats', {})[stage] = observation
        if required:
            raise
        return None
    result.setdefault('seed_blockstats', {})[stage] = observation
    return observation['counters']


def observe_seed_image(path, result):
    """Bind the observed seed bytes after the guest context has exited."""
    if result.get('seed_process_exit', {}).get('status') != 'OBSERVED':
        result['seed_image_observed'] = dict(status='UNKNOWN', error='seed process exit not observed')
        return
    try:
        observation = dict(status='OBSERVED', bytes=path.stat().st_size, sha256=pc.sha(path))
    except Exception as error:
        observation = dict(status='UNKNOWN', error=f'{type(error).__name__}: {error}')
    result['seed_image_observed'] = observation


def finalize_evidence(output, result, paths, primary):
    """Keep the original failure; no complete evidence claim on a hash/write error."""
    observe_seed_image(output / 'committed.raw', result)
    if primary is not None and getattr(primary, '__notes__', None):
        result['error_notes'] = list(primary.__notes__)
    errors = []
    first_error = None
    if primary is not None:
        result['status'] = 'FAIL'
    if result.get('status') == 'PASS':
        observed = result['seed_image_observed']
        if observed['status'] != 'OBSERVED' or observed.get('sha256') != result.get('seed_disk_sha256'):
            first_error = RuntimeError('final seed image identity unavailable or changed')
            errors.append(dict(path='committed.raw', error=str(first_error)))
    digests = {}
    try:
        for path in sorted(paths):
            try:
                if path.is_file():
                    digests[str(path.relative_to(output))] = pc.sha(path)
            except Exception as error:
                if first_error is None:
                    first_error = error
                errors.append(dict(path=str(path.relative_to(output)), error=f'{type(error).__name__}: {error}'))
    except Exception as error:
        first_error = first_error or error
        errors.append(dict(path='evidence enumeration', error=f'{type(error).__name__}: {error}'))
    result['evidence_sha256'] = digests
    if errors:
        result['status'] = 'FAIL'
        result['evidence_errors'] = errors
    try:
        pc.write_json(output / 'summary.json', result)
    except Exception as error:
        result['status'] = 'FAIL'
        first_error = first_error or error
        errors.append(dict(path='summary.json', error=f'{type(error).__name__}: {error}'))
    if first_error is not None:
        reported = primary if primary is not None else first_error
        for failure in errors:
            reported.add_note(f"evidence {failure['path']}: {failure['error']}")
        if primary is None:
            raise first_error


def diagnostic_error(error):
    """Preserve attached secondary errors in CLI output as well as tracebacks."""
    return '\n'.join([str(error), *getattr(error, '__notes__', ())])


@contextmanager
def preserve_primary_cleanup(resource, stage):
    """Wrap a non-suppressing host cleanup context without losing the body error."""
    primary = None
    try:
        with resource as value:
            try:
                yield value
            except BaseException as error:
                primary = error
                raise
    except Exception as cleanup:
        if primary is None or cleanup is primary:
            raise
        primary.add_note(f'{stage}: {type(cleanup).__name__}: {cleanup}')
        raise primary from None


@contextmanager
def guest(directory, build, disk, qemu, *, fault=False, nbd_socket=None, exit_observation=None):
    exit_state = exit_observation if exit_observation is not None else {}
    exit_state.update(status='UNKNOWN', returncode=None)
    directory.mkdir()
    with preserve_primary_cleanup(tempfile.TemporaryDirectory(prefix='cdcf-pci-'), 'socket directory cleanup') as temp, \
            preserve_primary_cleanup((directory / 'qemu-stderr.log').open('wb'), 'stderr cleanup') as stderr:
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
        primary = None
        try:
            console = os_smoke.Console(os_smoke.connect(sockets / 's.sock', process), process,
                                       directory / 'serial.raw')
            qmp = Qmp(os_smoke.connect(sockets / 'q.sock', process))
            pc.require('QMP' in qmp.receive(time.monotonic() + 10), 'missing QMP greeting')
            qmp.execute('qmp_capabilities')
            console.until(os_smoke.PROMPT)
            yield console, qmp
        except BaseException as error:
            primary = error
            raise
        finally:
            # Cleanup failure must not replace the original guest failure. Preserve
            # independent evidence attempts even when another cleanup stage fails.
            errors = []
            first_error = None

            def attempt(stage, action):
                nonlocal first_error
                try:
                    action()
                    return True
                except Exception as error:
                    if first_error is None:
                        first_error = error
                    errors.append(dict(stage=stage, error=f'{type(error).__name__}: {error}'))
                    return False

            def quit_guest():
                if qmp and process.poll() is None:
                    qmp.execute('quit')

            def wait_guest():
                try:
                    returncode = process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    returncode = process.wait(timeout=3)
                exit_state.update(status='OBSERVED', returncode=returncode)

            attempt('quit', quit_guest)
            stopped = attempt('wait', wait_guest)
            if console:
                attempt('console_close', console.sock.close)
                attempt('commands_write', lambda: pc.write_json(directory / 'commands.json', console.commands))
            if qmp:
                attempt('qmp_close', qmp.sock.close)
                attempt('qmp_write', lambda: pc.write_json(directory / 'qmp.json', qmp.transcript))
            attempt('cleanup_write', lambda: pc.write_json(directory / 'cleanup.json', dict(
                status='FAIL' if errors else 'PASS', process_stopped=stopped,
                process_exit=exit_state,
                primary_error=None if primary is None else f'{type(primary).__name__}: {primary}',
                errors=errors)))
            if errors:
                reported = primary if primary is not None else first_error
                for failure in errors:
                    reported.add_note(f"guest cleanup {failure['stage']}: {failure['error']}")
                if primary is None:
                    raise first_error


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
    primary = None
    try:
        with native_lease(DEFAULT_NATIVE_LOCK):
            idle_native_host()
            seed = create_disk(output / 'committed.raw')
            with guest(output / 'seed', build, seed, qemu,
                       exit_observation=result.setdefault('seed_process_exit', {})) as (console, qmp):
                console.until(rb'STORAGE_EMPTY BOOTSTRAP')
                console.command('write /cdcf-state ' + OLD)
                show_file(console, OLD)
                observe_seed_stats(qmp, result, 'before_checkpoint', reader=stats)
                stage = 'after_failure'
                try:
                    receipt = os_smoke.storage_checkpoint(console)
                    pc.require(receipt == dict(generation=1, flushes=2, reused=False), 'seed durability')
                    stage = 'after_success'
                finally:
                    initial_stats = observe_seed_stats(qmp, result, stage, reader=stats,
                                                       required=(stage == 'after_success'))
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
    except BaseException as error:
        primary = error
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        finalize_evidence(output, result, (p for p in output.glob('*/*')), primary)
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
        sys.exit(diagnostic_error(error))
