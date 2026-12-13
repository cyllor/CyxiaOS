#!/usr/bin/env python3
"""Run the real musl SA_RESTART regression in an isolated, manifest-bound VM."""
import argparse
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

import os_smoke
import os_x86
import x86_64 as pc
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
from run_qemu import Qmp
from storage import create_disk

CHECKS = ('REGISTRATION', 'READ_RESTART', 'READ_EINTR', 'POLL_EINTR', 'SLEEP_EINTR',
          'TIMER_RESTART', 'FUTEX_RESTART', 'TIMED_FUTEX_EINTR', 'FLOCK_RESTART', 'WAIT_RESTART')


def rights_snapshot(console, *, include_shared_objects=False, replay_at=None, replay_end=None):
    if replay_at is None:
        pc.require(replay_end is None, 'snapshot end requires an original command offset')
        at = console.command('ai system')
        console.until(rb'^AI_SYSTEM_END\r?\n', at)
    else:
        # Replay the original command window without issuing a new command.
        at = replay_at
        pc.require(type(at) is int and 0 <= at < len(console.raw),
                   'invalid original snapshot command offset')
    pc.require(replay_end is None or (type(replay_end) is int
               and at < replay_end <= len(console.raw)), 'invalid original snapshot end offset')
    output = bytes(console.raw[at:replay_end])
    # The command window may contain a prompt or an unrelated asynchronous
    # suffix. It must not supply rows from outside the one complete frame.
    headers = list(re.finditer(rb'^AI_SYSTEM(?=[ \t]|\r?$)[^\r\n]*\r?$',
                               output, re.MULTILINE))
    ends = list(re.finditer(rb'^AI_SYSTEM_END[^\r\n]*\r?$', output, re.MULTILINE))
    pc.require(len(headers) == len(ends) == 1, 'missing or ambiguous snapshot frame')
    header, end = headers[0], ends[0]
    pc.require(re.fullmatch(rb'AI_SYSTEM schema=1(?: [A-Za-z_][A-Za-z0-9_]*=[^ \t\r\n]+)*\r?',
                            header.group()) is not None
               and len(re.findall(rb'(?:^| )schema=', header.group())) == 1,
               'malformed snapshot header')
    pc.require(end.group().rstrip(b'\r') == b'AI_SYSTEM_END'
               and header.end() < end.start(), 'malformed snapshot end')

    def row(prefix, required, *, shared_mechanism=False):
        rows = list(re.finditer(rb'^' + re.escape(prefix) + rb'(?=[ \t]|\r?$)([^\r\n]*)\r?$',
                                output, re.MULTILINE))
        pc.require(len(rows) == 1, 'missing or ambiguous guest receipt: ' + repr(prefix))
        pc.require(header.end() < rows[0].start() and rows[0].end() <= end.start(),
                   'guest receipt outside snapshot frame: ' + repr(prefix))
        fields = rows[0].group(1)
        pc.require(fields.startswith(b' '), 'malformed guest receipt: ' + repr(prefix))
        if shared_mechanism:
            pc.require(fields.startswith(b' available=true ') and fields.endswith(b' MECHANISM'),
                       'shared-object availability or mechanism receipt missing')
            fields = b' ' + fields[len(b' available=true '):-len(b' MECHANISM')]
        values = {}
        for token in fields[1:].split(b' '):
            field = re.fullmatch(rb'([A-Za-z_][A-Za-z0-9_]*)=([0-9]+)', token)
            pc.require(field is not None, 'malformed guest receipt field: ' + repr(token))
            key = field.group(1).decode('ascii')
            pc.require(key not in values and not (shared_mechanism and key == 'available'),
                       'duplicate guest receipt field: ' + key)
            values[key] = int(field.group(2))
        pc.require(set(required) <= values.keys(), 'incomplete guest receipt: ' + repr(prefix))
        return values

    objects = row(b'OFD_OBJECTS', ('live', 'references', 'capacity', 'epolls', 'watches',
                                 'fd_refs', 'staged_refs', 'inflight_refs',
                                 'staged_messages', 'inflight_messages'))
    domains = {name: row(('AI_DOMAIN name=' + name).encode(),
                         ('granted', 'released', 'grant_units', 'release_units', 'cancelled'))
               for name in ('ancillary_messages', 'ancillary_references')}
    result = dict(objects=objects, domains=domains)
    if include_shared_objects:
        result['shared_objects'] = row(b'SHARED_OBJECTS',
            ('objects', 'pages', 'mappings', 'description_refs', 'mapping_refs',
             'free_pages', 'grant_reserved', 'grant_used', 'metadata_capacity', 'page_capacity'),
            shared_mechanism=True)
    return result


def run_probe(build, output, program, marker, checks, *, producer_entry=None, end_pattern=None,
              required_fragments=(), verify_reclamation=False, observe_exit=None,
              prepare=None, probe_timeout=20):
    pc.require(isinstance(probe_timeout, (int, float)) and 0 < probe_timeout <= 120,
               'probe timeout must be bounded to 120 seconds')
    def validate_scm_stages(raw, checks, pid):
        lines = bytes(raw).splitlines()
        expected = [('SCM_PROBE ' + name + ' PASS').encode() for name in checks]
        expected.append(b'SCM_PROBE PASS')
        positions = [i for i, line in enumerate(lines) if b'SCM_PROBE ' in line]
        pc.require([lines[i] for i in positions] == expected,
                   'SCM stage identity, order or multiplicity mismatch')
        starts = [i for i, line in enumerate(lines) if re.match(rb'ELF pid=' + pid + rb' started;', line)]
        exits = [i for i, line in enumerate(lines) if re.match(rb'USER pid=' + pid + rb' Exited code=', line)]
        pc.require(len(starts) == len(exits) == 1 and
                   starts[0] < positions[0] <= positions[-1] < exits[0],
                   'SCM stage outside the matched process lifetime')
    def validate_terminal_receipt(raw, pid):
        # A word boundary after 0 also admits 0.5 and 0-1. Match the
        # exact status token and reject contradictory duplicate code fields.
        prefix = rb'USER pid=' + pid + rb' Exited code='
        rows = [line for line in bytes(raw).splitlines()
                if re.match(prefix, line)]
        pc.require(len(rows) == 1, 'missing or ambiguous probe terminal receipt')
        pc.require(re.fullmatch(prefix + rb'0(?: [A-Za-z_][A-Za-z0-9_]*=[^ \t\r\n]+)*', rows[0])
                   is not None and len(re.findall(rb' code=', rows[0])) == 1,
                   'malformed or contradictory probe terminal receipt')
    def validate_socket_stages(raw, checks, pid, family='SOCKET_RIGHTS_PROBE'):
        lines = bytes(raw).splitlines()
        prefix = family.encode()
        expected = [prefix + b' START']
        expected.extend(prefix + b' ' + name.encode() + b' PASS' for name in checks)
        expected.append(prefix + b' PASS')
        positions = [i for i, line in enumerate(lines) if prefix + b' ' in line]
        pc.require([lines[i] for i in positions] == expected,
                   'socket stage identity, order or multiplicity mismatch')
        starts = [i for i, line in enumerate(lines) if re.match(rb'ELF pid=' + pid + rb' started;', line)]
        exits = [i for i, line in enumerate(lines) if re.match(rb'USER pid=' + pid + rb' Exited code=', line)]
        pc.require(len(starts) == len(exits) == 1 and
                   re.match(rb'USER pid=' + pid + rb' Exited code=0\b', lines[exits[0]]) and
                   starts[0] < positions[0] <= positions[-1] < exits[0],
                   'socket stage outside the matched process lifetime')
    def validate_signal_stages(raw, checks, pid):
        # The current signal producer emits START, the ordered check rows
        # and a final PASS. Preserve the existing optional START contract
        # while requiring exact check rows within the matched lifetime.
        lines = bytes(raw).splitlines()
        expected = [('SIGNAL_RESTART_PROBE ' + name + ' PASS').encode() for name in checks]
        expected.append(b'SIGNAL_RESTART_PROBE PASS')
        positions = [i for i, line in enumerate(lines) if b'SIGNAL_RESTART_PROBE ' in line]
        actual = [lines[i] for i in positions]
        if actual and actual[0] == b'SIGNAL_RESTART_PROBE START':
            expected.insert(0, b'SIGNAL_RESTART_PROBE START')
        pc.require(actual == expected,
                   'signal stage identity, order or multiplicity mismatch')
        starts = [i for i, line in enumerate(lines) if re.match(rb'ELF pid=' + pid + rb' started;', line)]
        exits = [i for i, line in enumerate(lines) if re.match(rb'USER pid=' + pid + rb' Exited code=', line)]
        pc.require(len(starts) == len(exits) == 1 and
                   starts[0] < positions[0] <= positions[-1] < exits[0],
                   'signal stage outside the matched process lifetime')
    output.mkdir(parents=True, exist_ok=False)
    manifest = pc.read_json(build / 'build-manifest.json')
    image = build / 'boot.bin'
    pc.require(manifest['status'] == 'BUILT_NOT_RUN'
               and pc.sha(image) == manifest['artifacts']['boot.bin'], 'probe image identity mismatch')
    result = dict(status='FAIL', program=program, image_sha256=pc.sha(image), full_os_verified=False,
                  producers=os_x86.producer_sources(producer_entry or __file__))
    process = qmp = console = None
    checks_passed = False
    terminal_errors = []
    clean_shutdown = False
    shared_receipt_offset = None
    rights_offsets = []

    def capture_rights():
        start = len(console.commands)
        snapshot = rights_snapshot(console)
        receipts = console.commands[start:]
        pc.require(len(receipts) == 1 and receipts[0]['command'] == 'ai system'
                   and type(receipts[0]['serial_offset']) is int
                   and 0 <= receipts[0]['serial_offset'] < len(console.raw)
                   and (not rights_offsets or rights_offsets[-1] < receipts[0]['serial_offset']),
                   'rights observation lacks an ordered unique command window')
        rights_offsets.append(receipts[0]['serial_offset'])
        return snapshot
    with native_lease(DEFAULT_NATIVE_LOCK), tempfile.TemporaryDirectory(prefix='cyx-signal-') as temporary:
        idle_native_host()
        control = Path(temporary).resolve()
        disk = create_disk(output / 'data.raw')
        argv = os_x86.launch_argv(pc.executable('qemu-system-x86_64'), image,
                                 disk=disk, qmp=control / 'q.sock')
        result['qemu'] = pc.qemu_identity(argv[0])
        index = argv.index('-serial')
        argv[index:index+2] = ['-chardev', f'socket,id=console,path={control / "s.sock"},server=on,wait=on',
                               '-serial', 'chardev:console']
        pc.write_json(output / 'qemu-command.json', argv)
        with (output / 'qemu-stderr.log').open('wb') as errors:
            try:
                process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=errors, env=pc.env())
                console = os_smoke.Console(os_smoke.connect(control / 's.sock', process), process,
                                           output / 'serial.raw')
                qmp = Qmp(os_smoke.connect(control / 'q.sock', process))
                qmp.receive(time.monotonic() + 10)
                qmp.execute('qmp_capabilities')
                console.until(os_smoke.PROMPT, timeout=60)
                if prepare is not None:
                    prepare(console)
                if verify_reclamation:
                    before = capture_rights()
                    result['reclamation'] = dict(status='FAIL', before=before)
                    pc.require(before['objects']['capacity'] > 0 and
                               all(value == 0 for key, value in before['objects'].items()
                                   if key != 'capacity'), 'probe begins with live OFD state')
                started = time.monotonic()
                at = console.command('posix exec ' + program)
                pid = console.until(rb'ELF pid=(\d+) started;', at).group(1)
                console.until(end_pattern or marker.encode() + rb' PASS\r?\n', at, timeout=probe_timeout)
                console.until(rb'USER pid=' + pid + rb' Exited code=0\b', at, timeout=10)
                if observe_exit is not None:
                    observation_start = len(console.commands)
                    result['exit_receipts'] = observe_exit(console)
                    if marker == 'SHARED_OBJECT_PROBE':
                        receipts = console.commands[observation_start:]
                        pc.require(len(receipts) == 1 and receipts[0]['command'] == 'ai system'
                                   and type(receipts[0]['serial_offset']) is int
                                   and at <= receipts[0]['serial_offset'] < len(console.raw),
                                   'shared-object observation lacks a unique command window')
                        shared_receipt_offset = receipts[0]['serial_offset']
                if marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE', 'SIGNAL_RESTART_PROBE', 'SHARED_OBJECT_PROBE'):
                    validate_terminal_receipt(console.raw[at:], pid)
                if marker == 'SCM_PROBE':
                    validate_scm_stages(console.raw[at:], checks, pid)
                elif marker in ('SOCKET_RIGHTS_PROBE', 'SHARED_OBJECT_PROBE'):
                    validate_socket_stages(console.raw[at:], checks, pid, marker)
                elif marker == 'SIGNAL_RESTART_PROBE':
                    validate_signal_stages(console.raw[at:], checks, pid)
                else:
                    for name in checks:
                        pc.require((marker + ' ' + name + ' PASS').encode() in console.raw[at:],
                                   'missing actual guest check: ' + name)
                for fragment in required_fragments:
                    pc.require(fragment in console.raw[at:], 'missing actual guest result: ' + repr(fragment))
                elapsed = round(time.monotonic() - started, 3)
                if verify_reclamation:
                    after = capture_rights()
                    result['reclamation']['after'] = after
                    pc.require(after['objects'] == before['objects'], 'guest leaked OFD state')
                    for name, counters in after['domains'].items():
                        initial = before['domains'][name]
                        grants = counters['granted'] - initial['granted']
                        releases = counters['released'] - initial['released']
                        units = counters['grant_units'] - initial['grant_units']
                        released_units = counters['release_units'] - initial['release_units']
                        pc.require(grants == releases and grants > 0 and units == released_units
                                   and units > 0, 'unbalanced guest rights receipts: ' + name)
                checks_passed = True
                result.update(checks=list(checks), probe_seconds=elapsed)
            except Exception as error:
                result['error'] = str(error)
            finally:
                if console is not None:
                    # Preserve the first failure even if further reads succeed.
                    # Drain before quit, and again after the actual process exit.
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (ValueError, OSError) as error:
                            terminal_errors.append('pre-quit serial: ' + str(error))
                        time.sleep(.01)
                if process is not None:
                    try:
                        if process.poll() is not None:
                            terminal_errors.append('QEMU exited before requested shutdown')
                        elif qmp is None:
                            terminal_errors.append('QMP unavailable for shutdown')
                        else:
                            qmp.execute('quit')
                            process.wait(timeout=10)
                            clean_shutdown = process.poll() == 0
                            if not clean_shutdown:
                                terminal_errors.append('QEMU shutdown nonzero or unknown')
                    except Exception as error:
                        result['shutdown_error'] = str(error)
                        terminal_errors.append('QEMU shutdown: ' + str(error))
                    finally:
                        # Record the observed terminal code before any forced cleanup.
                        result['qemu_exit_code'] = process.poll()
                        if process.poll() is None:
                            terminal_errors.append('QEMU required forced cleanup')
                            try:
                                process.terminate()
                                try:
                                    process.wait(timeout=5)
                                except subprocess.TimeoutExpired:
                                    process.kill()
                                    process.wait(timeout=5)
                            except Exception as error:
                                terminal_errors.append('QEMU cleanup: ' + str(error))
                            result['cleanup_exit_code'] = process.poll()
                if console is not None:
                    # Console.pump drains pending bytes but does not distinguish
                    # EAGAIN from EOF. Require EOF on the existing nonblocking
                    # socket after shutdown and retain any late failure/error.
                    serial_eof = False
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (ValueError, OSError) as error:
                            terminal_errors.append('post-quit serial: ' + str(error))
                        try:
                            if console.sock.recv(1, socket.MSG_PEEK) == b'':
                                serial_eof = True
                                break
                        except BlockingIOError:
                            pass
                        except OSError as error:
                            terminal_errors.append('serial EOF check: ' + str(error))
                            break
                        time.sleep(.01)
                    result['serial_eof'] = serial_eof
                    if not serial_eof:
                        terminal_errors.append('serial EOF not observed')
                    elif re.search(rb'_PROBE (?:RESULT )?FAIL\Z', console.raw):
                        # At confirmed EOF a failure token cannot acquire a delimiter
                        # or become a longer non-failure token on a subsequent read.
                        terminal_errors.append('guest failure at serial EOF')
                    if checks_passed and marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE', 'SIGNAL_RESTART_PROBE', 'SHARED_OBJECT_PROBE'):
                        try:
                            validate_terminal_receipt(console.raw[at:], pid)
                        except ValueError as error:
                            terminal_errors.append('final probe terminal receipt: ' + str(error))
                    if checks_passed and marker == 'SCM_PROBE':
                        try:
                            validate_scm_stages(console.raw[at:], checks, pid)
                        except ValueError as error:
                            terminal_errors.append('final SCM stage identity: ' + str(error))
                    if checks_passed and marker in ('SOCKET_RIGHTS_PROBE', 'SHARED_OBJECT_PROBE'):
                        try:
                            validate_socket_stages(console.raw[at:], checks, pid, marker)
                        except ValueError as error:
                            terminal_errors.append('final socket stage identity: ' + str(error))
                    if checks_passed and marker == 'SIGNAL_RESTART_PROBE':
                        try:
                            validate_signal_stages(console.raw[at:], checks, pid)
                        except ValueError as error:
                            terminal_errors.append('final signal stage identity: ' + str(error))
                    if checks_passed and serial_eof and verify_reclamation:
                        try:
                            pc.require(len(rights_offsets) == 2, 'missing original rights observations')
                            first, second = rights_offsets
                            pc.require(rights_snapshot(console, replay_at=first, replay_end=second) == before
                                       and rights_snapshot(console, replay_at=second) == after,
                                       'rights receipt changed before serial EOF')
                        except ValueError as error:
                            terminal_errors.append('final rights snapshots: ' + str(error))
                    if checks_passed and serial_eof and marker == 'SHARED_OBJECT_PROBE':
                        try:
                            pc.require(shared_receipt_offset is not None and observe_exit is not None,
                                       'missing original shared-object observation')
                            final_receipts = observe_exit(console, replay_at=shared_receipt_offset)
                            pc.require(final_receipts == result['exit_receipts'],
                                       'shared-object receipt changed before serial EOF')
                        except ValueError as error:
                            terminal_errors.append('final shared-object snapshot: ' + str(error))
                    pc.write_json(output / 'commands.json', console.commands)
                    result['serial_sha256'] = pc.sha(output / 'serial.raw')
                if terminal_errors:
                    result['terminal_errors'] = terminal_errors
                if checks_passed and clean_shutdown and not terminal_errors:
                    result['status'] = 'PASS'
                    if verify_reclamation:
                        result['reclamation']['status'] = 'PASS'
    pc.write_json(output / 'result.json', result)
    print(json.dumps(result, indent=2))
    return int(result['status'] != 'PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    return run_probe(args.build, args.output, 'signal-restart-probe', 'SIGNAL_RESTART_PROBE', CHECKS)


if __name__ == '__main__':
    raise SystemExit(main())
