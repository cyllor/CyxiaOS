#!/usr/bin/env python3
"""Offline review of the two bounded V0.30.1 CI fixtures; never issue a Verdict.

Run only on independently SHA-256-verified CI archives and an exact source
snapshot. Replaying captured evidence cannot establish a fresh native run,
formal run identity, or physical hardware behavior. The resident serial-only
lane is intentionally outside this reviewer.
"""
import argparse
import base64
import hashlib
import json
import math
import re
from pathlib import Path

from transport import FrameDecoder
import verify_smp as smp
import verify_v020_production as prod


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'duplicate JSON key: ' + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)



def same_json_value(left, right):
    """Compare JSON values without Python bool/int/float coercion, at every depth."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            same_json_value(value, right[key]) for key, value in left.items())
    if isinstance(left, list):
        return len(left) == len(right) and all(
            same_json_value(a, b) for a, b in zip(left, right))
    return left == right

def check_files(root, manifest, required):
    require(isinstance(manifest, dict) and set(manifest) == required,
            'incomplete or unexpected evidence manifest')
    root = root.resolve()
    for name, digest in manifest.items():
        rel = Path(name)
        path = root / rel
        require(not rel.is_absolute() and '..' not in rel.parts and path.is_file()
                and path.resolve().is_relative_to(root) and not path.is_symlink(),
                'unsafe or missing evidence: ' + name)
        require(sha(path) == digest, 'hash mismatch: ' + name)


def replay_qmp(raw):
    """Check ordered QMP request/reply correlation, UART and stopped readbacks."""
    pending = None
    seen = set()
    cpu = None
    serial = bytearray()
    pages = {}
    stop_ack = stop_event = quit_seen = shutdown_seen = greeting = capabilities = False
    for line in raw.splitlines():
        row = strict_json(line)
        m = row['message']
        direction = row['direction']
        require(direction in ('send', 'receive'), 'invalid QMP direction')
        if direction == 'receive' and 'QMP' in m:
            version = m['QMP']['version']['qemu']
            require(not greeting and not seen and isinstance(version, dict) and
                    all(type(v) is int for v in version.values()) and
                    version == {'major': 10, 'minor': 2, 'micro': 2}, 'wrong QMP greeting')
            greeting = True
            continue
        require(greeting, 'missing QMP greeting')
        if direction == 'receive' and 'event' in m:
            require('id' not in m and 'return' not in m and 'error' not in m,
                    'event has response identity')
            event = m['event']
            active = pending['execute'] if pending is not None else None
            if event == 'STOP':
                # QEMU may deliver STOP before or after the stop response,
                # but both are required before issuing any readback request.
                require(not stop_event and not quit_seen and
                        (active == 'stop' or (stop_ack and pending is None)),
                        'unexpected or duplicate STOP event')
                stop_event = True
            elif event == 'SHUTDOWN':
                require(not shutdown_seen and (active == 'quit' or quit_seen),
                        'unexpected or duplicate SHUTDOWN event')
                data = m.get('data')
                require(isinstance(data, dict) and data.get('guest') is False and
                        data.get('reason') == 'host-qmp-quit', 'unexpected SHUTDOWN origin')
                shutdown_seen = True
            else:
                # The bounded fixture never resumes. Fail closed on any
                # unmodelled event instead of inferring a stable stop state.
                raise ValueError('unsupported QMP event: ' + str(event))
            continue
        require(not quit_seen, 'command after quit')
        if direction == 'send':
            ident = m.get('id')
            require(pending is None and type(ident) is int and ident not in seen,
                    'duplicate or overlapping QMP request')
            require(not stop_ack or stop_event, 'missing STOP before next command')
            seen.add(ident)
            pending = m
            continue
        require(pending is not None and type(m.get('id')) is int and
                m['id'] == pending['id'] and
                'return' in m and 'error' not in m, 'unmatched or failed QMP response')
        cmd, args, ret = pending['execute'], pending.get('arguments', {}), m['return']
        pending = None
        require(capabilities or cmd == 'qmp_capabilities', 'missing QMP capabilities')
        require(isinstance(args, dict), 'invalid QMP arguments')
        if cmd in ('qmp_capabilities', 'query-cpus-fast', 'stop', 'quit'):
            require(not args, 'unexpected QMP arguments: ' + cmd)
        if cmd in ('qmp_capabilities', 'stop', 'pmemsave', 'quit'):
            require(ret == {}, 'unexpected QMP command return: ' + cmd)
        if cmd == 'query-cpus-fast':
            require(not stop_ack and cpu is None and isinstance(ret, list) and len(ret) == 4
                    and all(isinstance(c, dict) and type(c.get('cpu-index')) is int
                            and c.get('target') == 'aarch64'
                            and c.get('qom-type') == 'cortex-a53-arm-cpu'
                            and type(c.get('thread-id')) is int and c['thread-id'] > 0
                            and isinstance(c.get('props'), dict)
                            and type(c['props'].get('core-id')) is int
                            and c['props']['core-id'] == c['cpu-index'] for c in ret)
                    and {c['cpu-index'] for c in ret} == {0,1,2,3}
                    and len({c['thread-id'] for c in ret}) == 4, 'wrong CPU roster')
            cpu = ret
        elif cmd == 'ringbuf-read':
            require(not stop_ack and cpu is not None and type(args.get('size')) is int and args ==
                    {'device': 'cyxlog', 'format': 'base64', 'size': 1048576}, 'wrong UART request')
            serial.extend(base64.b64decode(ret, validate=True))
            require(len(serial) <= 2*1024*1024, 'UART budget exceeded')
        elif cmd == 'stop':
            require(not stop_ack and cpu is not None and bool(serial), 'invalid stop order')
            stop_ack = True
        elif cmd == 'pmemsave':
            require(set(args) == {'filename', 'size', 'val'} and
                    type(args['filename']) is str and bool(args['filename']) and
                    type(args['size']) is int, 'invalid stopped readback arguments')
            name = Path(args['filename']).name
            require(stop_ack and stop_event and name not in pages and args['size'] == 4096 and
                    type(args['val']) is int and args['val'] >= 0 and args['val'] % 4096 == 0,
                    'invalid or duplicate stopped readback')
            pages[name] = (args['val'], args['size'])
        elif cmd == 'quit':
            require(stop_ack and stop_event and pages, 'quit before readback')
            quit_seen = True
        elif cmd == 'qmp_capabilities':
            require(not capabilities and cpu is None and not stop_ack and args == {},
                    'late or duplicate QMP capabilities')
            capabilities = True
        else:
            raise ValueError('unsupported QMP command: ' + cmd)
    require(pending is None and greeting and capabilities and quit_seen and cpu is not None,
            'incomplete QMP transcript')
    return cpu, bytes(serial), pages


def check_declared_config(kind, summary, transcript):
    """Check the bounded lane declaration, not an attestation of argv or time.

    Only the captured QMP version/CPU roster, UART, and stopped pages are
    independently corroborated by the transcript. Paths, memory, transport
    and elapsed time remain producer declarations; reject inconsistent or
    unsupported declarations without promoting them to native proof.
    """
    argv = summary.get('argv')
    require(isinstance(argv, list) and all(type(x) is str and x for x in argv)
            and bool(argv) and Path(argv[0]).name == 'qemu-system-aarch64',
            'invalid fixture argv')
    prefix = ['-machine', 'virt-10.2,gic-version=2,secure=off,virtualization=off',
              '-cpu', 'cortex-a53', '-smp', '4', '-m', '256M',
              '-accel', 'tcg,thread=multi', '-display', 'none', '-monitor', 'none']
    if kind == 'smp':
        prefix += ['-nic', 'none']
    else:
        # Match only the producer's fixed local, unprivileged host-forward
        # lane; do not allow extra switches, disks, firmware or other devices.
        index = 1 + len(prefix)
        require(len(argv) > index + 1 and argv[index] == '-netdev', 'wrong fixture network argv')
        match = re.fullmatch(r'user,id=n0,hostfwd=tcp:127\.0\.0\.1:([1-9][0-9]{0,4})-:7',
                             argv[index+1])
        require(match is not None and 0 < int(match[1]) <= 65535, 'wrong fixture host-forward')
        prefix += ['-netdev', argv[index+1], '-device',
                   'virtio-net-device,netdev=n0,mac=52:54:00:12:34:56',
                   '-global', 'virtio-mmio.force-legacy=false']
    prefix += ['-chardev', 'ringbuf,id=cyxlog,size=1048576', '-serial', 'chardev:cyxlog', '-qmp']
    tail = argv[1+len(prefix):]
    require(argv[1:1+len(prefix)] == prefix and len(tail) == 4 and
            tail[1] == '-kernel' and tail[3] == '-no-reboot', 'wrong fixture argv')
    transport = summary.get('qmp_transport')
    require((transport == 'stdio' and tail[0] == 'stdio') or
            (transport == 'unix' and re.fullmatch(r'unix:[^,]+,server=on,wait=off', tail[0])),
            'QMP transport declaration mismatch')
    version = strict_json(transcript.splitlines()[0])['message']['QMP']['version']
    package = version.get('package')
    require(type(package) is str and package in ('', 'v10.2.2', 'v10.2.2-dirty'),
            'unsupported QMP package declaration')
    expected_version = 'QEMU emulator version 10.2.2' + (f' ({package})' if package else '')
    declared = summary.get('qemu_version')
    require(type(declared) is str and bool(declared.splitlines()) and
            declared.splitlines()[0] == expected_version, 'QEMU version declaration mismatch')
    if 'expected_qemu_sha256' in summary:
        require(summary['expected_qemu_sha256'] == summary['qemu_sha256'], 'QEMU pin mismatch')
    elapsed = summary.get('elapsed_seconds')
    require(type(elapsed) in (int, float) and elapsed >= 0 and
            (type(elapsed) is int or math.isfinite(elapsed)),
            'invalid elapsed-time declaration')


def check_peer_declaration(summary, observations):
    peer = summary.get('host_peer')
    require(isinstance(peer, dict) and set(peer) == {'sent', 'received', 'closed_by_guest'} and
            type(peer['sent']) is int and type(peer['received']) is int and
            type(peer['closed_by_guest']) is bool and
            peer['sent'] == observations['echo_bytes_relayed'] == 512 and peer['received'] == 0,
            'host peer declaration contradicts bounded non-TLS relay')
    # closed_by_guest and host receive count are not independently captured.


def check_fixed_peer_declaration(summary, *, required=False):
    """Check declaration consistency, never attest send time or guest payload.

    The runtime source manifest does not bind the host-side producer revision.
    An absent field is therefore not proof of legacy origin. A caller reviewing
    a separately version-bound current producer can require the declaration.
    """
    if 'fixed_peer_input' not in summary:
        require(not required, 'missing required fixed peer declaration')
        return 'ABSENT_LEGACY_OR_UNBOUND'
    digest = hashlib.sha256(bytes((i * 7 + 3) & 0xFF for i in range(512))).hexdigest()
    expected = dict(scope='host-sendall-only; not wire or guest payload attestation',
                    expected_bytes=512, expected_sha256=digest,
                    before_stop=[512, digest], after_join=[512, digest])
    require(same_json_value(summary['fixed_peer_input'], expected),
            'inconsistent fixed peer declaration')
    return 'CONSISTENT_DECLARATION_ONLY'


def report_scope(kind):
    require(kind in ('smp', 'diagnostic'), 'not a supported bounded fixture')
    return {'scope': 'offline-bounded-fixture-review', 'fixture': kind,
            'formal_proofs_issued': 0, 'new_native_run': False,
            'G4-QEMU': 'NOT_EVALUATED', 'G5-ARCH': 'NOT_EVALUATED'}


def check_outcome(kind, s):
    expected_scope = {'smp': 'native-execution-fixture',
                      'diagnostic': 'native-v020-production-skeleton'}[kind]
    require(s.get('status') == 'PASS' and s.get('scope') == expected_scope and
            s.get('model_driven') is False and type(s.get('qemu_exit')) is int and
            s['qemu_exit'] == 0, 'wrong fixture outcome/scope')
    if kind == 'diagnostic':
        # These are the declarations of the *bounded* diagnostic producer,
        # not proof of the declared production capabilities. Reject promotion
        # and contradictions, including bool/int aliasing in Python equality.
        producer = prod.Production()
        expected = producer.metadata()
        expected.update(producer.success())
        for key, value in expected.items():
            actual = s.get(key)
            require(same_json_value(actual, value),
                    'unsupported diagnostic declaration: ' + key)
    else:
        for key in ('runtime_truth_attested', 'production_isolation_verified',
                    'host_physical_isolation_verified', 'native_cluster_verified',
                    'full_cosmic_port'):
            require(s.get(key) is False, 'unsupported SMP promotion: ' + key)
        require(s.get('native_smp_mechanism_verified') is True and
                s.get('fixture_contract') == 'fixed-cpu0', 'wrong SMP mechanism/contract')


def review(kind, evidence, source, elf, qemu, *, require_fixed_peer=False):
    report = report_scope(kind)
    require(not require_fixed_peer or kind == 'diagnostic', 'fixed peer declaration requires diagnostic lane')
    s = strict_json((evidence/'summary.json').read_text())
    check_outcome(kind, s)
    files = {'serial.bin','serial.txt','native-page.bin','source-manifest.json','qmp.jsonl','qemu-stderr.log'}
    if kind == 'diagnostic':
        files |= {'copy-primary-l1.bin','copy-secondary-l1.bin','copy-l2.bin','copy-l3.bin'}
    check_files(evidence, s['evidence_sha256'], files)
    require(sha(elf) == s['elf_sha256'] and sha(qemu) == s['qemu_sha256'], 'ELF/QEMU identity mismatch')
    manifest_path = evidence/'source-manifest.json'
    require(sha(manifest_path) == s['source_manifest_sha256'], 'source manifest identity mismatch')
    manifest = strict_json(manifest_path.read_text())
    expected = set(prod.PRODUCTION_SOURCES) if kind == 'diagnostic' else set(smp.working_tree_names(source))
    check_files(source, manifest, expected)
    transcript = (evidence/'qmp.jsonl').read_text()
    cpu, serial, pages = replay_qmp(transcript)
    check_declared_config(kind, s, transcript)
    require(same_json_value(cpu, s['qmp_cpus']) and serial == (evidence/'serial.bin').read_bytes(), 'QMP/summary or UART mismatch')
    decoder = FrameDecoder()
    decoded = b''.join(decoder.feed(serial))
    require(not decoder.buffer and decoder.loss == decoder.corrupt == 0 and
            decoded == (evidence/'serial.txt').read_bytes() and
            same_json_value(s['transport'], {'frames':decoder.frames, 'lost':0, 'corrupt':0}), 'UART decode mismatch')
    image = elf.read_bytes()
    location = smp.profile(image)
    require(pages.get('native-page.bin') == (location['pa'],4096), 'native page address not bound to ELF')
    page = (evidence/'native-page.bin').read_bytes()
    observations = (smp.validate if kind == 'smp' else prod.Production().validate)(decoded,page,len(cpu))
    require(same_json_value(json.loads(json.dumps(observations)), s['observations']), 'raw observations differ from summary')
    expected_pages = {'native-page.bin'}
    if kind == 'diagnostic':
        check_peer_declaration(s, observations)
        report['fixed_peer_declaration'] = check_fixed_peer_declaration(s, required=require_fixed_peer)
        class Readback:
            def execute(self, cmd, args):
                name = Path(args['filename']).name
                require(cmd == 'pmemsave' and pages.get(name) == (args['val'],args['size'])
                        and name not in expected_pages, 'copy readback not bound to ELF/QMP')
                expected_pages.add(name)
        copy = prod.supervisor_copy_windows(image, Readback(), evidence,
                                            decoded.decode('ascii').splitlines(), syscall_copy=True)
        require(same_json_value(copy['syscall_copy_window'], s['syscall_copy_window']), 'copy-window summary mismatch')
    require(set(pages) == expected_pages, 'unexpected stopped readback')
    report.update(review_status='CONSISTENT_FIXTURE_ONLY', source_files=len(manifest),
                  uart_frames=decoder.frames, stopped_pages=len(pages), observations=observations,
                  configuration_scope='declaration-consistency-only; not launch or timing attestation')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=('smp','diagnostic'))
    for arg in ('evidence','source','elf','qemu'):
        parser.add_argument('--'+arg, required=True, type=Path)
    parser.add_argument('--require-fixed-peer-declaration', action='store_true',
                        help='require current host witness declaration; caller must bind producer revision')
    args = parser.parse_args()
    try:
        result = review(args.kind,args.evidence,args.source,args.elf,args.qemu,
                        require_fixed_peer=args.require_fixed_peer_declaration)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(json.dumps(dict(report_scope(args.kind), review_status='REJECTED', error=str(exc))))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
