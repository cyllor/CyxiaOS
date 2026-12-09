#!/usr/bin/env python3
"""Stage and execute the fixed 20-case Bash suite in independent native VMs.

Preparation only exports inputs. A guest result requires a manifest-bound x86
kernel, the exact Bash ELF and case scripts, real UART bytes and process exit.
This accepts the isolated Linux personality, not unified production integration.
"""
from __future__ import annotations
import argparse
import contextlib
import json
from pathlib import Path
import re
import shutil
import sys

if __package__:
    from . import verify_bash as suite
else:
    import verify_bash as suite

SCHEMA = 'cyxia-bash-guest-v1'
WORK = '/bwork'


def wrapper(work=WORK):
    allowed = '|'.join(case.id for case in suite.CASES)
    fixtures = '\n'.join("printf '%s' " + quote(value.decode()) + ' > ' + quote(name)
                         + ' || exit 96' for name, value in suite.FIXTURES.items())
    return ('''# Guest capture protocol. Case assertions remain in the original scripts.
cd ''' + quote(work) + ''' || exit 97
IFS= read -r selected < .case
case "$selected" in
''' + allowed + ''') ;;
*) exit 98 ;;
esac
''' + fixtures + '''
"$CYX_BASH" --noprofile --norc "/tests/bash/cases/$selected.sh" > .stdout 2> .stderr
case_status=$?
emit_bytes() {
    local data='' i result
    IFS= read -r -d '' data < "$2"
    result=$?
    # All fixed expected streams are NUL-free. NUL or read errors fail capture.
    [[ $result == 1 ]] || return 95
    printf 'BASH_CASE %s %s ' "$1" "$selected"
    for ((i=0; i<${#data}; ++i)); do
        printf '%02x' "'${data:i:1}"
    done
    printf '\\n'
}
emit_bytes stdout .stdout || exit 95
emit_bytes stderr .stderr || exit 95
printf 'BASH_CASE result %s %d\\n' "$selected" "$case_status"
exit 0
''').encode()


def quote(value):
    return "'" + value.replace("'", "'\\''") + "'"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fresh(path):
    path = Path(path).absolute()
    require(not path.exists() and not path.is_symlink(), 'use a new output directory')
    path.mkdir(parents=True)
    return path


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def prepare_catalog(bash_build, probe_catalog, output):
    # Imported here so pure transcript tests need no native toolchain.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from build_sysroot import inspect_elf
    from target_profile import profile_for
    import os_x86
    selected = profile_for('x86_64')
    bash_build, probe_catalog = Path(bash_build).resolve(), Path(probe_catalog).resolve()
    receipt = json.loads((bash_build / 'build-report.json').read_text())
    identity = json.loads(json.dumps(selected.identity()))
    require(receipt.get('status') == 'PASS' and receipt.get('evidence_class') == 'CROSS_BUILD'
            and receipt.get('target') == identity, 'need the exact x86 Bash cross build')
    binary = bash_build / 'rootfs/bin/bash'
    require(suite.sha256(binary) == receipt.get('staged_sha256'), 'Bash build receipt mismatch')
    require(not binary.is_symlink(), 'linked Bash input')
    layout = inspect_elf(binary, selected)
    for name in ('probe.elf', 'bash-probe.elf'):
        source = probe_catalog / name
        require(source.is_file() and not source.is_symlink(), 'missing real probe: ' + name)
        inspect_elf(source, selected)
    output = fresh(output)
    shutil.copyfile(binary, output / 'bash.elf')
    for name in ('probe.elf', 'bash-probe.elf'):
        shutil.copyfile(probe_catalog / name, output / name)
    directory = output / 'rootfs/tests/bash/cases'
    directory.mkdir(parents=True)
    for case in suite.CASES:
        (directory / (case.id + '.sh')).write_bytes(case.script)
    (directory.parent / 'run.sh').write_bytes(wrapper())
    result = dict(schema=SCHEMA, status='NOT_RUN', total=len(suite.CASES),
                  bash_sha256=suite.sha256(binary), bash_build_report_sha256=suite.sha256(bash_build / 'build-report.json'),
                  layout=layout, cases=[case.id for case in suite.CASES],
                  inputs=os_x86.catalog_inputs(output), evidence_class='GUEST_INPUTS',
                  scope='isolated x86 Linux personality; one fresh VM per fixed case')
    write_json(output / 'guest-suite-inputs.json', result)
    return result


def parse_case(raw, case):
    # Kernel console framing uses CRLF; only ASCII protocol lines are parsed.
    # Case payload itself is hex, so no payload newline is normalized or lost.
    lines = raw.replace(b'\r\n', b'\n').split(b'\n')
    lines = [line[len(b'cyxia:/> '):] if line.startswith(b'cyxia:/> BASH_CASE ') else line
             for line in lines]
    records = [line for line in lines if line.startswith(b'BASH_CASE ')]
    require(len(records) == 3, 'missing, duplicate or extra case protocol record')
    values = {}
    for line in records:
        match = re.fullmatch(rb'BASH_CASE (stdout|stderr|result) ([a-z0-9_]+) ([0-9a-f]*)', line)
        require(match is not None, 'invalid case protocol')
        kind, identity, payload = match.groups()
        require(identity.decode() == case.id and kind not in values, 'mixed or duplicate case identity')
        if kind == b'result':
            require(re.fullmatch(rb'[0-9]{1,3}', payload) is not None, 'invalid exit status')
            values[kind] = int(payload)
            require(values[kind] <= 255, 'exit status outside byte range')
        else:
            require(len(payload) % 2 == 0 and len(payload) <= 65536, 'invalid or excessive output bytes')
            values[kind] = bytes.fromhex(payload.decode())
    require(set(values) == {b'stdout', b'stderr', b'result'}, 'incomplete case observation')
    expected = {b'stdout': case.stdout.encode(), b'stderr': case.stderr.encode(), b'result': case.returncode}
    return dict(id=case.id, status='PASS' if values == expected else 'FAIL',
                actual=dict(stdout_hex=values[b'stdout'].hex(), stderr_hex=values[b'stderr'].hex(),
                            returncode=values[b'result']),
                expected=dict(stdout_hex=expected[b'stdout'].hex(), stderr_hex=expected[b'stderr'].hex(),
                              returncode=expected[b'result']))


def prepare_case(console, case):
    for path in [WORK, *(WORK + '/' + name for name in suite.DIRECTORIES)]:
        console.command('mkdir ' + path)
    console.command('write ' + WORK + '/.case ' + case.id)


def require_shared_reclaimed(raw):
    """Require the real memfd owner and complete reclamation at a status boundary."""
    rows = re.findall(rb'^SHARED_OBJECTS ([^\r\n]+)\r?$', raw, re.M)
    require(len(rows) == 1, 'missing or duplicate shared-memory owner status')
    fields = dict(re.findall(rb'([a-z_]+)=([a-z0-9]+)', rows[0]))
    require(fields.get(b'available') == b'true', 'memfd backing owner is unavailable')
    counters = ('objects', 'pages', 'mappings', 'description_refs', 'mapping_refs',
                'grant_reserved', 'grant_used', 'free_pages', 'page_capacity', 'metadata_capacity')
    require(all(fields.get(name.encode(), b'').isdigit() for name in counters),
            'incomplete shared-memory resource counters')
    values = {name: int(fields[name.encode()]) for name in counters}
    require(all(values[name] == 0 for name in counters[:7]),
            'shared-memory objects, pages, references or grants were not reclaimed')
    require(values['free_pages'] == values['page_capacity'] > 0
            and values['metadata_capacity'] > 0, 'shared-memory capacity was not restored')
    return dict(available=True, **values)


def observe_bash_exit(console):
    from verify_bash_probe_guest import observe_exit
    result = observe_exit(console)
    at = console.commands[-1]['serial_offset']
    result['shared_memory'] = require_shared_reclaimed(bytes(console.raw[at:]))
    return result


def run_suite(build, output):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import os_x86
    from native_pipe_probe import stdio_run_probe
    build = Path(build).resolve()
    manifest = os_x86.validate_build(build)
    producers = os_x86.producer_sources(__file__)
    require({'ported', 'large-memory', 'v0302-candidate'} <= set(manifest['features'])
            and manifest['control_plane'] == 'off',
            'Bash suite requires the unified-CPU candidate, large-memory memfd owner and control-plane off')
    catalog = Path(manifest['sysroot'])
    inputs = json.loads((catalog / 'guest-suite-inputs.json').read_text())
    require(inputs.get('schema') == SCHEMA and inputs.get('total') == len(suite.CASES)
            and inputs.get('cases') == [c.id for c in suite.CASES], 'case denominator mismatch')
    require(inputs['inputs'] == manifest['external_inputs'], 'kernel catalog differs from suite inputs')
    require(inputs['bash_sha256'] == manifest['external_inputs']['bash.elf'],
            'reported Bash identity differs from the embedded executable')
    for case in suite.CASES:
        path = 'rootfs/tests/bash/cases/' + case.id + '.sh'
        require(inputs['inputs'][path] == __import__('hashlib').sha256(case.script).hexdigest(),
                'case script changed: ' + case.id)
    require((catalog / 'rootfs/tests/bash/run.sh').read_bytes() == wrapper(), 'guest wrapper changed')
    output = fresh(output)
    report = dict(schema=SCHEMA, status='RUNNING', evidence_class='NATIVE_QEMU_X86_LINUX_PERSONALITY',
                  total=len(suite.CASES), passed=0, failed=0, cases=[],
                  bash_sha256=inputs['bash_sha256'], kernel_sha256=manifest['artifacts']['kernel.elf'],
                  features=manifest['features'], source_sha256=manifest['source_sha256'],
                  build_manifest_sha256=suite.sha256(build / 'build-manifest.json'),
                  producer_sources=producers,
                  scope='bounded Linux personality; no unified-production or interactive job-control acceptance')
    write_json(output / 'report.json', report)
    for case in suite.CASES:
        directory = output / case.id
        try:
            with (output / (case.id + '.runner.log')).open('x') as log, contextlib.redirect_stdout(log):
                code = stdio_run_probe(
                    build, directory, 'bash-smoke', 'BASH_CASE', (), producer_entry=__file__,
                    end_pattern=rb'^BASH_CASE result ' + case.id.encode() + rb' [0-9]+\r?$',
                    prepare=lambda console, case=case: prepare_case(console, case), probe_timeout=60,
                    observe_exit=observe_bash_exit)
            capture = json.loads((directory / 'result.json').read_text())
            require(code == 0 and capture['status'] == 'PASS', 'guest execution/capture failed: ' + str(capture.get('error', 'unknown')))
            entry = parse_case((directory / 'serial.raw').read_bytes(), case)
        except Exception as error:
            entry = dict(id=case.id, status='FAIL', error=str(error))
        entry['evidence_directory'] = case.id
        report['cases'].append(entry)
        report['passed' if entry['status'] == 'PASS' else 'failed'] += 1
        write_json(output / 'report.json', report)
        print(json.dumps(dict(case=case.id, status=entry['status'], passed=report['passed'],
                              completed=len(report['cases']), total=report['total'])), flush=True)
    report['status'] = 'PASS' if report['passed'] == report['total'] else 'FAIL'
    # A source/catalog change during native execution invalidates the result.
    try:
        os_x86.validate_build(build)
        require(os_x86.producer_sources(__file__) == producers,
                'Bash suite verifier changed during native capture')
    except Exception as error:
        report.update(status='FAIL', identity_error=str(error))
    write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    prep = commands.add_parser('prepare')
    prep.add_argument('--bash-build', type=Path, required=True)
    prep.add_argument('--probe-catalog', type=Path, required=True)
    prep.add_argument('--output', type=Path, required=True)
    run = commands.add_parser('run')
    run.add_argument('--build', type=Path, required=True)
    run.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = prepare_catalog(args.bash_build, args.probe_catalog, args.output) if args.command == 'prepare' else run_suite(args.build, args.output)
        print(json.dumps(result, indent=2))
        return int(result['status'] == 'FAIL')
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps(dict(status='FAIL', error=str(error))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
