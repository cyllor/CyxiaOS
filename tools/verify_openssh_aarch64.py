#!/usr/bin/env python3
"""Build and run the isolated AArch64 OpenSSH prerequisite fixture.

The eight prerequisite cases keep a fixed denominator. The upstream sshd -V
diagnostic is separate; neither proves SSH authentication or a running service.
This CPU0 legacy-desktop fixture cannot certify unified production execution.
Only the generic UART/QEMU helpers are reused from the existing ARM verifier;
OpenSSH catalogs, builds and execution receipts have their own identities.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_bash
import build_openssh
from build_sources import build_cache_context, code_source_map
import cdcf_dpt
from check_elf import boot_profile, inspect_elf
from doctor import ROOT, env
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
import os_smoke
import os_x86
from prepare_openssh_guest import check_bash_build
from target_profile import profile_for
from verify_bash_aarch64 import ArmPipeConsole, qemu_identity
from verify_bash_guest import require_shared_reclaimed
from verify_openssh_guest import EXIT_CODES, PROBE_CASES, summarize
from verify_ported import parse_processes
import x86_64 as common

SCHEMA = 'cyxia-openssh-aarch64-legacy-v1'
TARGET = 'aarch64-unknown-none-softfloat'
FEATURES = ['ported', 'large-memory', 'openssh-server']
BOOT_PROFILE = dict(version=1, ram_mib=512, heap_pages=4096)
RUSTFLAGS = ['-C', 'relocation-model=static', '-C', 'code-model=large']
SCOPE = 'isolated AArch64 CPU0 legacy-desktop/ported,large-memory,openssh-server fixture; not unified production'
ELFS = ('probe.elf', 'openssh-probe.elf', *(name + '.elf' for name in build_openssh.PROGRAMS))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def validate_catalog(catalog):
    catalog = Path(catalog).resolve(strict=True)
    path = catalog / 'guest-inputs.json'
    receipt = common.read_json(path)
    common.require(receipt.get('schema') == 'cyxia-openssh-guest-inputs-v1'
                   and receipt.get('evidence_class') == 'GUEST_INPUTS'
                   and receipt.get('architecture') == 'aarch64'
                   and receipt.get('status') == 'PREPARED_NOT_RUN'
                   and receipt.get('guest_execution') == 'NOT_RUN', 'unsupported ARM OpenSSH catalog')
    inputs = os_x86.catalog_inputs(catalog)
    expected = {*ELFS, 'rootfs/etc/ssh/sshd_config'}
    if receipt.get('bash_build'):
        expected.add('bash.elf')
        bash = receipt['bash_build']
        common.require(common.sha(Path(bash['report'])) == bash['report_sha256']
                       and inputs.get('bash.elf') == bash['elf_sha256'], 'ARM Bash identity differs')
    if receipt.get('service_test'):
        expected.update(('rootfs/etc/passwd', 'rootfs/etc/group', 'rootfs/home/cyxia/.ssh/authorized_keys'))
    common.require(receipt.get('artifacts') == inputs
                   and set(inputs) == expected,
                   'ARM OpenSSH catalog file closure or bytes differ')
    required = {str(ROOT / name) for name in (
        'user/ported/openssh_probe.c', 'ports/openssh/sshd_config',
        'tools/prepare_openssh_guest.py', 'tools/build_openssh.py', 'tools/build_bash.py')}
    common.require(required <= set(receipt.get('producers', {})), 'missing ARM catalog source bindings')
    build_bash.check_inputs_unchanged(receipt['producers'])
    cross_path = Path(receipt['cross_build_report'])
    common.require(common.sha(cross_path) == receipt['cross_build_report_sha256'],
                   'ARM cross-build receipt changed')
    cross = common.read_json(cross_path)
    target = profile_for('aarch64')
    common.require(cross.get('status') == 'PASS' and cross.get('evidence_class') == 'CROSS_BUILD'
                   and cross.get('classification') == 'LINUX_REBUILD'
                   and cross.get('target') == json.loads(json.dumps(target.identity()))
                   and set(cross.get('staged_files', {})) == set(build_openssh.PROGRAMS),
                   'invalid ARM OpenSSH cross-build closure')
    for name in build_openssh.PROGRAMS:
        image = catalog / (name + '.elf')
        common.require(cross['staged_files'][name]['sha256'] == inputs[name + '.elf']
                       and cross['staged_files'][name]['bytes'] == image.stat().st_size,
                       'ARM catalog differs from cross-built upstream executable: ' + name)
    common.require(cross['sdk'] == receipt['sdk'] and cross['linux_headers'] == receipt['linux_headers'],
                   'ARM catalog compiler/header inputs differ from cross build')
    sdk = build_bash.check_sdk(Path(receipt['sdk']['root']), target)
    common.require(sdk == receipt['sdk'], 'ARM SDK input drift')
    if receipt.get('bash_build'):
        image, checked = check_bash_build(Path(receipt['bash_build']['report']).parent, target, sdk)
        common.require(checked == receipt['bash_build'] and common.sha(image) == inputs['bash.elf'],
                       'ARM Bash build, producer or target identity differs')
    common.require(not receipt.get('service_test') or receipt.get('bash_build'),
                   'ARM service fixture requires its actual Bash build')
    common.require(build_openssh.check_linux_headers(receipt['linux_headers']['root'], target)
                   == receipt['linux_headers'], 'ARM UAPI input drift')
    build_bash.check_inputs_unchanged(cross['producer_inputs_sha256'])
    for name in inputs:
        if not name.endswith('.elf'):
            continue
        build_bash.inspect_elf(catalog / name, target)
    return dict(receipt=receipt, receipt_sha256=common.sha(path), inputs=inputs)


def build_environment(cache, compiler, catalog):
    environment = common.build_environment(cache)
    common.require(not any(environment.get(key) for key in (
        'CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS',
        'CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_LINKER')), 'ambient ARM compiler override')
    common.require(not any(key.startswith('CYXIA_') and (key.endswith('_ELF')
                   or key in ('CYXIA_SYSROOT', 'CYXIA_CC')) for key in environment),
                   'use explicit ARM compiler/catalog inputs')
    environment.update(CARGO_ENCODED_RUSTFLAGS='\x1f'.join(RUSTFLAGS),
                       CYXIA_SYSROOT=str(catalog), CYXIA_CC=compiler, CYXIA_CONTROL_PLANE='off')
    return environment


def kernel_command(cargo, profile):
    common.require(profile in ('dev', 'release'), 'unsupported kernel profile')
    return [cargo, 'build', '--locked', '--offline', '-p', 'cyxia-kernel', '--bin', 'cyxia-kernel',
            '--target', TARGET, '--no-default-features', '--features', ','.join(FEATURES),
            '--message-format=json-render-diagnostics'] + (['--release'] if profile == 'release' else [])


def require_boot_profile(boot):
    common.require(boot == BOOT_PROFILE, 'ARM OpenSSH requires the registered 512 MiB large-memory profile')


def embedded_images(raw, layout, catalog):
    embedded = {}
    names = (*ELFS, 'bash.elf') if (Path(catalog) / 'bash.elf').is_file() else ELFS
    for name in names:
        payload = (Path(catalog) / name).read_bytes()
        common.require(payload and raw.count(payload) == 1
                       and any(payload in raw[seg['offset']:seg['offset'] + seg['size']]
                               for seg in layout['loads'] if not seg['flags'] & 2),
                       'ARM executable must be embedded once in a read-only load: ' + name)
        embedded[name] = common.sha_bytes(payload)
    return embedded


def cache_inputs(sources, catalog, inputs):
    return {**sources, '@arm-openssh-config': common.digest_map(dict(
        features=FEATURES, catalog=str(catalog), inputs=inputs, rustflags=RUSTFLAGS,
        control_plane='off', schema=SCHEMA))}


def build_kernel(catalog, output, cache_base, profile='dev'):
    catalog = Path(catalog).resolve(strict=True)
    before = validate_catalog(catalog)
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        output = common.fresh_output(output)
        sources = code_source_map(ROOT)
        producers = os_x86.producer_sources(__file__)
        cache = build_cache_context(cache_base, ROOT, cache_inputs(sources, catalog, before['inputs']))
        cargo, rustc, compiler = (common.executable(name) for name in ('cargo', 'rustc', 'clang'))
        versions, binaries = common.compiler_tools(cargo, rustc)
        common.require(versions['rustc'].startswith('rustc 1.95.0 ')
                       and versions['cargo'].startswith('cargo 1.95.0 '), 'Rust 1.95.0 required')
        command = kernel_command(cargo, profile)
        try:
            with (output / 'build.log').open('wb') as log:
                completed = subprocess.run(command, cwd=ROOT, env=build_environment(cache, compiler, catalog),
                                           stdout=log, stderr=subprocess.STDOUT, timeout=900)
            common.require(completed.returncode == 0, 'ARM kernel compilation failed; see build.log')
            artifact = Path(cache['effective']) / TARGET / ('debug' if profile == 'dev' else 'release') / 'cyxia-kernel'
            common.require(artifact.resolve(strict=True).is_relative_to(Path(cache['effective']).resolve()),
                           'ARM artifact is outside the selected Cargo cache')
            raw = common.bounded_bytes(artifact, 128 * 1024 * 1024)
            layout, boot = inspect_elf(raw), boot_profile(raw)
            require_boot_profile(boot)
            cdcf = cdcf_dpt.package_receipt(raw, ROOT, cdcf_dpt.compiler(rustc),
                                          output / 'build.log', expected_control_plane='off')
            embedded = embedded_images(raw, layout, catalog)
            common.require(code_source_map(ROOT) == sources and os_x86.producer_sources(__file__) == producers,
                           'ARM build source/producer drift')
            common.require(validate_catalog(catalog) == before, 'ARM catalog changed during build')
            (output / 'kernel.elf').write_bytes(raw)
            result = dict(schema=SCHEMA, status='BUILT_NOT_RUN', architecture='aarch64',
                          scope=SCOPE, production_verified=False, unified_cpu_verified=False,
                          target=TARGET, features=FEATURES, profile=profile, control_plane='off',
                          source_root=str(ROOT), sources=sources, source_sha256=common.digest_map(sources),
                          producer_sources=producers, catalog=str(catalog), external_inputs=before['inputs'],
                          guest_inputs_sha256=before['receipt_sha256'], embedded_images=embedded,
                          cache=cache, build_argv=command, rustflags=RUSTFLAGS, boot_profile=boot,
                          tool_versions=versions, compiler_binaries=binaries,
                          cargo=dict(path=cargo, sha256=common.sha(cargo)),
                          rustc=dict(path=rustc, sha256=common.sha(rustc)),
                          cc=dict(path=compiler, sha256=common.sha(compiler), version=common.version(compiler)),
                          cdcf=cdcf, layout=layout, kernel_sha256=common.sha_bytes(raw), guest_execution='NOT_RUN')
            write_json(output / 'build-manifest.json', result)
            return result
        except Exception as error:
            write_json(output / 'failure.json', dict(status='FAIL', stage='ARM_OPENSSH_KERNEL_BUILD',
                       error=str(error), scope=SCOPE, guest_execution='NOT_RUN', build_argv=command))
            raise


def validate_kernel(build):
    build = Path(build).resolve(strict=True)
    receipt = common.read_json(build / 'build-manifest.json')
    common.require(receipt.get('schema') == SCHEMA and receipt.get('status') == 'BUILT_NOT_RUN'
                   and receipt.get('target') == TARGET and receipt.get('features') == FEATURES
                   and receipt.get('scope') == SCOPE and receipt.get('control_plane') == 'off'
                   and receipt.get('source_root') == str(ROOT)
                   and receipt.get('production_verified') is False
                   and receipt.get('unified_cpu_verified') is False, 'unsupported ARM OpenSSH build receipt')
    sources = code_source_map(ROOT)
    common.require(receipt['sources'] == sources and receipt['source_sha256'] == common.digest_map(sources),
                   'compiled ARM source identity changed')
    common.require(receipt['producer_sources'] == os_x86.producer_sources(__file__),
                   'ARM OpenSSH producer changed')
    catalog = validate_catalog(receipt['catalog'])
    common.require(receipt['external_inputs'] == catalog['inputs']
                   and receipt['guest_inputs_sha256'] == catalog['receipt_sha256'], 'ARM embedded catalog changed')
    common.require(receipt['cache'] == build_cache_context(receipt['cache']['base'], ROOT,
                   cache_inputs(sources, receipt['catalog'], catalog['inputs'])), 'ARM Cargo cache identity changed')
    raw = common.bounded_bytes(build / 'kernel.elf', 128 * 1024 * 1024)
    require_boot_profile(boot_profile(raw))
    common.require(common.sha_bytes(raw) == receipt['kernel_sha256']
                   and inspect_elf(raw) == receipt['layout'] and boot_profile(raw) == receipt['boot_profile']
                   and embedded_images(raw, receipt['layout'], receipt['catalog']) == receipt['embedded_images'],
                   'ARM kernel/ELF/boot/catalog identity mismatch')
    cargo, rustc, compiler = (common.executable(name) for name in ('cargo', 'rustc', 'clang'))
    versions, binaries = common.compiler_tools(cargo, rustc)
    common.require(receipt['tool_versions'] == versions and receipt['compiler_binaries'] == binaries,
                   'ARM Rust toolchain identity changed')
    for name, value in (('cargo', cargo), ('rustc', rustc)):
        common.require(receipt[name] == dict(path=value, sha256=common.sha(value)), 'ARM tool identity changed')
    common.require(receipt['cc'] == dict(path=compiler, sha256=common.sha(compiler), version=common.version(compiler))
                   and receipt['build_argv'] == kernel_command(cargo, receipt['profile'])
                   and receipt['rustflags'] == RUSTFLAGS, 'ARM compiler or command drift')
    cdcf_dpt.verify_receipt(raw, ROOT, cdcf_dpt.compiler(rustc), receipt['cdcf'], expected_control_plane='off')
    return receipt


def launch_record(raw):
    launches = list(re.finditer(rb'^ELF pid=([1-9][0-9]*) started;[^\r\n]*\r?$', raw, re.M))
    common.require(len(launches) == 1, 'expected one real ARM ELF launch')
    common.require(re.fullmatch(rb'ELF pid=[1-9][0-9]* started; ABI=Linux-AArch64-subset '
                               rb'image AI_DIRECT model=8195 pages=[1-9][0-9]*\r?', launches[0][0]) is not None,
                   'launch is not the admitted ARM fixture')
    return launches[0], int(launches[0][1])


def terminal_record(raw, pid, expected, after):
    exits = list(re.finditer(rb'^EL0 pid=' + str(pid).encode()
                            + rb' ([A-Za-z]+) code=([0-9]+)\b[^\r\n]*\r?$', raw, re.M))
    common.require(len(exits) == 1 and exits[0][1] == b'Exited'
                   and int(exits[0][2]) == expected and after < exits[0].start(),
                   'ARM result lacks one ordered same-PID matching exit')
    return exits[0]


def parse_probe(raw, case):
    common.require(case in PROBE_CASES, 'unknown ARM OpenSSH prerequisite')
    launch, pid = launch_record(raw)
    stages = list(re.finditer(rb'^(?:cyxia:/> )?(OPENSSH_PROBE(?!_DETAIL(?: |\r?$))[^\r\n]*)\r?$', raw, re.M))
    common.require(len(stages) == 1, 'missing, duplicate or late ARM OpenSSH result')
    record = re.fullmatch(rb'OPENSSH_PROBE case=([a-z-]+) status=(PASS|FAIL|BLOCKED) errno=([0-9]+)', stages[0][1])
    common.require(record is not None, 'invalid ARM OpenSSH result')
    identity, status, error = record.groups()
    status, error = status.decode(), int(error)
    common.require(identity.decode() == case and error <= 4095 and (status != 'PASS' or error == 0),
                   'ARM case/errno mismatch')
    common.require(launch.start() < stages[0].start(), 'ARM probe result preceded launch')
    terminal_record(raw, pid, EXIT_CODES[status], stages[0].start())
    details = re.findall(rb'^OPENSSH_PROBE_DETAIL stage=([^\r\n]+)\r?$', raw, re.M)
    return dict(case=case, pid=pid, status=status, errno=error, exit_code=EXIT_CODES[status],
                details=[value.decode('ascii', errors='replace') for value in details])


def parse_version(raw):
    launch, pid = launch_record(raw)
    versions = list(re.finditer(rb'^(?:cyxia:/> )?(OpenSSH_10\.6p2(?:, [^\r\n]+)?)\r?$', raw, re.M))
    common.require(len(versions) == 1 and launch.start() < versions[0].start(),
                   'missing, duplicate or unordered upstream sshd version')
    terminal_record(raw, pid, 0, versions[0].start())
    return dict(case='sshd-version', pid=pid, status='PASS', exit_code=0,
                version=versions[0][1].decode('ascii'))


def observe_exit(console, pid, code, boot):
    at = console.command('posix list')
    rows = parse_processes(bytes(console.raw[at:]))
    common.require(pid in rows, 'ARM parent is absent from final process receipt')
    expected = dict(state='Exited', free_pages=64, heap_pages=0, image_pages=0,
                    thread_count=0, heap_free=boot['heap_pages'], image_free=4096,
                    heap_allocations=0, heap_largest_free=boot['heap_pages'], esr=0, far=0)
    for observed_pid, row in rows.items():
        for field, value in expected.items():
            common.require(row.get(field) == value, f'ARM pid {observed_pid} did not reclaim {field}')
    common.require(rows[pid]['code'] == code and rows[pid].get('syscalls', 0) > 0,
                   'ARM parent lacks real execution with matching exit status')
    objects = os_smoke.object_snapshot(console)
    common.require(all(objects[name] == 0 for name in ('live', 'references', 'epolls', 'watches')),
                   'ARM execution leaked open descriptions or watches')
    at = console.commands[-1]['serial_offset']
    shared = require_shared_reclaimed(bytes(console.raw[at:]))
    return dict(processes=list(rows.values()), objects=objects, shared_memory=shared,
                scope='legacy fixed 64-page grant, 4096-page executable/heap/shared pools')


def launch_argv(qemu, build, manifest, *, disk=None):
    """The validated legacy ARM fixture uses an ELF kernel and MMIO devices."""
    require_boot_profile(manifest['boot_profile'])
    argv = [qemu, '-machine', 'virt-10.2,gic-version=2,secure=off,virtualization=off',
            '-cpu', 'cortex-a53', '-smp', '1', '-m', str(manifest['boot_profile']['ram_mib']) + 'M',
            '-accel', 'tcg', '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
            '-nic', 'none', '-global', 'virtio-mmio.force-legacy=false',
            '-object', 'rng-random,id=cyxentropy,filename=/dev/urandom',
            '-device', 'virtio-rng-device,rng=cyxentropy',
            '-kernel', str(Path(build) / 'kernel.elf'), '-no-reboot']
    if disk is not None:
        argv += ['-drive', f'if=none,id=sshstore,format=raw,file={disk},cache=none',
                 '-device', 'virtio-blk-device,drive=sshstore']
    return argv


def run_case(build, output, manifest, case):
    output = common.fresh_output(output)
    process = console = parsed = None
    result = dict(case=case, status='FAIL', architecture='aarch64', scope=SCOPE,
                  proof_class='RUNTIME_QEMU_AARCH64_LEGACY', transport='real-framed-uart-stdio',
                  production_verified=False, unified_cpu_verified=False, guest_exit_code=None)
    parse = parse_version if case == 'sshd-version' else lambda raw: parse_probe(raw, case)
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        qemu = qemu_identity()
        argv = launch_argv(qemu['path'], build, manifest)
        result.update(qemu=qemu, argv=argv, kernel_sha256=manifest['kernel_sha256'])
        write_json(output / 'qemu-command.json', argv)
        with (output / 'qemu-stderr.log').open('wb') as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, env=env(), bufsize=0)
                console = ArmPipeConsole(process, output)
                console.until(os_smoke.PROMPT, timeout=60)
                common.require(b'ENTROPY_READY VIRTIO MECHANISM' in console.raw, 'ARM lacks real entropy initialization')
                console.command('mkdir /tmp')
                before = os_smoke.object_snapshot(console)
                common.require(all(before[name] == 0 for name in ('live', 'references', 'epolls', 'watches')),
                               'ARM guest begins with live OFD state')
                at = console.commands[-1]['serial_offset']
                shared_before = require_shared_reclaimed(bytes(console.raw[at:]))
                result['before'] = dict(objects=before, shared_memory=shared_before)
                program = case if case == 'sshd-version' else 'openssh-probe-' + case
                start = console.command('posix exec ' + program)
                pid = int(console.until(rb'^ELF pid=([1-9][0-9]*) started;', start)[1])
                marker = (rb'OpenSSH_10\.6p2' if case == 'sshd-version' else
                          rb'OPENSSH_PROBE case=' + case.encode() + rb' status=(?:PASS|FAIL|BLOCKED) errno=[0-9]+\r?\n')
                console.until(marker, start, timeout=60)
                console.until(rb'^EL0 pid=' + str(pid).encode() + rb' Exited code=[0-9]+\b', start, timeout=30)
                parsed = parse(bytes(console.raw))
                result.update(parsed, guest_exit_code=parsed['exit_code'], guest_process=dict(
                    pid=pid, state='Exited', exit_code=parsed['exit_code']))
                result['reclamation'] = observe_exit(console, pid, parsed['exit_code'], manifest['boot_profile'])
                common.require(result['reclamation']['objects'] == before, 'ARM OFD state changed after cleanup')
                common.require(result['reclamation']['shared_memory'] == shared_before,
                               'ARM shared-memory state changed after cleanup')
            except Exception as error:
                result.update(status='FAIL', error=str(error))
            finally:
                if console is not None:
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (OSError, ValueError) as error:
                            result.update(status='FAIL', capture_drain_error=str(error))
                            break
                        time.sleep(0.01)
                if process is not None:
                    result['qemu_exit_before_host_stop'] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            result['qemu_stop'] = 'host-terminate-after-observation'
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                            result.update(status='FAIL', qemu_stop='host-kill-after-stop-timeout')
                    else:
                        result.update(status='FAIL', qemu_stop='exited-without-host-stop')
                    result['qemu_exit_code'] = process.returncode
                    # With the producer stopped, pump drains all remaining pipe
                    # bytes to EOF. Final acceptance includes this exact tail.
                    if console is not None:
                        try:
                            console.pump(require_running=False)
                            console.require_complete_capture()
                            final = parse(bytes(console.raw))
                            common.require(parsed is not None and final == parsed, 'late ARM result/identity change')
                        except (OSError, ValueError) as error:
                            result.update(status='FAIL', capture_final_error=str(error))
                        write_json(output / 'commands.json', console.commands)
                        result.update(serial_sha256=common.sha(output / 'serial.raw'),
                                      console_sha256=common.sha(output / 'console.txt'),
                                      framing=dict(frames=console.decoder.frames, loss=console.decoder.loss,
                                                   corrupt=console.decoder.corrupt,
                                                   pending_bytes=len(console.decoder.buffer)))
                    process.stdin.close()
                    process.stdout.close()
        try:
            common.require(qemu_identity() == qemu, 'ARM QEMU identity changed during capture')
        except (OSError, ValueError) as error:
            result.update(status='FAIL', qemu_identity_error=str(error))
    write_json(output / 'result.json', result)
    return result


def run_suite(build, output, cases=None, with_version=False):
    build = Path(build).resolve(strict=True)
    selected = list(PROBE_CASES) if cases is None else cases
    common.require(selected and len(selected) == len(set(selected)) and set(selected) <= set(PROBE_CASES),
                   'invalid ARM OpenSSH case selection')
    manifest = validate_kernel(build)
    output = common.fresh_output(output)
    rows = []
    report = dict(schema=SCHEMA, proof_class='RUNTIME_QEMU_AARCH64_LEGACY', architecture='aarch64',
                  scope=SCOPE, unified_cpu_verified=False, architecture_gate_passed=False,
                  formal_verdict=False, kernel_sha256=manifest['kernel_sha256'],
                  source_sha256=manifest['source_sha256'],
                  build_manifest_sha256=common.sha(build / 'build-manifest.json'),
                  guest_inputs_sha256=manifest['guest_inputs_sha256'],
                  embedded_images=manifest['embedded_images'],
                  diagnostics={'sshd-version': dict(status='NOT_RUN')}, **summarize(rows))
    write_json(output / 'summary.json', report)
    try:
        for case in [*selected, *(['sshd-version'] if with_version else [])]:
            try:
                entry = run_case(build, output / case, manifest, case)
            except Exception as error:
                entry = dict(case=case, status='FAIL', error=str(error), guest_exit_code=None)
                if (output / case).is_dir():
                    write_json(output / case / 'result.json', entry)
            if case == 'sshd-version':
                report['diagnostics'][case] = entry
            else:
                rows.append(entry)
                report.update(summarize(rows))
            write_json(output / 'summary.json', report)
            print(json.dumps(dict(case=case, status=entry['status'], counts=report['counts'], total=report['total'])), flush=True)
        validate_kernel(build)
        if report['diagnostics']['sshd-version']['status'] == 'FAIL':
            report.update(status='FAIL', diagnostic_failed=True)
    except Exception as error:
        report.update(status='FAIL', identity_error=str(error))
    finally:
        write_json(output / 'summary.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    build = commands.add_parser('build')
    build.add_argument('--catalog', type=Path, required=True)
    build.add_argument('--output', type=Path, required=True)
    build.add_argument('--cache-base', type=Path, required=True)
    build.add_argument('--profile', choices=('dev', 'release'), default='dev')
    run = commands.add_parser('run')
    run.add_argument('--build', type=Path, required=True)
    run.add_argument('--output', type=Path, required=True)
    run.add_argument('--case', choices=PROBE_CASES, action='append')
    run.add_argument('--with-version', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'build':
            result = build_kernel(args.catalog, args.output, args.cache_base, args.profile)
        else:
            result = run_suite(args.build, args.output, args.case, args.with_version)
        print(json.dumps({key: result.get(key) for key in ('status', 'scope', 'total', 'counts', 'kernel_sha256')}, indent=2))
        return 0 if result['status'] in ('PASS', 'BUILT_NOT_RUN') else 2
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps(dict(status='FAIL', error=str(error), scope=SCOPE)), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
