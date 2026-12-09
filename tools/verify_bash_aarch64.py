#!/usr/bin/env python3
"""Build and exercise the explicitly isolated AArch64 legacy Bash fixture.

This is the CPU0-only `--no-default-features --features ported,large-memory` fixture. It
cannot certify the unified production composition or interactive job control.
Native execution uses the real framed UART over stdio and the common native
host exclusion lock; no socket, historical guest transcript or emulated syscall
result is accepted. Kernel packaging keeps the existing CDCF/ELF/source gates.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_bash
from build_sources import build_cache_context, code_source_map
import cdcf_dpt
from check_elf import boot_profile, inspect_elf
from doctor import ROOT, env
from native_pipe_probe import PipeTransport
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
import os_smoke
import os_x86
from target_profile import profile_for
from transport import FrameDecoder
import verify_bash as suite
from verify_bash_guest import parse_case, prepare_case, require_shared_reclaimed, wrapper
from verify_ported import parse_processes
import x86_64 as common


SCHEMA = 'cyxia-bash-aarch64-legacy-v2'
TARGET = 'aarch64-unknown-none-softfloat'
FEATURES = ['ported', 'large-memory']
BOOT_PROFILE = dict(version=1, ram_mib=512, heap_pages=4096)
RUSTFLAGS = ['-C', 'relocation-model=static', '-C', 'code-model=large']
SCOPE = 'isolated AArch64 CPU0 legacy-desktop/ported,large-memory fixture; not unified production'
CASES = {
    'fork-wait': 'bash-probe-fork', 'exec': 'bash-probe-exec',
    'cloexec': 'bash-probe-cloexec', 'ofd': 'bash-probe-ofd',
    'pipe': 'bash-probe-pipe', 'signal': 'bash-probe-signal',
}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def prepare_catalog(sdk, bash_build, output):
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        return _prepare_catalog(sdk, bash_build, output)


def _prepare_catalog(sdk, bash_build, output):
    sdk, bash_build = Path(sdk).resolve(), Path(bash_build).resolve()
    selected = profile_for('aarch64')
    before = build_bash.check_sdk(sdk, selected)
    receipt = common.read_json(bash_build / 'build-report.json')
    common.require(receipt.get('status') == 'PASS' and receipt.get('evidence_class') == 'CROSS_BUILD'
                   and receipt.get('target') == json.loads(json.dumps(selected.identity())),
                   'need a real AArch64 Bash build')
    binary = bash_build / 'rootfs/bin/bash'
    common.require(common.sha(binary) == receipt.get('staged_sha256') and not binary.is_symlink(),
                   'Bash binary does not match its cross-build receipt')
    output = common.fresh_output(output)
    (output / 'logs').mkdir()
    source = ROOT / 'user/ported/bash_probe.c'
    source_sha = common.sha(source)
    command = [str(selected.cc(sdk)), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
               str(source), '-o', str(output / 'bash-probe.elf')]
    build_bash.run(command, output, 'probe-compile', env=build_bash.build_environment())
    shutil.copyfile(binary, output / 'bash.elf')
    shutil.copyfile(sdk / 'probe.elf', output / 'probe.elf')
    layouts = {name: build_bash.inspect_elf(output / name, selected)
               for name in ('bash.elf', 'bash-probe.elf', 'probe.elf')}
    directory = output / 'rootfs/tests/bash/cases'
    directory.mkdir(parents=True)
    for case in suite.CASES:
        (directory / (case.id + '.sh')).write_bytes(case.script)
    (directory.parent / 'run.sh').write_bytes(wrapper())
    common.require(common.sha(source) == source_sha and build_bash.check_sdk(sdk, selected) == before,
                   'probe producer or SDK changed during catalog preparation')
    result = dict(schema=SCHEMA, status='PREPARED_NOT_RUN', evidence_class='GUEST_INPUTS',
                  architecture='aarch64', scope=SCOPE, production_verified=False,
                  inputs=os_x86.catalog_inputs(output), layouts=layouts, sdk=before,
                  probe_source_sha256=source_sha,
                  bash_build_report_sha256=common.sha(bash_build / 'build-report.json'),
                  bash_sha256=receipt['staged_sha256'],
                  cases=[case.id for case in suite.CASES], total=len(suite.CASES),
                  probe_cases=list(CASES), guest_execution='NOT_RUN')
    write_json(output / 'guest-suite-inputs.json', result)
    return result


def validate_catalog(catalog):
    catalog = Path(catalog).resolve(strict=True)
    receipt = common.read_json(catalog / 'guest-suite-inputs.json')
    common.require(receipt.get('schema') == SCHEMA and receipt.get('architecture') == 'aarch64'
                   and receipt.get('status') == 'PREPARED_NOT_RUN'
                   and receipt.get('scope') == SCOPE and receipt.get('production_verified') is False
                   and receipt.get('cases') == [case.id for case in suite.CASES]
                   and receipt.get('total') == len(suite.CASES)
                   and receipt.get('probe_cases') == list(CASES), 'unsupported ARM catalog')
    common.require(receipt['inputs'] == os_x86.catalog_inputs(catalog), 'ARM catalog input drift')
    common.require(common.sha(ROOT / 'user/ported/bash_probe.c') == receipt['probe_source_sha256'],
                   'C prerequisite probe source changed')
    selected = profile_for('aarch64')
    for name in ('bash.elf', 'bash-probe.elf', 'probe.elf'):
        build_bash.inspect_elf(catalog / name, selected)
    for case in suite.CASES:
        common.require((catalog / 'rootfs/tests/bash/cases' / (case.id + '.sh')).read_bytes()
                       == case.script, 'ARM behavior case changed: ' + case.id)
    common.require((catalog / 'rootfs/tests/bash/run.sh').read_bytes() == wrapper(),
                   'ARM guest wrapper changed')
    return receipt


def build_environment(cache, compiler, catalog):
    environment = common.build_environment(cache)
    extra = ('CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS',
             'CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_LINKER')
    common.require(not any(environment.get(key) for key in extra), 'ambient ARM compiler override')
    common.require(not any(key.startswith('CYXIA_') and (key.endswith('_ELF') or
                   key in ('CYXIA_SYSROOT', 'CYXIA_CC')) for key in environment),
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
    common.require(boot == BOOT_PROFILE, 'ARM Bash requires the registered 512 MiB/4096-page large-memory profile')


def build_kernel(catalog, output, cache_base, profile='dev'):
    catalog = Path(catalog).resolve(strict=True)
    catalog_receipt = validate_catalog(catalog)
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        output = common.fresh_output(output)
        sources = code_source_map(ROOT)
        producers = os_x86.producer_sources(__file__)
        inputs = catalog_receipt['inputs']
        cache_inputs = {**sources, '@arm-bash-config': common.digest_map(dict(
            features=FEATURES, catalog=str(catalog), inputs=inputs, rustflags=RUSTFLAGS,
            control_plane='off'))}
        cache = build_cache_context(cache_base, ROOT, cache_inputs)
        cargo, rustc, compiler = (common.executable(name) for name in ('cargo', 'rustc', 'clang'))
        versions, binaries = common.compiler_tools(cargo, rustc)
        common.require(versions['rustc'].startswith('rustc 1.95.0 ')
                       and versions['cargo'].startswith('cargo 1.95.0 '), 'Rust 1.95.0 required')
        command = kernel_command(cargo, profile)
        environment = build_environment(cache, compiler, catalog)
        try:
            with (output / 'build.log').open('wb') as log:
                completed = subprocess.run(command, cwd=ROOT, env=environment, stdout=log,
                                           stderr=subprocess.STDOUT, timeout=900)
            common.require(completed.returncode == 0, 'ARM kernel compilation failed; see build.log')
            artifact = Path(cache['effective']) / TARGET / ('debug' if profile == 'dev' else 'release') / 'cyxia-kernel'
            common.require(artifact.resolve(strict=True).is_relative_to(Path(cache['effective']).resolve()),
                           'ARM artifact is outside the selected Cargo cache')
            raw = common.bounded_bytes(artifact, 128 * 1024 * 1024)
            layout, boot = inspect_elf(raw), boot_profile(raw)
            require_boot_profile(boot)
            cdcf = cdcf_dpt.package_receipt(raw, ROOT, cdcf_dpt.compiler(rustc),
                                            output / 'build.log', expected_control_plane='off')
            common.require(code_source_map(ROOT) == sources and os_x86.producer_sources(__file__) == producers,
                           'ARM build source/producer drift; this is not a bound build')
            common.require(validate_catalog(catalog)['inputs'] == inputs, 'ARM catalog changed during build')
            for name in ('probe.elf', 'bash-probe.elf', 'bash.elf'):
                payload = (catalog / name).read_bytes()
                common.require(any(payload in raw[seg['offset']:seg['offset'] + seg['size']]
                                   for seg in layout['loads'] if not seg['flags'] & 2),
                               'target image is absent from read-only kernel bytes: ' + name)
            (output / 'kernel.elf').write_bytes(raw)
            result = dict(schema=SCHEMA, status='BUILT_NOT_RUN', architecture='aarch64',
                          scope=SCOPE, production_verified=False, unified_cpu_verified=False,
                          target=TARGET, features=FEATURES, profile=profile, control_plane='off',
                          source_root=str(ROOT), sources=sources, source_sha256=common.digest_map(sources),
                          producer_sources=producers, catalog=str(catalog), external_inputs=inputs,
                          cache=cache, build_argv=command, rustflags=RUSTFLAGS, boot_profile=boot,
                          tool_versions=versions, compiler_binaries=binaries,
                          cargo=dict(path=cargo, sha256=common.sha(cargo)),
                          rustc=dict(path=rustc, sha256=common.sha(rustc)),
                          cc=dict(path=compiler, sha256=common.sha(compiler), version=common.version(compiler)),
                          cdcf=cdcf, layout=layout, kernel_sha256=common.sha_bytes(raw),
                          guest_execution='NOT_RUN')
            write_json(output / 'build-manifest.json', result)
            return result
        except Exception as error:
            write_json(output / 'failure.json', dict(status='FAIL', stage='ARM_KERNEL_BUILD',
                       error=str(error), scope=SCOPE, guest_execution='NOT_RUN', build_argv=command))
            raise


def validate_kernel(build):
    build = Path(build).resolve(strict=True)
    receipt = common.read_json(build / 'build-manifest.json')
    common.require(receipt.get('schema') == SCHEMA and receipt.get('status') == 'BUILT_NOT_RUN'
                   and receipt.get('target') == TARGET and receipt.get('features') == FEATURES
                   and receipt.get('scope') == SCOPE and receipt.get('control_plane') == 'off'
                   and receipt.get('production_verified') is False
                   and receipt.get('unified_cpu_verified') is False, 'unsupported ARM kernel receipt')
    sources = code_source_map(ROOT)
    common.require(receipt['sources'] == sources and receipt['source_sha256'] == common.digest_map(sources),
                   'compiled ARM source identity changed')
    common.require(receipt['producer_sources'] == os_x86.producer_sources(__file__),
                   'ARM build/verifier producer changed')
    common.require(receipt['external_inputs'] == validate_catalog(receipt['catalog'])['inputs'],
                   'embedded ARM catalog changed')
    raw = common.bounded_bytes(build / 'kernel.elf', 128 * 1024 * 1024)
    require_boot_profile(boot_profile(raw))
    common.require(common.sha_bytes(raw) == receipt['kernel_sha256']
                   and inspect_elf(raw) == receipt['layout'] and boot_profile(raw) == receipt['boot_profile'],
                   'ARM kernel/ELF/boot identity mismatch')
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


class ArmPipeConsole(os_smoke.Console):
    """Expose decoded text to parsers while preserving every framed UART byte."""
    def __init__(self, process, output):
        self.decoder = FrameDecoder()
        self.wire_path = output / 'serial.raw'
        self.wire_path.write_bytes(b'')
        self.wire_bytes = 0
        super().__init__(PipeTransport(process), process, output / 'console.txt')

    def pump(self, *, require_running=True):
        while True:
            try:
                wire = self.sock.recv(65536)
                if not wire:
                    break
            except BlockingIOError:
                break
            self.wire_bytes += len(wire)
            with self.wire_path.open('ab') as stream:
                stream.write(wire)
            decoded = b''.join(self.decoder.feed(wire))
            self.raw.extend(decoded)
            with self.capture_path.open('ab') as stream:
                stream.write(decoded)
        common.require(self.wire_bytes < 8 * 1024 * 1024 and len(self.raw) < 4 * 1024 * 1024,
                       'ARM UART capture budget exceeded')
        common.require(not self.decoder.corrupt and not self.decoder.loss, 'ARM UART frame corruption/loss')
        common.require(not any(marker in self.raw for marker in (
            b'CHECK_FAILED', b'SERVICE_PANIC', b'FAIL panic', b'FAIL unexpected exception',
            b'KERNEL_FAULT', b'USER_ENTRY_ERROR', b' panicked at ', b'start failed:'))
            and not re.search(rb'_PROBE (?:RESULT )?FAIL[\s:]', self.raw), 'ARM guest failure')
        if require_running:
            common.require(self.process.poll() is None, 'ARM QEMU exited unexpectedly')

    def command(self, command, expected=()):
        start = len(self.raw)
        payload = command.encode('ascii') + b'\r'
        common.require(len(payload) <= 4096, 'ARM console command too large')
        self.commands.append(dict(command=command, serial_offset=start))
        for offset in range(0, len(payload), 8):
            self.sock.sendall(payload[offset:offset + 8])
            time.sleep(0.01)
            self.pump()
        self.until(os_smoke.PROMPT, start)
        for pattern in expected:
            self.until(pattern, start)
        common.require(not re.search(rb'(error:|start failed:|pair failed:)', self.raw[start:]),
                       'ARM console command failed')
        return start

    def require_complete_capture(self):
        common.require(self.decoder.frames > 0 and not self.decoder.buffer,
                       'ARM UART capture ended with missing or incomplete frames')
        common.require(not self.decoder.corrupt and not self.decoder.loss,
                       'ARM UART capture has corruption or sequence loss')


def validate_probe_transcript(raw, case):
    common.require(case in CASES, 'unknown ARM prerequisite case')
    launches = list(re.finditer(rb'^ELF pid=([1-9][0-9]*) started; ABI=Linux-AArch64-subset '
                               rb'image AI_DIRECT model=8195 pages=([1-9][0-9]*)\r?$', raw, re.M))
    common.require(len(launches) == 1, 'expected one real ARM ELF launch')
    pid = int(launches[0][1])
    stages = list(re.finditer(rb'^(?:cyxia:/> )?(BASH_PROBE[^\r\n]*)\r?$', raw, re.M))
    common.require(len(stages) == 1 and stages[0][1] == f'BASH_PROBE case={case} PASS'.encode(),
                   'wrong, duplicate, absent or failed ARM prerequisite marker')
    exits = list(re.finditer(rb'^EL0 pid=' + str(pid).encode()
                            + rb' ([A-Za-z]+) code=([0-9]+)\b[^\r\n]*\r?$', raw, re.M))
    common.require(len(exits) == 1 and exits[0].groups() == (b'Exited', b'0')
                   and launches[0].start() < stages[0].start() < exits[0].start(),
                   'ARM prerequisite lacks one ordered same-PID zero exit')
    return pid


def observe_exit(console, pid, boot):
    at = console.command('posix list')
    rows = parse_processes(bytes(console.raw[at:]))
    common.require(pid in rows, 'ARM parent is absent from final process receipt')
    for observed_pid, row in rows.items():
        for field, expected in dict(state='Exited', free_pages=64, heap_pages=0, image_pages=0,
                                    thread_count=0, heap_free=boot['heap_pages'],
                                    image_free=4096, heap_allocations=0,
                                    heap_largest_free=boot['heap_pages']).items():
            common.require(row.get(field) == expected, f'ARM pid {observed_pid} did not reclaim {field}')
        common.require(row.get('esr') == 0 and row.get('far') == 0, 'ARM process fault evidence')
    parent = rows[pid]
    common.require(parent['code'] == 0 and parent.get('syscalls', 0) > 0,
                   'ARM parent lacks clean real syscall execution')
    objects = os_smoke.object_snapshot(console)
    common.require(objects['live'] == objects['references'] == objects['epolls'] == objects['watches'] == 0,
                   'ARM execution leaked open descriptions')
    at = console.commands[-1]['serial_offset']
    shared = require_shared_reclaimed(bytes(console.raw[at:]))
    return dict(processes=list(rows.values()), objects=objects, shared_memory=shared,
                scope='legacy fixed 64-page grant pool, 4096-page executable pool, '
                      '4096-page heap per process and 4096-page shared pool')


def qemu_identity():
    path = Path(common.executable('qemu-system-aarch64'))
    version = common.version(path)
    common.require(re.match(r'^QEMU emulator version 10\.2\.2(?: |$)', version), 'QEMU 10.2.2 required')
    root = path.parent
    upstream = (root / 'upstream.txt').read_text().strip()
    selected = common.read_json(ROOT / 'tools/qemu/x86-execution-manifest.json')['upstream_commit']
    common.require(upstream == selected, 'QEMU upstream commit is not the project pin')
    patches = {}
    for line in (root / 'patch.sha256').read_text().splitlines():
        expected, name = line.split(maxsplit=1)
        common.require(name in ('tools/qemu/cyxia-per-vcpu-pmu.patch', 'tools/qemu/cyxia-mttcg-cntpct.patch')
                       and name not in patches and common.sha(ROOT / name) == expected,
                       'QEMU project patch source differs')
        patches[name] = expected
    common.require(len(patches) == 2, 'QEMU provenance omits a project patch')
    binary_sha = common.sha(path)
    common.require((root / 'binary.sha256').read_text().split()[0] == binary_sha,
                   'QEMU binary build-provenance mismatch')
    return dict(path=str(path), sha256=binary_sha, version=version, upstream_commit=upstream,
                patches=patches, guest_evidence_reuse='NONE')


def run_case(build, output, manifest, *, case=None, behavior=None):
    output = common.fresh_output(output)
    process = console = None
    result = dict(status='FAIL', architecture='aarch64', scope=SCOPE,
                  transport='real-framed-uart-stdio', production_verified=False,
                  case=case if case is not None else behavior.id)
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        qemu = qemu_identity()
        argv = [qemu['path'], '-machine', 'virt-10.2,gic-version=2,secure=off,virtualization=off',
                '-cpu', 'cortex-a53', '-smp', '1', '-m', str(manifest['boot_profile']['ram_mib']) + 'M',
                '-accel', 'tcg', '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
                '-nic', 'none', '-global', 'virtio-mmio.force-legacy=false',
                '-object', 'rng-random,id=cyxentropy,filename=/dev/urandom',
                '-device', 'virtio-rng-device,rng=cyxentropy',
                '-kernel', str(build / 'kernel.elf'), '-no-reboot']
        result.update(qemu=qemu, argv=argv, kernel_sha256=manifest['kernel_sha256'])
        write_json(output / 'qemu-command.json', argv)
        with (output / 'qemu-stderr.log').open('wb') as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, env=env(), bufsize=0)
                console = ArmPipeConsole(process, output)
                console.until(os_smoke.PROMPT, timeout=60)
                common.require(b'ENTROPY_READY VIRTIO MECHANISM' in console.raw,
                               'ARM guest lacks real entropy initialization')
                if behavior is not None:
                    prepare_case(console, behavior)
                before = os_smoke.object_snapshot(console)
                common.require(before['live'] == before['references'] == 0, 'ARM guest begins with live OFDs')
                at = console.commands[-1]['serial_offset']
                shared_before = require_shared_reclaimed(bytes(console.raw[at:]))
                result['shared_memory_before'] = shared_before
                start = console.command('posix exec ' + (CASES[case] if case is not None else 'bash-smoke'))
                pid = int(console.until(rb'^ELF pid=([1-9][0-9]*) started;', start)[1])
                marker = (rb'^(?:cyxia:/> )?BASH_PROBE case=' + re.escape(case.encode()) + rb' PASS\r?$'
                          if case is not None else rb'^BASH_CASE result ' + behavior.id.encode() + rb' [0-9]+\r?$')
                console.until(marker, start, timeout=60)
                console.until(rb'^EL0 pid=' + str(pid).encode() + rb' Exited code=0\b', start, timeout=30)
                execution = bytes(console.raw[start:])
                if case is not None:
                    common.require(validate_probe_transcript(execution, case) == pid, 'ARM validated PID changed')
                else:
                    result['behavior'] = parse_case(execution, behavior)
                    common.require(result['behavior']['status'] == 'PASS', 'ARM behavior bytes/status differ')
                result['exit_receipts'] = observe_exit(console, pid, manifest['boot_profile'])
                common.require(result['exit_receipts']['objects'] == before, 'ARM OFD state changed after reclamation')
                common.require(result['exit_receipts']['shared_memory'] == shared_before,
                               'ARM shared-memory state changed after reclamation')
                result.update(status='PASS', guest_process=dict(pid=pid, state='Exited', exit_code=0))
            except Exception as error:
                result['error'] = str(error)
            finally:
                if console is not None:
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (OSError, ValueError) as error:
                            result.update(status='FAIL', capture_drain_error=str(error))
                        time.sleep(0.01)
                    try:
                        console.require_complete_capture()
                    except ValueError as error:
                        result.update(status='FAIL', capture_frame_error=str(error))
                    write_json(output / 'commands.json', console.commands)
                    result.update(serial_sha256=common.sha(output / 'serial.raw'),
                                  console_sha256=common.sha(output / 'console.txt'),
                                  framing=dict(frames=console.decoder.frames, loss=console.decoder.loss,
                                               corrupt=console.decoder.corrupt, pending_bytes=len(console.decoder.buffer)))
                    if console.decoder.loss or console.decoder.corrupt:
                        result['status'] = 'FAIL'
                if process is not None:
                    result['qemu_exit_before_host_stop'] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            result['qemu_stop'] = 'host-terminate-after-capture'
                        except subprocess.TimeoutExpired:
                            process.kill(); process.wait(timeout=5)
                            result.update(status='FAIL', qemu_stop='host-kill-after-stop-timeout')
                    else:
                        result.update(status='FAIL', qemu_stop='exited-without-host-stop')
                    result['qemu_exit_code'] = process.returncode
                    process.stdin.close(); process.stdout.close()
        common.require(qemu_identity() == qemu, 'ARM QEMU identity changed during capture')
    write_json(output / 'result.json', result)
    return result


def run_suite(build, output, *, behavior=False, cases=None):
    build = Path(build).resolve(strict=True)
    manifest = validate_kernel(build)
    selected = list(suite.CASES) if behavior else (cases or list(CASES))
    if not behavior:
        common.require(selected and len(set(selected)) == len(selected)
                       and all(case in CASES for case in selected), 'invalid ARM prerequisite selection')
    output = common.fresh_output(output)
    result = dict(schema=SCHEMA, status='RUNNING', evidence_class='NATIVE_QEMU_AARCH64_LEGACY',
                  scope=SCOPE, production_verified=False, unified_cpu_verified=False,
                  kernel_sha256=manifest['kernel_sha256'],
                  build_manifest_sha256=common.sha(build / 'build-manifest.json'),
                  total=len(selected), passed=0, cases=[])
    write_json(output / 'summary.json', result)
    for case in selected:
        name = case.id if behavior else case
        try:
            entry = run_case(build, output / name, manifest,
                             behavior=case if behavior else None, case=None if behavior else case)
        except Exception as error:
            entry = dict(status='FAIL', case=name, error=str(error))
        result['cases'].append(entry)
        result['passed'] += entry['status'] == 'PASS'
        write_json(output / 'summary.json', result)
        print(json.dumps(dict(case=name, status=entry['status'], passed=result['passed'],
                              completed=len(result['cases']), total=result['total'])), flush=True)
    result['status'] = 'PASS' if result['passed'] == result['total'] else 'FAIL'
    try:
        validate_kernel(build)
    except Exception as error:
        result.update(status='FAIL', identity_error=str(error))
    write_json(output / 'summary.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    prepare = commands.add_parser('prepare')
    prepare.add_argument('--sdk', type=Path, required=True)
    prepare.add_argument('--bash-build', type=Path, required=True)
    prepare.add_argument('--output', type=Path, required=True)
    build = commands.add_parser('build')
    build.add_argument('--catalog', type=Path, required=True)
    build.add_argument('--output', type=Path, required=True)
    build.add_argument('--cache-base', type=Path, required=True)
    build.add_argument('--profile', choices=('dev', 'release'), default='dev')
    for name in ('probes', 'suite'):
        run = commands.add_parser(name)
        run.add_argument('--build', type=Path, required=True)
        run.add_argument('--output', type=Path, required=True)
        if name == 'probes':
            run.add_argument('--case', choices=tuple(CASES), action='append')
    args = parser.parse_args()
    try:
        if args.command == 'prepare':
            result = prepare_catalog(args.sdk, args.bash_build, args.output)
        elif args.command == 'build':
            result = build_kernel(args.catalog, args.output, args.cache_base, args.profile)
        else:
            result = run_suite(args.build, args.output, behavior=args.command == 'suite',
                               cases=getattr(args, 'case', None))
        print(json.dumps({key: result.get(key) for key in
                          ('status', 'scope', 'total', 'passed', 'kernel_sha256')}, indent=2))
        return int(result['status'] == 'FAIL')
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps(dict(status='FAIL', error=str(error), scope=SCOPE)), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
