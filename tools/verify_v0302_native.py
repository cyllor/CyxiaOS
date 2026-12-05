#!/usr/bin/env python3
"""Capture the AArch64 authenticated Echo development fixture under the native lease."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import doctor
import verify_v020_production as production
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
from v020_production_qemu import sha
from x86_64 import prepare_native_lock


ROOT = doctor.ROOT
ELF = ROOT / 'target/aarch64-unknown-none-softfloat/debug/cyxia-kernel'
VERIFIER = Path(production.__file__).resolve()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')


def capture(output, elf=None, timeout=120, qemu_sha256=None):
    require(1 <= timeout <= 300, 'QEMU timeout must be between 1 and 300 seconds')
    require(qemu_sha256 is None or re.fullmatch(r'[0-9a-f]{64}', qemu_sha256),
            'invalid QEMU SHA-256 pin')
    output = output.expanduser()
    require(not output.is_symlink(), 'evidence output is a symbolic link')
    output = output.resolve()
    output.mkdir(parents=True, mode=0o700)
    report = {
        'status': 'FAIL', 'scope': 'aarch64 authenticated Echo development fixture',
        'formal_verdict': False, 'built_in_run': elf is None,
        'source_binding': 'production verifier scope',
        'verifier_sha256': sha(VERIFIER),
    }
    try:
        with native_lease(prepare_native_lock(DEFAULT_NATIVE_LOCK)):
            idle_native_host()
            environment = doctor.v0302_env()
            profile = 'aarch64-echo' if elf is None else 'aarch64-echo-runtime'
            prerequisites = doctor.inspect_v0302(profile, environment=environment)
            write_json(output / 'doctor.json', prerequisites)
            failed = [key for key, value in prerequisites.items()
                      if isinstance(value, dict) and value.get('ready') is False]
            require(prerequisites['ready'], 'environment checks failed: ' + ', '.join(failed))
            facts = prerequisites['facts']
            environment['TMPDIR'] = facts['temporary']['path']
            qemu = Path(facts['qemu_path'])
            observed_qemu = sha(qemu)
            report.update(qemu_sha256=observed_qemu, expected_qemu_sha256=qemu_sha256)
            require(qemu_sha256 is None or observed_qemu == qemu_sha256, 'wrong QEMU executable')

            before = production.source_manifest()
            before_path = output / 'source-before.json'
            write_json(before_path, before)
            report['source_before_sha256'] = sha(before_path)
            evidence = output / 'echo'
            command = [sys.executable, '-B', str(VERIFIER), '--authenticated-net',
                       '--qmp-stdio', '--timeout', str(timeout), '--output', str(evidence),
                       '--qemu-sha256', observed_qemu]
            if elf is None:
                environment['CARGO_TARGET_DIR'] = str(ROOT / 'target')
                command = [facts['rustup'], 'run', doctor.PINNED_RUST, *command]
                artifact = ELF
            else:
                artifact = elf.expanduser().resolve(strict=True)
                require(artifact.is_file(), 'prebuilt ELF is not a regular file')
                report['prebuilt_elf_sha256'] = sha(artifact)
                command += ['--elf', str(artifact)]
            report['command'] = command
            with (output / 'command.log').open('wb') as log:
                child = subprocess.run(command, cwd=ROOT, env=environment,
                                       stdout=log, stderr=subprocess.STDOUT)
            report['exit_code'] = child.returncode
            receipt = evidence / 'summary.json'
            require(receipt.is_file(), 'verifier produced no summary. See command.log')
            result = json.loads(receipt.read_text(encoding='utf-8'))
            report['echo_summary_sha256'] = sha(receipt)
            require(child.returncode == 0 and result['status'] == 'PASS',
                    'Echo verification failed. ' + result.get('error', 'See command.log'))
            require(result['tls_echo_turn_verified'] is True
                    and result['tls_credit_retirement_verified'] is True,
                    'authenticated Echo or normal close receipt is absent')
            elf_sha256 = sha(artifact)
            require(result['elf_sha256'] == elf_sha256 == report.get('prebuilt_elf_sha256', elf_sha256),
                    'ELF hash differs from the verified input')
            require(result['qemu_sha256'] == observed_qemu == sha(qemu),
                    'QEMU hash differs from the verified input')
            require(result['source_manifest_sha256'] == report['source_before_sha256']
                    == sha(evidence / 'source-manifest.json') and before == production.source_manifest(),
                    'production verifier sources changed during capture')
            report.update(status='PASS', elf_sha256=elf_sha256,
                          tls_echo_turn_verified=True, tls_credit_retirement_verified=True)
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
    write_json(output / 'summary.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='new evidence directory')
    parser.add_argument('--elf', type=Path, help='reuse a fixture ELF from a separate build')
    parser.add_argument('--timeout', type=float, default=120, help='QEMU runtime limit in seconds')
    parser.add_argument('--qemu-sha256', default=os.environ.get('CYXIA_V020_QEMU_SHA256'),
                        help='require this SHA-256 for the selected QEMU executable')
    args = parser.parse_args()
    try:
        report = capture(args.output, args.elf, args.timeout, args.qemu_sha256)
    except (OSError, ValueError) as error:
        parser.exit(1, str(error) + '\n')
    print(json.dumps(report, indent=2))
    return int(report['status'] != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
