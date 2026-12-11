#!/usr/bin/env python3
"""Check a materialized Chromium package with its own glibc loader on ARM64 Linux."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import posixpath
import re
import subprocess
import sys
import tempfile

if __package__:
    from . import chromium_runtime_closure as elf, chromium_runtime_package as package, chromium_sdk as sdk
else:
    import chromium_runtime_closure as elf, chromium_runtime_package as package, chromium_sdk as sdk


# The helper runs in a fresh Linux mount namespace. Only the packaged loader
# receives LD_DEBUG. None of the host tools' libraries can enter its report.
CHROOT_EXEC = """\
import os, subprocess, sys
root, loader, trace, *args = sys.argv[1:]
subprocess.run(['/usr/bin/mount', '--bind', root, root], check=True)
subprocess.run(['/usr/bin/mount', '-o', 'remount,bind,ro,nosuid,nodev', root], check=True)
os.chroot(root)
os.chdir('/')
os.setgroups([])
os.setresgid(65534, 65534, 65534)
os.setresuid(65534, 65534, 65534)
env = {'LC_ALL': 'C'}
if trace == 'versions':
    env['LD_DEBUG'] = 'versions'
os.execve(loader, [loader, *args], env)
"""


def invoke(root, loader, *args, versions=False):
    command = [] if os.geteuid() == 0 else ['/usr/bin/sudo', '-n']
    command += ['/usr/bin/unshare', '--mount', '--net', '--propagation', 'private',
                '/usr/bin/setpriv', '--no-new-privs', '/usr/bin/python3', '-I', '-S', '-c', CHROOT_EXEC,
                str(root), loader, 'versions' if versions else '', *args]
    return subprocess.run(command, text=True, capture_output=True, stdin=subprocess.DEVNULL,
                          env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, timeout=120)


def reported_path(text, objects):
    elf.require(text.startswith('/'), 'Unexpected nonabsolute loader path: ' + text)
    path = elf.target_path(posixpath.normpath(text))
    elf.require(path in objects, 'Dynamic loader reported an unpackaged ELF: ' + path)
    return path


def resolutions(stdout, objects):
    paths = []
    vdso = 0
    for line in stdout.splitlines():
        match = re.fullmatch(r'\s*(.+?)\s+\(0x[0-9a-fA-F]+\)\s*', line)
        elf.require(match, 'Unresolved or unrecognized loader mapping: ' + line)
        name = match[1].split(' => ', 1)[-1]
        if name == 'linux-vdso.so.1':
            vdso += 1
        else:
            paths.append(reported_path(name, objects))
    elf.require(vdso == 1 and paths, 'Missing Linux vDSO or file mappings in loader report')
    return paths


def version_checks(stderr, objects):
    checks = set()
    for line in stderr.splitlines():
        match = re.fullmatch(r"\s*\d+:\s+checking for version `([^']+)' in file (.+?) \[0\] "
                             r"required by file (.+?) \[0\]\s*", line)
        elf.require(match, 'Unexpected dynamic loader diagnostic: ' + line)
        checks.add((reported_path(match[3], objects), reported_path(match[2], objects), match[1]))
    return checks


def missing_requirements(result):
    libraries = re.findall(r'error while loading shared libraries: ([^:\n]+):', result.stderr)
    libraries += re.findall(r'^\s*(\S+)\s+=>\s+not found\s*$', result.stdout, re.MULTILINE)
    versions = re.findall(r"(/[^:\n]+): (?:error: version lookup error: )?version `([^']+)' "
                          r"not found \(required by ([^)]+)\)", result.stderr)
    return {'libraries': sorted(set(libraries)), 'versions': [
        {'provider': provider, 'version': name, 'required_by': requester}
        for provider, name, requester in sorted(set(versions))]}


def check_observation(result, scenario, objects):
    selected = scenario['selected']
    scenario['diagnostics'] = result.stderr.splitlines()
    scenario['mappings_stdout'] = result.stdout.splitlines()
    missing = missing_requirements(result)
    if missing['libraries'] or missing['versions']:
        # glibc --list may print a missing required version and return zero.
        scenario['missing_requirements'] = missing
        raise elf.ClosureError('Missing dynamic loader requirement for ' + selected)
    elf.require(result.returncode == 0, f'Packaged loader failed for {selected} ({result.returncode})')
    return resolutions(result.stdout, objects), version_checks(result.stderr, objects)


def read_receipt(path):
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def reachable(objects, roots):
    pending = list(roots)
    found = set()
    while pending:
        name = pending.pop()
        if name not in found:
            found.add(name)
            obj = objects[name]
            pending.extend(obj['resolved_needed'].values())
            if obj['elf']['interpreter']:
                pending.append(obj['elf']['interpreter'])
    return found


def check_package(directory, expected, report, build_receipt=None):
    elf.require(platform.system() == 'Linux' and platform.machine() == 'aarch64', 'ARM64 Linux required')
    report['package_verification'] = package.verify_package(directory, expected)
    graph = sdk.document(directory / 'closure.json')
    elf.require(graph.pop('closure_sha256') == expected == elf.closure_digest(graph), 'Package manifest changed')
    objects = graph['objects']
    main, = graph['entrypoints']
    elf.require(main.startswith('/app/') and graph['machine'] == 183, 'Expected an AArch64 application package')
    main_obj = objects[main]
    interp = main_obj['elf']['interpreter']
    elf.require(interp in objects, 'Main ELF has no packaged dynamic interpreter')
    report.update(entrypoint=main, entrypoint_sha256=main_obj['sha256'], closure_sha256=expected)
    if build_receipt:
        build, digest = read_receipt(build_receipt)
        identity = build['binary']
        elf.require(build['target_built'] is True and identity['machine'] in (183, 'AArch64', 'EM_AARCH64')
                    and identity['sha256'] == main_obj['sha256'] and identity['bytes'] == main_obj['bytes'],
                    'Built AArch64 binary differs from packaged entrypoint')
        report['build_receipt_sha256'] = digest

    root = directory / 'rootfs'
    file_ids = {}
    for path in objects:
        info = (root / path[1:]).stat()
        file_ids[path] = (info.st_dev, info.st_ino)

    def physical_versions(edges):
        return {(file_ids[source], file_ids[dest], version) for source, dest, version in edges}

    explicit = set(graph['explicit_dynamic_libraries']) | {p for p in objects if p.startswith('/app/')}
    plans = []
    for path in [main, *sorted(explicit - {main})]:
        own_loader = objects[path]['elf']['interpreter']
        plans.append((path, own_loader or interp, path if own_loader else main, [] if own_loader else [path]))
    loaders = {}
    reports = []
    observed = set()
    covered = set()
    report.update(interpreters=loaders, scenarios=reports)
    for selected, loader, executable, preloads in plans:
        if loader not in loaders:
            version = invoke(root, loader, '--version')
            elf.require(version.returncode == 0 and not version.stderr and version.stdout.strip(),
                        'Packaged loader version query failed: ' + version.stderr)
            loaders[loader] = {'sha256': objects[loader]['sha256'], 'version': version.stdout.splitlines()[0]}
        args = ['--inhibit-cache']
        if preloads:
            args.extend(['--preload', preloads[0]])
        args.extend(['--list', executable])
        result = invoke(root, loader, *args, versions=True)
        scenario = {'selected': selected, 'interpreter': loader, 'arguments': args, 'exit_code': result.returncode}
        reports.append(scenario)
        mappings, checks = check_observation(result, scenario, objects)
        required = reachable(objects, [executable, *preloads])
        actual_files = {file_ids[p] for p in [executable, *mappings]}
        elf.require(actual_files == {file_ids[p] for p in required}, 'Mapped ELF identities differ for ' + selected)
        declared = {(p, objects[p]['resolved_needed'][soname], v) for p in required
                    for soname, versions in objects[p]['elf']['required_versions'].items() for v in versions}
        elf.require(physical_versions(checks) == physical_versions(declared),
                    'Dynamic version checks differ from ELF imports for ' + selected)
        covered.update(required)
        observed.update(checks)
        scenario.pop('diagnostics')
        scenario.update(mapped_paths=mappings, version_checks=len(checks))
    elf.require(covered == set(objects), 'Materialized ELF files outside the tested startup graphs')
    report['checked_version_edges'] = [list(edge) for edge in sorted(observed)]
    report['covered_elf_paths'] = len(covered)
    report['covered_distinct_elf_files'] = len({file_ids[p] for p in covered})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path)
    anchor = parser.add_mutually_exclusive_group(required=True)
    anchor.add_argument('--closure-sha256', help='Independent expected canonical package digest')
    anchor.add_argument('--package-receipt', type=Path, help='JSON emitted by chromium_runtime_package.py at creation')
    parser.add_argument('--build-receipt', type=Path, help='Bind the packaged main ELF to the successful build')
    parser.add_argument('--output', required=True, type=Path, help='Write the loader verification receipt here')
    args = parser.parse_args(argv)
    directory = args.package.resolve()
    output = args.output.resolve()
    if output == directory or output.is_relative_to(directory):
        parser.error('Write the receipt outside the package')
    report = {'kind': 'chromium.linux_glibc_loader_check', 'schema_version': 1, 'package': str(directory),
              'host_os': platform.system(), 'host_machine': platform.machine(), 'host_kernel': platform.release(),
              'validator_sha256': sdk.digest(Path(__file__))['sha256'],
              'browser_entrypoint_executed': False, 'cyxiaos_guest_execution': 'NOT_RUN'}
    if not os.path.lexists(args.package):
        report['status'] = 'PENDING_PACKAGE'
        rc = 3
    else:
        try:
            expected = args.closure_sha256
            if args.package_receipt:
                stage, receipt_sha = read_receipt(args.package_receipt)
                elf.require(Path(stage['rootfs']).resolve() == directory / 'rootfs', 'Creation receipt refers to another rootfs')
                expected = stage['closure_sha256']
                report['package_receipt_sha256'] = receipt_sha
            check_package(directory, expected, report, args.build_receipt)
            report['status'] = 'VERIFIED_LINUX_GLIBC_LIST'
            rc = 0
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
            report.update(status='FAILED', error=str(error))
            rc = 1
    report['completed_at_utc'] = datetime.now(timezone.utc).isoformat()
    with tempfile.NamedTemporaryFile(mode='w', dir=output.parent, delete=False) as temporary:
        json.dump(report, temporary, indent=2, sort_keys=True)
        temporary.write('\n')
        temporary.flush()
        os.fsync(temporary.fileno())
    os.replace(temporary.name, output)
    print(f"{report['status']} {output}", file=sys.stderr)
    return rc


if __name__ == '__main__':
    sys.exit(main())
