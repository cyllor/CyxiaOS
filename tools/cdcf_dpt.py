"""Offline provenance of the statically built CDCF driver package (R3 F08 §8.11A).

The protected kernel build policy approves inputs. Candidate driver packages
cannot register new dependencies, firmware, source modes or protection domains.
The digest embedded before link identifies inputs. A receipt identifies the
finished kernel containing built-in drivers and grants no deployment authority.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

import cdcf_compiler_inputs
import elf64

ROOT = Path(__file__).resolve().parents[1]
POLICY = 'kernel/build/cdcf-policy.json'
CATALOG = 'crates/contracts/src/virtio/native_catalog.rs'
COMPAT_CATALOG = 'crates/contracts/src/virtio/compat_catalog.rs'
COMPAT = 'crates/driver-virtio/compat/linux-v6.6'
PORT = 'crates/driver-virtio/compat/port-rust-rng-v6.6'
PORT_CATALOG = 'crates/contracts/src/virtio/port_catalog.rs'
SYMBOL = 'CYXIA_CDCF_BUILD_V1'
TARGETS = {62: 'x86_64-unknown-none', 183: 'aarch64-unknown-none-softfloat'}
ROOT_PACKAGE = 'cyxia-driver-virtio'
CATALOG_ROW = re.compile(
    r'\(\s*([A-Za-z][A-Za-z0-9]*),\s*(\d+),\s*"([a-z0-9.\-]+)",'
    r'\s*(\d+),\s*(Singleton|Multiple)\s*\),')
COMPAT_ROW = re.compile(
    r'\(\s*(\w+),\s*(\d+),\s*"([a-z0-9.\-]+)",\s*(LkcSource|PortRust),\s*Kernel,'
    r'\s*(\d+),\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*"([0-9a-f]{64})"\s*\),')


def require(ok, detail):
    if not ok:
        raise ValueError('CDCF: ' + detail)


def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def unique(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj), 'duplicate JSON key')
    return obj


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique)


def material(root, name):
    require(isinstance(name, str) and not Path(name).is_absolute() and '..' not in Path(name).parts,
            'invalid driver material path ' + str(name))
    path = root / name
    require(path.is_file() and path.resolve() == path and path.stat().st_size <= 16 * 1024**2,
            'missing, external, linked or oversized material ' + name)
    return path


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def catalog_rows(path, macro):
    # Parse only the declarative payload compiled by the Rust macro. This is
    # deliberately not a Rust parser or a second independently authored registry.
    lines = [line.strip() for line in path.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith('//')]
    require(len(lines) >= 3 and lines[0] == macro + '! {' and lines[-1] == '}', 'invalid ' + macro)
    return lines[1:-1]


def registrations(path):
    drivers = []
    for line in catalog_rows(path, 'native_catalog'):
        match = CATALOG_ROW.fullmatch(line)
        require(match is not None, 'invalid catalog registration ' + line)
        kind, device, stable_id, extent, count = match.groups()
        drivers.append(dict(kind=kind, virtio_class=int(device), driver_id=stable_id,
                            minimum_config_bytes=int(extent), selection=count))
    for field in ('kind', 'driver_id', 'virtio_class'):
        require(len(drivers) == len({entry[field] for entry in drivers}),
                'duplicate catalog ' + field)
    return drivers


def compatibility_registration(path, profile_hash, native, *, port=False):
    rows = catalog_rows(path, 'port_catalog' if port else 'compat_catalog')
    require(len(rows) == 1, 'unapproved compatibility registration count')
    match = COMPAT_ROW.fullmatch(rows[0])
    require(match is not None, 'invalid compatibility registration')
    kind, number, driver, source, version, vendor, bit, approved = match.groups()
    require((kind, int(number), int(version), int(vendor, 16), int(bit), approved, source) ==
            ('Entropy', 4, 2, 0x554d4551, 32 if port else 29, profile_hash,
             'PortRust' if port else 'LkcSource')
            and driver not in {entry['driver_id'] for entry in native},
            'unapproved compatibility registration')
    return dict(kind=kind, virtio_class=int(number), driver_id=driver, source_mode='PORT_RUST' if port else 'LKC_SOURCE',
                protection_domain='trusted-kernel', mmio_version=int(version), vendor=int(vendor, 16),
                required_feature_bit=int(bit), linux_profile_sha256=approved)


def packages(root, policy):
    """Resolve the approved local Cargo closure, including transitive sources."""
    workspace = tomllib.loads(material(root, 'Cargo.toml').read_text())['workspace']['package']
    lock = tomllib.loads(material(root, 'Cargo.lock').read_text())['package']
    records, active = {}, set()

    def visit(name):
        require(name in policy, 'unregistered dependency ' + name)
        require(name not in active, 'dependency cycle at ' + name)
        if name in records:
            return
        active.add(name)
        approved = policy[name]
        require(set(approved) == {'path', 'license', 'inputs_sha256'} and bool(approved['license'])
                and re.fullmatch(r'[a-f0-9]{64}', approved['inputs_sha256']),
                'missing package provenance for ' + name)
        manifest_path = material(root, approved['path'] + '/Cargo.toml')
        directory = manifest_path.parent
        manifest = tomllib.loads(manifest_path.read_text())
        package = manifest['package']
        require(package['name'] == name and package.get('build', False) is False and
                not (directory / 'build.rs').exists() and 'links' not in package,
                'unapproved package or build hook in ' + name)
        license_id = package.get('license', 'NOASSERTION')
        if license_id == {'workspace': True}:
            license_id = workspace.get('license', 'NOASSERTION')
        require(license_id == approved['license'] and 'license-file' not in package,
                'unreviewed package license in ' + name)
        require(set(manifest) <= {'package', 'dependencies', 'features', 'dev-dependencies', 'lib'}
                and set(manifest.get('lib', {})) <= {'path'}
                and manifest.get('lib', {}).get('path', 'src/lib.rs') == 'src/lib.rs',
                'unapproved dependency, target or library form in ' + name)
        features = {f: ['cyxia-contracts/' + f] if name == ROOT_PACKAGE else []
                    for f in ('linux-ring-compat', 'port-rust-rng')}
        if name == 'cyxia-contracts':
            # F02 storage eligibility only. No driver, compatibility mode,
            # dependency, or generated source may be enabled by this leaf.
            features['task-storage-wide'] = []
        require(manifest.get('features') == features,
                'unapproved compatibility feature wiring in ' + name)
        version = package['version']
        if version == {'workspace': True}:
            version = workspace['version']
        deps = manifest.get('dependencies', {})
        for dep, spec in deps.items():
            require(dep in policy, 'unregistered dependency ' + dep)
            require(isinstance(spec, dict) and set(spec) == {'path'}
                    and not Path(spec['path']).is_absolute()
                    and (directory / spec['path']).resolve() == root / policy[dep]['path'],
                    'unapproved dependency source for ' + dep)
            visit(dep)
        locked = [item for item in lock if item['name'] == name and item['version'] == version]
        require(len(locked) == 1 and 'source' not in locked[0]
                and sorted(locked[0].get('dependencies', ())) == sorted(deps),
                'Cargo.lock dependency mismatch for ' + name)
        sources = {}
        for path in sorted((directory / 'src').rglob('*')):
            require(not path.is_symlink(), 'linked driver source ' + str(path))
            if path.is_dir():
                continue
            rel = path.relative_to(root).as_posix()
            require(path.suffix == '.rs', 'unapproved non-Rust source ' + rel)
            sources[rel] = sha(material(root, rel))
        require(str((directory / 'src/lib.rs').relative_to(root)) in sources, 'missing crate root')
        records[name] = dict(version=version, dependencies=sorted(deps), path=approved['path'],
                             license=approved['license'],
                             manifest_sha256=sha(manifest_path), sources=sources)
        active.remove(name)

    visit(ROOT_PACKAGE)
    require(set(records) == set(policy), 'unused package approval')
    return records


def source_manifest(root):
    root = Path(root).resolve(strict=True)
    policy_file = material(root, POLICY)
    policy = read_json(policy_file)
    require(set(policy) == {'version', 'source_mode', 'protection_domain', 'distribution_review',
                            'packages', 'linux_compat', 'port_rust_rng', 'firmware'}
            and type(policy['version']) is int and policy['version'] == 1
            and policy['source_mode'] == 'NATIVE'
            and policy['protection_domain'] == 'trusted-kernel'
            and policy['distribution_review'] == 'internal-build-only', 'unsupported build policy')
    pkg = packages(root, policy['packages'])
    profile = read_json(material(root, COMPAT + '/profile.json'))
    approval = policy['linux_compat']
    require(digest(profile) == approval['profile_sha256'], 'unapproved Linux compatibility profile')
    reference = material(root, COMPAT + '/virtio_ring.h')
    require(sha(reference) == profile['upstream_sha256'], 'upstream reference digest mismatch')
    adapter_hash = pkg[ROOT_PACKAGE]['sources'].get(profile['implementation'])
    require(adapter_hash == approval['implementation_sha256'], 'unapproved Rust adapter')
    # The header (including its original BSD notice) is a reference for the
    # offline differential test. It is never handed to a C compiler by DPT.
    firmware_root = root / 'crates/driver-virtio/firmware'
    require(not firmware_root.is_symlink(), 'linked firmware directory')
    present = set()
    for path in firmware_root.rglob('*'):
        require(not path.is_symlink(), 'linked firmware input')
        if not path.is_dir():
            present.add(path.relative_to(root).as_posix())
    require(present == set(policy['firmware']), 'unapproved or missing firmware')
    firmware = {}
    for name, approved in policy['firmware'].items():
        require(name.startswith('crates/driver-virtio/firmware/') and set(approved) == {'sha256', 'license'}
                and bool(approved['license']), 'invalid firmware approval')
        require(sha(material(root, name)) == approved['sha256'], 'firmware digest mismatch ' + name)
        firmware[name] = approved
    drivers = registrations(material(root, CATALOG))
    compatibility = compatibility_registration(material(root, COMPAT_CATALOG), digest(profile), drivers)
    port = read_json(material(root, PORT + '/profile.json'))
    require(digest(port) == policy['port_rust_rng']['profile_sha256']
            and port['license'] == 'GPL-2.0-or-later'
            and sha(material(root, PORT + '/virtio-rng.c')) == port['upstream_sha256']
            and sha(material(root, PORT + '/GPL-2.0.txt')) == port['license_file_sha256']
            and port['implementation'] in pkg[ROOT_PACKAGE]['sources'], 'unapproved Rust entropy port inputs')
    port_driver = compatibility_registration(material(root, PORT_CATALOG), digest(port),
                                             [*drivers, compatibility], port=True)
    for name, package in pkg.items():
        # Only these compiled libraries are pinned. Hash sorted compact UTF-8 JSON of
        # the Cargo manifest SHA-256 and {repository-relative Rust path: file SHA-256}.
        observed = digest({key: package[key] for key in ('manifest_sha256', 'sources')})
        approved = policy['packages'][name]['inputs_sha256']
        require(observed == approved, f'review {name} inputs: expected {approved}, observed {observed}')
    return dict(version=1, source_mode=policy['source_mode'], protection_domain=policy['protection_domain'],
                distribution_review=policy['distribution_review'], policy_sha256=sha(policy_file),
                workspace_manifest_sha256=sha(material(root, 'Cargo.toml')),
                packages=pkg, drivers=drivers, compatibility_registration=compatibility, firmware=firmware,
                port_rust_rng=port, port_rust_registration=port_driver,
                linux_compat=dict(**profile, implementation_sha256=adapter_hash,
                                  license_notice=COMPAT + '/virtio_ring.h'))


def compiler(rustc):
    def query(*args):
        return subprocess.check_output([rustc, *args], text=True, timeout=20).strip()

    binary = Path(query('--print', 'sysroot')) / 'bin/rustc'
    return dict(version=query('-vV'), sha256=sha(binary))


def build_manifest(inputs, target, toolchain):
    require(target in TARGETS.values(), 'unsupported driver target ' + target)
    return dict(version=1, target=target, rustc=toolchain, inputs=inputs)


def has_stamp(raw):
    header = elf64.decode(raw)
    if header['section_count'] == 0 and header['section_offset'] == 0:
        return False
    loads = [s for s in header['segments'] if s['type'] == 1]
    try:
        elf64.symbol(raw, SYMBOL, loads)
    except ValueError as error:
        if str(error) == 'missing symbol ' + SYMBOL:
            return False
        raise
    return True


def readonly_stamp(raw, loads, name, stamp_len):
    sym = elf64.symbol(raw, name, loads)
    require(sym['size'] == stamp_len, 'invalid build stamp size')
    segments = [s for s in loads if s['va'] <= sym['va'] and
                sym['va'] + stamp_len <= s['va'] + s['mem']]
    require(len(segments) == 1 and segments[0]['flags'] == 4, 'build stamp outside read-only load')
    seg = segments[0]
    offset = sym['va'] - seg['va']
    require(offset + stamp_len <= seg['size'], 'build stamp is not file backed')
    for other in loads:
        if other is seg or not other['mem']:
            continue
        for addr in ('va', 'pa'):
            start, end = other[addr], other[addr] + other['mem'] - 1
            first, last = sym[addr], sym[addr] + stamp_len - 1
            require(end < first or last < start, 'aliased CDCF build stamp')
            if other['flags'] != 4:
                require(end // 4096 < first // 4096 or last // 4096 < start // 4096,
                        'CDCF stamp shares a page with different permissions')
    start = seg['offset'] + offset
    return raw[start:start + stamp_len]


def artifact(raw, root, toolchain, *, expected_control_plane=None):
    header = elf64.decode(raw)
    target = TARGETS.get(header['machine'])
    require(target is not None and (header['kind'] == 2 or header['kind'] == 3 and header['machine'] == 183)
            and not any(s['type'] == 3 for s in header['segments']), 'unsupported driver kernel ELF')
    build = build_manifest(source_manifest(root), target, toolchain)
    expected = bytes.fromhex(digest(build))
    loads = [s for s in header['segments'] if s['type'] == 1]
    entry = [s for s in loads if s['va'] <= header['entry'] < s['va'] + s['mem']]
    require(len(entry) == 1 and entry[0]['flags'] == 5 and
            header['entry'] < entry[0]['va'] + entry[0]['size'],
            'kernel entry is not in a file-backed executable load')
    stamp = readonly_stamp(raw, loads, SYMBOL, len(expected) + 2)
    require(stamp[:-2] == expected, 'ELF does not match approved build inputs')
    adapter, plane = stamp[-2:]
    require(adapter & ~3 == 0 and plane in (0, 1), 'invalid compiled driver configuration')
    mode = 'on' if plane else 'off'
    require(expected_control_plane is None or mode == expected_control_plane,
            'ELF control-plane configuration mismatch')
    registrations = [build['inputs'][key]['driver_id'] for bit, key in
                     ((1, 'compatibility_registration'), (2, 'port_rust_registration')) if adapter & bit]
    return dict(version=1, build=build, embedded_build_sha256=expected.hex(),
                configuration=dict(linux_ring_compat_compiled=bool(adapter & 1),
                                   port_rust_rng_compiled=bool(adapter & 2), control_plane=mode,
                                   compiled_compat_registrations=registrations),
                kernel_elf_sha256=hashlib.sha256(raw).hexdigest())


def publish(path, content):
    """Concurrent readers see an entire receipt or stamp."""
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(content)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def write_receipt(path, receipt):
    publish(path, (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode())


def package_receipt(raw, root, toolchain, messages, *, expected_control_plane=None):
    receipt = artifact(raw, root, toolchain, expected_control_plane=expected_control_plane)
    receipt['rustc_inputs'] = cdcf_compiler_inputs.validate(
        messages, root, raw, receipt['build'], receipt['configuration'])
    return receipt


def verify_receipt(raw, root, toolchain, stored, *, expected_control_plane=None):
    # The packaging step checks actual Cargo dep-info. Independent readback from
    # a stored receipt can run after the compiler cache has been discarded.
    actual = artifact(raw, root, toolchain, expected_control_plane=expected_control_plane)
    actual['rustc_inputs'] = cdcf_compiler_inputs.expected(actual['build'], actual['configuration'])
    require(stored == actual, 'stored driver receipt mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    stage = commands.add_parser('prelink')
    issue = commands.add_parser('artifact')
    check = commands.add_parser('verify')
    inspect = commands.add_parser('inspect')
    stage.add_argument('--target', choices=TARGETS.values(), required=True)
    for command in (stage, issue, check, inspect):
        command.add_argument('--rustc', default=os.environ.get('RUSTC', 'rustc'))
    for command in (stage, issue):
        command.add_argument('--output', type=Path, required=True)
    for command in (issue, check, inspect):
        command.add_argument('--elf', type=Path, required=True)
    issue.add_argument('--cargo-messages', type=Path, required=True,
                       help='log from the kernel cargo build --message-format=json-render-diagnostics')
    check.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    toolchain = compiler(args.rustc)
    if args.command == 'prelink':
        build = build_manifest(source_manifest(ROOT), args.target, toolchain)
        publish(args.output, bytes.fromhex(digest(build)))
        return
    require(args.elf.is_file() and args.elf.stat().st_size <= 512 * 1024**2, 'invalid kernel ELF size')
    raw = args.elf.read_bytes()
    if args.command == 'verify':
        verify_receipt(raw, ROOT, toolchain, read_json(args.receipt))
    elif args.command == 'inspect':
        print(json.dumps(artifact(raw, ROOT, toolchain), indent=2, sort_keys=True))
    else:
        require(args.output.resolve() not in (args.elf.resolve(), args.cargo_messages.resolve()),
                'receipt output aliases a build input')
        write_receipt(args.output, package_receipt(raw, ROOT, toolchain, args.cargo_messages))


if __name__ == '__main__':
    main()
