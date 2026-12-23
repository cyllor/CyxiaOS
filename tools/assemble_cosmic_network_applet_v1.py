#!/usr/bin/env python3
"""Install the genuine Epoch 1.10.0 network applet into a preserved catalog.

The build report is revalidated against the pinned applets export, native
bindings, registry archives and the actual compiler/SDK before anything is
copied. Then the raw ELF, its original desktop entry and symbolic icon, the
GPL notice, the libcosmic bundling notices and the cosmic-icons status SVGs
(bound by the reviewed icons-policy.json) are added to a copy of the parent
catalog.

The upstream system-bus secret-agent policy is recorded in the origin receipt
but deliberately not installed: the preserved guest has only a session bus and
no NetworkManager system-bus consumer, so its default-context own_prefix
allowance would widen authority with no verified runtime role.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

import cosmic_network_applet_v1 as network
import os_x86
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease

base, require = network.base, network.require
backend = network.parent  # cosmic_panel_linux_v3: common / elf / native_search
PROGRAMS = tuple(network.PROGRAMS)
MAX_BYTES = 256 * 1024 ** 2
# The x86 full-os ROM catalog limit in kernel/build/os.rs (and the workspace
# applet assembler); os_x86.catalog_inputs additionally bounds it at <1024.
MAX_ENTRIES = 256
GUEST_PATH_LIMIT = 96
ORIGIN = 'cosmic-network-applet-origin.json'
STATUS = 'GENUINE_NETWORK_APPLET_CATALOG_ASSEMBLED_NOT_RUN'
ICONS_POLICY = network.PORT / 'icons-policy.json'
ICONS_SOURCE = network.PORT / 'icons'
ICON_NAME = re.compile(r'"([a-z0-9-]+-symbolic)"')

ASSETS = {
    'cosmic-applet-network/data/com.system76.CosmicAppletNetwork.desktop':
        'usr/share/applications/com.system76.CosmicAppletNetwork.desktop',
    'cosmic-applet-network/data/icons/scalable/apps/com.system76.CosmicAppletNetwork-symbolic.svg':
        'usr/share/icons/hicolor/scalable/apps/com.system76.CosmicAppletNetwork-symbolic.svg',
    'LICENSE': 'usr/share/doc/cosmic-applet-network/LICENSE',
    'native-deps/xkbcommon-dl/LICENSE': 'usr/share/doc/cosmic-applet-network/xkbcommon-dl-LICENSE',
}

# libcosmic embeds the fonts through libcosmic::app::preload_fonts; carry their
# upstream notices with the applet even though no font asset is added.
COSMIC_NOTICES = {
    'LICENSE': 'libcosmic-LICENSE',
    'res/open-sans/LICENSE': 'OpenSans-LICENSE',
    'res/noto/LICENSE': 'NotoSansMono-LICENSE',
}

# Upstream ships a system-bus policy whose only rule lets the default context
# own any name with prefix com.system76.CosmicSettings.Applet. The applet's
# NetworkManager secret agent registers a per-run such name on the system bus.
# The preserved guest has no system bus/NetworkManager consumer, and installing
# a default-context own_prefix allowance would give every client that authority.
# Keep the file in the verified export; record it as not installed.
EXCLUDED_POLICY = {
    'cosmic-applet-network/data/dbus-1/system.d/'
    'com.system76.CosmicSettings.Applet.NetworkManager.SecretAgent.conf':
        'Upstream system-bus policy: default context may own any name with prefix '
        'com.system76.CosmicSettings.Applet. The applet registers '
        'com.system76.CosmicSettings.Applet._{uuid}.NetworkManager.SecretAgent with '
        'NetworkManager on the system bus. This guest has only a session bus and no '
        'system-bus NetworkManager consumer, so the policy is not installed: its '
        'own_prefix allowance would widen authority without a verified runtime role.',
}


def icon_assets(build):
    """Verify the reviewed cosmic-icons policy and the vendored SVG bytes.

    The 15 status SVGs live in ports/.../icons/ with their cosmic-icons
    source-relative paths. Each one is bound to the pinned cosmic-icons commit
    by its sha256 (and git blob sha1); the licence/attribution text is vendored
    beside them but is not installed in the catalog. The 16th referenced name
    (network-vpn-symbolic) is recorded as missing in the pinned tree.
    """
    policy = base.load_json(ICONS_POLICY)
    require(policy['schema_version'] == 1 and policy['kind'] == 'cosmic-network-icons-v1'
            and policy['repository'] == 'https://github.com/pop-os/cosmic-icons'
            and re.fullmatch(r'[0-9a-f]{40}', policy['commit'] or '') is not None
            and policy['local_root'] == 'icons'
            and policy['destination_root'] == 'rootfs/usr/share/icons/hicolor/scalable',
            'Network icon asset policy header changed')
    referenced = policy['referenced_from']
    source = build / 'source' / referenced['path']
    require(base.digest(source) == referenced['sha256'], 'Network icon reference source changed')
    names = sorted(set(ICON_NAME.findall(source.read_text())))
    require(names == sorted(referenced['names']) == sorted(set(names))
            and 'network-vpn-symbolic' in names, 'Network applet referenced icon names changed')
    icons = policy['icons']; missing = policy['missing']
    require(len(icons) == 15 and len({row['name'] for row in icons}) == 15
            and {row['name'] for row in missing} == {'network-vpn-symbolic'}
            and all(row.get('referenced') is True for row in missing)
            and {row['name'] for row in icons} | {row['name'] for row in missing} == set(names),
            'Network icon policy inventory changed')
    licence = policy['license']
    require(licence['spdx'] == 'CC-BY-SA-4.0' and licence['installed_in_catalog'] is False
            and base.digest(network.PORT / licence['license']) == licence['license_sha256']
            and base.digest(network.PORT / licence['notice']) == licence['notice_sha256'],
            'Network icon licence record changed')
    assets = {}
    for row in icons:
        path = ICONS_SOURCE / row['source_path']
        require(path.is_file() and not path.is_symlink(),
                'Missing vendored network icon: ' + row['source_path'])
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == row['sha256'] and len(raw) == row['bytes']
                and hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest() == row['git_blob_sha1'],
                'Vendored network icon differs from its cosmic-icons pin: ' + row['name'])
        require(row['destination'] == policy['destination_root'] + '/'
                + row['source_path'].split('/scalable/', 1)[1],
                'Network icon destination changed: ' + row['name'])
        assets[row['destination']] = row
    return policy, assets


def validate(build):
    """Revalidate the complete network build before any bytes are published."""
    build = base.no_symlink_path(build)
    policy, recipe, _, profile, _ = network.contract()
    report = base.load_json(build / 'build-report.json')
    require(report['status'] == 'cross-built' and report['kind'] == network.KIND
            and report['recipe'] == recipe and report['resource_profile'] == profile
            and report['source_policy_sha256'] == base.digest(network.PORT / 'source-policy.json')
            and report['cargo_offline'] is True and report['sdk_preserved'] is True
            and report['input_sources_preserved'] is True,
            'Network applet is not a complete admitted offline build')
    require(set(report['binaries']) == set(PROGRAMS), 'Partial network applet publication')
    for name, digest in report['producers'].items():
        require(base.digest(build / 'producer-sources' / name) == digest,
                'Archived network applet producer changed: ' + name)
    for name, digest in report['evidence_files'].items():
        require(base.digest(build / name) == digest, 'Network applet build evidence changed: ' + name)
    inputs = report['source_inputs']; source = build / 'source'
    require(network.verify_export(source, inputs) == report['source_tree'],
            'Retained network applet source changed')
    metadata = base.load_json(build / 'metadata.json')
    registry_package = next(p for p in metadata['packages']
                            if (p.get('source') or '').startswith('registry+'))
    cache = Path(registry_package['manifest_path']).parents[4]
    # The shared original_inputs signature accepts a native cache argument but the
    # contract reads the pinned native-binding paths from its own source policy.
    require(network.original_inputs(Path(inputs['originals']['applets']['path']).parent,
            base.ROOT / 'artifacts/cosmic-native-sources', cache) == inputs,
            'Canonical network applet inputs changed')
    old = report['original_export_root']
    rebound = json.loads(json.dumps(metadata).replace(old, str(source)))
    expected = json.loads(json.dumps(report['cargo_dependencies']).replace(old, str(source)))
    require(network.metadata_identity(rebound, source, cache, recipe, policy) == expected,
            'Complete network applet locked dependency closure changed')
    sysroot = Path(report['sysroot']); selected = report['toolchain']['selection']
    _, identity = backend.common.selection.tools_and_sysroot(sysroot, recipe,
        rust_root=selected['rust_root'], host_cc=selected['host_cc'])
    require(identity == report['toolchain'] and base.tree_identity(sysroot / 'sysroot') == report['sdk_tree']
            and base.digest(sysroot / recipe['native_sdk_origin']['path'])
                == recipe['native_sdk_origin']['sha256']
            and backend.native_search(build, sysroot, recipe, identity) == report['native_archive_search'],
            'Network applet actual compiler or genuine native SDK changed')
    for name in PROGRAMS:
        record = report['binaries'][name]
        executable = build / (name + '.elf')
        linked = build / 'target' / network.TARGET / 'release' / name
        require(base.digest(executable) == base.digest(linked) == record['linked_binary']['sha256']
                and stat.S_IMODE(executable.stat().st_mode) == 0o755,
                'Published network applet differs from the genuine raw link: ' + name)
        admitted = backend.elf.inspect_full_os_elf(executable, profile)
        original = record['image_admission']
        require(admitted == {**original, 'executable': {**original['executable'], 'file': executable.name}},
                'Network applet FullOs ELF admission changed: ' + name)
    return report


BASE_BUILD_HINT = ('No preserved base build exists: provide a fresh os_x86 BUILT_NOT_RUN '
                   'catalog build (build-manifest.json with status/sysroot/external_inputs) '
                   'or restore the old base catalog. Do not fabricate a manifest.')


def preflight(build, base_build, output):
    """Name every missing prerequisite explicitly instead of a bare FileNotFound."""
    build, base_build, output = map(base.no_symlink_path, (build, base_build, output))
    problems = []
    if not (build / 'build-report.json').is_file():
        problems.append('missing network applet build report: ' + str(build / 'build-report.json')
                        + ' (run tools/build_cosmic_network_applet_v1.py to successful completion first)')
    manifest_path = base_build / 'build-manifest.json'
    if not manifest_path.is_file():
        problems.append('missing preserved base build manifest: ' + str(manifest_path) + '. ' + BASE_BUILD_HINT)
    else:
        manifest = base.load_json(manifest_path)
        if manifest.get('status') != 'BUILT_NOT_RUN':
            problems.append('base build manifest is not BUILT_NOT_RUN: ' + str(manifest_path))
        sysroot = manifest.get('sysroot')
        if not isinstance(sysroot, str) or not sysroot:
            problems.append('base build manifest lacks a sysroot path: ' + str(manifest_path))
        elif not Path(sysroot).is_dir():
            problems.append('base catalog sysroot is missing: ' + sysroot)
    if output.exists():
        problems.append('refusing to overwrite existing output catalog: ' + str(output))
    require(not problems, 'NETWORK CATALOG ASSEMBLY BLOCKED:\n  ' + '\n  '.join(problems))


def _assemble(build, base_build, stage, report, manifest, original):
    subprocess.run(['/bin/cp', '-cRp', str(original), str(stage)], check=True)
    added = {}
    for source, guest in ASSETS.items():
        require(len(('/' + guest).encode()) < GUEST_PATH_LIMIT,
                'Network applet guest path exceeds the existing bound: /' + guest)
        relative = 'rootfs/' + guest
        require(relative not in manifest['external_inputs'] and not (stage / relative).exists(),
                'Network applet asset would replace an existing input: ' + relative)
        selected = stage / relative
        selected.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(build / 'source' / source, selected)
        selected.chmod(0o644)
        added[relative] = base.digest(selected)
    icon_policy, icons = icon_assets(build)
    for destination, row in icons.items():
        require(len(('/' + destination.removeprefix('rootfs/')).encode()) < GUEST_PATH_LIMIT,
                'Network icon guest path exceeds the existing bound: ' + destination)
        require(destination not in manifest['external_inputs'] and not (stage / destination).exists(),
                'Network icon would replace an existing input: ' + destination)
        selected = stage / destination
        selected.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ICONS_SOURCE / row['source_path'], selected)
        selected.chmod(0o644)
        added[destination] = base.digest(selected)
    cosmic = [p for p in report['cargo_dependencies']['packages'] if p['name'] == 'libcosmic']
    require(len(cosmic) == 1, 'Missing unique genuine libcosmic notice source')
    cosmic_root = Path(cosmic[0]['manifest']).parent
    for source, target in COSMIC_NOTICES.items():
        relative = 'rootfs/usr/share/doc/cosmic-applet-network/' + target
        require(len(('/' + relative.removeprefix('rootfs/')).encode()) < GUEST_PATH_LIMIT,
                'Network applet notice path exceeds the existing bound: ' + relative)
        require(relative not in manifest['external_inputs'] and not (stage / relative).exists(),
                'Network applet notice would replace an existing input: ' + relative)
        selected = stage / relative
        selected.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(cosmic_root / source, selected)
        selected.chmod(0o644)
        added[relative] = base.digest(selected)
    for program in PROGRAMS:
        name = program + '.elf'
        require(name not in manifest['external_inputs'] and not (stage / name).exists(),
                'Network applet executable would replace an input: ' + name)
        shutil.copyfile(build / name, stage / name)
        (stage / name).chmod(0o755)
        added[name] = base.digest(stage / name)
    expected = {**manifest['external_inputs'], **added}
    require(os_x86.catalog_inputs(stage) == expected
            and os_x86.catalog_inputs(original) == manifest['external_inputs'],
            'Network applet assembly changed other core/default/diagnostic inputs')
    total = sum((stage / name).stat().st_size for name in expected)
    require(total <= MAX_BYTES and len(expected) <= MAX_ENTRIES,
            'Complete network applet catalog exceeds its explicit ROM profile')
    excluded = {}
    for source, reason in EXCLUDED_POLICY.items():
        path = build / 'source' / source
        require(path.is_file(), 'Missing recorded upstream system-bus policy: ' + source)
        excluded[source] = dict(installed=False, sha256=base.digest(path), reason=reason)
    icon_receipt = dict(policy_sha256=base.digest(ICONS_POLICY),
        repository=icon_policy['repository'], commit=icon_policy['commit'],
        license=icon_policy['license'], referenced_from=icon_policy['referenced_from'],
        added={destination: row['sha256'] for destination, row in icons.items()},
        missing=icon_policy['missing'])
    record = dict(status=STATUS, kind=network.KIND,
        build=str(build), build_report_sha256=base.digest(build / 'build-report.json'),
        base_build=str(base_build), base_manifest_sha256=base.digest(base_build / 'build-manifest.json'),
        upstream_commit=network.COMMIT,
        original_inputs=manifest['external_inputs'], additions=added, inputs=expected,
        raw_bytes=total, max_catalog_bytes=MAX_BYTES, max_catalog_entries=MAX_ENTRIES,
        guest_path_limit=GUEST_PATH_LIMIT, excluded_assets=excluded,
        icons=icon_receipt,
        contract={name: base.digest(network.PORT / name) for name in
                  ('source-policy.json', 'native-recipe.json', 'resource-profile.json')},
        producers=os_x86.producer_sources(__file__),
        full_os_verified=False, cosmic_session_verified=False, applet_verified=False)
    (stage / ORIGIN).write_text(json.dumps(record, indent=2) + '\n')
    return record


def assemble(build, base_build, output):
    build, base_build, output = map(base.no_symlink_path, (build, base_build, output))
    preflight(build, base_build, output)
    report = validate(build)
    manifest = base.load_json(base_build / 'build-manifest.json')
    original = base.no_symlink_path(Path(manifest['sysroot']))
    require(manifest['status'] == 'BUILT_NOT_RUN'
            and os_x86.catalog_inputs(original) == manifest['external_inputs'],
            'Parent core catalog changed')
    require(not output.exists() and all(not output.is_relative_to(p) and not p.is_relative_to(output)
            for p in (build, base_build, original, Path(report['sysroot']), network.PORT)),
            'Network catalog overlaps existing inputs')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.cosmic-network-applet-', dir=output.parent) as temporary:
        stage = Path(temporary) / 'catalog'
        record = _assemble(build, base_build, stage, report, manifest, original)
        require(not output.exists(), 'Network catalog output appeared during assembly')
        stage.rename(output)
    return record


def _icons_receipt_ok(record):
    icons = record.get('icons')
    policy = base.load_json(ICONS_POLICY)
    expected = {row['destination']: row['sha256'] for row in policy['icons']}
    return (isinstance(icons, dict) and icons.get('policy_sha256') == base.digest(ICONS_POLICY)
            and icons.get('repository') == policy['repository']
            and icons.get('commit') == policy['commit']
            and icons.get('license') == policy['license']
            and icons.get('referenced_from') == policy['referenced_from']
            and icons.get('missing') == policy['missing']
            and icons.get('added') == expected
            and all(record['inputs'].get(destination) == digest
                    for destination, digest in expected.items()))


def verify_catalog(output):
    """Re-read an assembled catalog and bind it to its origin receipt."""
    output = base.no_symlink_path(output)
    record = base.load_json(output / ORIGIN)
    require(record['status'] == STATUS and record['kind'] == network.KIND
            and os_x86.catalog_inputs(output) == record['inputs']
            and all(record['inputs'].get(name) == digest for name, digest in record['additions'].items())
            and all(record['inputs'].get(name) == digest
                    for name, digest in record['original_inputs'].items())
            and set(record['inputs']) == set(record['original_inputs']) | set(record['additions'])
            and sum((output / name).stat().st_size for name in record['inputs']) == record['raw_bytes']
            and len(record['inputs']) <= MAX_ENTRIES and record['raw_bytes'] <= MAX_BYTES
            and _icons_receipt_ok(record)
            and record['producers'] == os_x86.producer_sources(__file__),
            'Assembled network catalog differs from its origin receipt')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--base-build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        preflight(args.build, args.base_build, args.output)
    except base.CosmicBuildError as error:
        parser.exit(2, str(error) + '\n')
    with native_lease(DEFAULT_NATIVE_LOCK):
        idle_native_host()
        try:
            record = assemble(args.build, args.base_build, args.output)
        except base.CosmicBuildError as error:
            parser.exit(2, 'NETWORK CATALOG ASSEMBLY FAILED: ' + str(error) + '\n')
    print(json.dumps(dict({key: record[key] for key in ('status', 'raw_bytes', 'additions')},
                          origin=str(args.output / ORIGIN),
                          network_applet_sha256=record['additions']['cosmic-applet-network.elf']),
                     indent=2))


if __name__ == '__main__':
    main()
