#!/usr/bin/env python3
"""Archive raw local evidence deterministically; do not copy regenerated kernels."""
from pathlib import Path
from hashlib import sha256
import io
import json
import lzma
import shutil
import tarfile

ROOT = Path('/workspace/scratch/a1c55827eee0/CyxiaOS-arena')
DEST = ROOT / 'docs/implementation/evidence/v0303-group-capacity-20261210/arena-v12/local-builds'
CASES = ('runtime-fork', 'runtime-parallel', 'runtime-fork-vm', 'runtime-arena')
ROUNDS = (
    ('v1-unsigned-input-check', Path('/tmp/cyx-native-child-feature-fix'),
     'Unsigned compilation passed; strict embedded-input validation rejected the lifecycle-unsigned ELF. Original failure logs remain unchanged.'),
    ('v2-signed-layout-check', Path('/tmp/cyx-native-child-feature-fix-v2'),
     'Signed build and signature/input checks passed; the initial measurement script incorrectly expected a KernelMetadata symbol in the base profile. Its original FAIL is retained, followed by read-only post-validation of the same saved ELF. The initial host extraction failure and corrected regression are also retained.'),
    ('v3-source-freeze-change', Path('/tmp/cyx-native-child-feature-fix-final'),
     'Compile, signing and inputs passed, but a concurrent CPU-guard source change correctly invalidated the round. The overall FAIL and exact before/after differences are retained.'),
    ('v4-before-endpoint-fix', Path('/tmp/cyx-native-child-feature-fix-v4'),
     'Three configurations passed against the pre-endpoint-fix source. The parent requested a source revision; arena was cancelled before preparation with exit 75, not a compiler failure.'),
    ('v5-final-matrix', Path('/tmp/cyx-native-child-feature-fix-v5'),
     'Final four-profile compile, real PUBLIC runtime/lifecycle signing, strict input validation and source-freeze verification passed. No Guest was run.'),
)

def digest(path):
    h = sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()

def write(name, value):
    path = DEST / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encoded(value))

def frozen_sources(manifest):
    prefixes = ('kernel/', 'crates/', 'user/', 'vendor/', 'tools/', '.cargo/')
    return {name: row for name, row in manifest.items() if name.startswith(prefixes)
            or name.startswith('ports/') and not name.endswith('.json')
            or name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml')}

def add_bytes(archive, name, raw):
    info = tarfile.TarInfo(name)
    info.size = len(raw)
    info.mode = 0o644
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ''
    archive.addfile(info, io.BytesIO(raw))

DEST.mkdir(parents=True, exist_ok=False)
index = {'schema_version': 1, 'status': 'PASS', 'proof_class': 'LOCAL_DIRTY_WORKTREE_COMPILE_SIGN_INPUTS',
         'guest_execution': False, 'production_acceptance': False,
         'exact_committed_native_ci_run': False, 'target_reused': True,
         'kernel_binaries': 'HASH_ONLY; omitted from these archives',
         'generated_disks_and_caches': 'OMITTED; no Guest execution in these local rounds',
         'deterministic_archive': {'format': 'tar.xz', 'tar_format': 'PAX', 'mtime': 0,
             'uid': 0, 'gid': 0, 'mode': '0644', 'file_order': 'lexicographic', 'lzma_preset': 6},
         'rounds': [], 'profiles': [], 'scope':
         'Each final profile used its own fresh PUBLIC-signed runtime input (128 or 256 bytes), '
         'unsigned build, actual lifecycle message/signature, signed rebuild, checked_build, '
         'check_rebuild and validate_inputs. Metadata is read from linked ELF symbols. '
         'Kernel/crates/tools/user/vendor/Cargo and non-JSON ports sources must remain unchanged. '
         'Permitted ports JSON rebinding and docs/tests remain visible in complete source manifests.'}

ci_log = Path('/tmp/cyxiaos-arena-ci-f2e14256/continuation-extracted/trial/unsigned-build.log')
index['ci_regression'] = {'source': str(ci_log), 'sha256': digest(ci_log),
    'failure': 'E0599: runtime_legacy_fork_registration referenced legacy_child_key outside its feature',
    'repair': 'Apply the same v0303-native-fork-vm-trial cfg to the helper as its only caller and the pool API.'}

for label, source, boundary in ROUNDS:
    files = {str(path.relative_to(source)): path for path in source.rglob('*') if path.is_file()}
    if label.startswith('v1-'):
        files['ci-trigger/unsigned-build.log'] = ci_log
    included, excluded = {}, []
    for name, path in sorted(files.items()):
        if path.name in ('kernel.elf', 'unsigned-kernel.elf') and len(Path(name).parts) == 2:
            excluded.append({'path': name, 'bytes': path.stat().st_size, 'sha256': digest(path),
                             'reason': 'regenerable kernel binary; compiler identity is retained'})
        elif path.suffix == '.raw':
            excluded.append({'path': name, 'bytes': path.stat().st_size,
                             'reason': 'regenerable prepared disk; not used by compile-only evidence'})
        else:
            included[name] = path
    raw_rows = [{'path': name, 'bytes': path.stat().st_size, 'sha256': digest(path)}
                for name, path in sorted(included.items())]
    manifest = {'schema_version': 1, 'round': label, 'source_directory': str(source),
                'boundary': boundary, 'files': raw_rows, 'excluded': excluded}
    manifest_raw = encoded(manifest)
    manifest_name = label + '.raw-files.json'
    (DEST / manifest_name).write_bytes(manifest_raw)
    archive_name = label + '.tar.xz'
    archive_path = DEST / archive_name
    with lzma.open(archive_path, 'wb', format=lzma.FORMAT_XZ, preset=6) as compressed:
        with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as archive:
            add_bytes(archive, 'RAW-FILES.json', manifest_raw)
            for name, path in sorted(included.items()):
                add_bytes(archive, name, path.read_bytes())
    expected = {row['path']: row for row in raw_rows}
    observed = set()
    with tarfile.open(archive_path, 'r:xz') as archive:
        for member in archive:
            assert member.isfile() and member.mtime == member.uid == member.gid == 0
            raw = archive.extractfile(member).read()
            if member.name == 'RAW-FILES.json':
                assert raw == manifest_raw
                continue
            row = expected[member.name]
            assert len(raw) == row['bytes'] and sha256(raw).hexdigest() == row['sha256']
            observed.add(member.name)
    assert observed == set(expected)
    index['rounds'].append({'round': label, 'boundary': boundary, 'archive': archive_name,
        'archive_bytes': archive_path.stat().st_size, 'archive_sha256': digest(archive_path),
        'raw_manifest': manifest_name, 'raw_manifest_sha256': digest(DEST / manifest_name),
        'raw_file_count': len(raw_rows), 'raw_bytes': sum(row['bytes'] for row in raw_rows),
        'raw_files_verified_after_archiving': True, 'excluded': excluded})
    print(label + ': archived and raw hashes verified', flush=True)

v5 = ROUNDS[-1][1]
canonical = None
for case in CASES:
    source = v5 / case
    summary = json.loads((source / 'summary.json').read_text())
    assert summary['status'] == 'PASS' and summary['validate_inputs'] == 'PASS'
    assert summary['frozen_sources_unchanged'] is True and summary['guest_execution'] is False
    assert [row['label'] for row in summary['commands']] == ['prepare', 'unsigned-build', 'sign-lifecycle', 'signed-build']
    assert all(row['returncode'] == 0 for row in summary['commands'])
    before = frozen_sources(json.loads((source / 'source-inputs-before.json').read_text()))
    after = frozen_sources(json.loads((source / 'source-inputs-after.json').read_text()))
    assert before == after
    canonical = before if canonical is None else canonical
    assert canonical == before, 'final profiles did not use identical frozen code inputs'
    assert digest(source / 'kernel.elf') == summary['build']['elf_sha256']
    destination = DEST / 'v5' / case
    destination.mkdir(parents=True)
    for name in ('summary.json', 'linked-layout.json'):
        shutil.copy2(source / name, destination / name)
    index['profiles'].append({'case': case, 'feature': summary['feature'],
        'status': 'PASS', 'runtime_manifest_bytes': summary['runtime_manifest_bytes'],
        'elf_sha256': summary['build']['elf_sha256'], 'elf_bytes': (source / 'kernel.elf').stat().st_size,
        'kernel_binary_retained': False, 'metadata': summary['linked_layout'],
        'summary': 'v5/' + case + '/summary.json', 'linked_layout': 'v5/' + case + '/linked-layout.json',
        'source_differences': summary['source_differences'],
        'summary_sha256': digest(destination / 'summary.json'),
        'linked_layout_sha256': digest(destination / 'linked-layout.json')})

index['identical_frozen_code_inputs_across_all_final_profiles'] = True
index['frozen_code_source_count'] = len(canonical)
index['frozen_code_source_manifest_sha256'] = sha256(encoded(canonical)).hexdigest()
index['head'] = json.loads((v5 / CASES[0] / 'summary.json').read_text())['head']
index['host_regression'] = {'raw_log': '/tmp/cyx-arena-v12-endpoint-regression-final.log',
    'sha256': digest(Path('/tmp/cyx-arena-v12-endpoint-regression-final.log')),
    'feature_helper_tests': 'four actual-source profiles (9 Rust cases) and two original-ungated E0599 negative controls',
    'host_log_archiving': 'collected separately by the root agent'}
write('index.json', index)

lines = ['# Local native build evidence — v12 fixes', '',
         '**Final v5: four compile/sign/input profiles PASS. No Guest was run.**', '',
         'These are local dirty-worktree builds with a reused Cargo target and PUBLIC test signatures. '
         'They are not an exact committed `native_ci.run`, production admission or a Guest success claim. '
         'The earlier Actions Guest failures remain separate evidence.', '',
         '| Case | Runtime wire | KernelMetadata bytes | VM metadata bytes | Signed ELF SHA-256 |',
         '| --- | ---: | ---: | ---: | --- |']
for row in index['profiles']:
    metadata = row['metadata']
    kernel = (str(metadata['kernel_metadata_bytes']) + ' / ' + str(metadata['kernel_limit_bytes'])
              if 'kernel_metadata_bytes' in metadata else 'Not declared by this profile')
    lines.append('| ' + row['case'] + ' | ' + str(row['runtime_manifest_bytes']) + ' | ' + kernel
                 + ' | ' + str(metadata['vm_metadata_bytes']) + ' / ' + str(metadata['vm_limit_bytes'])
                 + ' | `' + row['elf_sha256'] + '` |')
lines += ['', 'The base native-owner profile does not declare `V0303_KERNEL_METADATA_REPORT`: '
          'the production declaration in `signed_resident.rs` is enabled only for parallel or browser-capacity profiles. '
          'The other three profiles are measured from their actual linked symbol and retain the 524288-byte limit. '
          'Arena leaves 12117 bytes of headroom.', '',
          'Each `v5/<case>/summary.json` and `linked-layout.json` is directly reviewable. '
          '`index.json` records the exact ELF identities, raw-file manifests and archive hashes. '
          'All four final configurations used the same ' + str(len(canonical)) + ' frozen code inputs. '
          'Complete before/after repository manifests and permitted metadata/document differences are retained in the archives.', '',
          '## Earlier rounds', '']
for row in index['rounds'][:-1]:
    lines.append('- **' + row['round'] + ':** ' + row['boundary'])
lines += ['', '## Archive integrity and omitted outputs', '',
          'The `.tar.xz` files contain unmodified original command logs, receipts, source patches/manifests, '
          'PUBLIC signed catalog inputs and lifecycle messages/signatures. The v1 archive also contains the original '
          'Actions E0599 compiler log; v2 retains the initial host extraction failure and its corrected regression.', '',
          'Each archive uses sorted paths, mtime/uid/gid zero and fixed modes. Its raw-file manifest gives each '
          'member\'s original byte count and SHA-256. Every archived member was read back and checked against that manifest. '
          'Large kernel binaries are represented by their exact hashes; generated raw disks and compilation caches are excluded. '
          'Small ELF catalog inputs are retained because their exact signed bytes are part of the input evidence. '
          'No download credentials or signed download URLs are part of these local build records.', '']
(DEST / 'README.md').write_text('\n'.join(lines))
shutil.copy2(__file__, DEST / 'collect-evidence.py')
print(json.dumps({'status': 'PASS', 'output': str(DEST),
                  'archives': len(index['rounds']), 'profiles': len(index['profiles']),
                  'archive_bytes': sum(row['archive_bytes'] for row in index['rounds'])}), flush=True)
