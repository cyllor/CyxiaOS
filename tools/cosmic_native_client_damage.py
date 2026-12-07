"""Preserve Wayland SHM damage across buffer rotation in native COSMIC clients."""
from pathlib import Path
import shutil
import subprocess

import build_cosmic_comp_linux_v5 as common
from cosmic_native_pointer_motion_v1 import apply_patch

base, require = common.base, common.require
PORT = base.ROOT / 'ports/cosmic/native-shm-damage-v1'
DESTINATION = 'native-deps/softbuffer'


def apply_raster(stage, cache, client):
    port = PORT / 'raster'
    policy = base.load_json(port / 'source-policy.json')
    project = policy['projects'][client]
    url, revision = policy['source'].removeprefix('git+').split('#')
    checkouts = list((Path(cache) / 'git/checkouts').glob(f'libcosmic-*/{revision[:7]}'))
    require(len(checkouts) == 1, 'Expected one pinned libcosmic checkout')
    checkout = checkouts[0]
    gitlink = subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(checkout), 'ls-tree', revision, 'iced'], text=True)
    require(gitlink.strip() == f'160000 commit {policy["iced_commit"]}\ticed', 'Pinned iced revision changed')
    original = checkout / 'iced/tiny_skia'
    require(base.tree_identity(original)['sha256'] == policy['before'], 'Pinned iced renderer source changed')
    destination = stage / 'native-deps/iced_tiny_skia'
    shutil.copytree(original, destination)
    require(base.digest(port / 'Cargo.toml') == policy['manifest_sha256']
            and base.digest(port / 'raster.patch') == policy['patch_sha256'], 'Raster inputs changed')
    shutil.copyfile(port / 'Cargo.toml', destination / 'Cargo.toml')
    apply_patch(destination, port / 'raster.patch')
    require(base.tree_identity(destination)['sha256'] == policy['after'], 'Adapted iced renderer changed')

    manifest, lock = stage / 'Cargo.toml', stage / 'Cargo.lock'
    for name, hashes in project.items():
        require(base.digest(stage / name) == hashes['before'], f'Unexpected {client} raster preimage: {name}')
    content = manifest.read_text()
    if client == 'clock':
        content = content.replace('exclude = ["native-deps/softbuffer",',
                                  'exclude = ["native-deps/iced_tiny_skia", "native-deps/softbuffer",')
    manifest.write_text(content + f'\n[patch."{url}"]\niced_tiny_skia = {{ path = "native-deps/iced_tiny_skia" }}\n')
    package = f'name = "iced_tiny_skia"\nversion = "0.14.0"\n'
    lock.write_text(lock.read_text().replace(package + f'source = "{policy["source"]}"\n', package))
    for name, hashes in project.items():
        require(base.digest(stage / name) == hashes['after'], f'Unexpected adapted {client} {name}')
    return base.digest(port / 'source-policy.json')


def apply(stage, cache, client, *, presentation=True, raster=True):
    policy = base.load_json(PORT / 'source-policy.json')
    project = policy['projects'][client]
    for name, hashes in project.items():
        require(base.digest(stage / name) == hashes['before'], f'Unexpected {client} {name} before SHM adaptation')
    source = policy['source']
    revision = source.split('#')[-1]
    checkouts = list((Path(cache) / 'git/checkouts').glob(f'softbuffer-*/{revision[:7]}'))
    require(len(checkouts) == 1, 'Expected one canonical softbuffer checkout')
    dependency = stage / DESTINATION
    common.export_canonical(checkouts[0], dependency, revision,
                            cargo_configs={'.cargo/config.toml': policy['cargo_config_sha256']})
    for name, hashes in policy['sources'].items():
        require(base.digest(dependency / name) == hashes['before'], f'Unexpected softbuffer source: {name}')
    apply_patch(dependency, PORT / 'softbuffer.patch')
    for name, hashes in policy['sources'].items():
        require(base.digest(dependency / name) == hashes['after'], f'Unexpected patched softbuffer source: {name}')
    module = dependency / 'src/wayland/damage.rs'
    require(not module.exists(), 'Wayland damage module already exists')
    shutil.copyfile(PORT / 'damage.rs', module)

    manifest = stage / 'Cargo.toml'
    text = manifest.read_text()
    if client == 'clock':
        text = text.replace('exclude = ["native-deps/wayland-sys",',
                            'exclude = ["native-deps/softbuffer", "native-deps/wayland-sys",')
    manifest.write_text(text + '\n[patch."https://github.com/pop-os/softbuffer"]\n'
                        'softbuffer = { path = "native-deps/softbuffer" }\n')
    lock = stage / 'Cargo.lock'
    lock.write_text(lock.read_text().replace(f'source = "{source}"\n', ''))
    for name, hashes in project.items():
        require(base.digest(stage / name) == hashes['after'], f'Unexpected adapted {client} {name}')
    receipt = dict(source=source, lock_sha256=project['Cargo.lock']['after'],
                   inputs={p.name: base.digest(p) for p in (
                       PORT / 'softbuffer.patch', PORT / 'damage.rs', PORT / 'source-policy.json')})
    if presentation:
        port = PORT / 'presentation'
        policy = base.load_json(port / 'source-policy.json')
        patch = port / 'native.patch'
        require(base.digest(patch) == policy['patch_sha256'], 'Wayland presentation patch changed')
        for name, hashes in policy['sources'].items():
            require(base.digest(dependency / name) == hashes['before'], f'Unexpected presentation preimage: {name}')
        apply_patch(dependency, patch)
        for name, hashes in policy['sources'].items():
            require(base.digest(dependency / name) == hashes['after'], f'Unexpected presentation source: {name}')
        receipt['presentation'] = base.digest(port / 'source-policy.json')
    receipt['tree_sha256'] = base.tree_identity(dependency)['sha256']
    if raster:
        receipt['raster'] = apply_raster(stage, cache, client)
        receipt['lock_sha256'] = base.digest(stage / 'Cargo.lock')
    return receipt
