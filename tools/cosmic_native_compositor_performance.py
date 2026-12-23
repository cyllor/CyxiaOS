"""Apply the native SHM compositor and its pinned Smithay damage-tracker change."""
from pathlib import Path
import shutil

import build_cosmic_comp_linux_v5 as parent
import cosmic_native_pointer_motion_v1 as motion

PORT = parent.ROOT / 'ports/cosmic/native-compositor-performance-v1'
FILES = tuple(PORT / name for name in (
    'native.patch', 'native-scanout.patch', 'clipped-surface.patch', 'software.rs', 'smithay-damage.patch', 'stacking_tests.rs', 'source-policy.json',
))


def apply(stage, cache):
    policy = parent.base.load_json(PORT / 'source-policy.json')
    parent.require(policy['compositor_commit'] == parent.COMMIT, 'Wrong compositor revision')
    for name, hashes in policy['compositor_sources'].items():
        parent.require(parent.base.digest(stage / name) == hashes['before'],
                       f'Unexpected compositor source before SHM patch: {name}')
    motion.apply_patch(stage, PORT / 'native.patch')
    for name, hashes in policy['compositor_sources'].items():
        parent.require(parent.base.digest(stage / name) == hashes['after'],
                       f'Unexpected compositor source after SHM patch: {name}')
    scanout = PORT / 'native-scanout.patch'
    parent.require(parent.base.digest(scanout) == policy['scanout_sha256'], 'Native scanout patch changed')
    for name, hashes in policy['scanout_sources'].items():
        parent.require(parent.base.digest(stage / name) == hashes['before'], f'Unexpected scanout preimage: {name}')
    motion.apply_patch(stage, scanout)
    for name, hashes in policy['scanout_sources'].items():
        parent.require(parent.base.digest(stage / name) == hashes['after'], f'Unexpected scanout source: {name}')
    # T12: expose the inner SHM buffer of a rounded-corner clipped surface to the
    # Cyxia pixman path (backend-cyxia only; other backends keep storage=None).
    clipped = PORT / 'clipped-surface.patch'
    parent.require(parent.base.digest(clipped) == policy['clipped_patch_sha256'],
                   'Clipped surface patch changed')
    module = policy['clipped_surface_module']
    parent.require(parent.base.digest(stage / module) == policy['clipped_surface_before'],
                   'Unexpected clipped surface preimage')
    motion.apply_patch(stage, clipped)
    parent.require(parent.base.digest(stage / module) == policy['clipped_surface_after'],
                   'Unexpected clipped surface postimage')
    for name, target in (
        ('software.rs', 'src/backend/cyxia/software.rs'),
        ('stacking_tests.rs', 'tests/cyxia_damage_stacking.rs'),
    ):
        destination = stage / target
        parent.require(not destination.exists(), f'Unexpected existing compositor file: {target}')
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PORT / name, destination)

    revision = policy['smithay_source'].split('#')[-1]
    checkouts = list((Path(cache) / 'git/checkouts').glob(f'smithay-*/{revision[:7]}'))
    parent.require(len(checkouts) == 1, 'Expected one pinned Smithay checkout')
    smithay = stage / 'cyxia-smithay'
    parent.export_canonical(checkouts[0], smithay, revision)
    def check_smithay_hashes(side):
        for component in ('damage', 'sampler'):
            path = smithay / policy[component + '_module']
            parent.require(parent.base.digest(path) == policy[component + '_' + side],
                           f'Unexpected Smithay {component} {side} the native patch')

    check_smithay_hashes('before')
    motion.apply_patch(smithay, PORT / 'smithay-damage.patch')
    check_smithay_hashes('after')
