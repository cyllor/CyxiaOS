"""Build the native CyxiaOS AArch64 resident kernel and Fusion EFI handoff."""
import os
from pathlib import Path
import subprocess

from check_elf import inspect_fusion_kernel
from doctor import ROOT, TARGET
import local_install as media


def kernel_image(elf, font, assets=None):
    layout = inspect_fusion_kernel(elf)
    if len(font) != 95 * 577:
        raise ValueError('invalid native console font')
    end = max(s['pa'] + s['mem'] for s in layout['loads'])
    image = bytearray(end - 0x90000000)
    image[:len(font)] = font
    if assets is not None:
        if not 0x18c000 < len(assets) <= 0x1f0000:
            raise ValueError('invalid Fusion session assets')
        image[65536:65536 + len(assets)] = assets
    for s in layout['loads']:
        start = s['pa'] - 0x90000000
        image[start:start+s['size']] = elf[s['offset']:s['offset']+s['size']]
    return bytes(image).rstrip(b'\0'), (len(image) + 4095) // 4096


def loader(work, session=False):
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target/fusion-native')).resolve()
    profile = (['--no-default-features', '--features', 'fusion-session'] if session
               else ['--features', 'fusion-resident'])
    subprocess.run(['cargo', 'build', '--offline', '--locked', '--release', '--target', TARGET,
                    '-p', 'cyxia-kernel', *profile], cwd=ROOT,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)
    painter = work / 'kernel-art'
    subprocess.run(['cc', media.SOURCE / 'fusion/artwork.c', '-O2', '-framework', 'CoreText',
                    '-framework', 'CoreGraphics', '-framework', 'CoreFoundation',
                    '-o', painter], check=True)
    font = work / 'kernel.font'
    subprocess.run([painter, font, '--kernel-font'], check=True)
    assets = None
    if session:
        ui = work / 'session.bin'
        subprocess.run([painter, ui, '--session'], check=True)
        assets = ui.read_bytes()
    payload, pages = kernel_image((target / TARGET / 'release/cyxia-kernel').read_bytes(),
                                  font.read_bytes(), assets)
    flags = ['-DFUSION_SESSION'] if session else []
    media.application(work, 'boot', payload, '-DFUSION_NATIVE', *flags, f'-DKERNEL_PAGES={pages}')
    return work / 'BOOTAA64.EFI'
