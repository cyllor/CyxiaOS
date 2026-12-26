"""Build a COSMIC development disk for VMware Fusion. Chromium is offline by default."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from check_elf import inspect_fusion_cosmic
import fusion_install as fusion
import fusion_chromium as chromium
from doctor import ROOT, TARGET

BASE = 0x180000000
# Same ARM64 catalog as the offline fixture with the wheel-capable
# cosmic-comp.elf built from the 079fe4c9 native pointer dispatch patch.
WHEEL_CATALOG = '467eefaa58b993cd898b693d95bdbdc3ab789f14bd73ab7e6679da7716537e4a'
BOOTS = 32
SECTORS = 1536 * 2048


def vm_config(bridge=False, networking=Path('/Library/Preferences/VMware Fusion/networking')):
    config = fusion.VMX.replace('CyxiaOS Desktop', 'CyxiaOS COSMIC').replace(
        'memsize = "1024"', 'memsize = "6656"')
    if not bridge:
        return config
    mappings = [line.split() for line in networking.read_text().splitlines()
                if line.split()[:1] == ['add_bridge_mapping']]
    matches = [row for row in mappings if row[1:2] == ['en0']]
    if len(matches) != 1 or len(matches[0]) != 3:
        raise ValueError('expected one Fusion bridge mapping for en0')
    number = matches[0][2]
    if not number.isascii() or not number.isdecimal() or sum(
            row[2:3] == [number] for row in mappings) != 1:
        raise ValueError('invalid or ambiguous Fusion vmnet for en0')
    return config + f'''ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000e"
ethernet0.pciSlotNumber = "2208"
ethernet0.connectionType = "custom"
ethernet0.vnet = "vmnet{number}"
ethernet0.bsdName = "en0"
ethernet0.addressType = "generated"
ethernet0.startConnected = "TRUE"
ethernet0.linkStatePropagation.enable = "TRUE"
'''


def profile(bridge, internet):
    if internet:
        if not bridge:
            raise ValueError('the Chromium Internet trial requires --bridge-en0')
        return 'fusion-chromium-internet'
    return 'fusion-e1000e' if bridge else 'fusion-cosmic'


def start_url(host, internet):
    if not host:
        return ''
    if (not internet or len(host) > 247 or not host.isascii() or '.' not in host
            or not host.split('.')[-1].isalpha()
            or any(not 1 <= len(label) <= 63 or not label.replace('-', '').isalnum()
                   or label.startswith('-') or label.endswith('-') for label in host.split('.'))):
        raise ValueError('expected an HTTPS site hostname and the Internet trial')
    return f'https://{host}/'


def build(catalog, bridge=False, internet=False, start_host=None):
    from ci_chromium_desktop import tree_digest
    pin = json.loads(Path(__file__).with_name('ci_chromium_desktop.json').read_text())
    digest = tree_digest(catalog)
    if digest not in (pin['catalog'], WHEEL_CATALOG):
        raise ValueError('unexpected offline COSMIC catalog')
    if digest != WHEEL_CATALOG:
        print('Legacy COSMIC catalog: wheel input requires the updated ARM64 compositor.')
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target/fusion-native')).resolve()
    subprocess.run(['cargo', 'build', '--locked', '--release', '--offline',
                    '--no-default-features', '--features', profile(bridge, internet),
                    '-p', 'cyxia-kernel', '--target', TARGET], cwd=ROOT, check=True,
                   env=dict(os.environ, CYXIA_CONTROL_PLANE='off', CYXIA_SYSROOT=str(catalog),
                            CYXIA_FUSION_START_URL=start_url(start_host, internet),
                            CARGO_TARGET_DIR=str(target)))
    return target / TARGET / 'release/cyxia-kernel'


def loader(work, kernel, bridge=False, internet=False):
    length = chromium.INTERNET_BYTES if internet else chromium.IMAGE_BYTES
    elf = kernel.read_bytes()
    layout = inspect_fusion_cosmic(elf)
    start = layout['entry']
    end = max(s['pa'] + s['mem'] for s in layout['loads'])
    size = max(s['pa'] + s['size'] for s in layout['loads'] if s['size']) - start
    data = bytearray(size)
    for s in layout['loads']:
        if s['size']:
            at = s['pa'] - start
            data[at:at+s['size']] = elf[s['offset']:s['offset']+s['size']]
    (work / 'KERNEL.BIN').write_bytes(data)
    painter = work / 'art'
    subprocess.run(['cc', fusion.APP / 'artwork.c', '-O2', '-framework', 'CoreText',
                    '-framework', 'CoreGraphics', '-framework', 'CoreFoundation',
                    '-o', painter], check=True)
    font = work / 'kernel.font'
    subprocess.run([painter, font, '--kernel-font'], check=True)
    fusion.media.application(work, 'boot', font.read_bytes(), '-DFUSION_NATIVE',
                             '-DFUSION_SESSION', '-DFUSION_COSMIC',
                             *(['-DFUSION_E1000E'] if bridge else []),
                             *(['-DFUSION_CHROMIUM_INTERNET'] if internet else []),
                             f'-DKERNEL_PAGES={(end-BASE+4095)//4096}',
                             f'-DKERNEL_BYTES={size}', f'-DKERNEL_CRC={zlib.crc32(data)}U',
                             f'-DBROWSER_BYTES={length}', f'-DRNG_BOOTS={BOOTS}')


def create(dest, fixture, bridge=False, internet_medium=None, start_host=None):
    if os.path.lexists(dest):
        raise FileExistsError(dest)
    internet = internet_medium is not None
    profile(bridge, internet)
    config = vm_config(bridge)
    assets = internet_medium if internet else fixture / 'CyxiaOS-L1'
    browser = assets / 'browser.v5'
    chromium.verify(browser, assets / 'binding.json', internet=internet)
    kernel = build(fixture / 'catalog-arm', bridge, internet, start_host)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        loader(work, kernel, bridge, internet)
        raw = work / 'cosmic.raw'
        mbr = bytearray(fusion.media.mbr())
        struct.pack_into('<I', mbr, 458, SECTORS-2048)
        with raw.open('xb') as out:
            out.write(mbr)
            out.truncate(SECTORS*512)
        seed = work / 'BOOTRNG.BIN'
        with seed.open('xb') as out:
            out.write(bytes(4096))
            for _ in range(BOOTS):
                out.write(os.urandom(2 << 20))
        esp = f'{raw}@@1048576'
        subprocess.run(['mformat', '-i', esp, '-F', '-T', str(SECTORS-2048),
                        '-H', '2048', '-v', 'CYXIAOS', '::'], check=True)
        subprocess.run(['mmd', '-i', esp, '::EFI', '::EFI/BOOT'], check=True)
        subprocess.run(['mcopy', '-i', esp, work / 'BOOTAA64.EFI', '::EFI/BOOT/'], check=True)
        subprocess.run(['mcopy', '-i', esp, work / 'KERNEL.BIN', browser, seed, '::'], check=True)
        dest.mkdir(mode=0o700, parents=True)
        disk = dest / 'CyxiaOS.vmdk'
        subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'vmdk', '-o',
                        'subformat=monolithicSparse,adapter_type=lsilogic', raw, disk], check=True)
        subprocess.run(['qemu-img', 'compare', '-f', 'raw', '-F', 'vmdk', raw, disk], check=True)
        (dest / 'CyxiaOS.vmx').write_text(config)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--bridge-en0', action='store_true',
                        help='attach a bridged E1000E and request DHCP on en0')
    parser.add_argument('--internet-medium', type=Path, metavar='DIR',
                        help='opt in to the unsandboxed Internet trial with pinned NSS/CJK media')
    parser.add_argument('--start-host', help='open this HTTPS hostname on Chromium launch')
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    create(args.destination.resolve(), args.fixture.resolve(strict=True), args.bridge_en0,
           args.internet_medium, args.start_host)
