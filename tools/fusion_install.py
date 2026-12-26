"""Build a self-contained ARM64 VMware Fusion VM with the CyxiaOS graphical desktop."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import local_install as media
import fusion_chromium as chromium

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'tools/installer/fusion'
TARGET = ROOT / 'target/fusion'
FUSION = Path('/Applications/VMware Fusion.app/Contents/Library')
VMX = '''.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
virtualHW.productCompatibility = "hosted"
displayName = "CyxiaOS Desktop"
guestOS = "arm-other6xlinux-64"
firmware = "efi"
uefi.secureBoot.enabled = "FALSE"
memsize = "1024"
numvcpus = "1"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
nvme0.present = "TRUE"
nvme0:0.present = "TRUE"
nvme0:0.fileName = "CyxiaOS.vmdk"
usb.present = "TRUE"
usb_xhci.present = "TRUE"
svga.present = "TRUE"
tools.syncTime = "FALSE"
'''


def build_efi():
    env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET))
    # Also accept a local copy of the pinned Rust target without touching rustup.
    sysroot = TARGET / 'rust-std-1.95.0-aarch64-unknown-uefi/rust-std-aarch64-unknown-uefi'
    if sysroot.is_dir():
        env['CARGO_TARGET_AARCH64_UNKNOWN_UEFI_RUSTFLAGS'] = f'--sysroot={sysroot}'
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--release',
                    '--manifest-path', APP / 'Cargo.toml', '--target', 'aarch64-unknown-uefi'],
                   cwd=ROOT, env=env, check=True)
    return TARGET / 'aarch64-unknown-uefi/release/cyxia-fusion.efi'


def system_image(work, binary, native=False):
    if binary != work / 'BOOTAA64.EFI':
        shutil.copyfile(binary, work / 'BOOTAA64.EFI')
    raw = work / 'system.raw'
    raw.write_bytes(media.partitioned_image(work, 'CYXIAOS'))
    if native:
        return raw
    state = work / 'CYXDATA.BIN'
    state.write_bytes(bytes(1536 * 512))
    subprocess.run(['mcopy', '-i', f'{raw}@@{media.FIRST_LBA * media.SECTOR}',
                    state, '::CYXDATA.BIN'], check=True)
    return raw


def installer_iso(work, raw, iso, browser=None, native=False, session=False):
    system = bytearray(raw.read_bytes())
    cd = work / 'cd'
    cd.mkdir()
    defines = ['-DFUSION=1']
    if session:
        defines.append('-DFUSION_SESSION')
    if native or session:
        defines.append('-DFUSION_NATIVE')
    support = [APP / 'firmware.c', APP / 'setup.c']
    capacity = media.DISK_BYTES
    if browser:
        support.append(chromium.stage(browser, cd, work))
        capacity = chromium.DISK_BYTES
        defines.append(f'-DBROWSER_BYTES={chromium.IMAGE_BYTES}')
        system[462:478] = chromium.partition(chromium.IMAGE_BYTES)
    used = len(system.rstrip(b'\0'))
    size = (used + 511) // 512 * 512
    # Render the English installer assets on the host. The EFI guest needs
    # neither a font service nor access to the desktop filesystem.
    painter = work / 'setup-art'
    subprocess.run(['cc', APP / 'artwork.c', '-O2', '-framework', 'CoreText',
                    '-framework', 'CoreGraphics', '-framework', 'CoreFoundation',
                    '-o', painter], check=True)
    subprocess.run([painter, work / 'setup.bin'], check=True)
    assets = work / 'setup_assets.s'
    assets.write_text('.section .rdata,"dr"\n.balign 16\n.globl setup_art\n'
                      'setup_art:\n.incbin "setup.bin"\n')
    media.application(work, 'install', system[:size], *defines,
                      f'-DDISK_SECTORS={capacity // 512}', support=(*support, assets))
    fat = cd / 'efi.img'
    sectors = 32768
    subprocess.run(['mformat', '-i', fat, '-C', '-T', str(sectors), '::'], check=True)
    subprocess.run(['mmd', '-i', fat, '::EFI', '::EFI/BOOT'], check=True)
    subprocess.run(['mcopy', '-i', fat, work / 'BOOTAA64.EFI', '::EFI/BOOT/'], check=True)
    with iso.open('xb') as out:
        subprocess.run([FUSION / 'mkisofs', '-quiet', '-V', 'CYXIAOS',
                        '-eltorito-platform', 'efi', '-b', 'efi.img', '-no-emul-boot',
                        '-boot-load-size', str(sectors), cd], stdout=out, check=True)


def create_vm(destination, raw, from_iso=False, browser=None, native=False, session=False):
    if browser and not from_iso:
        raise ValueError('Chromium volume requires the graphical installer')
    # A fresh bundle only. Existing virtual disks and VM settings are never changed.
    destination.mkdir(parents=True, exist_ok=False)
    config = VMX
    if from_iso:
        installer_iso(raw.parent, raw, destination / 'CyxiaOS.iso', browser, native, session)
        raw = raw.parent / 'empty.raw'
        with raw.open('xb') as disk:
            disk.truncate(chromium.DISK_BYTES if browser else media.DISK_BYTES)
        name = 'CyxiaOS Chromium Setup' if browser else 'CyxiaOS Setup'
        config = config.replace('CyxiaOS Desktop', name)
        config += '''sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "CyxiaOS.iso"
sata0:0.startConnected = "TRUE"
bios.bootOrder = "hdd,cdrom"
'''
    if native or session:
        config = config.replace(name if from_iso else 'CyxiaOS Desktop',
                                'CyxiaOS Session' if session else 'CyxiaOS Native')
    disk = destination / 'CyxiaOS.vmdk'
    subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'vmdk', '-o',
                    'subformat=monolithicSparse,adapter_type=lsilogic', raw, disk], check=True)
    subprocess.run(['qemu-img', 'compare', '-f', 'raw', '-F', 'vmdk', raw, disk], check=True)
    vmx = destination / 'CyxiaOS.vmx'
    vmx.write_text(config)
    print(vmx.resolve())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='new .vmwarevm directory')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--session', action='store_true',
                      help='isolated EL0 development desktop with USB HID and read-only NVMe')
    mode.add_argument('--native', action='store_true',
                        help='boot the ARM64 resident kernel with a read-only graphical console')
    parser.add_argument('--from-iso', action='store_true', help='blank disk and English graphical installer CD')
    parser.add_argument('--chromium', type=Path, metavar='COSMIC_ASSETS',
                        help='install the offline full Chromium V5 volume (COSMIC only)')
    args = parser.parse_args()
    if args.chromium and not args.from_iso:
        parser.error('--chromium requires --from-iso')
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        if args.native or args.session:
            import fusion_native
            binary = fusion_native.loader(work, args.session)
        else:
            binary = build_efi()
        raw = system_image(work, binary, args.native or args.session)
        create_vm(args.destination, raw, args.from_iso, args.chromium, args.native, args.session)
