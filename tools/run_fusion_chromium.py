"""Load the installed Chromium volume into the offline COSMIC test guest.

Fusion's EFI application has no ELF loader or Wayland session. This separate
QEMU run uses the CyxiaOS kernel and the exact browser bytes installed by EFI.
The VMDK is opened only for conversion and never attached for writing.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

import ci_chromium_desktop as desktop
import fusion_chromium as browser
from verify_x11 import pump

KERNEL_SHA256 = '3b1b68c213e4e31234efff2e906a3fa455d628eaccc4cd210af513c655331f01'


def extract(disk, image):
    if disk.is_symlink() or not disk.is_file() or disk.suffix != '.vmdk':
        raise ValueError('expected an installed Fusion VMDK file')
    if any(disk.parent.glob('*.lck')) or any(disk.parent.glob('*.vmss')):
        raise ValueError('Shut down the Fusion guest before reading its installed disk.')
    info = json.loads(subprocess.check_output(
        ['qemu-img', 'info', '-f', 'vmdk', '--output=json', disk]))
    if info['virtual-size'] != browser.DISK_BYTES or 'backing-filename' in info:
        raise ValueError('expected a standalone 1 GiB disk')
    subprocess.run(['qemu-img', 'convert', '-f', 'vmdk', '-O', 'raw', disk, image], check=True)
    # Remove the boot partition from the temporary copy, never the source disk.
    with image.open('r+b') as stream:
        header = stream.read(512)
        if (header[510:] != b'\x55\xaa' or
                header[462:478] != browser.partition(browser.IMAGE_BYTES)):
            raise ValueError('missing Chromium V5 partition')
        for pos in range(0, browser.IMAGE_BYTES, browser.CHUNK):
            stream.seek(browser.BOOT_BYTES + pos)
            data = stream.read(min(browser.CHUNK, browser.IMAGE_BYTES - pos))
            stream.seek(pos)
            stream.write(data)
        stream.truncate(browser.IMAGE_BYTES)


def launch(guest):
    guest.until(b'cyxia:/> ', timeout=90)
    guest.observe(b'SESSION_RUNTIME_READY path=/run/user/1000 mode=0700 uid=1000', 5)
    guest.command('posix exec dbus-daemon')
    pump(guest, 2)
    guest.command('posix exec cyxia-nm-shim')
    guest.observe(desktop.NETWORK, 60)
    guest.observe(b'cyxia-nm-shim: own name org.freedesktop.NetworkManager', 45)
    guest.command('posix exec cosmic-session')
    guest.observe(b'phase=first_full_scanout_complete elapsed_ns=', 120)
    guest.observe(b'CHROMIUM_DOCK_READY', 120)
    guest.wait_frame('desktop.ppm', 60, desktop.ready)
    guest.click(544, 728)
    guest.observe(b'V5_WL_COMMIT ', 420)
    print('Chromium has submitted its first frame.', flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('disk', type=Path)
    ap.add_argument('--fixture', type=Path, required=True)
    ap.add_argument('--kernel', type=Path, required=True)
    ap.add_argument('--check', action='store_true', help='run the offline input test and exit')
    args = ap.parse_args()
    assets = args.fixture.resolve(strict=True) / 'CyxiaOS-L1'
    kernel = args.kernel.resolve(strict=True)
    if desktop.digest(kernel) != KERNEL_SHA256:
        raise ValueError('unexpected offline test kernel')
    result = {}
    desktop.prepare(assets, assets.parent / 'catalog-arm', kernel, result)
    with tempfile.TemporaryDirectory(prefix='cyx-browser-', dir='/tmp') as folder:
        work = Path(folder)
        image = work / 'browser.v5'
        extract(args.disk, image)
        print(json.dumps(browser.verify(image, assets / 'binding.json')), flush=True)
        print('CyxiaOS COSMIC on QEMU. Offline test only. Do not enter personal data.', flush=True)
        guest = desktop.Desktop(kernel, work, assets)
        guest.image = image
        if not args.check:
            guest.display = 'cocoa'
        with guest:
            if args.check:
                result['paints'] = []
                guest.exercise(result)
                print(json.dumps(result), flush=True)
            else:
                launch(guest)
                while guest.proc.poll() is None:
                    try:
                        guest.poll()
                    except RuntimeError:
                        if guest.proc.poll() is None:
                            raise
                    time.sleep(.02)


if __name__ == '__main__':
    main()
