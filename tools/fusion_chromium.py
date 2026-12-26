"""Offline Chromium 158 volume for the ARM64 Fusion setup and COSMIC trial."""
import hashlib
import json
from pathlib import Path
import struct
import zlib

# The boot volume remains byte-for-byte the desktop layout. A separate raw
# partition holds the V5 medium understood by the COSMIC browser loader.
BOOT_BYTES = 32 << 20
DISK_BYTES = 1 << 30
CHUNK = 1 << 20
IMAGE_BYTES = 1021964288
INTERNET_BYTES = 1027375104
INTERNET_SHA256 = '235f3911acf19668b27005877cc361853eeec35441c8cc8da5e3d859ff0f4e29'
ENTRY = '/app/out/CyxiaOSArm64/chrome'


def partition(size):
    if size != IMAGE_BYTES or size % 4096 or BOOT_BYTES + size > DISK_BYTES:
        raise ValueError('unexpected Chromium volume dimensions')
    return struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0xda, b'\xfe\xff\xff',
                       BOOT_BYTES // 512, size // 512)


def verify(image, binding, *, internet=False):
    import chromium_wayland_image as wayland

    expected = json.loads(Path(__file__).with_name('ci_chromium_desktop.json').read_text())
    if image.stat().st_size != (INTERNET_BYTES if internet else IMAGE_BYTES):
        raise ValueError('wrong Chromium image size')
    with image.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != (INTERNET_SHA256 if internet else expected['image']):
            raise ValueError('Chromium image differs from the desktop fixture')
    pin = wayland.v5.Binding(**json.loads(binding.read_text()))
    result = wayland.v5.verify(image, pin, ENTRY)
    source = Path(__file__).resolve().parents[1] / 'kernel/src/arch/aarch64/smp/browser_start'
    profile = 'chrome_internet_medium.rs' if internet else 'chrome_medium.rs'
    actual = (source / profile).read_text()
    generated = wayland.rust_pin(pin, result)
    if internet:
        # The two kernels use different module comments above the constants.
        actual = ''.join(s for s in actual.splitlines(True) if not s.startswith('//!'))
        generated = generated.split('\n', 1)[1]
    if (pin.base, pin.end) != (wayland.DESKTOP_BASE, wayland.DESKTOP_END) or actual != generated:
        raise ValueError('unexpected COSMIC browser image binding')
    return result


def stage(directory, cd, work):
    import shutil

    script = Path(__file__).parent / 'installer/fusion/install.cyx'
    shutil.copyfile(script, cd / 'install.cyx')
    image = cd / 'browser.v5'
    shutil.copyfile(directory / 'browser.v5', image)
    verify(image, directory / 'binding.json')
    checks = work / 'browser_checks.s'
    with checks.open('w') as out, image.open('rb') as src:
        out.write('.section .rdata,"dr"\n.balign 16\n.globl browser_crc\nbrowser_crc:\n')
        while chunk := src.read(CHUNK):
            out.write(f'.long {zlib.crc32(chunk)}\n')
    return checks
