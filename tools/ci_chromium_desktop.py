"""TEST-ONLY full Chrome on a 2 GiB COSMIC guest with restricted user networking."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import chromium_wayland_image as media
import chromium_wayland_session_check as check
from chromium_wayland_session import Session, PAGE, PROFILE, DEAD
from doctor import ROOT, env
from shell import nic_args
from verify_x11 import button, key, move, pump

NETWORK = b'cyxia-nm-shim: state=/proc/cyxia/network ready=true device=Some("virtio-net") ipv4=Some("10.0.2.15")/Some(24)'
FRAMES = ('initial.ppm', 'pointer.ppm', 'key.ppm')
TARGET = 'aarch64-unknown-none-softfloat'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tree_digest(root):
    rows = []
    for item in sorted(root.rglob('*')):
        if item.is_symlink():
            raise ValueError('unexpected link in desktop inputs')
        if item.is_file():
            rows.append([item.relative_to(root).as_posix(), digest(item)])
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()


def ready(raw):
    """Require a wallpaper, the panel's wired glyph and both dock tiles."""
    header = check.HEADER
    if not raw.startswith(header) or len(raw) != len(header) + 1024 * 768 * 3:
        raise ValueError('unexpected desktop dimensions')

    def pixels(x, y, w, h):
        return [raw[i:i+3] for row in range(y, y+h) for col in range(x, x+w)
                for i in (len(header) + 3*(1024*row + col),)]

    tile = pixels(520, 704, 48, 48)
    return (tile.count(bytes((25, 103, 210))) > 200
            and tile.count(bytes((174, 203, 250))) > 200
            and pixels(454, 704, 52, 48).count(bytes((99, 208, 223))) > 700
            and pixels(990, 3, 31, 26).count(bytes((231, 231, 231))) > 40
            and len(set(pixels(400, 300, 128, 96))) > 512)


def center_white_fraction(raw):
    # Diagnostic only. The existing three-stage viewport judge decides.
    rgb = memoryview(raw)[len(check.HEADER):]
    return sum(rgb[i:i+3] == b'\xff\xff\xff' for y in range(335, 480) for x in range(368, 656)
               for i in (3 * (1024*y + x),)) / (145 * 288)


def launched(text):
    markers = (b'CHROMIUM_DOCK_READY', b'CHROMIUM_DOCK_ACTIVATE',
               b'V5_BOOT ', b'V5_WL_CONNECT a=258 b=3 c=0')
    offsets = [text.find(m) for m in markers]
    return all(text.count(m) == 1 for m in markers) and offsets == sorted(offsets)


def missing_checks(result):
    failed = [k for k in ('desktop', 'network', 'surface', 'focused_input', 'dock', 'qmp')
              if not result.get(k)]
    if result.get('memfd_exhaustions'):
        failed.append('memfd_capacity')
    for i, name in enumerate(FRAMES):
        if i >= len(result['paints']) or not result['paints'][i]['passed']:
            failed.append(name)
    return failed


def configured(text):
    """Wait for the browser to commit the compositor's latest window size."""
    events = [(m[1].decode(), int(m[2]), int(m[3]), int(m[4]))
              for m in check.evidence.SERIAL.finditer(text) if m[1].startswith(b'WL_')]
    surface = check.find_surface(events)
    if not surface:
        return False
    serial = None
    ack = committed = False
    for name, handle, obj, value in events:
        if handle != surface['handle']:
            continue
        if name == 'WL_CONFIG' and obj == surface['xdg']:
            serial = value
            ack = committed = False
        elif name == 'WL_ACK' and obj == surface['xdg'] and value == serial:
            ack = True
        elif name == 'WL_COMMIT' and obj == surface['surface'] and ack and value:
            committed = True
    return committed


class Desktop(Session):
    media_base = media.DESKTOP_BASE

    def __init__(self, kernel, output, assets):
        super().__init__(kernel, output, assets / 'browser.v5')
        self.firmware = assets / 'qemu/pc-bios'
        self.nic = [s.replace('user,id=net0', 'user,id=net0,restrict=on') for s in nic_args('user')]

    def boot_args(self):
        return super().boot_args() + ['-L', str(self.firmware)]

    def click(self, x, y):
        move(self, -2000, -2000)
        pump(self, .55)
        move(self, x, y)
        pump(self, .55)
        button(self, True)
        button(self, False)

    def focus_page(self):
        # The pointer is still on the dock icon. Move into the page without
        # clicking, allowing COSMIC to finish configuring Chrome first.
        move(self, 512 - 544, 410 - 728)
        for _ in range(3):
            pump(self, 2)
            if b'V5_WL_PTR_ENTER ' in self.text:
                return
            # A busy guest may coalesce relative motion. Re-establish the
            # origin, spacing out the two moves. Never retry a button event.
            move(self, -2000, -2000)
            pump(self, 1)
            move(self, 512, 410)
        self.observe(b'V5_WL_PTR_ENTER ', 15)

    def wait_frame(self, name, timeout, predicate):
        end = time.monotonic() + timeout
        while True:
            self.check_running()
            raw = self.frame('sample.ppm')
            if predicate(raw) or time.monotonic() >= end:
                # Give each final observation its own QMP request and reply.
                # The judge checks this second frame independently.
                return self.frame(name)
            pump(self, 2)

    def exercise(self, result):
        self.until(b'cyxia:/> ', timeout=90)
        self.observe(b'SESSION_RUNTIME_READY path=/run/user/1000 mode=0700 uid=1000', 5)
        self.command('posix exec dbus-daemon')
        pump(self, 2)
        self.command('posix exec cyxia-nm-shim')
        self.observe(NETWORK, 60)
        self.observe(b'cyxia-nm-shim: own name org.freedesktop.NetworkManager', 45)
        result['network'] = 'virtio-net 10.0.2.15/24 (restricted)'
        self.command('posix exec cosmic-session')
        self.observe(b'phase=first_full_scanout_complete elapsed_ns=', 120)
        self.observe(b'CHROMIUM_DOCK_READY', 120)
        self.command('posix list')
        if not ready(self.wait_frame('desktop.ppm', 60, ready)):
            raise RuntimeError('wallpaper, panel or Chromium dock icon missing')
        if b'V5_BOOT ' in self.text or b'CHROMIUM_DOCK_ACTIVATE' in self.text:
            raise RuntimeError('browser started before dock click')
        result['desktop'] = True
        print('COSMIC and network ready, clicking Chromium', flush=True)
        self.click(544, 728)
        self.observe(b'CHROMIUM_DOCK_ACTIVATE', 30)
        self.observe(b'V5_WL_COMMIT ', 420)
        if not launched(self.text):
            raise RuntimeError('invalid launch order')
        print('Chrome committed, checking page and input', flush=True)
        # Keep collecting evidence after a blank page. A title or commit
        # alone must never qualify as a rendered body.
        start = len(self.qmp.transcript)
        self.focus_page()
        region = None
        # Chrome can paint its default size before COSMIC configures the
        # window. Freeze the test region only after the resize is committed
        # and the scanout agrees across two samples. Never rebase on input.
        previous = None

        def initial(data):
            nonlocal previous
            view = check.viewport(data, 0) if configured(self.text) else None
            current = view['region'] if view else None
            stable = current is not None and current == previous
            previous = current
            return stable

        for stage, filename in enumerate(FRAMES):
            if stage == 1:
                button(self, True)
                pump(self, .25)
                button(self, False)
            elif stage == 2:
                key(self, 'a', True)
                pump(self, .25)
                key(self, 'a', False)
            raw = self.wait_frame(filename, 65, initial if stage == 0 else
                                  lambda data: check.viewport(data, stage, region))
            report = check.diagnose(raw, stage, region)
            report['center_white_fraction'] = center_white_fraction(raw)
            if stage == 0:
                region = report['region']
            result['paints'].append(report)
            print(filename, report['failed'] or 'painted', flush=True)
        pump(self, 1)
        self.check_running()
        text, events, _, _ = check.decode(bytes(self.raw))
        surface = check.find_surface(events)
        result.update(surface=surface, focused_input=check.focused_input(events, surface),
                      dock=launched(text), qmp=check.check_qmp(
                          self.qmp.transcript[start:], [str(self.output / f) for f in FRAMES]))
        if any(m in text for m in (*DEAD, b'V5_STOP ')):
            raise RuntimeError('guest failure')
        result['wayland_inputs'] = [event for event in events if event[0] in ('WL_BUTTON', 'WL_KEY')]
        result['commits'] = sum(event[0] == 'WL_COMMIT' for event in events)
        # A fallback to a temporary file may paint once but fail the next
        # GPU descriptor transfer. Preserve the exact ENOMEM witnesses.
        result['memfd_exhaustions'] = [event for event in events
                                       if event[0] == 'MEMFD_ERROR' and event[3] == 12]
        result['failed_checks'] = missing_checks(result)
        if result['failed_checks']:
            raise RuntimeError('Missing desktop evidence for ' + ', '.join(result['failed_checks']))


def prepare(assets, catalog, kernel, result):
    binary = assets / 'qemu/build/qemu-system-aarch64'
    actual = dict(qemu=digest(binary), firmware=tree_digest(assets / 'qemu/pc-bios'),
                  catalog=tree_digest(catalog), image=digest(assets / 'browser.v5'))
    result['inputs'] = actual
    if actual != json.loads(Path(__file__).with_suffix('.json').read_text()):
        raise ValueError('desktop fixture mismatch')
    os.environ.update(CYXIA_QEMU_CPU='max', PATH=str(binary.parent) + os.pathsep + os.environ['PATH'])
    if Path(shutil.which(binary.name, path=env()['PATH'])).resolve() != binary:
        raise ValueError('unexpected emulator')
    pin = media.v5.Binding(**json.loads((assets / 'binding.json').read_text()))
    report = media.v5.verify(assets / 'browser.v5', pin, media.CHROME_ENTRY)
    if ((pin.base, pin.end) != (media.DESKTOP_BASE, media.DESKTOP_END)
            or PROFILE.with_name('chrome_medium.rs').read_text() != media.rust_pin(pin, report)):
        raise ValueError('full Chrome medium differs from desktop kernel profile')
    if kernel is None:
        target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
        subprocess.run(['cargo', 'build', '--locked', '--release', '--offline', '--no-default-features',
                        '--features', 'v0303-desktop-chrome-selftest', '-p', 'cyxia-kernel',
                        '--target', TARGET, '--target-dir', str(target)], cwd=ROOT, check=True,
                       env=dict(os.environ, CYXIA_CONTROL_PLANE='off', CYXIA_SYSROOT=str(catalog)))
        kernel = target / TARGET / 'release/cyxia-kernel'
    blob = kernel.read_bytes()
    for item in [bytes.fromhex(pin.root), PAGE.read_bytes(), (catalog / 'cosmic-comp.elf').read_bytes()]:
        if item not in blob:
            raise ValueError('kernel missing pinned root, page or compositor')
    result['kernel_sha256'] = digest(kernel)
    return kernel


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', required=True, type=Path)
    parser.add_argument('--catalog', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--kernel', type=Path, help='use an existing kernel for local replay')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    result = dict(status='FAIL', production_acceptance=False, paints=[])
    try:
        assets = args.assets.resolve(strict=True)
        kernel = prepare(assets, args.catalog.resolve(strict=True), args.kernel, result)
        with Desktop(kernel, args.output, assets) as guest:
            try:
                guest.exercise(result)
            finally:
                (args.output / 'qmp.json').write_text(json.dumps(guest.qmp.transcript))
        if guest.proc.returncode != 0:
            raise RuntimeError('unclean QEMU shutdown')
        result['status'] = 'PASS'
    except Exception as exc:
        result['error'] = str(exc)
        raise
    finally:
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
