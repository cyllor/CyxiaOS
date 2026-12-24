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


def menu_visible(raw):
    """Recognize Chrome 158's menu on the pinned 1024x768 COSMIC desktop."""
    header = check.HEADER
    if not raw.startswith(header) or len(raw) != len(header) + 1024 * 768 * 3:
        raise ValueError('unexpected desktop dimensions')

    def area(x, y, w, h):
        return b''.join(raw[offset:offset + 3*w] for row in range(y, y + h)
                        for offset in (len(header) + 3 * (1024 * row + x),))

    # The three action icons, rows of text and zoom strip must coexist.
    # A toolbar highlight or an empty popup cannot satisfy these tests.
    actions = area(530, 205, 300, 58)
    items = area(540, 305, 290, 270)
    zoom = area(540, 630, 290, 44)
    return (actions.count(bytes((11, 87, 208))) > 60
            and items.count(bytes((237, 242, 250))) > 45000
            and items.count(bytes((4, 30, 73))) > 100
            and zoom.count(bytes((242, 242, 242))) > 6500
            and sum(max(zoom[i:i+3]) < 130 for i in range(0, len(zoom), 3)) > 100)


def omnibox_text(raw):
    """Recognize just the three test strings in the pinned Chrome 158 toolbar."""
    if not raw.startswith(check.HEADER) or len(raw) != len(check.HEADER) + 1024 * 768 * 3:
        raise ValueError('unexpected desktop dimensions')
    # Dark pixels per column of the toolbar font. The caret is 16 pixels
    # tall and can blink independently of a text repaint.
    ink = []
    for x in range(330, 394):
        column = sum(max(raw[i:i+3]) < 135 for y in range(165, 189)
                     for i in (len(check.HEADER) + 3 * (y * 1024 + x),))
        ink.append(0 if column == 16 else column)
    while ink and ink[-1] == 0:
        ink.pop()
    a = (4, 3, 3, 3, 6, 5, 1)
    prefix = a + (0, 5, 2, 2, 2, 3, 0, 2, 4, 5, 3, 3, 2, 1, 0, 4, 4, 3, 4, 4, 0, 0, 8)
    return {a: 'a', prefix: 'acyxi', prefix + (0, 0) + a: 'acyxia'}.get(tuple(ink))


def launched(text, *, repeat=False):
    markers = (b'CHROMIUM_DOCK_READY', b'CHROMIUM_DOCK_ACTIVATE',
               b'V5_BOOT ', b'V5_WL_CONNECT a=258 b=3 c=0')
    offsets = [text.find(m) for m in markers]
    expected = (1, 2 if repeat else 1, 1, 1)
    if tuple(text.count(m) for m in markers) != expected or offsets != sorted(offsets):
        return False
    # A second click is only meaningful once the browser pump owns the
    # desktop. Count it separately from the one accepted browser boot.
    return not repeat or offsets[2] < text.rfind(markers[1]) < text.find(b'V5_WL_COMMIT ')


def missing_checks(result):
    failed = [k for k in ('desktop', 'network', 'surface', 'focused_input', 'dock', 'qmp')
              if not result.get(k)]
    if result.get('memfd_exhaustions'):
        failed.append('memfd_capacity')
    for i, name in enumerate(FRAMES):
        if i >= len(result['paints']) or not result['paints'][i]['passed']:
            failed.append(name)
    return failed


def configured(text, *, require_resize=False):
    """Wait for the browser to commit the compositor's latest window size."""
    events = [(m[1].decode(), int(m[2]), int(m[3]), int(m[4]))
              for m in check.evidence.SERIAL.finditer(text) if m[1].startswith(b'WL_')]
    surface = check.find_surface(events)
    if not surface:
        return False
    serial = None
    resized = False
    ack = committed = False
    for name, handle, obj, value in events:
        if handle != surface['handle']:
            continue
        if name == 'WL_CONFIG' and obj == surface['xdg']:
            resized |= serial is not None and serial != value
            serial = value
            ack = committed = False
        elif name == 'WL_ACK' and obj == surface['xdg'] and value == serial:
            ack = True
        elif name == 'WL_COMMIT' and obj == surface['surface'] and ack and value:
            committed = True
    return committed and (resized or not require_resize)


class Desktop(Session):
    media_base = media.DESKTOP_BASE

    def __init__(self, kernel, output, assets, *, hvf=False):
        super().__init__(kernel, output, assets / 'browser.v5')
        self.hvf = hvf
        self.firmware = assets / 'qemu/pc-bios'
        self.nic = [s.replace('user,id=net0', 'user,id=net0,restrict=on') for s in nic_args('user')]

    def cpu_and_accelerator(self):
        return ('host', 'hvf') if self.hvf else super().cpu_and_accelerator()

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
            matched = predicate(raw)
            if matched or time.monotonic() >= end:
                # Give each final observation its own QMP request and reply.
                # The judge checks this second frame independently.
                saved = self.frame(name)
                # Preserve the screenshot for diagnostics, but never click
                # against a default-size window just because time ran out.
                if name == FRAMES[0] and (not matched or not predicate(saved)):
                    raise TimeoutError(f'{name} did not settle at the configured size')
                return saved
            pump(self, 2)

    def capture_events(self, timeout=2):
        # A live UART read may end inside a framed record. Keep the full
        # stream and its CRC checks, waiting only for a record boundary.
        deadline = time.monotonic() + timeout
        while self.decoder.buffer:
            if time.monotonic() >= deadline:
                raise TimeoutError('incomplete UART frame at desktop snapshot')
            self.poll()
            self.check_running()
            if self.decoder.buffer:
                time.sleep(.01)
        return check.decode(bytes(self.raw))

    def exercise_omnibox(self, result):
        """Edit offline, without submitting a URL or opening a new tab."""
        key(self, 'ctrl', True)
        key(self, 'l', True)
        key(self, 'l', False)
        key(self, 'ctrl', False)
        timings = result['omnibox_ms'] = {}
        for name, codes, expected in [('first', ['a'], 'a'), ('burst', list('cyxia'), 'acyxia'),
                                      ('delete', ['backspace'], 'acyxi')]:
            started = time.monotonic()
            for code in codes:
                for down in (True, False):
                    data = {'key': {'type': 'qcode', 'data': code}, 'down': down}
                    self.qmp.execute('input-send-event', {'events': [{'type': 'key', 'data': data}]})
                    pump(self, .045)
            # Include key injection time. Bound the QMP transcript on slow TCG
            # hosts by reducing the sampling frequency after the first second.
            for attempt in range(95):
                self.check_running()
                raw = self.frame(f'omnibox-{name}.ppm')
                if omnibox_text(raw) == expected:
                    timings[name] = round(1000 * (time.monotonic() - started))
                    break
                pump(self, .05 if attempt < 20 else .5)
            else:
                raise TimeoutError(f'omnibox did not repaint after {name}')
        print('Omnibox input to scanout (ms)', timings, flush=True)

    def exercise_menu(self, result):
        """Test browser chrome independently of trusted DOM mouse events."""
        surface = result['surface']
        handle, target = surface['handle'], surface['surface']
        region = result['paints'][-1]['region']
        if not check.viewport(self.frame('before-menu.ppm'), 2, region):
            raise RuntimeError('expected the focused page before menu input')
        self.focus_menu_button()
        mark = len(self.text)
        start = time.monotonic()
        button(self, True)
        button(self, False)
        raw = self.wait_frame('menu.ppm', 65, menu_visible)
        elapsed = time.monotonic() - start
        text, _, _, _ = self.capture_events()
        clicks = [int(row[4]) for row in check.evidence.SERIAL.finditer(text[mark:])
                  if row[1] == b'WL_BUTTON' and int(row[2]) == handle and int(row[3]) == target]
        if clicks != [1, 0] or not menu_visible(raw):
            raise RuntimeError('Chromium menu did not open on one click')
        key(self, 'esc', True)
        key(self, 'esc', False)
        restored = self.wait_frame('dismissed.ppm', 65,
                                   lambda data: check.viewport(data, 2, region))
        if menu_visible(restored) or not check.viewport(restored, 2, region):
            raise RuntimeError('Chromium menu did not close on Escape')
        self.check_running()
        result['menu'] = dict(open_ms=round(1000*elapsed), dismissed=True)

    def focus_menu_button(self):
        # focus_page left the pointer at (512, 410). The rightmost toolbar
        # button in the pinned layout is centred at (830, 177).
        move(self, 830 - 512, 177 - 410)
        pump(self, 1)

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
        self.observe(b'V5_BOOT ', 30)
        # Leave the pointer on the icon and click it again during startup.
        # A dock request must never act as the harness's serial stop signal.
        button(self, True)
        button(self, False)
        self.observe(b'V5_WL_COMMIT ', 420)
        if not launched(self.text, repeat=True):
            raise RuntimeError('invalid launch order')
        print('Chrome committed, checking page and input', flush=True)
        # Keep collecting evidence after a blank page. A title or commit
        # alone must never qualify as a rendered body.
        start = len(self.qmp.transcript)
        region = None
        # Chrome can paint its default size before COSMIC configures the
        # window. Freeze the test region only after the resize is committed
        # and the scanout agrees across two samples. Never rebase on input.
        previous = None

        def initial(data):
            nonlocal previous
            view = check.viewport(data, 0) if configured(self.text, require_resize=True) else None
            current = view['region'] if view else None
            stable = current is not None and current == previous
            previous = current
            return stable

        for stage, filename in enumerate(FRAMES):
            if stage == 1:
                # Pointer entry starts cursor SHM allocation. Wait until the
                # initial resize has committed before triggering that traffic.
                self.focus_page()
            started = time.monotonic()
            if stage == 1:
                # button() already pumps for 120 ms. Exercise a short click.
                button(self, True)
                button(self, False)
            elif stage == 2:
                key(self, 'a', True)
                pump(self, .25)
                key(self, 'a', False)
            raw = self.wait_frame(filename, 180 if stage == 0 else 65, initial if stage == 0 else
                                  lambda data: check.viewport(data, stage, region))
            elapsed = time.monotonic() - started
            report = check.diagnose(raw, stage, region)
            if stage and report['passed']:
                report['input_to_scanout_ms'] = round(1000 * elapsed)
            report['center_white_fraction'] = center_white_fraction(raw)
            if stage == 0:
                region = report['region']
            result['paints'].append(report)
            print(filename, report['failed'] or 'painted', flush=True)
        pump(self, 1)
        self.check_running()
        text, events, _, _ = self.capture_events()
        surface = check.find_surface(events)
        result.update(surface=surface, focused_input=check.focused_input(events, surface),
                      dock=launched(text, repeat=True), qmp=check.check_qmp(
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


def check_timer_profile(blob, hvf):
    if (b'V5_DESKTOP_CNTV' in blob) != hvf:
        raise ValueError('desktop timer profile does not match requested accelerator')


def prepare(assets, catalog, kernel, result, *, hvf=False):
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
    result['accelerator'] = 'hvf' if hvf else 'tcg'
    if kernel is None:
        feature = 'v0303-desktop-chrome-hvf' if hvf else 'v0303-desktop-chrome-selftest'
        target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
        subprocess.run(['cargo', 'build', '--locked', '--release', '--offline', '--no-default-features',
                        '--features', feature, '-p', 'cyxia-kernel',
                        '--target', TARGET, '--target-dir', str(target)], cwd=ROOT, check=True,
                       env=dict(os.environ, CYXIA_CONTROL_PLANE='off', CYXIA_SYSROOT=str(catalog)))
        kernel = target / TARGET / 'release/cyxia-kernel'
    blob = kernel.read_bytes()
    check_timer_profile(blob, hvf)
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
    parser.add_argument('--hvf', action='store_true',
                        help='use the virtual timer and Apple Silicon HVF for local desktop tests')
    parser.add_argument('--check-menu', action='store_true',
                        help='also verify the three-dot menu opens and closes')
    parser.add_argument('--check-omnibox', action='store_true',
                        help='verify address bar typing and backspace without navigating')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    result = dict(status='FAIL', production_acceptance=False, paints=[])
    try:
        assets = args.assets.resolve(strict=True)
        kernel = prepare(assets, args.catalog.resolve(strict=True), args.kernel, result, hvf=args.hvf)
        with Desktop(kernel, args.output, assets, hvf=args.hvf) as guest:
            try:
                guest.exercise(result)
                if args.check_menu:
                    guest.exercise_menu(result)
                if args.check_omnibox:
                    guest.exercise_omnibox(result)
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
