"""Observe an already launched guest content_shell through X11 and QEMU.

Only an explicitly requested interactive check may send input. Neither client
properties nor framebuffer bytes constitute executable or sandbox identity.
"""
import hashlib
import json
import time

from desktop_session import windows
from verify_x11 import button, key, move, pump

PHASES = (
    ('Cyxia input ready', bytes((41, 85, 153))),
    ('Cyxia pointer accepted', bytes((170, 79, 24))),
    ('Cyxia key accepted', bytes((26, 139, 80))),
)
HEADER = b'P6\n1024 768\n255\n'


def content_shell_client(window):
    if window["class"] == "chromium-content_shell":
        return window["instance"] == window["class"]
    return window["class"].casefold().replace('_', '').replace(' ', '') == 'contentshell'


def match_window(clients, phase, expected_id):
    title, _ = PHASES[phase]
    matches = [w for w in clients if w['title'] in (title, title + ' - Content Shell')
               and content_shell_client(w)]
    if len(matches) > 1:
        raise ValueError('ambiguous guest content_shell windows')
    if not matches:
        return None
    if expected_id is not None and matches[0]['id'] != expected_id:
        raise ValueError('another window replaced the original guest client')
    return matches[0]


def painted(ppm, client, phase):
    """Check two visible, cursor-free patches inside the client viewport."""
    x, y, width, height = (client[k] for k in ('x', 'y', 'width', 'height'))
    if x < 0 or y < 0 or width < 160 or height < 240 or x + width > 1024 or y + height > 768:
        raise ValueError('content_shell window outside the verified guest display')
    if not ppm.startswith(HEADER) or len(ppm) != len(HEADER) + 1024 * 768 * 3:
        raise ValueError('incomplete or unexpected QEMU framebuffer')
    for column in (x + width // 4, x + 3 * width // 4):
        for row in range(y + 3 * height // 4, y + 3 * height // 4 + 8):
            start = len(HEADER) + 3 * (row * 1024 + column)
            if ppm[start:start + 24] != PHASES[phase][1] * 8:
                return False
    return True


def check_input(guest, output):
    """Record three real QEMU frames and one persistent guest X11 window."""
    output.mkdir(parents=True, exist_ok=False)
    frames = []
    expected_id = None
    for phase, (title, _) in enumerate(PHASES):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            client = match_window(windows(guest, timeout=min(15, max(1, deadline - time.monotonic()))) or [],
                                  phase, expected_id)
            if client:
                path = output / f'frame-{phase}.ppm'
                guest.qmp.execute('screendump', {'filename': str(path.resolve())})
                ppm = path.read_bytes()
                if painted(ppm, client, phase):
                    expected_id = client['id']
                    frames.append(dict(window=client, framebuffer_sha256=hashlib.sha256(ppm).hexdigest()))
                    break
            pump(guest, .2)
        else:
            raise TimeoutError(f'guest X11 window and pixels did not reach {title!r}')
        if phase == 0:
            move(guest, -10000, -10000)
            move(guest, client['x'] + client['width'] // 2, client['y'] + 2 * client['height'] // 3)
            button(guest, True)
            button(guest, False)
        elif phase == 1:
            key(guest, 'a', True)
            key(guest, 'a', False)
    result = dict(scope='guest_x11_input_and_framebuffer_only', frames=frames,
                  executable_identity_verified=False, production_acceptance=False)
    (output / 'interaction.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
