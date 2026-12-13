"""Observe the offline browser page in one live CyxiaOS X11 session.

The caller launches the pinned content_shell with PAGE_URL as a single argv
entry and supplies that guest. Executable identity and process isolation must
be checked separately by the launch verifier. No alternative renderer runs here.
"""
from functools import partial
import hashlib
import json
from pathlib import Path
import time

from chromium_x11_interaction import PHASES, match_window, painted
from desktop_session import windows
from doctor import ROOT
from verify_x11 import button, key, move, pump

PAGE_URL = (ROOT / 'kernel/src/arch/aarch64/smp/browser_start/page.url').read_bytes().decode('ascii')


def _input_receipts(qmp, start, count):
    """Keep the actual QMP events and matching successful replies."""
    rows = [row for row in qmp.transcript if row['message'].get('id', 0) > start]
    if len(rows) != 2 * count:
        raise RuntimeError('Incomplete QMP input transcript')
    for offset in range(count):
        tx, rx = rows[2 * offset:2 * offset + 2]
        sent, reply = tx['message'], rx['message']
        if (tx['direction'] != 'send' or rx['direction'] != 'receive'
                or sent.get('execute') != 'input-send-event'
                or not sent.get('arguments', {}).get('events')
                or sent['id'] != start + offset + 1 or reply['id'] != sent['id']
                or 'return' not in reply or 'error' in reply):
            raise RuntimeError('Unconfirmed QMP input event')
    return rows


def check_session(guest, output, timeout=30, *, wm='twm', inspect=None):
    """Capture one XID through ready, trusted click and trusted KeyA phases.

    timeout applies to each phase. A caller with a dedicated guest inspection
    channel can provide inspect(guest, timeout=...) with the same window schema.
    """
    if wm not in ('twm', 'openbox') or timeout <= 0:
        raise ValueError('Expected twm or openbox and a positive phase timeout')
    if inspect is None:
        inspect = partial(windows, wm=wm)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    frames = []
    result = dict(scope='guest_x11_input_and_framebuffer_only', wm=wm, frames=frames,
                  page_url_sha256=hashlib.sha256(PAGE_URL.encode('ascii')).hexdigest(),
                  executable_identity_verified=False, production_acceptance=False)
    try:
        for phase, (title, rgb) in enumerate(PHASES):
            deadline = time.monotonic() + timeout
            original = frames[0]['window'] if frames else None
            path = output / f'frame-{phase}.ppm'
            while (remaining := deadline - time.monotonic()) > 0:
                clients = inspect(guest, timeout=min(15, remaining)) or []
                client = match_window(clients, phase, original['id'] if original else None)
                if client:
                    if original and any(client[k] != original[k] for k in ('class', 'instance')):
                        raise ValueError('Guest content_shell window identity changed')
                    # Never consume an earlier attempt if QEMU did not write this one.
                    path.unlink(missing_ok=True)
                    guest.qmp.execute('screendump', {'filename': str(path.resolve())})
                    ppm = path.read_bytes()
                    if painted(ppm, client, phase):
                        frames.append(dict(window=dict(client), file=path.name, rgb=list(rgb),
                                           framebuffer_sha256=hashlib.sha256(ppm).hexdigest()))
                        break
                pump(guest, .2)
            else:
                raise TimeoutError(f'No matching X11 window and visible pixels for {title!r}')
            if phase == 0:
                start = guest.qmp.seq
                move(guest, -10000, -10000)
                move(guest, client['x'] + client['width'] // 2,
                     client['y'] + 2 * client['height'] // 3)
                pump(guest, .5)  # let the WM deliver EnterNotify before pressing
                button(guest, True)
                button(guest, False)
                frames[-1]['input'] = _input_receipts(guest.qmp, start, 4)
            elif phase == 1:
                start = guest.qmp.seq
                key(guest, 'a', True)
                key(guest, 'a', False)
                frames[-1]['input'] = _input_receipts(guest.qmp, start, 2)
    except Exception as error:
        failure = dict(result, status='FAIL', error=str(error))
        (output / 'failure.json').write_text(json.dumps(failure, indent=2) + '\n')
        raise
    result['status'] = 'PASS'
    (output / 'interaction.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
