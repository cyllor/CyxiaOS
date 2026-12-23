#!/usr/bin/env python3
"""Drive the real COSMIC network applet through panel input without a NetworkManager.

This is a UI/lifecycle probe, not a network-functional acceptance. The preserved
guest has a session bus but no system bus or NetworkManager. NetworkManager
state, a snapshot result, or a successful connect can never be claimed here;
the overall `status` and `network_status` stay NOT_VERIFIED. A separate
`ui_status` can become PASS only from directly observed UI behaviour: a popup
anchored to the measured network button whose accent-coloured Wi-Fi toggle can
be switched on -> off -> on with real clicks, plus the original panel/process
liveness and final resource recovery.

Why the v3 serial-log checks are not verdict inputs: the applet calls
tracing_subscriber::fmt::init(), and with the resolved env-filter feature the
default EnvFilter is ERROR, so `tracing::info!("Starting network applet ...")`
is never emitted. The fmt writer is stdout, while the pinned panel relays
applet stdout through `info!` and stderr through `error!` under its own
EnvFilter default "warn". An applet ERROR event written to stdout is therefore
also dropped at the relay. Absence of nmrs/NetworkManager lines in serial says
nothing about whether the applet ran or whether its snapshot failed; the probe
records that limitation instead of gating on it.

The shared startup capture keeps its fixed 45-second first-frame gate. Every
popup open/close has a 15-second deadline with a 15-second observation limit;
resource reclamation is observed for at most another 15 seconds. These are
deliberately smaller than the historical 180-second time/workspace diagnostics,
and no late observation can rewrite the verdict.

Gate/metric context: docs/implementation/v17-cosmic-egl-time-applet-20261120.md
and v17-cosmic-workspace-applets-20261121.md (45 s first-frame gate, 15 s
interaction windows and the shared-resource ledger). ``--network-x`` is the
measured horizontal center of the panel's network button; without it the probe
records the identity/liveness/reclamation observations and leaves the popup
and overall network result NOT_VERIFIED.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time

import os_cosmic_pointer_probe as pointer
import os_cosmic_startup_probe as startup
import os_cosmic_workspace_probe as workspace
import os_smoke
import os_x86

pc = os_x86.pc

INTERACTION_SECONDS = 15
RECOVERY_SECONDS = 15
WIDTH, HEIGHT = 1024, 768
# Everything below the panel. A real popup is expected there; panel-button hover
# (inside y 0..44) must not count as a popup.
POPUP_BOUNDS = (0, 44, 1024, 620)
POPUP_APPEAR_PIXELS = 150
POPUP_HIDDEN_PIXELS = 25
POPUP_STEP = 8
ACCENT_MIN_CHROMA = 40
ACCENT_MIN_VALUE = 100
ACCENT_MIN_PIXELS = 120

DESKTOP_IDENTITY = 'com.system76.CosmicAppletNetwork'
NETWORK_ELF = 'cosmic-applet-network.elf'
DESKTOP_PATH = 'rootfs/usr/share/applications/com.system76.CosmicAppletNetwork.desktop'
ICON_PATH = ('rootfs/usr/share/icons/hicolor/scalable/apps/'
             'com.system76.CosmicAppletNetwork-symbolic.svg')
START_LOG = re.compile(rb'Starting network applet with version ([0-9][^\r\n]*)')
NETWORK_ERROR = re.compile(rb'nmrs|NetworkManager', re.IGNORECASE)

ZERO_KEYS = ('objects', 'pages', 'mappings', 'description_refs', 'mapping_refs',
             'grant_reserved', 'grant_used')

HARD_CHECKS = (
    'core_children_alive',
    'original_panel_alive_before',
    'original_panel_alive_after_input',
    'initial_processes_alive_after_input',
    'panel_children_unchanged',
    'desktop_identity_installed',
    'no_identity_missing_diagnostics',
    'no_abnormal_exits',
    'no_panel_swap_failures',
    'teardown_reclaimed',
)
SOFT_CHECKS = ('popup_anchor_observed', 'wifi_toggle_roundtrip_observed')


def changed_pixels(previous, current, bounds=POPUP_BOUNDS, *, step=POPUP_STEP, tolerance=12):
    """Count sampled scanout pixels which differ beyond the channel tolerance."""
    pc.require(len(previous) == len(current) == WIDTH * HEIGHT * 3,
               'Unexpected real scanout byte count')
    x1, y1, x2, y2 = bounds
    count = 0
    for y in range(max(0, y1), min(HEIGHT, y2), step):
        for x in range(max(0, x1), min(WIDTH, x2), step):
            at = 3 * (y * WIDTH + x)
            count += any(abs(current[at + channel] - previous[at + channel]) > tolerance
                         for channel in range(3))
    return count


def popup_visible(previous, current):
    return changed_pixels(previous, current) >= POPUP_APPEAR_PIXELS


def changed_bbox(previous, current, bounds=POPUP_BOUNDS, *, step=4, tolerance=12):
    """Bounding rectangle of sampled pixels which changed, in screen pixels."""
    pc.require(len(previous) == len(current) == WIDTH * HEIGHT * 3,
               'Unexpected real scanout byte count')
    x1, y1, x2, y2 = bounds
    low_x, low_y, high_x, high_y = WIDTH, HEIGHT, -1, -1
    for y in range(max(0, y1), min(HEIGHT, y2), step):
        for x in range(max(0, x1), min(WIDTH, x2), step):
            at = 3 * (y * WIDTH + x)
            if any(abs(current[at + channel] - previous[at + channel]) > tolerance
                   for channel in range(3)):
                low_x = min(low_x, x)
                high_x = max(high_x, x)
                low_y = min(low_y, y)
                high_y = max(high_y, y)
    pc.require(high_x >= 0, 'No changed pixels to bound')
    return [low_x, low_y, high_x + 1, high_y + 1]


def accent_count(data, bounds):
    """Count saturated accent-coloured pixels inside a rectangle."""
    x1, y1, x2, y2 = bounds
    count = 0
    for y in range(max(0, y1), min(HEIGHT, y2)):
        for x in range(max(0, x1), min(WIDTH, x2)):
            at = 3 * (y * WIDTH + x)
            red, green, blue = data[at], data[at + 1], data[at + 2]
            count += (max(red, green, blue) - min(red, green, blue) >= ACCENT_MIN_CHROMA
                      and max(red, green, blue) >= ACCENT_MIN_VALUE)
    return count


def accent_toggle(data, bounds):
    """Find the popup's largest saturated pill-shaped component (an on switch).

    The caller passes the measured popup rectangle so wallpaper colours cannot
    match. The COSMIC 'on' switch is an accent-coloured horizontal pill; the
    off switch is grey and does not satisfy the chroma threshold.
    """
    x1, y1, x2, y2 = (max(0, bounds[0]), max(0, bounds[1]),
                      min(WIDTH, bounds[2]), min(HEIGHT, bounds[3]))
    remaining = set()
    for y in range(y1, y2):
        for x in range(x1, x2):
            at = 3 * (y * WIDTH + x)
            red, green, blue = data[at], data[at + 1], data[at + 2]
            if (max(red, green, blue) - min(red, green, blue) >= ACCENT_MIN_CHROMA
                    and max(red, green, blue) >= ACCENT_MIN_VALUE):
                remaining.add((x, y))
    best = None
    while remaining:
        stack = [remaining.pop()]
        component = list(stack)
        while stack:
            x, y = stack.pop()
            for neighbour in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
                if neighbour in remaining:
                    remaining.remove(neighbour)
                    stack.append(neighbour)
                    component.append(neighbour)
        if len(component) < ACCENT_MIN_PIXELS:
            continue
        xs = [point[0] for point in component]
        ys = [point[1] for point in component]
        width = max(xs) - min(xs) + 1
        height = max(ys) - min(ys) + 1
        if width < 24 or width > 90 or height < 12 or height > 48 or width < 1.5 * height:
            continue
        candidate = dict(pixels=len(component),
                         bbox=[min(xs), min(ys), max(xs) + 1, max(ys) + 1],
                         center=[(min(xs) + max(xs) + 1) // 2,
                                 (min(ys) + max(ys) + 1) // 2],
                         click=[min(xs) + 4, (min(ys) + max(ys) + 1) // 2])
        if best is None or candidate['pixels'] > best['pixels']:
            best = candidate
    return best


def network_error_lines(raw):
    """Serial lines which look like the applet's expected nmrs/system-bus error."""
    return [line for line in raw.splitlines() if NETWORK_ERROR.search(line)]


def network_identity(manifest, requested_features=()):
    """Match the network feature and its installed desktop identity by manifest."""
    features = list(manifest.get('features') or [])
    inputs = manifest.get('external_inputs') or {}
    if requested_features:
        selected = list(requested_features)
    else:
        selected = [name for name in features if 'network' in name.lower()]
    return dict(requested_features=list(requested_features),
                selected_features=selected,
                autodetected_features=[name for name in features
                                       if 'network' in name.lower()],
                feature_present=bool(selected) and all(name in features for name in selected),
                elf_present=NETWORK_ELF in inputs,
                desktop_present=DESKTOP_PATH in inputs,
                icon_present=ICON_PATH in inputs)


def identity_installed(identity):
    return all(identity.get(key) for key in
               ('feature_present', 'elf_present', 'desktop_present', 'icon_present'))


def short(line, limit=240):
    return line.decode('utf-8', 'replace')[:limit] if isinstance(line, (bytes, bytearray)) else str(line)[:limit]


def command(console, text, expected=()):
    """Bypass Console.command's blanket 'error:' rejection for expected applet logs.

    The network applet is expected to log an nmrs error when it has no system
    bus. Console.command would treat that expected line as a shell failure. We
    still wait for the prompt and requested acknowledgement, and Console.pump
    still rejects real panic markers.
    """
    at = len(console.raw)
    console.commands.append(dict(command=text, serial_offset=at))
    console.sock.sendall(text.encode('ascii') + b'\r')
    console.until(os_smoke.PROMPT, at)
    for pattern in expected:
        console.until(pattern, at)
    return at


def process_table(console):
    at = command(console, 'posix list')
    rows = re.findall(rb'EL0 UserStatus \{ pid: (\d+), parent_pid: (\d+),[^\r\n]*?'
                      rb'state: (?:Running|Waiting), code: 0,', console.raw[at:])
    return {int(pid): int(parent) for pid, parent in rows}


def shared_state(console):
    at = command(console, 'ai objects')
    console.until(rb'AI_OBJECTS_END\r?\n', at)
    rows = re.findall(rb'^SHARED_OBJECTS ([^\r\n]+)', console.raw[at:], re.MULTILINE)
    pc.require(len(rows) == 1, 'Missing actual live shared-object receipt')
    return {key.decode(): int(value) for key, value in re.findall(rb'(\w+)=(\d+)', rows[0])}


def _classify(result):
    """Compute the honest tri-state verdict from already-recorded observations."""
    popup_attempted = bool(result.get('popup_attempted'))
    checks = result['checks']
    required = list(HARD_CHECKS)
    if popup_attempted:
        required.append('popup_cycles_matched')
    failed = [name for name in required if not checks.get(name)]
    if failed:
        result['ui_status'] = 'FAIL'
        result['status'] = 'FAIL'
        result['status_reason'] = 'required checks failed: ' + ', '.join(failed)
    elif popup_attempted and all(checks.get(name) for name in SOFT_CHECKS):
        result['ui_status'] = 'PASS'
        result['status'] = 'NOT_VERIFIED'
        result['status_reason'] = (
            'UI lifecycle and network-applet-specific popup/toggle evidence complete; '
            'NetworkManager state and network function remain NOT_VERIFIED')
    else:
        result['ui_status'] = 'NOT_VERIFIED'
        result['status'] = 'NOT_VERIFIED'
        missing = [name for name in SOFT_CHECKS if not checks.get(name)]
        if not popup_attempted:
            missing.append('popup_attempted (--network-x not supplied)')
        result['status_reason'] = ('UI lifecycle observed without the direct network '
                                    'applet evidence: ' + ', '.join(missing))
    # The literal PASS is unreachable without a positive NetworkManager service.
    pc.require(result.get('network_status') != 'PASS', 'No positive network evidence exists')
    return result


def _teardown(console, result):
    """Kill every guest user process and check that all shared resources return."""
    out = result['teardown'] = {}
    try:
        for _ in range(3):
            table = process_table(console)
            pids = sorted(table, reverse=True)
            if not pids:
                break
            for pid in pids:
                command(console, 'posix kill ' + str(pid), [rb'killed; pages reclaimed'])
        else:
            out['error'] = 'desktop process teardown exceeded bounded retries'
            out['reclaimed'] = False
            return
        shared = shared_state(console)
        out['shared'] = shared
        out['shared_usage_zero'] = all(shared.get(key) == 0 for key in ZERO_KEYS)
        at = command(console, 'ai objects')
        console.until(rb'AI_OBJECTS_END\r?\n', at)
        raw = bytes(console.raw[at:])
        out['anonymous_used_zero'] = bool(
            re.search(rb'^ANON_POOL [^\r\n]*\bused=0\b', raw, re.MULTILINE))
        out['ofd_zero'] = bool(
            re.search(rb'^OFD_OBJECTS live=0 references=0\b', raw, re.MULTILINE))
        unix_rows = re.findall(rb'^UNIX_POOL ([^\r\n]+)', raw, re.MULTILINE)
        if unix_rows:
            out['unix'] = {key.decode(): int(value)
                           for key, value in re.findall(rb'(\w+)=(\d+)', unix_rows[0])}
        out['reclaimed'] = bool(out['shared_usage_zero'] and out['anonymous_used_zero']
                                and out['ofd_zero'])
    except Exception as error:  # preserve a red verdict and the partial ledger
        out['error'] = str(error)
        out['reclaimed'] = False


def interaction(console, qmp, output, **options):
    result = dict(status='FAIL', full_os_verified=False, cosmic_session_verified=False,
                  semantic_frame_verified=False, network_function_verified=False,
                  ui_status='FAIL',
                  network_status='NOT_VERIFIED', popup_attempted=False)
    try:
        return _interaction(console, qmp, output, _result=result, **options)
    except Exception as error:
        result.update(status='FAIL', error=str(error))
        raise
    finally:
        pc.write_json(output / 'network-result.json', result)
        pc.write_json(output / 'network-qmp.json', qmp.transcript)


def _interaction(console, qmp, output, *, network_x=None, network_y=18,
                 manifest_identity=None, _result):
    result = _result
    if manifest_identity is None:
        manifest_identity = {}
    popup_attempted = network_x is not None
    result.update(scope='cosmic_network_applet_popup_cycles_without_NetworkManager',
                  popup_attempted=popup_attempted, desktop_identity=DESKTOP_IDENTITY,
                  desktop_identity_check=manifest_identity,
                  network_status='NOT_VERIFIED', network_function_verified=False,
                  deadlines=dict(first_frame_seconds=startup.FIRST_FRAME_SECONDS,
                                 popup_deadline_seconds=INTERACTION_SECONDS,
                                 popup_observation_seconds=INTERACTION_SECONDS,
                                 recovery_observation_seconds=RECOVERY_SECONDS))
    memory = qmp.execute('query-memory-size-summary')
    cpus = len(qmp.execute('query-cpus-fast'))
    result['hardware'] = dict(ram_mib=memory['base-memory'] // 1024 ** 2, cpus=cpus)
    pc.require(memory['base-memory'] == 1024 ** 3 and cpus == 4,
               'Expected the actual one-GiB four-core guest')
    start = len(console.raw)
    initial_raw = bytes(console.raw)

    result['network_identity_start_log'] = [
        short(match[0]) for match in START_LOG.finditer(initial_raw)]
    result['network_identity_start_log_observed'] = bool(result['network_identity_start_log'])
    missing = [line for line in initial_raw.splitlines()
               if b'CosmicAppletNetwork' in line
               and (b'missing' in line or b'invalid' in line or b'no command' in line)]
    result['identity_missing_diagnostics'] = [short(line) for line in missing[:8]]
    result['network_error_count_before'] = len(network_error_lines(initial_raw))

    table = process_table(console)
    result['initial_processes'] = table
    result['core_children_alive'] = {1, 2, 3, 4, 5, 6} <= set(table)
    result['original_panel_alive_before'] = 6 in table
    children = sorted(pid for pid, parent in table.items() if parent == 6)
    result['panel_children'] = children
    pc.require(result['core_children_alive'], 'Stock COSMIC core is not running')
    pc.require(result['original_panel_alive_before'], 'Original panel PID 6 is not running')

    result['shared_before'] = shared_state(console)

    def pump(seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            console.pump()
            time.sleep(.01)

    def capture(name):
        path = output / (name + '.ppm')
        qmp.execute('screendump', {'filename': str(path.resolve())})
        return path

    def click():
        for down in (True, False):
            qmp.execute('input-send-event', {'events': [
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}]})
            pump(.15)

    initial_scanout = capture('network-initial')
    initial_pixels = pointer.pixels(initial_scanout)
    qmp.execute('input-send-event', {'events': [
        {'type': 'rel', 'data': {'axis': 'x', 'value': -4096}},
        {'type': 'rel', 'data': {'axis': 'y', 'value': -4096}}]})
    pump(.5)
    if popup_attempted:
        qmp.execute('input-send-event', {'events': [
            {'type': 'rel', 'data': {'axis': 'x', 'value': network_x}},
            {'type': 'rel', 'data': {'axis': 'y', 'value': network_y}}]})
        pump(.5)
    baseline_path = capture('network-hover')
    baseline = pointer.pixels(baseline_path)
    result['hover_scanout'] = dict(path=baseline_path.name, sha256=pc.sha(baseline_path))
    result['initial_scanout'] = dict(path=initial_scanout.name, sha256=pc.sha(initial_scanout))
    result['popup_before_click_pixels'] = changed_pixels(initial_pixels, baseline)
    if popup_attempted:
        result['cursor_pixels_at_target'] = pointer.cursor_ink(baseline, (network_x, network_y))

    cycles = result['popup_cycles'] = []

    def observe(label, visible):
        started = time.monotonic()
        path = output / (label + '.ppm')
        changed = None
        matched = False
        while time.monotonic() - started <= INTERACTION_SECONDS:
            pump(.25)
            qmp.execute('screendump', {'filename': str(path.resolve())})
            changed = changed_pixels(baseline, pointer.pixels(path))
            matched = (changed >= POPUP_APPEAR_PIXELS) if visible else (changed <= POPUP_HIDDEN_PIXELS)
            if matched:
                break
        elapsed = time.monotonic() - started
        return dict(matched=matched, changed_samples=changed,
                    elapsed_seconds=round(elapsed, 3),
                    deadline_seconds=INTERACTION_SECONDS,
                    within_deadline=bool(matched and elapsed <= INTERACTION_SECONDS),
                    scanout=dict(path=path.name, sha256=pc.sha(path)))

    def wait_toggle(label, toggle_bbox, reference, want_on):
        started = time.monotonic()
        path = output / (label + '.ppm')
        count = None
        matched = False
        while time.monotonic() - started <= INTERACTION_SECONDS:
            pump(.25)
            qmp.execute('screendump', {'filename': str(path.resolve())})
            count = accent_count(pointer.pixels(path), toggle_bbox)
            if want_on:
                matched = count >= max(ACCENT_MIN_PIXELS, int(0.8 * reference))
            else:
                matched = count <= int(0.35 * reference)
            if matched:
                break
        elapsed = time.monotonic() - started
        return dict(matched=matched, accent_pixels=count, reference_pixels=reference,
                    elapsed_seconds=round(elapsed, 3),
                    deadline_seconds=INTERACTION_SECONDS,
                    within_deadline=bool(matched and elapsed <= INTERACTION_SECONDS),
                    scanout=dict(path=path.name, sha256=pc.sha(path)))

    if popup_attempted:
        for index in (1, 2):
            row = {}
            cycles.append(row)
            before = len(network_error_lines(console.raw))
            click()
            row['open'] = observe('network-open-' + str(index), True)
            if not row['open']['matched']:
                break
            open_pixels = pointer.pixels(output / row['open']['scanout']['path'])
            popup_bbox = changed_bbox(baseline, open_pixels)
            row['popup_bbox'] = popup_bbox
            row['popup_anchor_observed'] = bool(
                popup_bbox[0] <= network_x <= popup_bbox[2] and popup_bbox[1] <= 64)
            toggle = accent_toggle(
                open_pixels,
                (popup_bbox[0] + 2, popup_bbox[1] + 2,
                 popup_bbox[2] - 2, popup_bbox[3] - 2))
            row['accent_toggle'] = toggle
            pump(.3)
            after = len(network_error_lines(console.raw))
            row['network_error_count_before_open'] = before
            row['network_error_count_after_open'] = after
            row['network_specific_error_increased'] = after > before
            row['shared_open'] = shared_state(console)
            if toggle is not None:
                toggle_bbox = toggle['bbox']
                tx, ty = toggle['click']
                qmp.execute('input-send-event', {'events': [
                    {'type': 'rel', 'data': {'axis': 'x', 'value': tx - network_x}},
                    {'type': 'rel', 'data': {'axis': 'y', 'value': ty - network_y}}]})
                pump(.3)
                hover = capture('network-wifi-hover-' + str(index))
                on_count = accent_count(pointer.pixels(hover), toggle_bbox)
                row['wifi_toggle'] = dict(on_hover_pixels=on_count, click=[tx, ty],
                                          bbox=toggle_bbox,
                                          hover_scanout=dict(path=hover.name,
                                                             sha256=pc.sha(hover)))
                if on_count >= ACCENT_MIN_PIXELS:
                    click()
                    off = wait_toggle('network-wifi-off-' + str(index),
                                      toggle_bbox, on_count, False)
                    row['wifi_off'] = off
                    if off['matched']:
                        click()
                        row['wifi_on'] = wait_toggle('network-wifi-on-' + str(index),
                                                     toggle_bbox, on_count, True)
                qmp.execute('input-send-event', {'events': [
                    {'type': 'rel', 'data': {'axis': 'x', 'value': network_x - tx}},
                    {'type': 'rel', 'data': {'axis': 'y', 'value': network_y - ty}}]})
                pump(.3)
            click()
            row['close'] = observe('network-closed-' + str(index), False)
            if not row['close']['matched']:
                break
            recovery_started = time.monotonic()
            while True:
                snapshot = shared_state(console)
                comparison = workspace.compare_shared_resources(result['shared_before'], snapshot)
                if comparison['nonincreasing'] or time.monotonic() - recovery_started >= RECOVERY_SECONDS:
                    break
                pump(.5)
            row['shared_closed'] = snapshot
            row['resource_comparison'] = comparison
            row['recovery_elapsed_seconds'] = round(time.monotonic() - recovery_started, 3)
            if not comparison['nonincreasing']:
                break

    raw = bytes(console.raw)
    start_logs = [short(match[0]) for match in START_LOG.finditer(raw)]
    result['network_identity_start_log'] = start_logs
    result['network_identity_start_log_observed'] = bool(start_logs)
    missing = [line for line in raw.splitlines()
               if b'CosmicAppletNetwork' in line
               and (b'missing' in line or b'invalid' in line or b'no command' in line)]
    result['identity_missing_diagnostics'] = [short(line) for line in missing[:8]]
    result['network_error_count_after'] = len(network_error_lines(raw))
    observed_errors = network_error_lines(raw)
    unique = []
    for line in observed_errors:
        text = short(line)
        if text not in unique:
            unique.append(text)
    result['network_error_evidence'] = unique[:8]
    result['networkmanager_error_observed'] = bool(unique)
    result['serial_log_channel_analysis'] = dict(
        verdict_gate=False,
        serial_network_token_count=raw.lower().count(b'network'),
        applet_start_log_observed=bool(start_logs),
        panel_start_log_observed=b'Starting: cosmic-applet-network' in raw,
        applet_stdout_relay_observed=b'cosmic-applet-network:' in raw,
        observed_nmrs_or_networkmanager_lines=len(observed_errors),
        explanation=(
            'applet tracing_subscriber::fmt::init() uses EnvFilter::from_default_env() '
            '(default ERROR) and writes events to stdout. The pinned cosmic-panel relays '
            'applet stdout with info! under its own default EnvFilter "warn", so both the '
            'INFO start line and an ERROR event written to stdout are dropped. Serial '
            'absence is not evidence about applet start or snapshot success.'),
        source_evidence=[
            'cosmic-applet-network/src/main.rs: tracing_subscriber::fmt::init(); '
            'tracing::info!("Starting network applet with version {VERSION}")',
            'tracing-subscriber 0.3.23 filter/env: from_default_env adds LevelFilter::ERROR; '
            'fmt/fmt_layer.rs:749 default make_writer is io::stdout',
            'cosmic-panel 3ce6ce1 space/wrapper_space.rs: with_on_stdout -> info!({name}: {out}), '
            'with_on_stderr -> error!(...)',
            'cosmic-panel 3ce6ce1 main.rs: EnvFilter::try_from_default_env()'
            '.or_else(|_| EnvFilter::try_new("warn"))',
        ])
    result['abnormal_exits_after_input'] = [
        dict(pid=int(pid), code=int(code))
        for pid, code in re.findall(rb'USER pid=(\d+) (?:Exited|Fault) code=(\d+)\b',
                                     raw[start:]) if int(code) != 0]
    result['panel_swap_failures'] = sum(
        b'cosmic-panel' in line and b'(BAD_SURFACE) eglSwapBuffers' in line
        for line in raw[start:].splitlines())

    after_table = process_table(console)
    result['final_processes'] = after_table
    result['original_panel_alive_after_input'] = 6 in after_table
    result['initial_processes_alive_after_input'] = set(table) <= set(after_table)
    after_children = sorted(pid for pid, parent in after_table.items() if parent == 6)
    result['panel_children_after_input'] = after_children
    result['panel_children_unchanged'] = after_children == children
    _teardown(console, result)

    cycles = result.get('popup_cycles', [])
    cycle_ok = bool(popup_attempted and len(cycles) == 2 and all(
        cycle.get('open', {}).get('within_deadline')
        and cycle.get('close', {}).get('within_deadline')
        and cycle.get('resource_comparison', {}).get('nonincreasing')
        for cycle in cycles))
    anchor_cycles = sum(bool(cycle.get('popup_anchor_observed')) for cycle in cycles)
    toggle_cycles = sum(bool(cycle.get('wifi_off', {}).get('within_deadline')
                             and cycle.get('wifi_on', {}).get('within_deadline'))
                        for cycle in cycles)
    result['evidence_counts'] = dict(popup_anchor_cycles=anchor_cycles,
                                      wifi_toggle_roundtrip_cycles=toggle_cycles,
                                      popup_cycles=len(cycles))
    result['checks'] = dict(
        core_children_alive=bool(result.get('core_children_alive')),
        original_panel_alive_before=bool(result.get('original_panel_alive_before')),
        original_panel_alive_after_input=bool(result.get('original_panel_alive_after_input')),
        initial_processes_alive_after_input=bool(result.get('initial_processes_alive_after_input')),
        panel_children_unchanged=bool(result.get('panel_children_unchanged')),
        desktop_identity_installed=identity_installed(manifest_identity),
        no_identity_missing_diagnostics=not result.get('identity_missing_diagnostics'),
        no_abnormal_exits=not result.get('abnormal_exits_after_input'),
        no_panel_swap_failures=result.get('panel_swap_failures') == 0,
        teardown_reclaimed=bool(result.get('teardown', {}).get('reclaimed')),
        popup_cycles_matched=cycle_ok,
        popup_anchor_observed=bool(popup_attempted and len(cycles) == 2 and anchor_cycles == 2),
        wifi_toggle_roundtrip_observed=bool(popup_attempted and len(cycles) == 2
                                            and toggle_cycles == 2),
    )
    return _classify(result)


def source_drift(recorded, current, limit=20):
    """Summarize a recorded source map against the current one (without gating)."""
    recorded, current = recorded or {}, current or {}
    changed = sorted(name for name in recorded.keys() & current.keys()
                     if recorded[name] != current[name])
    added = sorted(set(current) - set(recorded))
    removed = sorted(set(recorded) - set(current))
    return dict(changed_count=len(changed), added_count=len(added),
                removed_count=len(removed), changed=changed[:limit],
                added=added[:limit], removed=removed[:limit])


def validate_existing_build(build):
    """Validate an existing built image after the source tree has moved on.

    os_x86.validate_build additionally binds today's complete source map,
    compiler and CDCF receipt. Other lanes edited kernel/tools after this image
    was built, so that strict check fails. The historical-image rerun still
    verifies the manifest contract, exact boot/kernel bytes, the complete
    catalog input map, the applet object profile and feature selection, and
    records all source drift instead of hiding it.
    """
    build = Path(build).resolve(strict=True)
    manifest_path = build / 'build-manifest.json'
    manifest = pc.read_json(manifest_path)
    features = manifest.get('features')
    pc.require(manifest.get('version') == os_x86.VERSION
               and manifest.get('target') == pc.TARGET
               and manifest.get('status') == 'BUILT_NOT_RUN'
               and manifest.get('ram_mib') == 1024 and manifest.get('cpus') == 4
               and isinstance(features, list), 'unsupported OS build contract')
    pc.require(features == os_x86.select_features(
        graphics='graphics' in features, ported='ported' in features,
        extras=[name for name in features if name not in ('os-runtime', 'graphics', 'ported')]),
        'OS feature mismatch')
    limit = os_x86.kernel_file_limit(features)
    raw = pc.bounded_bytes(build / 'kernel.elf', limit)
    flat = pc.boot_image(raw, runtime=True, max_file_bytes=limit)
    pc.require(pc.bounded_bytes(build / 'boot.bin', 512 * 1024 ** 2) == flat
               and manifest.get('artifacts') == {'kernel.elf': pc.sha_bytes(raw),
                                                  'boot.bin': pc.sha_bytes(flat)},
               'OS load image or ELF identity mismatch')
    prefix = manifest.get('sysroot')
    inputs = os_x86.catalog_inputs(prefix) if prefix else {}
    pc.require(manifest.get('external_inputs') == inputs, 'OS embedded input identity mismatch')
    if os_x86.APPLET_OBJECT_FEATURES.intersection(features):
        os_x86.applet_objects.validate(
            prefix, inputs,
            notifications=bool(os_x86.NOTIFICATIONS_OBJECT_FEATURES.intersection(features)))
    current = os_x86.code_source_map(os_x86.ROOT)
    producers = os_x86.producer_sources()
    return manifest, dict(
        mode='manifest_artifacts_and_current_catalog',
        strict_validate_build='SKIPPED_FOR_RECORDED_SOURCE_DRIFT',
        manifest_sha256=pc.sha(manifest_path),
        image_sha256=manifest['artifacts']['boot.bin'],
        source_sha256_recorded=manifest.get('source_sha256'),
        source_drift=source_drift(manifest.get('sources') or {}, current),
        producer_drift=source_drift(manifest.get('producer_sources') or {}, producers))


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--network-x', type=int,
                        help='measured horizontal center of the network applet button')
    parser.add_argument('--network-y', type=int, default=18)
    parser.add_argument('--network-feature', action='append', default=[])
    parser.add_argument('--accept-source-drift', action='store_true',
                        help='existing image: verify manifest artifacts/catalog and record '
                             'source-map drift instead of requiring today\'s source map')
    args, remaining = parser.parse_known_args()
    if '--help' in remaining or '-h' in remaining:
        sys.argv = [sys.argv[0], *remaining]
        return startup.main()
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    if '--direct' in remaining or '--no-bus' in remaining:
        parser.error('The network applet requires the regular COSMIC session and bus')
    sys.argv = [sys.argv[0], *remaining]
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    if args.accept_source_drift:
        manifest, validation = validate_existing_build(build)
    else:
        manifest = os_x86.validate_build(build)
        validation = dict(mode='os_x86.validate_build', strict_validate_build='PASS',
                          manifest_sha256=pc.sha(build / 'build-manifest.json'),
                          image_sha256=manifest['artifacts']['boot.bin'])
    identity = network_identity(manifest, args.network_feature)
    pc.require(identity['feature_present'],
               'Use a build with the cosmic-network-applet-v1 feature (or --network-feature)')
    pc.require(identity['elf_present'] and identity['desktop_present'] and identity['icon_present'],
               'Network applet ELF, desktop identity and icon must be installed in the catalog')
    producer = os_x86.producer_sources(__file__)
    startup.main(after_observation=lambda console, qmp, out: interaction(
        console, qmp, out, network_x=args.network_x, network_y=args.network_y,
        manifest_identity=identity))
    capture = pc.read_json(output / 'result.json')
    diagnostic = capture.get('applet_diagnostic')
    if diagnostic is None and (output / 'network-result.json').is_file():
        diagnostic = pc.read_json(output / 'network-result.json')
    if diagnostic is None:
        diagnostic = {'status': 'FAIL'}
    first_frame = bool(capture.get('boot_scanout_replaced'))
    overall = 'FAIL' if (diagnostic.get('status') == 'FAIL' or not first_frame) else diagnostic.get('status', 'NOT_VERIFIED')
    if overall == 'PASS':
        overall = 'NOT_VERIFIED'  # a positive NetworkManager path is not implemented here
    result = dict(diagnostic, startup_status='PASS' if first_frame else 'FAIL',
                  first_frame_passed=first_frame,
                  first_frame_seconds=capture.get('first_frame_seconds'),
                  image_sha256=capture.get('image_sha256'),
                  serial_sha256=capture.get('serial_sha256'),
                  producers=producer, build_validation=validation, status=overall)
    if not first_frame:
        result['ui_status'] = 'FAIL'
    pc.write_json(output / 'network-result.json', result)
    capture.update(status=overall, ui_status=result.get('ui_status'),
                   network_status=result.get('network_status'),
                   status_reason=result.get('status_reason'),
                   startup_status=result['startup_status'],
                   first_frame_passed=first_frame,
                   build_validation=validation)
    pc.write_json(output / 'result.json', capture)
    print(json.dumps({key: value for key, value in result.items() if key != 'producers'}, indent=2))
    return int(overall != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
