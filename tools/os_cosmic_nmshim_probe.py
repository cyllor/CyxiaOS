#!/usr/bin/env python3
"""QEMU e2e probe for the nm-shim Settings.Connection + StateChanged path.

Runs the real COSMIC session (with dbus-daemon + cyxia-nm-shim), then executes
the guest `nmshim-probe` ELF. That probe uses nmrs' public
connect_by_uuid/disconnect_by_uuid (which wait on StateChanged) and reads
/proc/cyxia/network as the only source of truth. This harness asserts those
NMSHIM_PROBE lines; it is not a general HTTPS/WiFi/VPN acceptance claim.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import os_cosmic_network_probe as network_probe
import os_cosmic_startup_probe as startup
import os_x86


def lines_of(raw):
    return [line for line in raw.splitlines() if b'NMSHIM_PROBE' in line]


def parse_state(text):
    match = re.search(rb'CYXIA_NET v1 [^\r\n]*', text)
    if not match:
        return None
    values = {}
    for part in match.group(0).decode('ascii', 'replace').split()[2:]:
        if '=' in part:
            key, value = part.split('=', 1)
            values[key] = value
    return values


def assess(raw, manifest, validation):
    """Pure assess of guest serial bytes; returns a JSON-serialisable result."""
    text = bytes(raw)
    problems = []
    probe = lines_of(text)

    def need(pattern, description):
        if not re.search(pattern, text, re.MULTILINE):
            problems.append(description)

    need(rb'^NMSHIM_PROBE done result=OK$', 'probe did not print done result=OK')
    need(rb'NMSHIM_PROBE nmrs_new result=OK', 'nmrs NetworkManager::new failed')
    need(rb'NMSHIM_PROBE settings_list_connections count=1 wired=true',
         'Settings.ListConnections missing wired profile')
    need(rb'NMSHIM_PROBE settings_get_connection_by_uuid path=/org/freedesktop/NetworkManager/Settings/1',
         'Settings.GetConnectionByUuid failed/returned wrong path')
    need(rb'NMSHIM_PROBE nmrs_connect_by_uuid result=OK',
         'nmrs connect_by_uuid did not return OK after waiting for StateChanged')
    need(rb'NMSHIM_PROBE nmrs_disconnect_by_uuid .*result=OK',
         'nmrs disconnect_by_uuid did not return OK')
    need(rb'NMSHIM_PROBE device_state phase=up value=100',
         'Device.State was not 100 after connect')
    need(rb'NMSHIM_PROBE device_state phase=after_disconnect value=30',
         'Device.State was not 30 after disconnect')

    states = {}
    for phase in ('initial', 'down', 'up', 'after_disconnect'):
        match = re.search(
            rb'^NMSHIM_PROBE state phase=' + phase.encode() + rb' line=(CYXIA_NET v1 [^\r\n]*|already-down)$',
            text, re.MULTILINE)
        if not match:
            problems.append('missing state line for phase=' + phase)
            continue
        raw_line = match.group(1)
        values = parse_state(raw_line) if raw_line != b'already-down' else None
        states[phase] = values

    def values_phase(phase):
        values = states.get(phase)
        return values or {}

    if values_phase('initial') == {} and states.get('initial') is not None:
        problems.append('initial state is not a parseable CYXIA_NET v1 line')
    up = values_phase('up')
    if up:
        if up.get('ipv4', 'none') == 'none' or up.get('prefix', 'none') == 'none' \
                or up.get('gateway', 'none') == 'none':
            problems.append('up state has no DHCP address/gateway')
        if up.get('source') != 'dhcp' or up.get('dhcp') != 'assigned':
            problems.append('up state is not source=dhcp dhcp=assigned')
    else:
        problems.append('up state values missing')
    down = values_phase('down')
    if down:
        if down.get('source') != 'none' or down.get('ipv4') != 'none':
            problems.append('down state is not source=none ipv4=none')
    elif states.get('down') is not None:
        # already-down is accepted only when the initial line itself was down.
        initial = values_phase('initial')
        if initial.get('source') != 'none' or initial.get('ipv4') != 'none':
            problems.append('down state missing after initial disconnect')
    after = values_phase('after_disconnect')
    if after:
        if after.get('source') != 'none' or after.get('ipv4') != 'none':
            problems.append('after_disconnect state is not source=none ipv4=none')
    else:
        problems.append('after_disconnect state values missing')

    device_signals = [line.decode('utf-8', 'replace') for line in probe
                      if b'signal device_state_changed ' in line]
    active_signals = [line.decode('utf-8', 'replace') for line in probe
                      if b'signal activation_state_changed ' in line]
    if not any(' new=100 ' in line for line in device_signals):
        problems.append('did not observe Device.StateChanged new=100')
    if not any(' new=30 ' in line for line in device_signals):
        problems.append('did not observe Device.StateChanged new=30')
    if not any(' state=2 ' in line for line in active_signals):
        problems.append('did not observe ActiveConnection.StateChanged state=2')
    if not any(' state=4 ' in line for line in active_signals):
        problems.append('did not observe ActiveConnection.StateChanged state=4')

    return dict(
        status='PASS' if not problems else 'FAIL',
        feature_present=True,
        image_sha256=manifest.get('artifacts', {}).get('boot.bin'),
        validation=validation,
        problems=problems,
        state_phases=states,
        device_signals=device_signals,
        active_signals=active_signals,
        nmrs_connect_by_uuid_ok=bool(
            re.search(rb'NMSHIM_PROBE nmrs_connect_by_uuid result=OK', text)),
        probe_lines=[line.decode('utf-8', 'replace') for line in probe],
    )


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--accept-source-drift', action='store_true',
                        help='existing image: verify manifest artifacts/catalog and record '
                             'source-map drift (other lanes edit docs/source after builds)')
    args, remaining = parser.parse_known_args()
    sys.argv = [sys.argv[0], *remaining]
    if '--nm-shim' not in remaining:
        sys.argv.append('--nm-shim')
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    if args.accept_source_drift:
        manifest, validation = network_probe.validate_existing_build(build)
    else:
        manifest = os_x86.validate_build(build)
        validation = dict(mode='os_x86.validate_build', strict_validate_build='PASS',
                          manifest_sha256=os_x86.pc.sha(build / 'build-manifest.json'),
                          image_sha256=manifest['artifacts']['boot.bin'])
    for feature in ('v0303-cosmic-net-state', 'v0303-cosmic-net-dhcp',
                    'v0303-cosmic-net-config'):
        if feature not in manifest['features']:
            parser.error('build must include ' + feature)

    def after(console, qmp, out):
        at = console.command('posix exec nmshim-probe')
        match = console.until(rb'ELF pid=(\d+) started;', at, timeout=20)
        pid = match.group(1)
        console.until(rb'NMSHIM_PROBE done', at, timeout=150)
        exit_match = console.until(rb'USER pid=' + pid + rb' Exited code=(\d+)', at, timeout=20)
        raw = bytes(console.raw[at:])
        result = assess(raw, manifest, validation)
        result['serial_offset'] = at
        result['probe_exit_code'] = int(exit_match.group(1))
        if result['probe_exit_code'] != 0:
            result['status'] = 'FAIL'
            result['problems'].append('probe exit code ' + str(result['probe_exit_code']))
        (out / 'nmshim-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    startup.main(after_observation=after)
    result = json.loads((output / 'nmshim-result.json').read_text())
    print(json.dumps({'status': result['status'], 'problems': result['problems'],
                      'state_phases': result['state_phases'],
                      'device_signals': result['device_signals'],
                      'active_signals': result['active_signals']}, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
