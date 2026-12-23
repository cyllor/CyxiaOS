#!/usr/bin/env python3
"""Read-only QEMU probe for the x86 COSMIC /proc/cyxia/network v1 surface.

It boots the regular COSMIC session image, waits the unchanged 45s first-frame
gate, then asks the guest serial console for the network state file.  This is
a candidate implementation probe, not a network-function acceptance claim.
"""
import argparse
import json
import re
from pathlib import Path

import os_cosmic_startup_probe as startup
import os_x86

LINE = re.compile(rb'CYXIA_NET v1 [^\r\n]*')
FIELDS = ('stack', 'device', 'ipv4', 'prefix', 'gateway', 'source', 'dhcp',
          'endpoints', 'active', 'pending', 'draining', 'denied')


def parse_line(raw):
    match = LINE.search(raw)
    if not match:
        return None, 'CYXIA_NET v1 line not found'
    text = match.group(0).decode('ascii').replace('\\n', '')
    parts = text.split()
    values = {}
    for part in parts[2:]:
        if '=' not in part:
            return None, 'malformed field: ' + part
        key, value = part.split('=', 1)
        values[key] = value
    missing = [key for key in FIELDS if key not in values]
    if missing:
        return None, 'missing fields: ' + ','.join(missing)
    if set(values) - set(FIELDS):
        return None, 'unknown fields: ' + ','.join(sorted(set(values) - set(FIELDS)))
    if not text.endswith('\n') and (raw[match.end():match.end() + 2].startswith(b'\r\n')):
        pass
    return dict(line=text, values=values), None


def main():
    parser = argparse.ArgumentParser(add_help=False)
    args, remaining = parser.parse_known_args()
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    manifest = os_x86.validate_build(build)
    if 'v0303-cosmic-net-state' not in manifest['features']:
        parser.error('build must include v0303-cosmic-net-state')

    def after(console, qmp, out):
        at = console.command('posix exec netstate-probe')
        console.until(rb'NETSTATE_PROBE done', at, timeout=30)
        raw = bytes(console.raw[at:])
        record, error = parse_line(raw)
        result = dict(status='FAIL', error=error, feature_present=True,
                      network_function_verified=False,
                      read_sha256_at_offset=at,
                      probe_lines=[line.decode('utf-8', 'replace') for line in raw.splitlines()
                                   if b'NETSTATE_PROBE' in line])
        if record:
            result.update(record)
            result['status'] = 'PASS'
            # The state file must not pretend a Wi-Fi/LAN connection exists.
            if record['values']['stack'] == 'absent':
                result['absent_stack'] = True
        (out / 'netstate-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    startup.main(after_observation=after)
    result = json.loads((output / 'netstate-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
