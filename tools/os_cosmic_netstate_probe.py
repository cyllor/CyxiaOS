#!/usr/bin/env python3
"""Read-only QEMU probe for the x86 COSMIC /proc/cyxia/network v1 surface.

It boots the regular COSMIC session image, waits the unchanged 45s first-frame
gate, then asks the guest serial console for the network state file.  This is
a candidate implementation probe, not a network-function acceptance claim.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

import os_cosmic_startup_probe as startup
import os_x86

LINE = re.compile(rb'CYXIA_NET v1 [^\r\n]*')
DNS_LINE = re.compile(rb'CYXIA_NETDNS v1 [^\r\n]*')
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


def parse_dns_line(raw):
    """Parse the separate, read-only DHCPv4 DNS observation line.

    The frozen CYXIA_NET v1 state line is a different schema and is never
    parsed, rewritten or extended here. An empty server list (count=0) means
    no DHCP DNS was learned; it is not a connectivity or resolution verdict.
    """
    match = DNS_LINE.search(raw)
    if not match:
        return None, 'CYXIA_NETDNS v1 line not found'
    text = match.group(0).decode('ascii').replace('\\n', '')
    parts = text.split()
    if parts[:2] != ['CYXIA_NETDNS', 'v1']:
        return None, 'bad CYXIA_NETDNS header'
    if len(parts) < 3 or not parts[2].startswith('count='):
        return None, 'missing CYXIA_NETDNS count'
    try:
        count = int(parts[2][len('count='):])
    except ValueError:
        return None, 'malformed CYXIA_NETDNS count'
    if not 0 <= count <= 3:
        return None, 'CYXIA_NETDNS count out of range'
    servers = []
    for part in parts[3:]:
        if not part.startswith('server='):
            return None, 'malformed CYXIA_NETDNS field: ' + part
        value = part[len('server='):]
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return None, 'invalid CYXIA_NETDNS server: ' + value
        servers.append(value)
    if len(servers) != count:
        return None, 'CYXIA_NETDNS count mismatch'
    return dict(line=text, values={'count': count, 'servers': servers}), None


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--accept-source-drift', action='store_true',
                        help="existing image: verify manifest artifacts/catalog and record "
                             "source-map drift instead of requiring today's source map")
    args, remaining = parser.parse_known_args()
    # Keep the startup parser from seeing options consumed here.
    sys.argv = [sys.argv[0], *remaining]
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    if args.accept_source_drift:
        import os_cosmic_network_probe as network_probe
        manifest, validation = network_probe.validate_existing_build(build)
    else:
        manifest = os_x86.validate_build(build)
        validation = dict(mode='os_x86.validate_build', strict_validate_build='PASS',
                          manifest_sha256=os_x86.pc.sha(build / 'build-manifest.json'),
                          image_sha256=manifest['artifacts']['boot.bin'])
    if 'v0303-cosmic-net-state' not in manifest['features']:
        parser.error('build must include v0303-cosmic-net-state')

    def after(console, qmp, out):
        at = console.command('posix exec netstate-probe')
        console.until(rb'NETSTATE_PROBE done', at, timeout=30)
        raw = bytes(console.raw[at:])
        record, error = parse_line(raw)
        dns_record, dns_error = parse_dns_line(raw)
        result = dict(status='FAIL', error=error, feature_present=True,
                      network_function_verified=False,
                      read_sha256_at_offset=at,
                      build_validation=validation,
                      probe_lines=[line.decode('utf-8', 'replace') for line in raw.splitlines()
                                   if b'NETSTATE_PROBE' in line])
        if record:
            result.update(record)
            result['status'] = 'PASS'
            # The state file must not pretend a Wi-Fi/LAN connection exists.
            if record['values']['stack'] == 'absent':
                result['absent_stack'] = True
        result['dns'] = dns_record
        result['dns_error'] = dns_error
        result['dns_status'] = 'PASS' if dns_record else 'FAIL'
        result['dns_nonempty'] = bool(dns_record and dns_record['values']['count'] > 0)
        # Both frozen lines are read from the same guest probe. A missing DNS
        # observation is not a pass: the probe binary must be the DNS-aware
        # netstate-probe that prints CYXIA_NETDNS.
        if record and not dns_record:
            result['status'] = 'FAIL'
            result['error'] = dns_error or 'CYXIA_NETDNS v1 line not found'
        (out / 'netstate-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    startup.main(after_observation=after)
    result = json.loads((output / 'netstate-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
