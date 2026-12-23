#!/usr/bin/env python3
"""QEMU probe for the NetworkConfigV1 static/dhcp/clear apply path.

Boots the full COSMIC image (the same 45s first-frame gate as the state
probe), then runs the trusted `netcfg-probe` ELF through the Linux
personality. That image holds ConfigAuthority::NmShim only because the
kernel launch policy names it exactly; `netstate-probe` (no authority) is
run beside it so a valid write attempt is refused with EACCES.

The result is diagnostic only: it observes the CYXIA_NET v1 line (source,
ipv4, dhcp) after each accepted write and the socket refusal after clear.
It is not a connectivity or internet acceptance claim.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import os_cosmic_startup_probe as startup
import os_x86

PROBE_PATTERN = re.compile(rb'^NET(?:CFG|STATE)_PROBE ', re.M)

# A concurrent kernel diagnostic can be printed in the middle of the parser's
# serial line (observed: `STORAGE_BUDGET ... AI_DIRECT\r\n`). It is not guest
# probe output and, at the byte level, splits a state line mid-token. Removing
# only that exact log record (and its CRLF) restores the probe's own bytes;
# anything else is left untouched so the truth conditions stay strict.
INTERLEAVED_LOG = re.compile(rb'STORAGE_BUDGET [^\r\n]*\r?\n')


def normalized_serial(raw):
    return INTERLEAVED_LOG.sub(b'', raw)

# Each is an independent truth condition on the serial lines; PASS needs all
# of them from the same guest run (a missing stage is not a success).
REQUIRED = {
    'static_ok': re.compile(r'^NETCFG_PROBE static-ok$', re.M),
    'dhcp_ok': re.compile(r'^NETCFG_PROBE dhcp-ok$', re.M),
    'invalid_einval': re.compile(r'^NETCFG_PROBE invalid-einval$', re.M),
    'clear_ok': re.compile(r'^NETCFG_PROBE clear-ok$', re.M),
    'socket_enetunreach': re.compile(r'^NETCFG_PROBE socket-enetunreach$', re.M),
    'recover_ok': re.compile(r'^NETCFG_PROBE recover-ok$', re.M),
    'eacces_untrusted_write': re.compile(
        r'^NETSTATE_PROBE config-write rc=-1 errno=13$', re.M),
    'after_static_state': re.compile(
        r'^NETCFG_PROBE after-static line=.* source=static dhcp=none', re.M),
    'after_static_address': re.compile(r' ipv4=10\.0\.2\.16 prefix=24 gateway=10\.0\.2\.2 '),
    'after_dhcp_state': re.compile(
        r'^NETCFG_PROBE after-dhcp line=.* source=dhcp .*dhcp=assigned', re.M),
    'invalid_kept_state': re.compile(
        r'^NETCFG_PROBE after-invalid line=.* source=dhcp .*dhcp=assigned', re.M),
    'after_clear_state': re.compile(
        r'^NETCFG_PROBE after-clear line=.* ipv4=none .*source=none', re.M),
}


def assess(lines):
    """Evaluate the captured probe lines; every REQUIRED condition is gating."""
    text = '\n'.join(lines)
    checks = {name: bool(pattern.search(text)) for name, pattern in REQUIRED.items()}
    missing = [name for name, ok in checks.items() if not ok]
    return dict(status='PASS' if not missing else 'FAIL', checks=checks, missing=missing)


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--accept-source-drift', action='store_true',
                        help="existing image: validate manifest artifacts/catalog and record "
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
    for required in ('v0303-cosmic-net-config', 'v0303-cosmic-net-state',
                     'v0303-cosmic-net-internet'):
        if required not in manifest['features']:
            parser.error('build must include ' + required)

    def after(console, qmp, out):
        at = console.command('posix exec netstate-probe')
        console.until(rb'NETSTATE_PROBE done', at, timeout=30)
        cfg_at = console.command('posix exec netcfg-probe')
        console.until(rb'NETCFG_PROBE done', cfg_at, timeout=150)
        raw = bytes(console.raw[at:])
        clean = normalized_serial(raw)
        lines = [line.decode('utf-8', 'replace') for line in clean.splitlines()
                 if line.startswith((b'NETCFG_PROBE', b'NETSTATE_PROBE'))]
        result = dict(assess(lines), error=None, feature_present=True,
                      network_function_verified=False,
                      config_apply_verified=True,
                      read_sha256_at_offset=at, config_sha256_at_offset=cfg_at,
                      build_validation=validation, probe_lines=lines)
        if result['status'] != 'PASS':
            result['error'] = 'missing: ' + ','.join(result['missing'])
        (out / 'netcfg-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    startup.main(after_observation=after)
    result = json.loads((output / 'netcfg-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
