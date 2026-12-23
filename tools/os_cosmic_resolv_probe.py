#!/usr/bin/env python3
"""QEMU probe for the userspace cyxia_resolv helper and /etc/resolv.conf.

Boots an x86 image containing resolv-probe.elf and the QEMU-only resolv.conf,
runs `posix exec resolv-probe` from the serial console, and classifies only
the real guest output.  This is a QEMU-only profile: the static
`nameserver 10.0.2.3` catalog file must not be treated as production config.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

import os_cosmic_startup_probe as startup
import os_x86

DONE = re.compile(rb'CYXIA_RESOLV_PROBE done result=(OK|FAIL)(?: stage=(\w+))?')
COUNT = re.compile(rb'CYXIA_RESOLV_PROBE servers=(\d+)')
SERVER = re.compile(rb'CYXIA_RESOLV_PROBE server=([0-9.]+)')
ANSWER = re.compile(rb'CYXIA_RESOLV_PROBE answer name=example\.com a=([0-9.]+)')
CONF = re.compile(rb'CYXIA_RESOLV_PROBE resolv-conf=(.*)')
GAI = re.compile(rb'CYXIA_RESOLV_PROBE getaddrinfo a=([0-9.]+)')


def _ipv4(text):
    try:
        return bool(text) and str(ipaddress.IPv4Address(text))
    except ValueError:
        return False


def assess(raw):
    lines = [x.rstrip(b'\r').decode('utf-8', 'replace')
             for x in raw.splitlines() if b'CYXIA_RESOLV_PROBE' in x]
    count = COUNT.search(raw)
    server = SERVER.search(raw)
    answer = ANSWER.search(raw)
    conf = [m.group(1).decode('utf-8', 'replace') for m in CONF.finditer(raw)]
    gai = GAI.search(raw)
    done = DONE.search(raw)
    answer_ok = bool(answer and _ipv4(answer.group(1).decode()))
    gai_ok = bool(gai and _ipv4(gai.group(1).decode()))
    conf_ok = bool(server and ('nameserver ' + server.group(1).decode()) in conf)
    passed = bool(count and int(count.group(1)) > 0 and server and conf_ok
                  and answer_ok and gai and gai_ok and done and done.group(1) == b'OK')
    return dict(status='PASS' if passed else 'FAIL',
                network_function_verified=passed,
                probe_lines=lines,
                servers=int(count.group(1)) if count else None,
                server=server.group(1).decode() if server else None,
                answer=answer.group(1).decode() if answer else None,
                resolv_conf=conf,
                getaddrinfo=gai.group(1).decode() if gai else None,
                done_result=done.group(1).decode() if done else None,
                done_stage=done.group(2).decode() if done and done.group(2) else None,
                semantic_frame_verified=False, full_os_verified=False,
                cosmic_session_verified=False)


def main():
    parser = argparse.ArgumentParser(add_help=False)
    args, remaining = parser.parse_known_args()
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    manifest = os_x86.validate_build(build)
    if 'v0303-cosmic-net-internet' not in manifest['features']:
        parser.error('build must include v0303-cosmic-net-internet')
    if 'v0303-cosmic-net-dhcp' not in manifest['features']:
        parser.error('resolv-probe needs the QEMU DHCP DNS build')
    if 'resolv-probe.elf' not in manifest['external_inputs']:
        parser.error('build catalog must contain resolv-probe.elf')
    if 'rootfs/etc/resolv.conf' not in manifest['external_inputs']:
        parser.error('build catalog must contain the QEMU-only resolv.conf')
    if '--net' not in remaining:
        remaining += ['--net', 'user']
    elif remaining[remaining.index('--net') + 1] != 'user':
        parser.error('resolv-probe needs the QEMU user NIC (--net user)')
    sys.argv = [sys.argv[0], *remaining]

    def after(console, qmp, out):
        at = console.command('posix exec resolv-probe')
        console.until(rb'CYXIA_RESOLV_PROBE done ', at, timeout=40)
        record = assess(bytes(console.raw[at:]))
        record['image_sha256'] = json.loads(
            (build / 'build-manifest.json').read_text())['artifacts']['boot.bin']
        (out / 'resolv-result.json').write_text(json.dumps(record, indent=2) + '\n')
        return record

    startup.main(after_observation=after)
    result = json.loads((output / 'resolv-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
