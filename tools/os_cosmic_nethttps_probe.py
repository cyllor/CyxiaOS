#!/usr/bin/env python3
"""QEMU probe for the public-IPv4 HTTPS path of `net-tls-probe`.

Boots the x86 image with the QEMU user NIC (slirp: guest 10.0.2.2/10.0.2.3).
The same net-tls-probe binary used by the test-CA harness detects that no
10.0.2.2:18443 server exists, reads /proc/cyxia/network-dns, resolves
example.com with a guest UDP A query, connects the IPv4:443 address, verifies
the chain with the pinned 113-root store + WebPkiServerVerifier + WallClock and
GETs `/`. PASS requires guest serial evidence AND an independent host IPv4
TLS precheck. No bypass of certificate/time verification.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time

import os_cosmic_startup_probe as startup
import os_x86

PINNED_SHA = 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12'
PINNED = re.compile(rb'NETTLS_PROBE pinned-roots count=(\d+) sha256=([0-9a-f]{64})')
TIME = re.compile(rb'NETTLS_PROBE time-source=(\w+) unix=(\d+)')
DNS_SOURCE = re.compile(rb'NETHTTPS_PROBE dns-source path=(\S+) server=([0-9.]+)')
DNS_ANSWER = re.compile(
    rb'NETHTTPS_PROBE dns-answer name=example\.com qtype=A count=(\d+) cname-hops=(\d+) a=([0-9.]+)')
TCP_CONNECTED = re.compile(rb'NETHTTPS_PROBE tcp-connected ip=([0-9.]+) port=443')
HANDSHAKE = re.compile(
    rb'NETHTTPS_PROBE tls-handshake-ok protocol=(?:Some\()?(\w+)\)? alpn=(.*)')
CERT = re.compile(rb'NETHTTPS_PROBE cert-chain length=(\d+) leaf-sha256=([0-9a-f]{64})')
VERIFIED = re.compile(rb'NETHTTPS_PROBE cert-verified hostname=example\.com verifier=WebPkiServerVerifier')
HTTP_LINE = re.compile(rb'NETHTTPS_PROBE http-line=(.*)')
DONE = re.compile(rb'NETHTTPS_PROBE done result=(OK|FAIL)(?: stage=(\w+))?')


def host_precheck():
    """Independent host IPv4 + TLS evidence that the test host has egress."""
    result = dict(ok=False, addresses=[], tls_version=None, alpn=None, http_line=None, error=None)
    try:
        infos = socket.getaddrinfo('example.com', 443, socket.AF_INET, socket.SOCK_STREAM)
        result['addresses'] = sorted({info[4][0] for info in infos})
        if not infos:
            raise OSError('no IPv4 address for example.com')
        with socket.create_connection(infos[0][4], timeout=8) as raw:
            context = ssl.create_default_context()
            context.set_alpn_protocols(['http/1.1'])
            with context.wrap_socket(raw, server_hostname='example.com') as tls:
                result['tls_version'] = tls.version()
                result['alpn'] = tls.selected_alpn_protocol()
                tls.sendall(b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
                line = tls.recv(256).split(b'\n', 1)[0].decode('utf-8', 'replace').strip()
                result['http_line'] = line
        result['ok'] = bool(result['tls_version'] == 'TLSv1.3'
                            and result['http_line'].startswith('HTTP/1.1 200'))
    except Exception as error:  # recorded truthfully; never makes the guest pass
        result['error'] = repr(error)
    return result


def _public_ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_unspecified or address.is_reserved)


def assess(raw, host):
    lines = [line.rstrip(b'\r').decode('utf-8', 'replace')
             for line in raw.splitlines() if b'NETHTTPS_PROBE' in line or b'NETTLS_PROBE' in line]
    pinned = PINNED.search(raw)
    time_match = TIME.search(raw)
    dns_source = DNS_SOURCE.search(raw)
    dns_answer = DNS_ANSWER.search(raw)
    tcp = TCP_CONNECTED.search(raw)
    handshake = HANDSHAKE.search(raw)
    cert = CERT.search(raw)
    http_line = HTTP_LINE.search(raw)
    done = DONE.search(raw)
    a = dns_answer.group(3).decode() if dns_answer else None
    connected_ip = tcp.group(1).decode() if tcp else None
    handshake_text = handshake.group(2).decode('utf-8', 'replace') if handshake else ''
    passed = bool(
        pinned and int(pinned.group(1)) == 113 and pinned.group(2).decode() == PINNED_SHA
        and time_match and time_match.group(1) == b'WallClock' and int(time_match.group(2)) > 0
        and dns_source and dns_answer and dns_answer.group(1) != b'0'
        and a and _public_ip(a) and connected_ip == a
        and handshake and handshake.group(1) == b'TLSv1_3' and 'http/1.1' in handshake_text
        and cert and int(cert.group(1)) > 0 and VERIFIED.search(raw)
        and http_line and http_line.group(1).startswith(b'HTTP/1.1 200')
        and done and done.group(1) == b'OK'
        and host.get('ok'))
    if passed:
        reason = 'guest public IPv4 DNS A + TLS1.3 WebPKI + HTTP 200; host IPv4 TLS precheck OK'
    elif done and done.group(1) == b'FAIL':
        reason = 'guest reported FAIL stage=' + (done.group(2).decode() if done.group(2) else '?')
    elif not done:
        reason = 'probe did not print a NETHTTPS_PROBE done line'
    elif not host.get('ok'):
        reason = 'host IPv4 TLS precheck failed: ' + str(host.get('error'))
    else:
        reason = 'guest said OK but required DNS/TLS/certificate/HTTP evidence is incomplete'
    return dict(
        status='PASS' if passed else 'FAIL', reason=reason,
        public_https_verified=passed, probe_lines=lines,
        pinned_roots=dict(count=int(pinned.group(1)) if pinned else None,
                          sha256=pinned.group(2).decode() if pinned else None),
        time_source=time_match.group(1).decode() if time_match else None,
        time_unix=int(time_match.group(2)) if time_match else None,
        dns=dict(path=dns_source.group(1).decode() if dns_source else None,
                 server=dns_source.group(2).decode() if dns_source else None,
                 qtype='A' if dns_answer else None, a=a,
                 count=int(dns_answer.group(1)) if dns_answer else None,
                 cname_hops=int(dns_answer.group(2)) if dns_answer else None,
                 a_public=_public_ip(a) if a else False),
        tcp_connected_ip=connected_ip,
        tls_protocol=handshake.group(1).decode() if handshake else None,
        guest_alpn=handshake_text,
        certificate=dict(chain_length=int(cert.group(1)) if cert else None,
                         leaf_sha256=cert.group(2).decode() if cert else None,
                         verified_by='WebPkiServerVerifier' if VERIFIED.search(raw) else None),
        http_line=http_line.group(1).decode() if http_line else None,
        done_result=done.group(1).decode() if done else None,
        done_stage=done.group(2).decode() if done and done.group(2) else None,
        host_ipv4_tls_precheck=host,
        full_os_verified=False, cosmic_session_verified=False,
        ipv6_used=False)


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
    if 'net-tls-probe.elf' not in manifest['external_inputs']:
        parser.error('build catalog must contain net-tls-probe.elf')
    if '--net' not in remaining:
        remaining += ['--net', 'user']
    elif remaining[remaining.index('--net') + 1] != 'user':
        parser.error('net-tls-probe needs the QEMU user NIC (--net user)')
    sys.argv = [sys.argv[0], *remaining]

    host = host_precheck()

    def after(console, qmp, out):
        at = console.command('posix exec net-tls-probe')
        console.until(rb'NETHTTPS_PROBE done ', at, timeout=90)
        raw = bytes(console.raw[at:])
        record = assess(raw, host)
        record.update(image_sha256=json.loads(
            (Path(build) / 'build-manifest.json').read_text())['artifacts']['boot.bin'],
            hostname='example.com')
        (out / 'nethttps-result.json').write_text(json.dumps(record, indent=2) + '\n')
        return record

    startup.main(after_observation=after)
    result = json.loads((output / 'nethttps-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
