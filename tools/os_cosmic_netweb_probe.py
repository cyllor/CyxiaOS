#!/usr/bin/env python3
"""QEMU probe for the trusted `net-web-probe` DHCP-DNS + HTTP path.

Boots the regular x86 COSMIC image with the QEMU user NIC, then asks the
serial console to run `posix exec net-web-probe`.  A host HTTP server on
127.0.0.1 is reachable from the guest as 10.0.2.2 (QEMU slirp gateway).  The
probe reads the first server from `/proc/cyxia/network-dns` and resolves
example.com; PASS requires that real IN/A answer, the real guest HTTP
response and the host seeing the request.  A socket denial, DNS failure,
state failure or timeout is a FAIL, never a synthetic success.

This is a harness draft: it requires a newly built image with
v0303-cosmic-net-internet, v0303-cosmic-net-dhcp and net-web-probe.elf
embedded.
"""
import argparse
import http.server
import ipaddress
import json
from pathlib import Path
import re
import sys
import threading

import os_cosmic_startup_probe as startup
import os_x86

STATE_OK = re.compile(
    rb'NETWEB_PROBE state-ok stack=(\S+) ipv4=(\S+) prefix=(\S+) gateway=(\S+) source=(\S+)')
HTTP_STATUS = re.compile(rb'NETWEB_PROBE http-status=(\d+)')
DONE = re.compile(rb'NETWEB_PROBE done result=(OK|FAIL)(?: stage=(\w+))?')
SOCKET_FAIL = re.compile(rb'NETWEB_PROBE tcp-socket-fail errno=(\d+)')
DNS_STATE = re.compile(
    rb'NETWEB_PROBE dns-state-read=\d+ line=CYXIA_NETDNS v1 count=(\d+)'
    rb'(?: server=([0-9.]+))?')
DNS_SERVER = re.compile(rb'NETWEB_PROBE dns-server=([0-9.]+)')
DNS_QUERY = re.compile(
    rb'NETWEB_PROBE dns-query server=([0-9.]+):(\d+) name=(\S+)')
DNS_ANSWER = re.compile(
    rb'NETWEB_PROBE dns-answer name=(\S+) a=([0-9.]+) bytes=(\d+) cnames=(\d+)')
HTTP_REQUEST = re.compile(
    rb'NETWEB_PROBE http-request method=GET path=(\S+) host=(\S+) '
    rb'peer=([0-9.]+):(\d+) mode=(\S+)')
HTTP_HEADERS = re.compile(rb'NETWEB_PROBE http-headers=(\d+)')
HTTP_LINE = re.compile(rb'NETWEB_PROBE http-line=HTTP/\S+\s+(\d+)')
TCP_CONNECT = re.compile(rb'NETWEB_PROBE tcp-connect peer=([0-9.]+):(\d+)')
HTTP_PORT_DEFAULT = 18080


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        self.server.observed.append(dict(path=self.path, requestline=self.requestline))
        body = b'cyxia-net-web-probe-ok\n'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


def start_http_server(port):
    """Serve one fixed response on loopback and record every real request."""
    server = _Server(('127.0.0.1', port), _Handler)
    server.observed = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def assess(raw, host_requests, dns_port=53, mode='host-fixture', public_port=80):
    """Classify only from serial text and (in fixture mode) host-observed requests."""
    lines = [line.rstrip(b'\r').decode('utf-8', 'replace')
             for line in raw.splitlines() if b'NETWEB_PROBE' in line]
    state = STATE_OK.search(raw)
    status = HTTP_STATUS.search(raw)
    done = DONE.search(raw)
    socket_fail = SOCKET_FAIL.search(raw)
    status_code = int(status.group(1)) if status else None
    dns_state = DNS_STATE.search(raw)
    dns_server = DNS_SERVER.search(raw)
    dns_query = DNS_QUERY.search(raw)
    dns_answer = DNS_ANSWER.search(raw)
    http_request = HTTP_REQUEST.search(raw)
    http_headers = HTTP_HEADERS.search(raw)
    http_line = HTTP_LINE.search(raw)
    tcp_connect = TCP_CONNECT.search(raw)
    header_count = int(http_headers.group(1)) if http_headers else None
    header_lines = len(re.findall(rb'(?m)^NETWEB_PROBE http-header=', raw))
    headers_verified = bool(header_count is not None and header_count > 0
                            and header_lines == header_count)
    status_line_ok = bool(http_line and status_code is not None
                          and int(http_line.group(1)) == status_code)
    dns_a = dns_answer.group(2).decode() if dns_answer else None
    try:
        dns_a_valid = bool(dns_a and ipaddress.IPv4Address(dns_a)
                           and dns_a not in ('0.0.0.0', '255.255.255.255'))
    except ValueError:
        dns_a_valid = False
    dns_verified = bool(
        dns_state and int(dns_state.group(1)) > 0 and dns_state.group(2)
        and dns_server and dns_query
        and dns_server.group(1) == dns_state.group(2) == dns_query.group(1)
        and dns_query.group(2) == str(dns_port).encode()
        and dns_query.group(3) == b'example.com'
        and dns_answer and dns_answer.group(1) == b'example.com' and dns_a_valid)
    base_ok = bool(state and state.group(1) == b'ready' and status_code is not None
                   and 200 <= status_code < 400 and done and done.group(1) == b'OK'
                   and dns_verified and headers_verified and status_line_ok)
    host_fixture_verified = False
    public_http_verified = False
    if mode == 'host-fixture':
        host_fixture_verified = bool(
            host_requests and http_request
            and http_request.group(1) == b'/'
            and http_request.group(5) == b'host-fixture')
        passed = base_ok and host_fixture_verified
    elif mode == 'public-http':
        public_http_verified = bool(
            dns_a and tcp_connect and http_request
            and http_request.group(1) == b'/'
            and http_request.group(2) == b'example.com'
            and http_request.group(3) == dns_a.encode()
            and int(http_request.group(4)) == public_port
            and http_request.group(5) == b'public-http'
            and tcp_connect.group(1) == dns_a.encode()
            and int(tcp_connect.group(2)) == public_port)
        passed = base_ok and public_http_verified
    else:
        raise ValueError(f'unknown mode: {mode}')
    if passed:
        reason = ('real guest DNS A answer, external IPv4 HTTP response and headers'
                  if mode == 'public-http'
                  else 'real guest DNS A answer, HTTP response and host request')
    elif socket_fail is not None and socket_fail.group(1) == b'13':
        reason = 'socket authority denied (EACCES); feature/authority not active'
    elif not done:
        reason = 'probe did not print a NETWEB_PROBE done line'
    elif not dns_verified:
        reason = 'DNS evidence is incomplete (no verified example.com IN/A answer)'
    elif not headers_verified or not status_line_ok:
        reason = 'HTTP headers or HTTP status line evidence is incomplete'
    elif mode == 'public-http' and not public_http_verified:
        reason = 'public HTTP evidence is incomplete or does not match resolved IPv4:80'
    elif mode == 'host-fixture' and not host_fixture_verified:
        reason = 'host fixture did not observe a matching guest HTTP request'
    else:
        reason = 'probe reported FAIL or required evidence is incomplete'
    return dict(
        status='PASS' if passed else 'FAIL', reason=reason,
        network_function_verified=passed, probe_lines=lines,
        state_ok=dict(stack=state.group(1).decode(), ipv4=state.group(2).decode(),
                      prefix=state.group(3).decode(), gateway=state.group(4).decode(),
                      source=state.group(5).decode()) if state else None,
        http_status=status_code,
        http_request=dict(method='GET', path=http_request.group(1).decode(),
                          host=http_request.group(2).decode(),
                          peer=http_request.group(3).decode(),
                          port=int(http_request.group(4)),
                          mode=http_request.group(5).decode()) if http_request else None,
        http_headers=header_count,
        http_header_lines=header_lines,
        headers_verified=headers_verified,
        tcp_connect_peer=tcp_connect.group(1).decode() if tcp_connect else None,
        tcp_connect_port=int(tcp_connect.group(2)) if tcp_connect else None,
        mode=mode, host_fixture_verified=host_fixture_verified,
        public_http_verified=public_http_verified,
        done_result=done.group(1).decode() if done else None,
        done_stage=done.group(2).decode() if done and done.group(2) else None,
        socket_errno=int(socket_fail.group(1)) if socket_fail else None,
        dns_verified=dns_verified,
        dns=dict(state_count=int(dns_state.group(1)) if dns_state else None,
                 state_first_server=dns_state.group(2).decode()
                 if dns_state and dns_state.group(2) else None,
                 selected_server=dns_server.group(1).decode() if dns_server else None,
                 query_name=dns_query.group(3).decode() if dns_query else None,
                 query_server=dns_query.group(1).decode() if dns_query else None,
                 query_port=int(dns_query.group(2)) if dns_query else None,
                 answer_name=dns_answer.group(1).decode() if dns_answer else None,
                 a=dns_a, cnames=int(dns_answer.group(4)) if dns_answer else None),
        host_requests=host_requests,
        semantic_frame_verified=False, full_os_verified=False,
        cosmic_session_verified=False)


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--http-port', type=int, default=HTTP_PORT_DEFAULT)
    parser.add_argument('--mode', choices=('host-fixture', 'public-http'),
                        default='host-fixture')
    parser.add_argument('--public-port', type=int, default=80)
    args, remaining = parser.parse_known_args()
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    manifest = os_x86.validate_build(build)
    if 'v0303-cosmic-net-internet' not in manifest['features']:
        parser.error('build must include v0303-cosmic-net-internet')
    if 'v0303-cosmic-net-dhcp' not in manifest['features']:
        parser.error('DNS acceptance build must include v0303-cosmic-net-dhcp')
    if 'net-web-probe.elf' not in manifest['external_inputs']:
        parser.error('build catalog must contain net-web-probe.elf')
    if '--net' not in remaining:
        remaining += ['--net', 'user']
    elif remaining[remaining.index('--net') + 1] != 'user':
        parser.error('net-web-probe needs the QEMU user NIC (--net user)')
    sys.argv = [sys.argv[0], *remaining]

    server = thread = None
    if args.mode == 'host-fixture':
        server, thread = start_http_server(args.http_port)

    def after(console, qmp, out):
        at = console.command('posix exec net-web-probe')
        console.until(rb'NETWEB_PROBE done ', at, timeout=40)
        raw = bytes(console.raw[at:])
        record = assess(raw, list(server.observed) if server else [],
                        mode=args.mode, public_port=args.public_port)
        record.update(mode=args.mode, http_port=args.http_port if server else None,
                      image_sha256=json.loads((Path(build) / 'build-manifest.json')
                                              .read_text())['artifacts']['boot.bin'])
        (out / 'netweb-result.json').write_text(json.dumps(record, indent=2) + '\n')
        return record

    try:
        startup.main(after_observation=after)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    result = json.loads((output / 'netweb-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
