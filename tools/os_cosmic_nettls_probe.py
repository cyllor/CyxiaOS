#!/usr/bin/env python3
"""QEMU probe for the trusted `net-tls-probe` guest TLS/WebPKI path.

Boots the COSMIC image with the QEMU user NIC, starts a host TLS server on
127.0.0.1:18443 (guest 10.0.2.2) with the test root+leaf from the host WebPKI
fixtures, then asks the serial console to run `posix exec net-tls-probe`.
PASS needs both the guest's serial evidence and the host's observation of the
TLS SNI, negotiated ALPN and HTTP request. It is a harness draft and requires
an image built with the v0303-cosmic-net-internet feature + net-tls-probe.elf.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import threading

import os_cosmic_startup_probe as startup
import os_x86

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'crates/net-transport/tests/fixtures'
HOSTNAME = 'www.example.test'
TLS_PORT_DEFAULT = 18443
PINNED_SHA = 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12'

PINNED = re.compile(rb'NETTLS_PROBE pinned-roots count=(\d+) sha256=([0-9a-f]{64})')
TIME = re.compile(rb'NETTLS_PROBE time-source=(\w+) unix=(\d+)')
TCP_CONNECTED = re.compile(rb'NETTLS_PROBE tcp-connected')
HANDSHAKE = re.compile(rb'NETTLS_PROBE tls-handshake-ok protocol=(?:Some\()?(\w+)\)? alpn=(.*)')
HTTP_LINE = re.compile(rb'NETTLS_PROBE http-line=(.*)')
DONE = re.compile(rb'NETTLS_PROBE done result=(OK|FAIL)(?: stage=(\w+))?')


def _der_to_pem(der, label):
    body = base64.encodebytes(der).decode('ascii')
    return f'-----BEGIN {label}-----\n{body}-----END {label}-----\n'


class TlsFixtureServer:
    """One-certificate TLS 1.3 server that records what it really observed."""

    def __init__(self, port=TLS_PORT_DEFAULT):
        self.port = port
        self.observed = dict(sni=[], versions=[], alpn=[], requests=[], errors=[])
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_3
        self._context.maximum_version = ssl.TLSVersion.TLSv1_3
        leaf = (FIXTURES / 'webpki-host-leaf.der').read_bytes()
        key = (FIXTURES / 'webpki-host-leaf-key.der').read_bytes()
        cert_pem = ssl.DER_cert_to_PEM_cert(leaf)
        key_pem = _der_to_pem(key, 'PRIVATE KEY')
        import tempfile
        self._tmp = tempfile.TemporaryDirectory(prefix='cyx-nettls-')
        cert_path = Path(self._tmp.name) / 'leaf.pem'
        key_path = Path(self._tmp.name) / 'leaf-key.pem'
        cert_path.write_text(cert_pem)
        key_path.write_text(key_pem)
        self._context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._context.set_alpn_protocols(['http/1.1'])
        self._context.set_servername_callback(self._on_sni)
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(('127.0.0.1', port))
        self._socket.listen(8)
        self._socket.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def _record(self, key, value):
        with self._lock:
            self.observed[key].append(value)

    def _on_sni(self, sslsock, server_name, _context):
        # Return None so Python continues with the configured cert chain.
        self._record('sni', server_name)

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _addr = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                raw.settimeout(10.0)
                with self._context.wrap_socket(raw, server_side=True) as tls:
                    self._record('versions', tls.version())
                    self._record('alpn', tls.selected_alpn_protocol())
                    data = b''
                    while b'\r\n\r\n' not in data and len(data) < 65536:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self._record('requests', data.decode('utf-8', 'replace'))
                    body = b'cyxia-net-tls-probe-ok\n'
                    tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n'
                                b'Content-Length: ' + str(len(body)).encode() + b'\r\n'
                                b'Connection: close\r\n\r\n' + body)
                    try:
                        tls.unwrap()
                    except OSError:
                        pass
            except (OSError, ssl.SSLError) as error:
                self._record('errors', str(error))
            finally:
                try:
                    raw.close()
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        try:
            self._socket.close()
        except OSError:
            pass
        self._thread.join(timeout=3)
        self._tmp.cleanup()


def assess(raw, observed):
    """Classify only from guest serial lines + real host-side TLS observations."""
    lines = [line.rstrip(b'\r').decode('utf-8', 'replace')
             for line in raw.splitlines() if b'NETTLS_PROBE' in line]
    pinned = PINNED.search(raw)
    time = TIME.search(raw)
    handshake = HANDSHAKE.search(raw)
    http_line = HTTP_LINE.search(raw)
    done = DONE.search(raw)
    handshake_text = handshake.group(2).decode('utf-8', 'replace') if handshake else ''
    sni = observed.get('sni', [])
    versions = observed.get('versions', [])
    alpn = observed.get('alpn', [])
    requests = observed.get('requests', [])
    host_request = any('GET / HTTP/1.1' in r and ('Host: ' + HOSTNAME) in r
                       for r in requests)
    passed = bool(
        pinned and int(pinned.group(1)) > 0
        and pinned.group(2).decode() == PINNED_SHA
        and time and time.group(1) == b'WallClock' and int(time.group(2)) > 0
        and TCP_CONNECTED.search(raw)
        and handshake and b'TLSv1_3' in handshake.group(1) and 'http/1.1' in handshake_text
        and http_line and http_line.group(1).startswith(b'HTTP/1.1 200')
        and done and done.group(1) == b'OK'
        and HOSTNAME in sni and 'TLSv1.3' in versions and 'http/1.1' in alpn
        and host_request)
    if passed:
        reason = 'guest TLS1.3 handshake + verified hostname + HTTP 200 + host observation'
    elif done and done.group(1) == b'FAIL':
        reason = 'guest reported FAIL stage=' + (done.group(2).decode() if done.group(2) else '?')
    elif not done:
        reason = 'probe did not print a NETTLS_PROBE done line'
    else:
        reason = 'guest said OK but required TLS/host evidence is incomplete'
    return dict(
        status='PASS' if passed else 'FAIL', reason=reason,
        guest_tls_verified=passed, probe_lines=lines,
        pinned_roots=dict(count=int(pinned.group(1)) if pinned else None,
                          sha256=pinned.group(2).decode() if pinned else None),
        time_source=time.group(1).decode() if time else None,
        time_unix=int(time.group(2)) if time else None,
        tcp_connected=bool(TCP_CONNECTED.search(raw)),
        tls_protocol=handshake.group(1).decode() if handshake else None,
        guest_alpn=handshake_text,
        http_line=http_line.group(1).decode() if http_line else None,
        done_result=done.group(1).decode() if done else None,
        done_stage=done.group(2).decode() if done and done.group(2) else None,
        host_sni=sni, host_tls_versions=versions, host_alpn=alpn,
        host_requests=requests, host_errors=observed.get('errors', []),
        host_sni_hostname_verified=HOSTNAME in sni,
        host_alpn_negotiated='http/1.1' in alpn,
        host_http_request=host_request,
        full_os_verified=False, cosmic_session_verified=False,
        dns_used=False)


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--tls-port', type=int, default=TLS_PORT_DEFAULT)
    parser.add_argument('--stale-source-ok', action='store_true')
    args, remaining = parser.parse_known_args()
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    build = Path(remaining[remaining.index('--build') + 1])
    output = Path(remaining[remaining.index('--output') + 1])
    validation = 'os_x86.validate_build'
    try:
        manifest = os_x86.validate_build(build)
    except ValueError as error:
        if not args.stale_source_ok:
            raise
        # Another lane edited source after this image was built. Startup probes
        # intentionally do not re-validate historical source; record that the
        # build manifest no longer matches the checkout instead of hiding it.
        validation = 'skipped-stale-source: ' + str(error)
        manifest = json.loads((build / 'build-manifest.json').read_text())
    if 'v0303-cosmic-net-internet' not in manifest['features']:
        parser.error('build must include v0303-cosmic-net-internet')
    if 'net-tls-probe.elf' not in manifest['external_inputs']:
        parser.error('build catalog must contain net-tls-probe.elf')
    if '--net' not in remaining:
        remaining += ['--net', 'user']
    elif remaining[remaining.index('--net') + 1] != 'user':
        parser.error('net-tls-probe needs the QEMU user NIC (--net user)')
    sys.argv = [sys.argv[0], *remaining]

    server = TlsFixtureServer(args.tls_port).start()

    def after(console, qmp, out):
        at = console.command('posix exec net-tls-probe')
        console.until(rb'NETTLS_PROBE done ', at, timeout=40)
        raw = bytes(console.raw[at:])
        record = assess(raw, server.observed)
        record.update(tls_port=args.tls_port, hostname=HOSTNAME, manifest_validation=validation,
                      image_sha256=json.loads(
                          (Path(build) / 'build-manifest.json').read_text())['artifacts']['boot.bin'])
        (out / 'nettls-result.json').write_text(json.dumps(record, indent=2) + '\n')
        return record

    try:
        startup.main(after_observation=after)
    finally:
        server.stop()
    result = json.loads((output / 'nettls-result.json').read_text())
    print(json.dumps(result, indent=2))
    return 0 if result.get('status') == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
