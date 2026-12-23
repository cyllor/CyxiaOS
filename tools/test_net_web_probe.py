"""Host-side checks for the net-web-probe client and its build wiring.

The compiled probe tests use the host C compiler and a loopback HTTP server;
they do not exercise CyxiaOS or claim QEMU/network-function evidence.
"""
import http.server
import os
from pathlib import Path
import shutil
import socketserver
import struct
import subprocess
import tempfile
import threading
import unittest

import os_cosmic_netweb_probe as probe
import os_x86

ROOT = Path(os_x86.ROOT)
SOURCE = ROOT / 'user/ported/net_web_probe.c'


class Capture(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        self.server.seen.append(self.path)
        body = b'cyxia-net-web-probe-ok\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class StaticWiring(unittest.TestCase):
    def test_probe_source_and_feature_wiring_exist(self):
        text = SOURCE.read_text()
        for token in ('/proc/cyxia/network', '/proc/cyxia/network-dns', 'CYXIA_NETDNS',
                      '10.0.2.2', 'HTTP/1.1', 'done result=', 'SOCK_STREAM', 'AF_INET',
                      'cnames=', 'NETWEB_PUBLIC_HTTP', 'http-request', 'http-header'):
            self.assertIn(token, text)
        self.assertIn('net-web-probe', (ROOT / 'kernel/build/os.rs').read_text())
        self.assertIn('net-web-probe', (ROOT / 'crates/shell/src/lib.rs').read_text())
        self.assertIn('v0303-cosmic-net-internet', os_x86.OS_FEATURES)
        self.assertIn('v0303-cosmic-net-internet',
                      os_x86.select_features(ported=True, graphics=True, extras=[
                          'v0303-cosmic-net-internet']))

    def test_probe_c_compiles_with_the_pinned_x86_sdk(self):
        sdk = Path('/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/sysroot/x86_64-musl')
        cc = sdk / 'bin/x86_64-linux-musl-cc'
        if not cc.is_file():
            self.skipTest('pinned x86_64 musl SDK not mounted')
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            output = Path(directory) / 'net-web-probe.elf'
            result = subprocess.run([str(cc), '-O2', '-Wall', '-Wextra', '-Werror',
                                     str(SOURCE), '-o', str(output)],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(output.read_bytes()[:4], b'\x7fELF')
            result = subprocess.run([str(cc), '-O2', '-Wall', '-Wextra', '-Werror',
                                     '-DNETWEB_ENABLE_DNS=1', str(SOURCE),
                                     '-o', str(Path(directory) / 'dns.elf')],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            result = subprocess.run([str(cc), '-O2', '-Wall', '-Wextra', '-Werror',
                                     '-DNETWEB_PUBLIC_HTTP=1', str(SOURCE),
                                     '-o', str(Path(directory) / 'public.elf')],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


# Fixed local state snapshot used only for host tests.
GOOD_STATE = ('CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 '
              'gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 '
              'draining=0 denied=0\n')
BAD_STATE = ('CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none '
             'gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 '
             'draining=0 denied=0\n')


def compile_host(state, port, output, *, enable_dns=False, dns_state=None, dns_port=None,
                 public_http=False, public_port=None):
    compiler = shutil.which('clang') or shutil.which('cc')
    if compiler is None:
        return None
    command = [compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
               '-DNETWEB_STATE_PATH="%s"' % state,
               '-DNETWEB_HTTP_HOST="127.0.0.1"',
               '-DNETWEB_HTTP_PORT=%d' % port, '-DNETWEB_TIMEOUT_MS=2000',
               '-DNETWEB_ENABLE_DNS=%d' % int(enable_dns),
               '-DNETWEB_PUBLIC_HTTP=%d' % int(public_http)]
    if dns_state is not None:
        command.append('-DNETWEB_DNS_PATH="%s"' % dns_state)
    if dns_port is not None:
        command.append('-DNETWEB_DNS_PORT=%d' % dns_port)
    if public_port is not None:
        command.append('-DNETWEB_PUBLIC_PORT=%d' % public_port)
    command += [str(SOURCE), '-o', str(output)]
    return subprocess.run(command, capture_output=True, text=True, timeout=120)


class DNSHandler(socketserver.BaseRequestHandler):
    """A compressed CNAME + IN/A response fixture for the probe's A query."""

    def handle(self):
        query, sock = self.request
        if len(query) < 12 or query[4:6] != b'\x00\x01':
            return
        self.server.queries.append(query)
        answers = (
            b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 60, 8)
            + b'\x05alias\xc0\x0c'
            + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4)
            + bytes(self.server.answer_ip)
        )
        reply = query[:2] + struct.pack('!HHHHH', 0x8180, 1, 2, 0, 0) + query[12:] + answers
        sock.sendto(reply, self.client_address)


class HostLoopback(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_real_success_path_emits_parseable_lines(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Capture)
        server.seen = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        path = self.root / 'state.txt'
        path.write_text(GOOD_STATE)
        dns_path = self.root / 'dns.txt'
        dns_path.write_text('CYXIA_NETDNS v1 count=2 server=127.0.0.1 server=10.0.2.3\n')
        dns = socketserver.ThreadingUDPServer(('127.0.0.1', 0), DNSHandler)
        dns.queries = []
        dns.answer_ip = (93, 184, 216, 34)
        dns_thread = threading.Thread(target=dns.serve_forever, daemon=True)
        dns_thread.start()
        self.addCleanup(dns.shutdown)
        self.addCleanup(dns.server_close)
        binary = self.root / 'probe'
        built = compile_host(path, server.server_address[1], binary, enable_dns=True,
                             dns_state=dns_path, dns_port=dns.server_address[1])
        if built is None:
            self.skipTest('no host C compiler')
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('NETWEB_PROBE state-ok', result.stdout)
        self.assertIn('NETWEB_PROBE tcp-connected', result.stdout)
        self.assertIn('NETWEB_PROBE http-status=200', result.stdout)
        self.assertIn('NETWEB_PROBE dns-answer name=example.com a=93.184.216.34', result.stdout)
        self.assertIn('cnames=1', result.stdout)
        self.assertEqual(len(dns.queries), 1)
        self.assertEqual(dns.queries[0][12:25], b'\x07example\x03com\x00')
        self.assertIn('NETWEB_PROBE done result=OK', result.stdout)
        verdict = probe.assess(result.stdout.encode(), list(server.seen),
                               dns_port=dns.server_address[1])
        self.assertEqual(verdict['status'], 'PASS')
        self.assertTrue(verdict['network_function_verified'])
        self.assertTrue(verdict['dns_verified'])
        self.assertEqual(verdict['dns']['a'], '93.184.216.34')
        self.assertEqual(verdict['http_status'], 200)
        self.assertTrue(verdict['host_fixture_verified'])
        self.assertFalse(verdict['public_http_verified'])
        self.assertTrue(verdict['headers_verified'])
        self.assertIn('NETWEB_PROBE http-header=',
                      result.stdout)
        self.assertIn('NETWEB_PROBE http-request method=GET path=/ host=127.0.0.1:',
                      result.stdout)

    def test_public_mode_uses_resolved_ipv4_and_prints_headers(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Capture)
        server.seen = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        path = self.root / 'state.txt'
        path.write_text(GOOD_STATE)
        dns_path = self.root / 'dns.txt'
        dns_path.write_text('CYXIA_NETDNS v1 count=1 server=127.0.0.1\n')
        dns = socketserver.ThreadingUDPServer(('127.0.0.1', 0), DNSHandler)
        dns.queries = []
        dns.answer_ip = (127, 0, 0, 1)
        dns_thread = threading.Thread(target=dns.serve_forever, daemon=True)
        dns_thread.start()
        self.addCleanup(dns.shutdown)
        self.addCleanup(dns.server_close)
        port = server.server_address[1]
        binary = self.root / 'public-probe'
        built = compile_host(path, server.server_address[1], binary, enable_dns=True,
                             dns_state=dns_path, dns_port=dns.server_address[1],
                             public_http=True, public_port=port)
        if built is None:
            self.skipTest('no host C compiler')
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'NETWEB_PROBE http-target name=example.com addr=127.0.0.1 port={port}',
                      result.stdout)
        self.assertIn('NETWEB_PROBE http-request method=GET path=/ host=example.com '
                      f'peer=127.0.0.1:{port} mode=public-http', result.stdout)
        self.assertIn('NETWEB_PROBE http-status=200', result.stdout)
        self.assertIn('NETWEB_PROBE http-header=', result.stdout)
        self.assertIn('NETWEB_PROBE http-headers=', result.stdout)
        verdict = probe.assess(result.stdout.encode(), [], dns_port=dns.server_address[1],
                               mode='public-http', public_port=port)
        self.assertEqual(verdict['status'], 'PASS')
        self.assertTrue(verdict['public_http_verified'])
        self.assertFalse(verdict['host_fixture_verified'])
        self.assertEqual(verdict['http_request']['host'], 'example.com')
        self.assertTrue(verdict['headers_verified'])
        self.assertEqual(server.seen, ['/'])

    def test_not_ready_state_refuses_to_claim_a_network_result(self):
        path = self.root / 'state.txt'
        path.write_text(BAD_STATE)
        binary = self.root / 'probe'
        built = compile_host(path, 9, binary)
        if built is None:
            self.skipTest('no host C compiler')
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('NETWEB_PROBE state-not-ready', result.stdout)
        self.assertIn('NETWEB_PROBE done result=FAIL stage=state', result.stdout)
        self.assertNotIn('tcp-connect', result.stdout)

    def test_host_response_is_required_for_pass(self):
        raw = (b'NETWEB_PROBE state-ok stack=ready ipv4=10.0.2.15 prefix=24 '
               b'gateway=10.0.2.2 source=static\n'
               b'NETWEB_PROBE dns-state-read=44 line=CYXIA_NETDNS v1 count=1 '
               b'server=10.0.2.3\\n\n'
               b'NETWEB_PROBE dns-server=10.0.2.3\n'
               b'NETWEB_PROBE dns-query server=10.0.2.3:53 name=example.com id=1 bytes=29\n'
               b'NETWEB_PROBE dns-answer name=example.com a=93.184.216.34 bytes=57 cnames=0\n'
               b'NETWEB_PROBE http-request method=GET path=/ host=10.0.2.2:18080 '
               b'peer=10.0.2.2:18080 mode=host-fixture\n'
               b'NETWEB_PROBE tcp-connect peer=10.0.2.2:18080 timeout_ms=8000\n'
               b'NETWEB_PROBE http-status=200\n'
               b'NETWEB_PROBE http-line=HTTP/1.1 200 OK\n'
               b'NETWEB_PROBE http-header=Content-Length: 9\n'
               b'NETWEB_PROBE http-headers=1\n'
               b'NETWEB_PROBE done result=OK\n')
        self.assertEqual(probe.assess(raw, [{'path': '/'}])['status'], 'PASS')
        self.assertEqual(probe.assess(raw, [])['status'], 'FAIL')
        no_dns = raw.replace(
            b'NETWEB_PROBE dns-query server=10.0.2.3:53 name=example.com id=1 bytes=29\n',
            b'').replace(
            b'NETWEB_PROBE dns-answer name=example.com a=93.184.216.34 bytes=57 cnames=0\n',
            b'')
        self.assertEqual(probe.assess(no_dns, [{'path': '/'}])['status'], 'FAIL')
        denied = (b'NETWEB_PROBE state-ok stack=ready ipv4=10.0.2.15 prefix=24 '
                  b'gateway=10.0.2.2 source=static\n'
                  b'NETWEB_PROBE tcp-socket-fail errno=13\n'
                  b'NETWEB_PROBE done result=FAIL stage=socket\n')
        verdict = probe.assess(denied, [])
        self.assertEqual(verdict['status'], 'FAIL')
        self.assertIn('authority denied', verdict['reason'])

    def test_public_mode_requires_matching_resolved_ipv4(self):
        raw = (b'NETWEB_PROBE state-ok stack=ready ipv4=10.0.2.15 prefix=24 '
               b'gateway=10.0.2.2 source=dhcp\n'
               b'NETWEB_PROBE dns-state-read=40 line=CYXIA_NETDNS v1 count=1 '
               b'server=10.0.2.3\\n\n'
               b'NETWEB_PROBE dns-server=10.0.2.3\n'
               b'NETWEB_PROBE dns-query server=10.0.2.3:53 name=example.com id=1 bytes=29\n'
               b'NETWEB_PROBE dns-answer name=example.com a=93.184.216.34 bytes=57 cnames=0\n'
               b'NETWEB_PROBE http-target name=example.com addr=93.184.216.34 port=80\n'
               b'NETWEB_PROBE http-request method=GET path=/ host=example.com '
               b'peer=93.184.216.34:80 mode=public-http\n'
               b'NETWEB_PROBE tcp-connect peer=93.184.216.34:80 timeout_ms=8000\n'
               b'NETWEB_PROBE http-status=200\n'
               b'NETWEB_PROBE http-line=HTTP/1.1 200 OK\n'
               b'NETWEB_PROBE http-header=Server: fixture\n'
               b'NETWEB_PROBE http-headers=1\n'
               b'NETWEB_PROBE done result=OK\n')
        verdict = probe.assess(raw, [], mode='public-http')
        self.assertEqual(verdict['status'], 'PASS')
        self.assertTrue(verdict['public_http_verified'])
        self.assertFalse(verdict['host_fixture_verified'])
        wrong_peer = raw.replace(b'peer=93.184.216.34:80', b'peer=93.184.216.35:80')
        self.assertEqual(probe.assess(wrong_peer, [], mode='public-http')['status'], 'FAIL')
        self.assertEqual(probe.assess(raw, [], mode='host-fixture')['status'], 'FAIL')
        no_header = raw.replace(b'NETWEB_PROBE http-header=Server: fixture\n', b'')
        self.assertEqual(probe.assess(no_header, [], mode='public-http')['status'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
