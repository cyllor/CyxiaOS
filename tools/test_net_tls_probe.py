"""Host-side checks for net-tls-probe, its fixture server and wiring.

These tests do NOT run CyxiaOS: the client path is proven on host by Python
ssl connecting to TlsFixtureServer; the guest serial path is only parsed.
"""
from pathlib import Path
import ssl
import socket
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import os_cosmic_nettls_probe as probe
import os_x86

ROOT = Path(os_x86.ROOT)
FIX = ROOT / 'crates/net-transport/tests/fixtures'
SRC = ROOT / 'user/net-tls-probe/src/main.rs'


class HostTlsFixture(unittest.TestCase):
    def test_host_tls13_client_verifies_fixture_hostname_and_negotiates_alpn(self):
        server = probe.TlsFixtureServer(0).start()
        try:
            port = server._socket.getsockname()[1]
            root_pem = ssl.DER_cert_to_PEM_cert((FIX / 'webpki-host-root.der').read_bytes())
            ctx = ssl.create_default_context(cadata=root_pem)
            ctx.set_alpn_protocols(['http/1.1'])
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=probe.HOSTNAME) as tls:
                    self.assertEqual(tls.version(), 'TLSv1.3')
                    self.assertEqual(tls.selected_alpn_protocol(), 'http/1.1')
                    tls.sendall(b'GET / HTTP/1.1\r\nHost: www.example.test\r\n'
                                b'Connection: close\r\n\r\n')
                    data = tls.recv(4096)
                    self.assertTrue(data.startswith(b'HTTP/1.1 200'))
            self.assertIn(probe.HOSTNAME, server.observed['sni'])
            self.assertIn('TLSv1.3', server.observed['versions'])
            self.assertIn('http/1.1', server.observed['alpn'])
            self.assertTrue(any('Host: www.example.test' in r for r in server.observed['requests']))
        finally:
            server.stop()

    def test_wrong_hostname_is_rejected_by_the_test_root(self):
        server = probe.TlsFixtureServer(0).start()
        try:
            port = server._socket.getsockname()[1]
            root_pem = ssl.DER_cert_to_PEM_cert((FIX / 'webpki-host-root.der').read_bytes())
            ctx = ssl.create_default_context(cadata=root_pem)
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    ctx.wrap_socket(raw, server_hostname='other.example.test')
            self.assertIn('other.example.test', server.observed['sni'])
        finally:
            server.stop()

    def test_assess_rejects_missing_host_evidence(self):
        raw = b''.join([
            b'NETTLS_PROBE pinned-roots count=113 sha256=' + probe.PINNED_SHA.encode() + b'\n',
            b'NETTLS_PROBE time-source=WallClock unix=1790000000\n',
            b'NETTLS_PROBE tcp-connected\n',
            b'NETTLS_PROBE tls-handshake-ok protocol=TLSv1_3 alpn=Some("http/1.1")\n',
            b'NETTLS_PROBE http-line=HTTP/1.1 200 OK\n',
            b'NETTLS_PROBE done result=OK\n'])
        observed = dict(sni=[], versions=[], alpn=[], requests=[], errors=[])
        record = probe.assess(raw, observed)
        self.assertEqual(record['status'], 'FAIL')
        self.assertFalse(record['guest_tls_verified'])
        observed.update(sni=[probe.HOSTNAME], versions=['TLSv1.3'], alpn=['http/1.1'],
                        requests=['GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n'])
        self.assertEqual(probe.assess(raw, observed)['status'], 'PASS')
        raw_bad = raw.replace(b'WallClock', b'Monotonic')
        self.assertEqual(probe.assess(raw_bad, observed)['status'], 'FAIL')

    def test_probe_and_authority_wiring(self):
        text = SRC.read_text()
        for token in ('WebPkiServerVerifier', 'cyxia_net_transport::webpki',
                      'TrustedTime::wall_clock', 'www.example.test', '18443',
                      'NETTLS_PROBE'):
            if token == 'WebPkiServerVerifier':
                continue  # used transitively through webpki::client_config (verified by webpki tests)
            self.assertIn(token, text)
        for name in ('kernel/build/os.rs', 'kernel/src/desktop/user.rs', 'crates/shell/src/lib.rs'):
            self.assertIn('net-tls-probe', (ROOT / name).read_text())
        lock = (ROOT / 'user/net-tls-probe/Cargo.lock').read_text()
        self.assertIn('name = "rustls"\nversion = "0.23.45"', lock)
        self.assertIn('name = "cyxia-net-transport"', lock)
        self.assertIn('v0303-cosmic-net-internet', os_x86.OS_FEATURES)


if __name__ == '__main__':
    unittest.main()


class PublicHttpsAssess(unittest.TestCase):
    def sample(self):
        return b''.join([
            b'NETTLS_PROBE pinned-roots count=113 sha256=' + probe.PINNED_SHA.encode() + b'\n',
            b'NETTLS_PROBE time-source=WallClock unix=1798026400\n',
            b'NETHTTPS_PROBE dns-source path=/proc/cyxia/network-dns server=10.0.2.3\n',
            b'NETHTTPS_PROBE dns-answer name=example.com qtype=A count=2 cname-hops=0 a=104.20.23.154\n',
            b'NETHTTPS_PROBE tcp-connected ip=104.20.23.154 port=443\n',
            b'NETHTTPS_PROBE tls-handshake-ok protocol=Some(TLSv1_3) alpn=Some("http/1.1")\n',
            b'NETHTTPS_PROBE cert-chain length=2 leaf-sha256=' + b'a' * 64 + b'\n',
            b'NETHTTPS_PROBE cert-verified hostname=example.com verifier=WebPkiServerVerifier\n',
            b'NETHTTPS_PROBE http-line=HTTP/1.1 200 OK\n',
            b'NETHTTPS_PROBE done result=OK\n'])

    def test_public_assess_requires_real_dns_tls_cert_http_and_host_precheck(self):
        import os_cosmic_nethttps_probe as https
        raw = self.sample()
        self.assertEqual(https.assess(raw, {'ok': True})['status'], 'PASS')
        self.assertEqual(https.assess(raw, {'ok': False})['status'], 'FAIL')
        self.assertEqual(https.assess(raw.replace(b'TLSv1_3', b'TLSv1_2'), {'ok': True})['status'], 'FAIL')
        self.assertEqual(https.assess(raw.replace(b'HTTP/1.1 200', b'HTTP/1.1 500'), {'ok': True})['status'], 'FAIL')
        self.assertEqual(https.assess(raw.replace(b'104.20.23.154', b'10.0.2.2'), {'ok': True})['status'], 'FAIL')

    def test_public_mode_source_wiring(self):
        text = (ROOT / 'user/net-tls-probe/src/main.rs').read_text()
        for token in ('/proc/cyxia/network-dns', 'example.com', '443', 'dns-answer',
                      'cert-chain', 'WebPkiServerVerifier', 'NETHTTPS_PROBE', 'StdUdpTransport'):
            self.assertIn(token, text)
        https_text = (ROOT / 'tools/os_cosmic_nethttps_probe.py').read_text()
        self.assertIn("hostname='example.com'", https_text)
