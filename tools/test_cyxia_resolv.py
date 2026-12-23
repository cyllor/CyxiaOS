"""Host tests for the userspace cyxia_resolv A helper.

These compile the C helper with the host compiler and a loopback Python DNS
fixture.  They are host tests only, not CyxiaOS/QEMU evidence.
"""
import errno
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "user/ported/cyxia_resolv.c"
HEADER = ROOT / "user/ported/cyxia_resolv.h"
HARNESS = r'''
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include "cyxia_resolv.h"
int main(void)
{
    struct in_addr servers[CYXIA_RESOLV_MAX_SERVERS];
    struct in_addr out;
    int n = cyxia_resolv_servers(servers), rc;
    if (n < 0) { printf("servers-err errno=%d\n", errno); return 2; }
    printf("servers=%d\n", n);
    rc = cyxia_resolve_a("example.com", 1, 200, &out);
    if (rc != 0) { printf("resolve-err errno=%d\n", errno); return 1; }
    char text[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &out, text, sizeof text)) return 3;
    printf("a=%s\n", text);
    return 0;
}
'''


class DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        if len(query) < 12 or query[4:6] != b"\x00\x01":
            return
        self.server.queries.append(query)
        answers = (b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 8)
                   + b"\x05alias\xc0\x0c"
                   + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                   + bytes([93, 184, 216, 34]))
        reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 2, 0, 0) + query[12:] + answers
        sock.sendto(reply, self.client_address)


class ResolvHost(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), DnsHandler)
        self.server.queries = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def compile_harness(self, dns_text):
        cc = shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("no host C compiler")
        state = self.root / "network-dns"
        state.write_text(dns_text)
        source = self.root / "harness.c"
        source.write_text(HARNESS)
        self.harness = self.root / "resolv-host"
        cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-I", str(SOURCE.parent),
               "-DCYXIA_RESOLV_DNS_PATH=\"%s\"" % state,
               "-DCYXIA_RESOLV_DNS_PORT=%d" % self.server.server_address[1],
               str(SOURCE), str(source), "-o", str(self.harness)]
        built = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        return subprocess.run([str(self.harness)], capture_output=True, text=True, timeout=30)

    def test_resolve_a_uses_proc_dns_and_skips_compressed_cname(self):
        out = self.compile_harness(
            "CYXIA_NETDNS v1 count=1 server=127.0.0.1\n")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("servers=1", out.stdout)
        self.assertIn("a=93.184.216.34", out.stdout)
        self.assertEqual(len(self.server.queries), 1)
        self.assertEqual(self.server.queries[0][12:25], b"\x07example\x03com\x00")

    def test_resolve_a_fails_on_zero_servers(self):
        out = self.compile_harness("CYXIA_NETDNS v1 count=0\n")
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn("resolve-err errno=%d" % errno.ENOENT, out.stdout)

    def test_resolve_a_failover_from_unreachable_to_second_server(self):
        out = self.compile_harness(
            "CYXIA_NETDNS v1 count=2 server=192.0.2.1 server=127.0.0.1\n")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("servers=2", out.stdout)
        self.assertIn("a=93.184.216.34", out.stdout)
        self.assertEqual(len(self.server.queries), 1)


class ResolvWiring(unittest.TestCase):
    def test_probe_is_wired_as_an_internet_client(self):
        self.assertIn('names.push("resolv-probe")', (ROOT / 'kernel/build/os.rs').read_text())
        self.assertIn('"resolv-probe" => crate::network::NativeNetAuthority::InternetClient',
                      (ROOT / 'kernel/src/desktop/user.rs').read_text())
        self.assertIn('"resolv-probe" => "resolv-probe"',
                      (ROOT / 'crates/shell/src/lib.rs').read_text())

    def test_assess_requires_answer_conf_and_getaddrinfo(self):
        import os_cosmic_resolv_probe as probe
        raw = (b'CYXIA_RESOLV_PROBE servers=1\n'
               b'CYXIA_RESOLV_PROBE server=10.0.2.3\n'
               b'CYXIA_RESOLV_PROBE answer name=example.com a=104.20.23.154\n'
               b'CYXIA_RESOLV_PROBE resolv-conf=nameserver 10.0.2.3\n'
               b'CYXIA_RESOLV_PROBE getaddrinfo a=104.20.23.154\n'
               b'CYXIA_RESOLV_PROBE done result=OK\n')
        self.assertEqual(probe.assess(raw)['status'], 'PASS')
        self.assertEqual(probe.assess(raw.replace(b'nameserver', b'#nameserver'))['status'],
                         'FAIL')
        self.assertEqual(probe.assess(raw.replace(
            b'CYXIA_RESOLV_PROBE getaddrinfo a=104.20.23.154\n', b''))['status'], 'FAIL')


if __name__ == "__main__":
    unittest.main()
