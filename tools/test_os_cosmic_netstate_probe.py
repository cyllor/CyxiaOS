"""Host-only fixtures for the /proc/cyxia/network-dns probe parser."""
import unittest

import os_cosmic_netstate_probe as subject


def dns_raw(line):
    return b'NETSTATE_PROBE dns-read=30 line=' + line.replace(b'\n', b'\\n') + b'\n'


class DnsLineParser(unittest.TestCase):
    def test_one_dhcp_dns_server_is_parsed(self):
        record, error = subject.parse_dns_line(dns_raw(b'CYXIA_NETDNS v1 count=1 server=10.0.2.3\n'))
        self.assertIsNone(error)
        self.assertEqual(record['values'], {'count': 1, 'servers': ['10.0.2.3']})
        self.assertEqual(record['line'], 'CYXIA_NETDNS v1 count=1 server=10.0.2.3')

    def test_empty_dns_list_is_count_zero_and_not_a_server(self):
        record, error = subject.parse_dns_line(dns_raw(b'CYXIA_NETDNS v1 count=0\n'))
        self.assertIsNone(error)
        self.assertEqual(record['values'], {'count': 0, 'servers': []})

    def test_servers_keep_dhcp_order_and_support_three(self):
        record, error = subject.parse_dns_line(dns_raw(
            b'CYXIA_NETDNS v1 count=3 server=10.0.2.3 server=1.1.1.1 server=8.8.8.8\n'))
        self.assertIsNone(error)
        self.assertEqual(record['values']['servers'],
                         ['10.0.2.3', '1.1.1.1', '8.8.8.8'])

    def test_missing_or_malformed_dns_line_is_rejected(self):
        for raw in [
            b'NETSTATE_PROBE done\n',
            dns_raw(b'CYXIA_NETDNS v1\n'),
            dns_raw(b'CYXIA_NETDNS v1 count=2 server=10.0.2.3\n'),
            dns_raw(b'CYXIA_NETDNS v1 count=4 server=1.1.1.1 server=1.1.1.2 server=1.1.1.3 server=1.1.1.4\n'),
            dns_raw(b'CYXIA_NETDNS v1 count=1 server=999.1.1.1\n'),
            dns_raw(b'CYXIA_NETDNS v1 count=1 server=10.0.2.3 extra=1\n'),
            dns_raw(b'CYXIA_NETDNS v1 count=x\n'),
            dns_raw(b'CYXIA_NETDNS v2 count=0\n'),
        ]:
            record, error = subject.parse_dns_line(raw)
            self.assertIsNone(record, raw)
            self.assertTrue(error, raw)

    def test_frozen_state_line_and_dns_line_are_separate_schemas(self):
        state = b'NETSTATE_PROBE read=151 line=CYXIA_NET v1 stack=ready device=absent ' \
                b'ipv4=none prefix=none gateway=none source=loopback dhcp=none ' \
                b'endpoints=0 active=0 pending=0 draining=0 denied=0\\n\n'
        dns = dns_raw(b'CYXIA_NETDNS v1 count=1 server=10.0.2.3\n')
        record, error = subject.parse_line(state + dns)
        self.assertIsNone(error)
        self.assertEqual(record['values']['ipv4'], 'none')
        self.assertNotIn('dns', record['values'])
        dns_record, dns_error = subject.parse_dns_line(state + dns)
        self.assertIsNone(dns_error)
        self.assertEqual(dns_record['values'], {'count': 1, 'servers': ['10.0.2.3']})
        # The state schema regex must not swallow or alter the DNS line.
        self.assertIsNone(subject.parse_line(dns)[0])


if __name__ == '__main__':
    unittest.main()
