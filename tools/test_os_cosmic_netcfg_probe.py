"""Host-only fixtures for the netcfg apply-path probe assessment."""
import unittest

import os_cosmic_netcfg_probe as subject

STATE = ('CYXIA_NET v1 stack=ready device=virtio-net ipv4={ip} prefix={pfx} '
         'gateway={gw} source={src} dhcp={dhcp} endpoints=0 active=0 pending=0 '
         'draining=0 denied=0\\n')
STATIC = STATE.format(ip='10.0.2.16', pfx='24', gw='10.0.2.2', src='static', dhcp='none')
DHCP = STATE.format(ip='10.0.2.15', pfx='24', gw='10.0.2.2', src='dhcp', dhcp='assigned')
NONE = STATE.format(ip='none', pfx='none', gw='none', src='none', dhcp='none')


def good_lines():
    return [
        'NETSTATE_PROBE config-write rc=-1 errno=13',
        'NETCFG_PROBE static-ok',
        'NETCFG_PROBE after-static line=' + STATIC,
        'NETCFG_PROBE dhcp-ok',
        'NETCFG_PROBE after-dhcp line=' + DHCP,
        'NETCFG_PROBE invalid-einval',
        'NETCFG_PROBE after-invalid line=' + DHCP,
        'NETCFG_PROBE clear-ok',
        'NETCFG_PROBE after-clear line=' + NONE,
        'NETCFG_PROBE socket-enetunreach',
        'NETCFG_PROBE recover-ok',
        'NETCFG_PROBE after-recover line=' + DHCP,
    ]


class Assessment(unittest.TestCase):
    def test_complete_chain_is_pass(self):
        result = subject.assess(good_lines())
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['missing'], [])

    def test_missing_any_stage_is_not_pass(self):
        for index, line in enumerate(good_lines()):
            if line.startswith('NETCFG_PROBE after-recover'):
                continue
            lines = good_lines()
            del lines[index]
            with self.subTest(removed=line[:40]):
                self.assertEqual(subject.assess(lines)['status'], 'FAIL')

    def test_dhcp_source_without_assigned_or_static_without_address_is_rejected(self):
        lines = [line.replace(' source=static dhcp=none', ' source=dhcp dhcp=assigned')
                 for line in good_lines()]
        self.assertEqual(subject.assess(lines)['status'], 'FAIL')
        lines = [line.replace('ipv4=10.0.2.16', 'ipv4=10.0.2.15') for line in good_lines()]
        self.assertEqual(subject.assess(lines)['status'], 'FAIL')

    def test_eacces_requires_the_no_authority_netstate_probe(self):
        lines = [line for line in good_lines()
                 if not line.startswith('NETSTATE_PROBE config-write')]
        self.assertEqual(subject.assess(lines)['status'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
