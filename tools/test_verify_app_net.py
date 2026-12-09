import unittest

from verify_app_net import (Boot, Checks, PASSIVE_LENGTHS, REQUIRED_ASSERTIONS,
                            dhcp_pending_observed, passive_passed)


class DhcpGateTests(unittest.TestCase):
    pending = b"netconfig: mode=dhcp dhcp=pending ipv4=0.0.0.0/0 gateway=0.0.0.0"
    done = b"V0303_APP_NET_RUN a=1 b=0 c=0"

    def test_requires_ordered_pending_and_first_successful_show(self):
        self.assertTrue(dhcp_pending_observed(b"\n".join([self.pending, self.done])))
        self.assertFalse(dhcp_pending_observed(self.pending))
        self.assertFalse(dhcp_pending_observed(self.done))
        self.assertFalse(dhcp_pending_observed(b"\n".join([self.done, self.pending])))

    def test_rejects_duplicate_or_inconsistent_observations(self):
        for lines in ([self.pending, self.pending, self.done],
                      [self.pending, self.done, self.done],
                      [self.pending, b"V0303_APP_NET_RUN a=1 b=1 c=0"],
                      [self.pending.replace(b"pending", b"assigned"), self.done],
                      [b"NOT_" + self.pending, self.done],
                      [self.pending, self.done + b" extra"]):
            with self.subTest(lines=lines):
                self.assertFalse(dhcp_pending_observed(b"\n".join(lines)))


class AcceptanceOracleTests(unittest.TestCase):
    def test_every_required_assertion_must_run_exactly_once(self):
        checks = Checks()
        checks.rows = [{"assertion": i, "pass": True} for i in sorted(REQUIRED_ASSERTIONS - {10})]
        self.assertEqual(checks.status(set()), "FAIL")
        self.assertEqual(checks.status({10}), "PARTIAL")
        checks.rows.append({"assertion": 10, "pass": True})
        self.assertEqual(checks.status(set()), "PASS")
        checks.rows.append(checks.rows[-1])
        self.assertEqual(checks.status(set()), "FAIL")

    def test_guest_marker_requires_both_host_replies_and_orderly_eof(self):
        boot = Boot("static", lines=[f"APPNET_PASSIVE ok=1 value={sum(PASSIVE_LENGTHS)}"])
        self.assertFalse(passive_passed(boot))
        for size in PASSIVE_LENGTHS:
            challenge = bytes(range(size))
            boot.passive.append({"sent_hex": challenge.hex(), "reply_hex": challenge[::-1].hex(),
                                 "eof": True})
        self.assertTrue(passive_passed(boot))
        boot.passive[-1]["eof"] = False
        self.assertFalse(passive_passed(boot))
        boot.passive[-1]["eof"] = True
        boot.passive[-1]["reply_hex"] = boot.passive[0]["reply_hex"]
        self.assertFalse(passive_passed(boot))


if __name__ == "__main__":
    unittest.main()
