"""Verify continuous CPU0 counter conservation across resident samples."""
import unittest

from verify_v020_signed_resident import verify_resident_budget


def samples(*rows):
    lines = [f"V020_SIGNED_RESIDENT_CPU a={observed} b={ledger} c={idle}"
             for observed, ledger, idle in rows]
    return verify_resident_budget(lines, [None] * len(rows))


class ResidentBudgetTests(unittest.TestCase):
    def test_valid_partial_and_fully_idle_intervals(self):
        for idle in (150, 200):
            with self.subTest(idle=idle):
                rows = [(1000, 1000, 100), (1100, 1100, idle)]
                self.assertEqual(samples(*rows), rows)

    def test_reject_idle_delta_exceeding_observed_delta(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1100, 900)),
            ((1000, 1000, 100), (1100, 1100, 201)),
            ((1000, 1000, 100), (1100, 1100, 150), (1200, 1200, 251)),
            ((2**64 - 100, 2**64 - 100, 100), (2**64 - 1, 2**64 - 1, 200)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)

    def test_existing_bad_sample_checks_are_retained(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1099, 150)),
            ((1000, 1000, 100), (1000, 1000, 150)),
            ((1000, 1000, 100), (1100, 1100, 99)),
            ((1000, 1000, 100), (1100, 1100, 1100)),
            ((1000, 1000, 100), (2**64, 2**64, 150)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)


class RecoveryBudgetTests(unittest.TestCase):
    @staticmethod
    def verify(rows):
        from verify_v020_role_recovery import verify_recovery_budget
        return verify_recovery_budget([
            f"V020_SIGNED_RESIDENT_CPU a={observed} b={ledger} c={idle}"
            for observed, ledger, idle in rows
        ])

    def setUp(self):
        self.valid = [(1000 + 100 * i, 1000 + 100 * i, 100 + 50 * i) for i in range(8)]

    def test_valid_recovery_samples_and_fully_idle_interval(self):
        self.assertEqual(self.verify(self.valid), self.valid)
        fully_idle = [(1000 + 100 * i, 1000 + 100 * i, 100 + 100 * i) for i in range(8)]
        self.assertEqual(self.verify(fully_idle), fully_idle)

    def test_reject_inconsistent_recovery_idle_deltas(self):
        for label, row in (("overrun", (1100, 1100, 900)),
                           ("regression", (1100, 1100, 99)),
                           ("stalled", (1100, 1100, 100))):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.verify([self.valid[0], row, *self.valid[2:]])

    def test_retain_count_and_counter_checks(self):
        for label, rows in (("too few", self.valid[:-1]),
                            ("ledger mismatch", [*self.valid[:-1], (1700, 1699, 450)]),
                            ("observed regression", [*self.valid[:-1], (1600, 1600, 450)]),
                            ("unsigned overflow", [*self.valid[:-1], (2**64, 2**64, 450)])):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.verify(rows)


class TlsCheckpointRosterTests(unittest.TestCase):
    def test_tls_checkpoint_binds_role_slot_identity_and_generation(self):
        from hashlib import sha256
        import struct
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from v020_g1_genesis import BOOT, SECURITY, BUILTIN_CONFIG, _security_state, _seal
        from v020_snapshot_envelopes import BLOCK_BYTES, crc32c_zeroed
        from verify_v020_role_recovery import ROLES, verify_boot_policy

        policy = BUILTIN_CONFIG.read_bytes()
        epoch = 2
        configuration, _, _, keys = struct.unpack_from("<4Q", policy, 32)
        lines = [f"V020_SEC_N_POLICY_COMMITTED a={configuration} b={keys} c=1"]
        state = bytearray(_security_state(policy))
        struct.pack_into("<Q", state, 64, epoch)
        struct.pack_into("<I", state, 72, crc32c_zeroed(state, 72))
        boot = _seal(struct.pack("<IHH16sQ", 0x43594245, 1, 40, policy[16:32], epoch),
                     BLOCK_BYTES, 32)
        roles = list(zip(range(len(ROLES)), ROLES, [1] * len(ROLES)))
        cases = {
            "wrong role id": [(0, 99, 1), *roles[1:]],
            "duplicate role id": [(0, ROLES[1], 1), *roles[1:]],
            "wrong slot": [(1, ROLES[0], 1), *roles[1:]],
            "swapped roles": [roles[1], roles[0], *roles[2:]],
            "wrong generation": [(0, ROLES[0], 2), *roles[1:]],
            "missing role": roles[:-1],
            "extra role": [*roles, (8, 99, 1)],
        }
        with TemporaryDirectory() as temp:
            disk = Path(temp) / "checkpoint.raw"
            with disk.open("wb") as out:
                out.truncate(512 * 1024 * 1024)
                for offset, data in ((SECURITY * BLOCK_BYTES, state), (BOOT * BLOCK_BYTES, boot),
                                     (3 * BLOCK_BYTES + 64, state), (5 * BLOCK_BYTES + 64, boot)):
                    out.seek(offset)
                    out.write(data)
            self.assertEqual(verify_boot_policy(disk, epoch, roles, policy, lines), sha256(policy).hexdigest())
            for name, invalid in cases.items():
                with self.subTest(case=name), self.assertRaises(ValueError):
                    verify_boot_policy(disk, epoch, invalid, policy, lines)
