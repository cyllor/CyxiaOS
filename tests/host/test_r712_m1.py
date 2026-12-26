"""Host-only negative controls for the native M1 readback."""
import unittest

from tools import verify_r712_m1 as m1


def record():
    return [m1.MAGIC, 6, 10, 20, 2_000_020, *m1.expected(m1.MODEL.read_bytes()),
            21, 1, 36, 4096, 1, 3, 0, 2_000_030]


class M1(unittest.TestCase):
    def test_vectors_and_terminal_state(self):
        probe = m1.probe(m1.WIRE.pack(*record()), '2')
        self.assertEqual(probe['predictions'], [0, 1, 2])
        self.assertTrue(probe['correct'])

    def test_changed_prediction_early_wake_or_failed_teardown(self):
        for index in range(16):
            words = record()
            words[index] = 1 if index == 14 else 0
            with self.subTest(index=index), self.assertRaises(ValueError):
                m1.probe(m1.WIRE.pack(*words), '2')

    def test_missing_child_or_unexpected_capability(self):
        words = record()
        with self.assertRaises(ValueError):
            m1.probe(m1.WIRE.pack(*words), '0')
        words[8:13] = [0] * 5
        self.assertTrue(m1.probe(m1.WIRE.pack(*words), '0')['correct'])
        with self.assertRaises(ValueError):
            m1.probe(m1.WIRE.pack(*words), '2')

    def test_file_client_completeness(self):
        words = record()
        words[8:13] = [0, 0, 0, 0, 44]
        self.assertEqual(m1.probe(m1.WIRE.pack(*words), '3')['file_bytes'], 44)
        for count in (0, 8, 40, 48):
            words[12] = count
            with self.assertRaises(ValueError):
                m1.probe(m1.WIRE.pack(*words), '3')

    def test_reference_and_model_binding(self):
        readback = m1.probe(m1.WIRE.pack(*record()), '2')
        self.assertEqual(readback['logits'], [[7713, -3592, -4123], [3991, 29439, -32768],
                                              [9863, -22679, 12815]])
        weights = m1.MODEL.read_bytes()
        with self.assertRaises(ValueError):
            m1.expected(b'X' + weights[1:])
        self.assertNotEqual(m1.expected(weights), m1.expected(weights[:8] + bytes(44)))

    def test_cold_off_roster_and_frame_integrity(self):
        from tests.host.test_v0303_realtime_default import uart
        rows = [('SMP_BOOT_OK', 4, 15, 0), ('CYXIA_CONTROL_PLANE', 0, 0, 1),
                ('V0303_SIGNED_ATTACHMENT', 0, 0, 1), ('V040_SIGNED_ROLE_LOAD', 140, 5, 1),
                ('V020_SIGNED_BUSINESS_READY', 1, 14, 0), ('V020_SEC_D_BOOT_RECONCILE', 0, 0, 0),
                ('V0303_CPU0_GENERAL_PROGRESS', 1, 3, 0), ('V020_SIGNED_BUSINESS_PROGRESS', 1, 1, 1)]
        self.assertEqual(len(m1.check_boot(uart(rows))), 6)
        for bad in (uart(rows[:-1]), uart(rows[:5] + rows[6:]), uart(rows[:-2] + rows[-1:]), uart(rows + rows), uart(rows)[:-1],
                    uart(rows + [('V020_SIGNED_CONTROL_READY', 1, 1, 1)]),
                    uart([rows[0], ('CYXIA_CONTROL_PLANE', 1, 1, 1)] + rows[2:])):
            with self.assertRaises(ValueError):
                m1.check_boot(bad)

    def test_workload_identity(self):
        workload = m1.workload()
        self.assertEqual(workload['input_sha256'],
                         'c785c28442b7681cf5889113cd9c9f235caba90e779d1d23fbedf5c7def1a500')
        self.assertEqual(workload['sources']['ports/control-service/core-head.bin'],
                         'ef19da5656b663a1e1fabf9e25e48aaa4aae87aa7a69988451fa77c9f85e3365')
        self.assertEqual(workload['reference_packed'], record()[5:8])

    def test_truncation_cannot_be_counted_as_success_or_cancel(self):
        raw = m1.WIRE.pack(*record())
        good, counts = m1.summarize_roots({'2': raw, '3': raw[:40]})
        self.assertEqual(set(good), {'2'})
        self.assertEqual(counts['roots_observed'], 1)
        self.assertEqual(counts['child']['correct'], 1)
        self.assertEqual(counts['child']['terminal_replay'], 1)
        self.assertIsNone(counts['file_reads_acked'])
        self.assertIsNone(counts['cancellation'])
        self.assertNotIn('child', m1.summarize_roots({'2': raw[:-1]})[1])

    def test_ordinary_profile(self):
        cfgs = {'cyxia_signed_resident', 'cyxia_business_package', 'cyxia_business_task_services',
                'cyxia_control_plane_disabled', 'cyxia_file_owner_package', 'cyxia_file_read_client',
                'cyxia_lifecycle_package_signature', 'cyxia_startup_catalog'}
        m1.check_profile(cfgs)
        for bad in (cfgs | {'cyxia_mobile_roots'}, cfgs | {'cyxia_business_realtime'},
                    cfgs - {'cyxia_control_plane_disabled'}, cfgs - {'cyxia_file_read_client'}):
            with self.assertRaises(ValueError):
                m1.check_profile(bad)
