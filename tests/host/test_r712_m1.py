"""Host-only negative controls for the native M1 readback."""
import unittest

from tools import verify_r712_m1 as m1


def record():
    return [m1.MAGIC, 6, 10, 20, 2_000_020, *m1.expected(m1.MODEL.read_bytes()),
            21, 1, 36, 4096, 1, 3, 0, 2_000_030]


class M1(unittest.TestCase):
    def test_worker_receipts_are_not_inferred_from_offers(self):
        # A second worker has entered, but has not returned or been debited.
        words = [4, 1, 2, 1, 9, 1, 1, 0, 9, 1, 0, 0, 1800, 320, 0, 90, 0, 0, 0, 1, 3]
        words += [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0]
        probe = m1.handoff_probe(m1.HANDOFF.pack(*words))
        self.assertEqual(probe['outstanding'], 1)
        self.assertEqual(probe['actor_cpu_ns'], [1800, 320, 0, 90])
        self.assertEqual(probe['local_settled'], 3)
        self.assertEqual(probe['settled'], 2)
        for index, value in ((0, 2), (1, 3), (2, 0), (3, 3), (4, 1),
                             (9, 2), (9, 0), (16, 1), (13, 0), (19, 2), (26, 9), (32, 2), (22, 2), (33, 2), (34, 1)):
            invalid = words.copy()
            invalid[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                m1.handoff_probe(m1.HANDOFF.pack(*invalid))
        with self.assertRaises(ValueError):
            m1.handoff_probe(bytes(m1.HANDOFF.size - 8))

    def test_ipc_requires_worker_effect_and_matching_ack(self):
        from tools.r712_role_ipc import finished, validate
        good = [(6, 8, 0, 8), (7, 8, 0, 6)]
        handoff = dict(ipc_successes=[0, 2, 0, 0], payload_sends=[0, 2, 0, 0])
        self.assertTrue(finished(good))
        self.assertFalse(finished([good[0], (7, 7, -13, 6)]))
        self.assertTrue(finished([(6, 4, -12, 5), (7, 3, 0, 6)]))
        self.assertEqual(validate(good, handoff)['acknowledged'], 8)
        for n in (0, 3, 9):
            with self.assertRaises(ValueError):
                validate(good, dict(handoff, payload_sends=[0, n, 0, 0]))
        for receiver in ((7, 7, 0, 6), (7, 8, 0, 8), (7, 9, 0, 6), (7, 8, -1, 6)):
            with self.assertRaises(ValueError):
                validate([good[0], receiver], handoff)
        with self.assertRaises(ValueError):
            validate([(6, 8, -12, 8), good[1]], handoff)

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

    def test_ready_waits_for_both_progress_reports_but_stops_on_failure(self):
        words = [tuple(record()) for _ in range(4)]
        events = [('V0303_CPU0_GENERAL_PROGRESS', 1, 0, 0),
                  ('V020_SIGNED_BUSINESS_PROGRESS', 1, 1, 0)]
        self.assertFalse(m1.capture_ready(words, events))
        events.append(('V020_SIGNED_BUSINESS_PROGRESS', 1, 1, 1))
        self.assertFalse(m1.capture_ready(words, events[1:]))
        self.assertTrue(m1.capture_ready(words, events))
        words[3] = (m1.MAGIC, 2, *words[3][2:])
        self.assertFalse(m1.capture_ready(words, events))
        words[3] = (*words[3][:14], 1, 0)
        self.assertTrue(m1.capture_ready(words, []))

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
