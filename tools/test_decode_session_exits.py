import struct
import unittest

from decode_session_exits import decode_session_exits


# Accepted stopped-bank vector from the historical session-exit producer.
def historical_snapshot(latest):
    words = [0] * 512
    words[0] = 0x435958554E493031
    words[1] = 7
    words[6] = 201
    words[30] = 2
    words[432:440] = (6, 0x4359584558495431, 1, 1, 2, 1, 2, 0)
    words[440:452] = (1, 7, 1, 1, 2000, 12, 0x4001, 5, 2, 0, 500, 4)
    words[464:476] = (1, 7, 1, 2, 4000, 12, 0x4001, 5, 2, 1, 2500, 4)
    words[488:500] = latest
    return struct.pack('<512Q', *words)


class SessionExitDecoderTests(unittest.TestCase):
    snapshot = historical_snapshot((1, 7, 2, 3, 6000, 12, 0x4001, 5, 2, 1, 4500, 4))
    clock_regression_snapshot = historical_snapshot((1, 7, 2, 3, 3000, 6, 0x1004, 8, 2, 1, 4500, 4))
    activity_snapshot = historical_snapshot((2, 7, 2, 3, 6000, 10, 0x3003, 9, 2, 1, 4500, 4))

    def decode(self, data=None, **kwargs):
        return decode_session_exits(self.snapshot if data is None else data,
                                   boot=kwargs.get('boot', 7), service_generation=kwargs.get('service_generation', 2))

    def test_historical_snapshot_keeps_original_and_latest_with_event_overflow(self):
        result = self.decode()
        self.assertEqual(result['counts'], {'unauthenticated': 1, 'authenticated': 2})
        self.assertEqual(result['first_authenticated']['service_generation'], 1)
        self.assertEqual(result['latest_authenticated']['service_generation'], 2)
        self.assertEqual(result['latest_authenticated']['reason'], 'driver_tick')
        self.assertEqual(result['latest_authenticated']['result'], 'driver_idle_timeout')
        self.assertFalse(result['ordinary_events_complete'])
        self.assertFalse(result['complete_session_history'])
        self.assertFalse(result['native_pass'])

    def test_malformed_and_cross_generation_evidence_rejected(self):
        for index, value in [(432, 5), (433, 0), (434, 2), (435, 0), (438, 3), (439, 1),
                             (440, 9), (441, 8), (442, 3), (445, 99), (446, 999), (447, 99),
                             (449, 99), (463, 1)]:
            words = list(struct.unpack('<512Q', self.snapshot))
            words[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.decode(struct.pack('<512Q', *words))
        for kwargs in [dict(boot=8), dict(service_generation=1), dict(service_generation=3)]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.decode(**kwargs)
        with self.assertRaises(ValueError):
            self.decode(self.snapshot[:-1])
        with self.assertRaises(ValueError):
            self.decode(bytes(4096))

    def test_historical_clock_regression_preserves_latest_exit(self):
        try:
            result = self.decode(self.clock_regression_snapshot)
        except ValueError as error:
            self.fail(f'producer-accepted clock regression must decode: {error}')
        self.assertEqual(result['counts'], {'unauthenticated': 1, 'authenticated': 2})
        self.assertEqual(result['first_authenticated']['ms'], 4000)
        latest = result['latest_authenticated']
        self.assertEqual((latest['ms'], latest['last_rx_ms']), (3000, 4500))
        self.assertEqual((latest['reason'], latest['result'], latest['origin']),
                         ('tls_pump', 'tls_clock', 'runtime'))
        self.assertEqual((latest['boot'], latest['service_generation'], latest['connection_epoch']), (7, 2, 3))
        self.assertFalse(result['ordinary_events_complete'])
        self.assertFalse(result['complete_session_history'])
        self.assertFalse(result['native_pass'])

        # Regressed last_rx remains invalid for a non-Clock result; accepting
        # this slot must not relax individual record validation.
        words = list(struct.unpack('<512Q', self.clock_regression_snapshot))
        words[432 + 56 + 6] = 0x4001
        with self.assertRaisesRegex(ValueError, 'malformed session-exit record'):
            self.decode(struct.pack('<512Q', *words))

    def test_v2_activity_origin_preserves_v1_bounds_and_original_broker_error(self):
        result = self.decode(self.activity_snapshot)
        self.assertEqual(result['first_authenticated']['record_version'], 1)
        record = result['latest_authenticated']
        self.assertEqual(record['record_version'], 2)
        self.assertEqual((record['reason'], record['result'], record['origin']),
                         ('plaintext_ingest', 'broker_failed', 'activity_admission'))
        for version, origin in ((1, 9), (2, 10), (3, 9)):
            words = list(struct.unpack('<512Q', self.activity_snapshot))
            words[432 + 56] = version
            words[432 + 56 + 7] = origin
            with self.subTest(version=version, origin=origin), self.assertRaises(ValueError):
                self.decode(struct.pack('<512Q', *words))


if __name__ == '__main__':
    unittest.main()
