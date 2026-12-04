"""Fixed v1 discovery-capture vectors for the offline artifact reader."""

import struct
import unittest

from decode_discovery import decode


# Former DISCOVERY_EVIDENCE bank: 64 little-endian u64 words.
PUBLISHED_V1 = struct.pack(
    "<64Q",
    2, 0x4359444953433031, 1, 1, 1, 5,  # publication, format, boot, epoch, observation time
    1, 1, 1, 1, 0, 1, 1, 1,             # announcement, receive and candidate counters
    1, 1, 2, 0x0A2A0002, 8443, 0,       # attempt, candidate, received time, peer endpoint
    1, 0x0707070707070707, 0x0707070707070707,  # sent time and nonce
    *([0x0101010101010101] * 4),          # local NodeID
    *([0x0202020202020202] * 4),          # peer NodeID
    *([0x0909090909090909] * 2),          # received nonce
    *([0x0202020202020202] * 4),          # selected NodeID
    3, 2, 0x0A2A0001, 40001, 2000,        # selected time, TCP state, local endpoint, next time
    *([0] * 22),
)


class DiscoveryDecoderTests(unittest.TestCase):
    def test_historical_bank_decodes_only_public_candidate_state(self):
        result = decode(PUBLISHED_V1, boot=1)
        self.assertTrue(result["present"])
        self.assertEqual(result["transport_state"], "established")
        self.assertEqual(result["local_ipv4"], "10.42.0.1")
        self.assertEqual(result["last_sent_nonce"], "07" * 16)
        self.assertEqual(result["sent"], 1)
        self.assertEqual(result["selected"], {
            "attempt_generation": 1,
            "candidate_generation": 1,
            "received_ms": 2,
            "ipv4": "10.42.0.2",
            "port": 8443,
            "node": "02" * 32,
            "nonce": "09" * 16,
            "selected_ms": 3,
        })
        self.assertFalse(result["native_acceptance_verified"])
        self.assertFalse(result["complete_history"])

    def test_unpublished_interrupted_malformed_and_cross_boot_rejected(self):
        self.assertFalse(decode(bytes(512))["present"])
        with self.assertRaisesRegex(ValueError, "bank size"):
            decode(PUBLISHED_V1[:-1], boot=1)
        for index, value in [
            (0, 1), (1, 0), (2, 2), (3, 2), (7, 2), (11, 9), (12, 5),
            (13, 5), (17, 0), (18, 0), (38, 9), (63, 1),
        ]:
            malformed = bytearray(PUBLISHED_V1)
            struct.pack_into("<Q", malformed, index * 8, value)
            with self.subTest(index=index), self.assertRaises(ValueError):
                decode(malformed, boot=1)


if __name__ == "__main__":
    unittest.main()
