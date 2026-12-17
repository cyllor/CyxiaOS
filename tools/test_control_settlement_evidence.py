import json
from pathlib import Path
import struct
import sys
import unittest
import verify_domains as verifier
import test_verify_domains as fixtures
from test_verify_domains import encode


class ControlSettlementEvidenceTests(unittest.TestCase):
    def bank(self):
        w = [0] * 64
        w[:2] = [0x4359435345540001, 1]
        w[2:17] = [2,0,42,7,0,10_000_000,13_000_000,2_500_000,3_000_000,
                   2_500_000,3_000_000,2_500_000,3_000_000,1,6]
        return w

    def test_control_failure_survives_task_quarantine_and_final_export(self):
        guest = {}
        snapshot = fixtures.EvidenceParserTests().snapshot(overrun=True)
        snapshot['CONTROL_SETTLEMENT_EVIDENCE'] = encode(self.bank())
        snapshot['GOVERNANCE_V13_EVIDENCE'] = encode([0]*16)
        snapshot['GOVERNANCE_RUNTIME_V13_EVIDENCE'] = encode([0]*64)
        with self.assertRaisesRegex(ValueError, 'overrun/quarantine'):
            verifier.refresh_snapshot(guest,snapshot)
        self.assertEqual(guest.get('control_settlement_evidence'),self.bank())
        self.assertEqual(guest['control_settlements'][0]['actual_ns'],3_000_000)
        retained = verifier.retained_observation(guest)
        self.assertEqual(retained['control_settlement_evidence'],self.bank())
        self.assertEqual(retained['governance_runtime_evidence'],[0]*64)
        self.assertEqual(retained['governance_evidence'],[0]*16)
        verifier.refresh_snapshot(guest,fixtures.EvidenceParserTests().snapshot())
        self.assertIsNone(guest['control_settlement_evidence'])
        self.assertIsNone(guest['control_settlements'])

    def test_sticky_failure_rejects_an_older_healthy_task_snapshot(self):
        snapshot = fixtures.EvidenceParserTests().snapshot()
        snapshot['CONTROL_SETTLEMENT_EVIDENCE'] = encode(self.bank())
        with self.assertRaisesRegex(ValueError,'physical control settlement'):
            verifier.refresh_snapshot({},snapshot)

    def test_empty_is_not_a_failure_and_partial_is_not_a_complete_receipt(self):
        self.assertEqual(verifier.parse_control_settlements(encode([0]*64)),[])
        w=self.bank();w[2]=1
        rows=verifier.parse_control_settlements(encode(w))
        self.assertEqual(rows,[{'cpu':0,'complete':False}])
        w[0]=0
        with self.assertRaises(ValueError):
            verifier.parse_control_settlements(encode(w))

    def test_completed_row_is_bound_to_its_slot_credit_and_arithmetic(self):
        parsed=verifier.parse_control_settlements(encode(self.bank()))[0]
        self.assertEqual((parsed['cpu'],parsed['sequence'],parsed['reserved_ns']),(0,42,2_500_000))
        self.assertTrue(parsed['complete'])
        for index,value in [(0,1),(1,0),(3,1),(3,2),(4,0),(5,0),(6,1),(8,1),
                            (9,0),(11,1),(12,1),(13,1),(14,1),(15,0),(16,5),(63,1)]:
            with self.subTest(index=index):
                w=self.bank();w[index]=value
                with self.assertRaises(ValueError):
                    verifier.parse_control_settlements(encode(w))

    def test_governance_failure_keeps_raw_snapshot_deadline_and_bill(self):
        snapshot=fixtures.EvidenceParserTests().snapshot()
        w=[0]*64;w[48]=0x701;w[54:56]=[60_000_000,10_000_000]
        snapshot['GOVERNANCE_RUNTIME_V13_EVIDENCE']=encode(w)
        guest={}
        with self.assertRaisesRegex(ValueError,'governance runtime fault'):
            verifier.refresh_snapshot(guest,snapshot)
        kept=verifier.retained_observation(guest)
        self.assertIsNone(kept['governance_runtime'])
        self.assertEqual(kept['governance_runtime_evidence'],w)

    def two_slots(self):
        w = self.bank()
        w[1] = 2
        w[26:50] = w[2:26]
        w[27] = 2
        w[29] = 8
        return w

    def test_same_sequence_in_two_slots_preserves_distinct_identity(self):
        rows = verifier.parse_control_settlements(encode(self.two_slots()))
        self.assertEqual(
            [(r['cpu'], r['sequence'], r['core_generation']) for r in rows],
            [(0, 42, 7), (2, 42, 8)])
        self.assertTrue(all(r['complete'] for r in rows))

    def test_partial_second_slot_cannot_supply_a_complete_identity(self):
        w = self.two_slots()
        w[26] = 1
        rows = verifier.parse_control_settlements(encode(w))
        self.assertEqual((rows[0]['cpu'], rows[0]['sequence'],
                          rows[0]['core_generation']), (0, 42, 7))
        self.assertEqual(rows[1], {'cpu': 2, 'complete': False})

    def test_second_slot_rejects_wrong_identity_or_completed_count(self):
        for index, value in [(27, 0), (27, 1), (28, 0), (29, 0), (1, 1)]:
            with self.subTest(index=index):
                w = self.two_slots()
                w[index] = value
                with self.assertRaises(ValueError):
                    verifier.parse_control_settlements(encode(w))

def verify_rust_producer_log(path):
    """Consume bytes emitted by the real Rust scheduler/diagnostic writer test."""
    marker = "CONTROL_SETTLEMENT_WORDS="
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    payloads = [line.split(marker, 1)[1] for line in lines if marker in line]
    check = unittest.TestCase()
    check.assertEqual(len(payloads), 1, "expected exactly one Rust evidence bank")
    words = json.loads(payloads[0])
    check.assertEqual(len(words), 64)
    check.assertTrue(all(type(w) is int and 0 <= w < 2**64 for w in words))
    data = encode(words)
    check.assertEqual(len(data), 512)
    rows = verifier.parse_control_settlements(data)
    check.assertEqual(rows, [{
        "cpu": 0, "sequence": words[4], "core_generation": 7, "window": 0,
        "started_ns": 0, "finished_ns": 2_500_001, "reserved_ns": 2_500_000,
        "actual_ns": 2_500_001, "control_prepaid_ns": 2_500_000,
        "control_actual_ns": 2_500_001, "physical_prepaid_ns": 2_500_000,
        "physical_actual_ns": 2_500_001, "flags": 1, "error": 6,
        "complete": True,
    }])
    wrong = words.copy()
    wrong[3] = 1
    with check.assertRaises(ValueError):
        verifier.parse_control_settlements(encode(wrong))
    partial = words.copy()
    partial[2] = 1
    check.assertEqual(verifier.parse_control_settlements(encode(partial)),
                      [{"cpu": 0, "complete": False}])
    print("Rust producer -> Python consumer: exact CPU0 receipt and two negative controls PASS")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--producer-log":
        verify_rust_producer_log(sys.argv[2])
    else:
        unittest.main()
