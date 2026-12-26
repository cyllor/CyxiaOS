"""Stopped wait metadata host controls; no native verdict evidence."""
from pathlib import Path
from types import SimpleNamespace
import hashlib
import struct
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from settlement_wait_attribution import (MAGIC, SIZE, SYMBOL, discover, decode_raw,
                                         capture_wait_attribution)


def elf(*, flags=6, extent=SIZE, kind=0x11, absent=False, duplicate=False,
        bad_align=False, alias_pa=None, duplicate_load=False):
    raw = bytearray(1024)
    strings = b"\0" + (b"other" if absent else SYMBOL.encode("ascii")) + b"\0"
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01".ljust(16, b"\0"),
                     2, 183, 1, 0x1000, 64, 768, 0, 64, 56,
                     2 if alias_pa is not None or duplicate_load else 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    if alias_pa is not None:
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, 6, 0, 0x4000, alias_pa, 0, 8, 8)
    elif duplicate_load:
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    struct.pack_into("<IBBHQQ", raw, 216, 1, kind, 0, 1, 0x1040 + int(bad_align), extent)
    if duplicate:
        struct.pack_into("<IBBHQQ", raw, 240, 1, kind, 0, 1, 0x1040, extent)
    raw[320:320 + len(strings)] = strings
    struct.pack_into("<IIQQQQIIQQ", raw, 832, 0, 8, 3, 0x1000, 0, 2048, 0, 0, 8, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 896, 0, 2, 0, 0, 192, 24 * (3 if duplicate else 2), 3, 1, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", raw, 960, 0, 3, 0, 0, 320, len(strings), 0, 0, 1, 0)
    return bytes(raw)


def row(aborted=False):
    phases = [0] * 30 if aborted else [v for i in range(6) for v in
             (100 + i*10, 20+i, 101+i*10, 0x1000+i*4, 3)]
    return [200, 99, 19, 2, *phases, 170, 27, 8, 1, 2, 1, int(aborted), 3]


def observation(aborted=False):
    r = row(aborted)
    return struct.pack("<92Q", MAGIC, 1, 2, 1, 1, 0, 0, 0, *r, *r)


class WaitAttributionControls(unittest.TestCase):
    def test_exact_object_and_overlaps(self):
        self.assertEqual(discover(elf()), {"va":0x1040,"pa":0x2040,"size":SIZE})
        self.assertIsNone(discover(elf(absent=True)))
        self.assertIsNotNone(discover(elf(alias_pa=0x2400)))
        for kw in ({"flags":7},{"flags":4},{"extent":8},{"kind":0x12},{"duplicate":True},
                   {"bad_align":True},{"alias_pa":0x203c},{"alias_pa":0x2040},
                   {"alias_pa":0x231c},{"duplicate_load":True}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                discover(elf(**kw))

    def test_actual_layout_and_aborted(self):
        r = decode_raw(observation())
        self.assertEqual(r["capture_status"], "PUBLISHED_NON_AUTHORITATIVE")
        self.assertEqual(r["latest"]["actual_cpu_tick_delta"],8)
        self.assertFalse(r["latest"]["clock_uncertain"])
        self.assertEqual(r["latest"]["phases"]["wfi_returned"]["wall_before_ns"],110)
        self.assertEqual(r["latest"],r["maximum"])
        self.assertTrue(decode_raw(observation(True))["latest"]["aborted"])
        self.assertEqual(decode_raw(bytes(SIZE))["capture_status"],"UNRECORDED_NOT_PROOF")

    def test_invalid_publication_and_fields(self):
        baseline=list(struct.unpack("<92Q",observation()))
        for at,value in ((0,0),(1,2),(2,3),(3,2),(4,2),(5,1),
                         (11,4),(44,9),(50,201)):
            s=baseline.copy();s[at]=value
            with self.subTest(at=at),self.assertRaises(ValueError):
                decode_raw(struct.pack("<92Q",*s))
        with self.assertRaises(ValueError):
            decode_raw(observation()[:-1])

    def test_present_phase_requires_pc_but_clock_regression_is_uncertain(self):
        words=list(struct.unpack("<92Q",observation()))
        for offset in (8,50):
            words[offset+7]=0
        with self.assertRaisesRegex(ValueError,"missing PC"):
            decode_raw(struct.pack("<92Q",*words))
        words=list(struct.unpack("<92Q",observation()))
        for offset in (8,50):
            words[offset+9]=98  # clock regression in second phase
            words[offset+13]=2  # retained IRQ count, not a rejection
        result=decode_raw(struct.pack("<92Q",*words))
        self.assertTrue(result["latest"]["clock_uncertain"])
        self.assertEqual(result["latest"]["phases"]["wfi_returned"]["irq_count"],2)

    def capture(self, raw, *, running=False, expired=False, absent=False):
        calls=[]
        qmp=SimpleNamespace(deadline=time.monotonic()+(-1 if expired else 30),
                            execute=lambda name:(calls.append(name) or {"running":running}))
        deadline=qmp.deadline
        def capture(filename,loc):
            calls.append(filename);self.assertEqual(loc["size"],SIZE);return raw
        result,errors=capture_wait_attribution(elf(absent=absent),qmp,capture)
        self.assertEqual(qmp.deadline,deadline)
        self.assertFalse(result["authoritative"]);self.assertFalse(result["ledger_split_proof"])
        return result,errors,calls

    def test_optional_capture_controls(self):
        good,errors,calls=self.capture(observation())
        self.assertEqual(errors,{})
        self.assertEqual(calls,["query-status","failure-settlement-wait-attribution.bin"])
        self.assertEqual(good["raw"]["sha256"],hashlib.sha256(observation()).hexdigest())
        partial,errors,calls=self.capture(b"partial")
        self.assertTrue(errors);self.assertEqual(partial["capture_status"],"INCOMPLETE")
        self.assertFalse(partial["raw"]["complete"]);self.assertEqual(partial["raw"]["bytes"],7)
        for kw in ({"running":True},{"expired":True},{"absent":True}):
            r,errors,calls=self.capture(observation(),**kw)
            self.assertNotIn("raw",r); self.assertNotIn("latest",r)
            self.assertEqual(calls,["query-status"] if kw.get("running") else [])

    def test_shared_allowance_expires_after_raw_no_decode(self):
        calls=[]
        qmp=SimpleNamespace(deadline=10,execute=lambda name:(calls.append(name) or {"running":False}))
        with patch("settlement_wait_attribution.time.monotonic",side_effect=[0,0,0,10]):
            r,errors=capture_wait_attribution(elf(),qmp,lambda name,loc:observation())
        self.assertEqual(qmp.deadline,10); self.assertTrue(errors)
        self.assertTrue(r["raw"]["complete"]); self.assertNotIn("latest",r)

    def test_failure_only_hook_after_all_existing_captures(self):
        source=(ROOT/"tools/v0303_linux_process_fixture.py").read_text()
        start=source.index("def stop_snapshot():")
        end=source.index("def failure_snapshot(",start)
        body=source[start:end]
        self.assertLess(body.index("capture_scratch_first_error("),body.index("capture_wait_attribution("))
        self.assertLess(body.index("capture_wait_attribution("),body.index("qmp.deadline = previous"))
        self.assertEqual(body.count("qmp.deadline = time.monotonic() + 5.0"),1)
        self.assertEqual(source.count("capture_wait_attribution("),1)
