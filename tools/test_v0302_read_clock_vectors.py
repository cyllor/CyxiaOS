"""Independent F04 read_clock register and result check for the legacy ABI v3."""

from pathlib import Path
from struct import Struct
import unittest


VECTORS = Path(__file__).with_name("fixtures") / "v0302-g1-read-clock-v3.tsv"
ARGUMENTS = Struct("<6Q")
RESULT = Struct("<q")


def judge(abi, esr, syscall, args, ticks, frequency, admitted):
    if (abi, esr, syscall) != (3, 0x56000000, 4):
        return "format", RESULT.pack(-2)
    if not admitted:
        return "auth", RESULT.pack(-1)
    if any(ARGUMENTS.unpack(args)):
        return "format", RESULT.pack(-2)
    if frequency == 0:
        return "clock-invalid", None
    ns = ticks * 1_000_000_000 // frequency
    if ns >= 1 << 63:
        return "clock-overflow", None
    return "return", RESULT.pack(ns)


class ReadClockVectors(unittest.TestCase):
    def test_legacy_vectors(self):
        names = set()
        for row in VECTORS.read_text(encoding="utf-8").splitlines():
            if row.startswith("#"):
                continue
            name, abi, esr, number, args, ticks, freq, admitted, verdict, x0 = row.split("\t")
            with self.subTest(name=name):
                self.assertNotIn(name, names)
                names.add(name)
                self.assertIn(admitted, {"0", "1"})
                self.assertEqual(
                    judge(int(abi), int(esr, 16), int(number, 16), bytes.fromhex(args),
                          int(ticks), int(freq), admitted == "1"),
                    (verdict, None if x0 == "-" else bytes.fromhex(x0)),
                )
        self.assertEqual(len(names), 20)


if __name__ == "__main__":
    unittest.main()
