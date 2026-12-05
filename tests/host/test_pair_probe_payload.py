"""Bounded host diagnosis of the reference pair payload; not a guest execution."""
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / 'user/rust/services.rs'


def payload(index, round_number):
    return (index + round_number + 128 * (index // 256)) & 255


class PairProbePayload(unittest.TestCase):
    def test_fixture_uses_block_distinguishing_formula(self):
        source = SOURCE.read_text(encoding='utf-8')
        self.assertRegex(source, r'fn pair_probe_byte\(index: usize, round: usize\) -> u8\s*\{\s*\(index \+ round \+ 128 \* \(index / 256\)\) as u8\s*\}')
        self.assertEqual(source.count('pair_probe_byte(i, round)'), 3)
        self.assertNotIn('(i + round) as u8', source)
        self.assertIn('let mut bytes = [0u8; 512];', source)
        self.assertIn('for round in 0..32 {', source)

    def test_all_reference_blocks_and_rounds_distinguishable(self):
        blocks = set()
        for round_number in range(32):
            expected = bytes(payload(i, round_number) for i in range(512))
            first, second = expected[:256], expected[256:]
            self.assertNotEqual(first, second)
            blocks.update((first, second))
            for corrupted in (first + first, second + second, second + first):
                self.assertNotEqual(corrupted, expected)
            previous = bytes(payload(i, (round_number - 1) % 32) for i in range(512))
            self.assertNotEqual(previous, expected)
        self.assertEqual(len(blocks), 64)


if __name__ == '__main__':
    unittest.main()
