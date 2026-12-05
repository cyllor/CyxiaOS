"""Bounded host diagnosis of the reference pair payload; not a guest execution."""
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / 'user/rust/services.rs'


def payload(index, round_number):
    pair = index // 2
    return pair if index % 2 == 0 else pair ^ round_number ^ 0xA5


class PairProbePayload(unittest.TestCase):
    def test_fixture_uses_block_distinguishing_formula(self):
        source = SOURCE.read_text(encoding='utf-8')
        self.assertIn('let pair = (index / 2) as u8;', source)
        self.assertRegex(source, r'if index % 2 == 0\s*\{\s*pair\s*\}\s*else\s*\{\s*pair \^ \(round as u8\) \^ 0xa5\s*\}')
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


    def test_aligned_fragments_unique_across_all_positions_and_rounds(self):
        rounds = [bytes(payload(i, r) for i in range(512)) for r in range(32)]
        for size in (2, 4, 8, 16, 32, 64, 128, 256, 512):
            with self.subTest(size=size):
                chunks = [data[i:i + size] for data in rounds
                          for i in range(0, 512, size)]
                self.assertEqual(len(set(chunks)), len(chunks))

    def test_adjacent_duplicate_swap_and_stale_fragments(self):
        for r in range(32):
            data = bytes(payload(i, r) for i in range(512))
            stale = bytes(payload(i, (r - 1) % 32) for i in range(512))
            for size in (2, 4, 8, 16, 32, 64, 128, 256):
                for i in range(0, 512 - size, size):
                    a, b = data[i:i + size], data[i + size:i + 2 * size]
                    with self.subTest(round=r, size=size, offset=i):
                        self.assertNotEqual(a, b)
                        for pair in (a + a, b + b, b + a):
                            self.assertNotEqual(pair, a + b)
                        self.assertNotEqual(a, stale[i:i + size])
                self.assertNotEqual(data[-size:], stale[-size:])


if __name__ == '__main__':
    unittest.main()
