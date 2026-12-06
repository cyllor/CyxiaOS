import unittest

from verify_cdcf_media_cut import check_schedule, torn_sector


class MediaCutTests(unittest.TestCase):
    def test_tear_requires_both_old_and_new_bytes_in_same_sector(self):
        old, new = bytes(512), bytes([1]) * 512
        self.assertEqual(torn_sector(old, new), new[:256] + old[256:])
        for first, second in [(old, old), (old, new[:256] + old[256:]),
                              (old, old[:256] + new[256:]), (old[:-1], new)]:
            with self.subTest(), self.assertRaises(ValueError):
                torn_sector(first, second)

    def test_check_both_barriers_and_original_write_sectors(self):
        right = [(1, 393728, 512), (1, 394240, 512), (3, 0, 0),
                 (1, 393216, 512), (3, 0, 0)]
        self.assertEqual(check_schedule(right, 650), [3, 5])
        for sequence in [right[1:], right[:-1], right[:2] + right[3:],
                         [right[1], right[0], *right[2:]], right[:4] + [right[3], right[4]]]:
            with self.subTest(sequence=sequence), self.assertRaises(ValueError):
                check_schedule(sequence, 650)
