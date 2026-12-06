import unittest

from verify_cdcf_pci_recovery import verify_block_stats


class BlockStatsTests(unittest.TestCase):
    def setUp(self):
        self.before = dict(rd_operations=3, wr_operations=0, wr_bytes=0,
                           flush_operations=0, failed_flush_operations=0,
                           failed_wr_operations=0, failed_rd_operations=0)
        self.verified = dict(self.before, rd_operations=6, wr_operations=1,
                             wr_bytes=512, failed_flush_operations=1)

    def test_single_failed_payload_barrier_with_read_only_verification(self):
        verify_block_stats(self.before, self.verified, dict(self.verified), 440, 310)

    def test_replayed_flush_missing_error_extra_write_and_missing_reads_rejected(self):
        for change in [dict(flush_operations=1), dict(failed_flush_operations=0),
                       dict(wr_operations=2), dict(wr_bytes=1024), dict(rd_operations=5),
                       dict(failed_rd_operations=1), dict(failed_wr_operations=1)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                mutated = dict(self.verified, **change)
                verify_block_stats(self.before, mutated, mutated, 440, 310)

    def test_read_only_operator_checkpoint_cannot_publish_io(self):
        with self.assertRaises(ValueError):
            verify_block_stats(self.before, self.verified,
                               dict(self.verified, failed_flush_operations=2), 440, 310)
