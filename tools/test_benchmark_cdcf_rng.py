import unittest

import benchmark_cdcf_rng as bench


class PairedEntropyCost(unittest.TestCase):
    def setUp(self):
        self.lines = ['CDCF_BENCH count=64 bytes=256 pmu=1 object=3200 dma=77824',
                      *(f'CDCF_SAMPLE i={i} ns={i + 1} cycles={2 * (i + 1)}' for i in range(64)),
                      'CDCF_COPIES bytes=65536',
                      'CDCF_QUEUE sent=64 done=64 bells=32 errors=0 pending=0 inflight=8']
        self.device = dict(status='PASS', confirmed_cpus=15, confirmed_dma=7,
                           rng_backend_return_lengths=[256] * 64)

    def test_quantiles_and_actual_bytes_and_cycles_per_read(self):
        batch = bench.read_sample('\n'.join(self.lines), self.device)
        total = bench.summarize([batch, batch])
        self.assertEqual(total['samples'], 128)
        self.assertEqual(total['latency_ns'], dict(p50=32, p95=61, p99=64))
        self.assertEqual(total['guest_pmu_cycles_per_read'], 65)
        self.assertEqual(total['bytes_per_second'], 256 * 64 * 10**9 // sum(range(1, 65)))
        self.assertEqual(total['doorbells'], 64)

    def test_port_reads_four_small_descriptors_and_observes_both_payload_copies(self):
        raw = '\n'.join(self.lines).replace('bytes=65536', 'bytes=32768').replace('sent=64 done=64', 'sent=256 done=256').replace('inflight=8', 'inflight=1')
        device = {**self.device, 'mode': 'port-rust-rng', 'rng_backend_return_lengths': [64] * 256}
        batch = bench.read_sample(raw, device)
        self.assertEqual((batch['completed_reads'], batch['completed_descriptors'], batch['payload_copy_bytes']), (64, 256, 32768))
        with self.assertRaises(ValueError):
            bench.read_sample(raw.replace('bytes=32768', 'bytes=65536'), device)

    def test_cannot_use_missing_reordered_duplicate_or_unmeasured_samples(self):
        for index, line in [(1, ''), (1, self.lines[2]), (2, self.lines[1]),
                            (1, 'CDCF_SAMPLE i=0 ns=0 cycles=2'),
                            (1, 'CDCF_SAMPLE i=0 ns=1 cycles=0'),
                            (0, self.lines[0].replace('pmu=1', 'pmu=0'))]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                rows = self.lines.copy()
                rows[index] = line
                bench.read_sample('\n'.join(rows), self.device)

    def test_queue_device_and_completed_lengths_are_independent_inputs(self):
        for src, bad in [('sent=64', 'sent=63'), ('done=64', 'done=63'), ('bells=32', 'bells=65'),
                         ('errors=0', 'errors=1'), ('pending=0', 'pending=1'), ('inflight=8', 'inflight=0')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.read_sample('\n'.join(self.lines).replace(src, bad), self.device)
        for change in [dict(status='FAIL'), dict(confirmed_dma=3), dict(confirmed_cpus=7),
                       dict(rng_backend_return_lengths=[256] * 63), dict(rng_backend_return_lengths=[128] * 64)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.read_sample('\n'.join(self.lines), {**self.device, **change})

    def test_unavailable_pmu_remains_null_and_cannot_mix_with_counted_runs(self):
        import re
        data = '\n'.join(self.lines)
        raw = re.sub(r'cycles=\d+', 'cycles=0', data.replace('pmu=1', 'pmu=0'))
        missing = bench.read_sample(raw, self.device)
        self.assertIsNone(bench.summarize([missing])['guest_pmu_cycles_per_read'])
        with self.assertRaises(ValueError):
            bench.summarize([missing, bench.read_sample(data, self.device)])
