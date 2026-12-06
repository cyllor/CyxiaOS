import unittest

from verify_cdcf_irq import check_trace, storm_records


def wave(cpu, mask):
    def dist(action, address, width, value):
        return f"gic_dist_{action} dist {action} at {address:#010x} size {width}: {value:#010x}"

    return [
        dist("write", 0x84d, 1, mask), dist("read", 0x84d, 1, mask),
        dist("write", 0x108, 4, 0x2000),
        "virtio_rng_pushed rng 0xaa: 256 bytes pushed",
        f"gic_set_irq irq 77 level 1 cpumask 0xff target {mask:#x}",
        f"gic_acknowledge_irq cpu {cpu} acknowledged irq 77",
        dist("write", 0x188, 4, 0x2000),
        f"gic_cpu_write cpu {cpu} iface write at 0x00000010 0x0000004d",
        "memory_region_ops_write cpu 0 mr 0xaa addr 0xa003a64 value 0x1 size 4 name 'virtio-mmio'",
        f"gic_set_irq irq 77 level 0 cpumask 0xff target {mask:#x}",
    ]


class IrqTrace(unittest.TestCase):
    def test_storm_requires_a_single_level_and_every_real_mask_and_eoi(self):
        first, second = wave(0, 4), wave(1, 1)
        repeated = [first[2], *first[5:8]]
        captured = first[:8] + repeated * 999 + first[8:] + second
        check_trace(captured, 77, 0xa003a00, [4, 1], boot_arrivals=1000)
        for change in (captured[:12] + captured[16:], captured[:8] + [first[9], first[4]] + captured[8:],
                       captured[:9] + captured[10:12] + [captured[9]] + captured[12:]):
            with self.assertRaises(ValueError):
                check_trace(change, 77, 0xa003a00, [4, 1], boot_arrivals=1000)

    def test_storm_clock_window_and_quiet_boundary(self):
        rows = [b"CDCF_SPI_STORM a=77 b=1030 c=1", b"CDCF_SPI_WINDOW a=101 b=199 c=1000",
                b"CDCF_SPI_QUIET a=1000 b=1 c=1"]
        self.assertEqual(storm_records(rows, 77)["boot_arrivals"], 1030)
        for idx, old, new in ((1, b"199", b"200"), (1, b"1000", b"999"), (2, b"1000", b"999"),
                              (2, b"c=1", b"c=2"), (0, b"1030", b"999")):
            with self.assertRaises(ValueError):
                storm_records(rows[:idx] + [rows[idx].replace(old, new)] + rows[idx + 1:], 77)

    def test_device_readback_target_ack_and_eoi_must_match_each_wave(self):
        first, second = wave(0, 4), wave(1, 1)
        verify = lambda rows: check_trace(rows, 77, 0xa003a00, [4, 1])
        verify(first + second)
        for idx in range(len(second)):
            with self.subTest(missing=second[idx]), self.assertRaises(ValueError):
                verify(first + second[:idx] + second[idx + 1:])
        for idx, line in ((1, first[1]), (4, first[4]), (5, first[5]), (7, first[7]),
                          (8, second[8].replace("0xa003a64", "0xa003c64"))):
            with self.subTest(replaced=idx), self.assertRaises(ValueError):
                verify(first + second[:idx] + [line] + second[idx + 1:])
        with self.assertRaises(ValueError):
            verify(first + ["gic_dist_write dist write at 0x00000208 size 4: 0x00002000"] + second)
        with self.assertRaises(ValueError):
            verify(first + second[:5] + [second[7], *second[5:7], *second[8:]])


if __name__ == "__main__":
    unittest.main()
