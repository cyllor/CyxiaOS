import struct
import unittest

from verify_v020_panic_stop import HEADER, MAGIC, PAGE, ROW, SGI, validate_record
from verify_v020_resident import verify_boot_topology


class ResidentTopologyEvidence(unittest.TestCase):
    def test_single_cpu_has_no_secondary_start(self):
        self.assertEqual(verify_boot_topology(["SMP_BOOT_OK a=1 b=1 c=0"], 1), 0)
        with self.assertRaises(ValueError):
            verify_boot_topology(["SMP_CPU_ON a=1 b=8 c=0", "SMP_BOOT_OK a=1 b=1 c=0"], 1)

    def test_sparse_secondary_ids_keep_exact_boot_order(self):
        first = "SMP_CPU_ON a=1 b=256 c=0"
        second = f"SMP_CPU_ON a=2 b={1 << 32} c=0"
        boot = "SMP_BOOT_OK a=3 b=7 c=0"
        self.assertEqual(verify_boot_topology([first, second, boot], 3), 2)
        for invalid in ([second, first, boot], [first, boot, second],
                        [first, "SMP_CPU_ON a=2 b=256 c=0", boot],
                        [first, second, "SMP_BOOT_OK a=3 b=3 c=0"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_boot_topology(invalid, 3)

    def test_stop_rows_bind_the_exact_online_mask(self):
        data = bytearray(PAGE)
        struct.pack_into("<11Q", data, 0, MAGIC, 1, 0x101, 3, 3, 0, 1,
                         100, 112, 1000, 4)
        # The SGI source is target bit 1, which is not CPU0's slot.
        struct.pack_into("<6Q", data, HEADER * 8, 0x100, 2, 0x101, 0x100, 103, 1023)
        struct.pack_into("<6Q", data, (HEADER + ROW) * 8, 9, 4, 0x101, 9, 110,
                         SGI | (1 << 10))
        report = validate_record(bytes(data), cpus=2)
        self.assertEqual((report["expected_mask"], report["sent_hardware_targets"]), (3, 4))
        with self.assertRaises(ValueError):
            validate_record(bytes(data))
        struct.pack_into("<Q", data, (HEADER + 2 * ROW) * 8, 17)
        with self.assertRaises(ValueError):
            validate_record(bytes(data), cpus=2)
