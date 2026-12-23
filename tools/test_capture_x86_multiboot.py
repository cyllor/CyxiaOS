"""Bounded Multiboot evidence parser controls; synthetic HOST inputs only."""
import struct
import unittest

from tools.capture_x86_multiboot import (MAGIC, RAM_BYTES, decode_map, entry_address,
                                        entry_registers, map_location)


def record(start, size, kind=1, extra=b""):
    return struct.pack("<IQQI", 20 + len(extra), start, size, kind) + extra


def header(address=0x8000, length=24, flags=1 << 6):
    raw = bytearray(88)
    struct.pack_into("<I", raw, 0, flags)
    struct.pack_into("<II", raw, 44, length, address)
    return bytes(raw)


class MultibootCaptureTests(unittest.TestCase):
    def test_sparse_map_keeps_reserved_and_extended_records(self):
        rows = decode_map(record(0, 0x9F000) + record(0x9F000, 0x61000, 2) +
                          record(0x100000, 0x100000, extra=b"test") +
                          record(0x400000, 0x100000) + record(0xFFFC0000, 0x40000, 2))
        self.assertEqual([(r["start"], r["end"], r["type"]) for r in rows],
                         [(0, 0x9F000, 1), (0x9F000, 0x100000, 2),
                          (0x100000, 0x200000, 1), (0x400000, 0x500000, 1),
                          (0xFFFC0000, 0x100000000, 2)])
        self.assertEqual(rows[2]["payload_bytes"], 24)

    def test_header_location(self):
        self.assertEqual(map_location(0x7000, header()), (0x8000, 24))

    def test_header_rejects_invalid_bounds(self):
        for raw in (header(0, 24), header(RAM_BYTES - 23, 24), header(0x7001, 24),
                    header(0x8000, 23), header(0x8000, 4097), header(flags=0),
                    header(flags=(1 << 6) | (1 << 31)), header()[:-1]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                map_location(0x7000, raw)

    def test_map_rejects_invalid_records(self):
        good = record(0x100000, 4096)
        for raw in (good[:-1], good + b"x", record(0, 0), record(0, 4096, 0),
                    record((1 << 64) - 1, 1, 2), record(RAM_BYTES, 4096),
                    good + record(0x100FFF, 4096, 2), record(0, 4096, 2),
                    b"".join(record(i * 4096, 4096) for i in range(65))):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_map(raw)

    def test_exact_entry_and_boot_header(self):
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", elf, 18, 62)
        struct.pack_into("<Q", elf, 24, 0x100020)
        magic, flags = 0x1BADB002, 0x10003
        boot = struct.pack("<8I", magic, flags, (-magic - flags) & 0xFFFFFFFF,
                           0x100000, 0x100000, 0x200000, 0x300000, 0x100020)
        self.assertEqual(entry_address(elf, boot), 0x100020)
        with self.assertRaises(ValueError):
            entry_address(elf, boot + boot)

    def test_pre_paging_registers(self):
        raw = "EAX=%08x EBX=00007000\nEIP=00100020\nCR0=00000011\nCS =0008 00000000 ffffffff\n" % MAGIC
        self.assertEqual(entry_registers(raw, 0x100020)["header_pa"], 0x7000)
        for bad in (raw.replace("00100020", "00100021"),
                    raw.replace("00000011", "80000011"), raw.replace("00007000", "00000000"),
                    raw.replace("2badb002", "2badb003"), raw.replace("CS =0008 00000000", "CS =0008 00000001"),
                    raw + "EIP=00100020\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                entry_registers(bad, 0x100020)
