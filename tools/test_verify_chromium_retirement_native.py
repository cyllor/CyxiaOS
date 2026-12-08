"""Reject ASID retirement claims which lack matching architectural/owner evidence."""
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_chromium_retirement_native import (
    CASES, FRAME_ROW, HIGH, MAGIC, PAGE, PROBE_WORDS, REQUEST, SEED,
    USER_RX, USER_RW_NX, failure_diagnostics, validate_probe_instructions, validate_retirement_record,
)


def fixture(case=0, cpus=4):
    identity = {
        "case": case, "normal": 0x40201000, "empty": 0x40208000,
        "secondary_normal": 0x40207000,
        "code": 0x40600000, "stack_base": HIGH + 0x40F00000,
        "stack_top": HIGH + 0x41100000, "ram_mib": 1024,
    }
    metadata = 0x50000000
    addresses = [0x60000000 + PAGE * i for i in range(4)]
    mask, withheld = (1 << cpus) - 1, 1 << (cpus - 1)
    pending = mask ^ withheld
    full_ack, reclaimed = case in (0, 4), case == 0
    words = [0] * 512
    words[:50] = [
        MAGIC, 1, case, 10, cpus, mask, REQUEST, 0xA510, 7,
        addresses[0], 0xD0, 3, 1, metadata, 200000, 0, 0,
        pending, 4, 8, 0, mask if full_ack else pending, mask,
        4 if reclaimed else 0, 4 if reclaimed else 0,
        4 if reclaimed else 0, 4 if reclaimed else 0,
        200000 if reclaimed else 199996, 0, 0 if reclaimed else 4,
        1, 1, int(case in (2, 3)), SEED, identity["code"],
        0x400000, 0x401000, 0, 0, int(case == 4), 4, 199996,
        1, 1, 0, cpus - 1, 0, identity["empty"], 4,
        addresses[1] | 3,
    ]
    for cpu in range(cpus):
        at = 64 + cpu * 16
        words[at:at + 16] = [
            cpu, 1, SEED, 0x56000001, (0xD0 << 48) | addresses[0],
            identity["empty"], identity["normal"] if cpu == 0 else identity["secondary_normal"],
            REQUEST, 0xD0 << 48,
            100 + cpu * 2, 101 + cpu * 2, 0xB,
            REQUEST - int(case == 2 and cpu == cpus - 1),
            2 if case == 3 and cpu == cpus - 1 else 1, 1, 3,
        ]
        if case == 1 and cpu == cpus - 1:
            words[at + 7:at + 15] = [0] * 8
            words[at + 15] = 1
    pages, rows, aliases = [], [], []
    for i, pa in enumerate(addresses):
        old = 5 + i
        direct, sealed = pa | 0x0060000000000703, pa | 0x0060000000000783 if i < 3 else 0
        initial = identity["code"] | USER_RX if i == 2 else SEED if i == 3 else 0
        words[192 + i * 16:208 + i * 16] = [
            pa, (pa - 0x40000000) // PAGE, old, old + 1 if reclaimed else 0,
            metadata + (pa - 0x40000000) // PAGE * 40,
            direct, sealed, direct if reclaimed else sealed, 1, 1, 0,
            initial, int(reclaimed), int(reclaimed), int(reclaimed), 0,
        ]
        page = [0] * 512
        if not reclaimed:
            if i == 1:
                page[2] = addresses[2] | 3
            elif i == 2:
                page[:2] = [identity["code"] | USER_RX, addresses[3] | USER_RW_NX]
            elif i == 3:
                page[0] = SEED
        pages.append(struct.pack("<512Q", *page))
        row = ((0xFFFFFFFF, 0, 0, old + 1, 0, 0, 0, 0) if reclaimed else
               (0xA510, 27, 7, old, 0 if case == 4 else 1,
                int(i == 3) if case == 4 else 1, 0, 0))
        rows.append(FRAME_ROW.pack(*row))
        aliases.append(struct.pack("<Q", direct if reclaimed else sealed))
    fatal = [2, 16, HIGH + 0x41000000, 0, 0, 0, 0x57340000 + case]
    return {
        "identity": identity, "words": words, "fatal": fatal, "pages": pages,
        "rows": rows, "aliases": aliases, "cpus": cpus,
        "canonical_table": metadata, "cpu_affinities": list(range(cpus)),
    }


def validate(parts):
    return validate_retirement_record(
        struct.pack("<512Q", *parts["words"]), struct.pack("<7Q", *parts["fatal"]),
        parts["pages"], parts["rows"], parts["aliases"], parts["identity"],
        parts["cpus"], canonical_table=parts["canonical_table"],
        cpu_affinities=parts["cpu_affinities"],
    )


class NativeRetirementEvidenceTests(unittest.TestCase):
    def test_all_cases_bind_each_cpu_topology_and_reclamation_scope(self):
        for cpus in (1, 2, 4):
            for case in range(len(CASES)):
                with self.subTest(cpus=cpus, case=case):
                    result = validate(fixture(case, cpus))
                    self.assertEqual(result["scenario"], CASES[case])
                    self.assertEqual(result["reclaimed_pages"], 4 if case == 0 else 0)
                    self.assertFalse(result["cpu_stop_used_as_asid_ack"])
                    self.assertFalse(result["production_linux_retirement_proven"])

    def test_full_cpu_stop_cannot_complete_a_missing_or_stale_asid_receipt(self):
        for case in (1, 2, 3):
            parts = fixture(case)
            parts["words"][21] = parts["words"][22]
            with self.subTest(case=case), self.assertRaises(ValueError):
                validate(parts)

    def test_full_asid_ack_cannot_discharge_a_retained_data_pin(self):
        parts = fixture(4)
        result = validate(parts)
        self.assertEqual(result["accepted_ack_mask"], 15)
        self.assertEqual(result["retained_data_pin"], 1)
        self.assertEqual(result["reclaimed_pages"], 0)
        parts["rows"][3] = FRAME_ROW.pack(0xA510, 27, 7, 8, 0, 0, 0, 0)
        with self.assertRaises(ValueError):
            validate(parts)

    def test_readback_must_match_canonical_frame_identity_and_all_references(self):
        for case in range(5):
            for field in range(8):
                parts = fixture(case)
                row = list(FRAME_ROW.unpack(parts["rows"][1]))
                row[field] ^= 1
                parts["rows"][1] = FRAME_ROW.pack(*row)
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    validate(parts)

    def test_success_markers_cannot_substitute_for_zero_physical_pages(self):
        for frame in range(4):
            parts = fixture(0)
            page = bytearray(parts["pages"][frame]); page[2071] = 1
            parts["pages"][frame] = bytes(page)
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                validate(parts)

    def test_negative_cases_keep_exact_root_disconnect_and_remaining_page_bytes(self):
        for case in range(1, 5):
            for frame in range(4):
                parts = fixture(case)
                page = bytearray(parts["pages"][frame]); page[0] ^= 1
                parts["pages"][frame] = bytes(page)
                with self.subTest(case=case, frame=frame), self.assertRaises(ValueError):
                    validate(parts)

    def test_direct_aliases_cannot_be_writable_before_reference_retirement(self):
        for case in range(5):
            for frame in range(4):
                parts = fixture(case)
                descriptor, = struct.unpack("<Q", parts["aliases"][frame])
                parts["aliases"][frame] = struct.pack("<Q", descriptor ^ 0x80)
                with self.subTest(case=case, frame=frame), self.assertRaises(ValueError):
                    validate(parts)

    def test_record_cannot_redirect_canonical_memory_reads(self):
        for field, value in ((13, 0x51000000), (192, 0x60001000),
                             (193, 1), (196, 0x50000000), (208, 0x50000000)):
            parts = fixture(0); parts["words"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(parts)
        parts = fixture(0); parts["canonical_table"] += PAGE
        with self.assertRaises(ValueError):
            validate(parts)

    def test_architectural_probe_requires_exact_asid_root_and_ack_generation(self):
        for field in (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15):
            parts = fixture(0); parts["words"][64 + field] ^= 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(parts)

    def test_unknown_par_high_bits_are_not_interpreted_as_zero(self):
        parts = fixture(0)
        parts["words"][64 + 11] |= 0xA000000000000000
        self.assertEqual(validate(parts)["reclaimed_pages"], 4)

    def test_each_cpu_requires_its_exact_elf_bound_stopped_kernel_root(self):
        for cpus in (1, 2, 4):
            for case in range(len(CASES)):
                for cpu in range(cpus):
                    for replacement in ("secondary_normal" if cpu == 0 else "normal", "empty"):
                        parts = fixture(case, cpus)
                        parts["words"][64 + cpu * 16 + 6] = parts["identity"][replacement]
                        with self.subTest(cpus=cpus, case=case, cpu=cpu, root=replacement), self.assertRaises(ValueError):
                            validate(parts)

    def test_probe_ticks_have_real_order_and_missing_probe_has_no_receipt(self):
        for before, after in ((0, 1), (100, 99)):
            parts = fixture(0); parts["words"][73:75] = [before, after]
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                validate(parts)
        for field in range(7, 15):
            parts = fixture(1); parts["words"][64 + 3 * 16 + field] = 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(parts)

    def test_affinity_and_cpu_inventory_are_bound_to_stop_handshakes(self):
        parts = fixture(0); parts["cpu_affinities"][1] = 7
        with self.assertRaises(ValueError):
            validate(parts)
        parts = fixture(0); parts["words"][64 + 16] = 0
        with self.assertRaises(ValueError):
            validate(parts)
        parts = fixture(0, 2); parts["words"][64 + 2 * 16] = 2
        with self.assertRaises(ValueError):
            validate(parts)

    def test_no_pending_reclaim_release_or_zero_can_be_fabricated(self):
        for field in (17, 18, 19, 20, 23, 24, 25, 26, 27, 28, 29,
                      30, 31, 32, 39, 40, 41, 42, 43, 44, 45, 47, 48, 49):
            parts = fixture(0); parts["words"][field] ^= 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(parts)

    def test_terminal_reason_and_real_boot_stack_are_required(self):
        for field in (0, 1, 6):
            parts = fixture(0); parts["fatal"][field] ^= 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(parts)
        for stack in (0, HIGH, HIGH + 0x41000008, HIGH + 0x41200000):
            parts = fixture(0); parts["fatal"][2] = stack
            with self.subTest(stack=stack), self.assertRaises(ValueError):
                validate(parts)

    def test_truncated_oversized_or_nonzero_reserved_records_are_rejected(self):
        for word in (37, 38, 46, 50, 63, 128, 191, 202, 207, 255, 256, 511):
            parts = fixture(0); parts["words"][word] = 1
            with self.subTest(word=word), self.assertRaises(ValueError):
                validate(parts)
        for key in ("pages", "rows", "aliases"):
            for suffix in (b"", b"\0\0"):
                parts = fixture(0); parts[key][0] = parts[key][0][:-1] + suffix
                with self.subTest(key=key, suffix=suffix), self.assertRaises(ValueError):
                    validate(parts)

    def test_record_and_fatal_dump_require_exact_lengths(self):
        parts = fixture()
        record = struct.pack("<512Q", *parts["words"])
        fatal = struct.pack("<7Q", *parts["fatal"])
        for data, tail in ((record[:-1], fatal), (record + b"\0", fatal),
                           (record, fatal[:-1]), (record, fatal + b"\0")):
            with self.subTest(record=len(data), fatal=len(tail)), self.assertRaises(ValueError):
                validate_retirement_record(data, tail, parts["pages"], parts["rows"],
                    parts["aliases"], parts["identity"], parts["cpus"],
                    canonical_table=parts["canonical_table"], cpu_affinities=parts["cpu_affinities"])
        for key in ("pages", "rows", "aliases"):
            parts = fixture(); parts[key].pop()
            with self.subTest(missing=key), self.assertRaises(ValueError):
                validate(parts)

    def test_exact_tlbi_barriers_probe_and_register_restoration_are_bound(self):
        body = struct.pack("<21I", *PROBE_WORDS)
        self.assertEqual(validate_probe_instructions(body)["instructions"], 21)
        for i in range(len(PROBE_WORDS)):
            changed = list(PROBE_WORDS); changed[i] = 0xD503201F
            with self.subTest(instruction=i), self.assertRaises(ValueError):
                validate_probe_instructions(struct.pack("<21I", *changed))
        for changed in (body[:-4], body + b"\0" * 4, body[4:] + body[:4]):
            with self.assertRaises(ValueError):
                validate_probe_instructions(changed)

    def test_failure_capture_has_separate_deadline_and_only_reads_owned_pages(self):
        class FakeQmp:
            def __init__(self):
                self.deadline = 1.0
                self.commands = []

            def execute(self, command, args):
                self.commands.append((command, args))
                self.assert_live_deadline()
                if command == "human-monitor-command":
                    raise RuntimeError("register observation unavailable")
                if command == "pmemsave":
                    Path(args["filename"]).write_bytes(bytes(args["size"]))
                    return {}
                raise AssertionError("unexpected guest mutation")

            def assert_live_deadline(self):
                assert time.monotonic() < self.deadline <= time.monotonic() + 3

        qmp = FakeQmp()
        locations = {"__exception_scratch": {"pa": 0x40201000},
                     "__exception_scratch_end": {"pa": 0x40205000},
                     "CYXIA_ASID_RETIRE_EVIDENCE": {"pa": 0x40600000}}
        with tempfile.TemporaryDirectory(prefix="cyx-retirement-oracle-") as directory:
            result = failure_diagnostics(qmp, locations, Path(directory), 4)
            self.assertFalse(result["used_for_acceptance"])
            self.assertEqual(set(result["captured"]), {"failure-scratch.bin", "failure-retirement.bin"})
            self.assertEqual(result["errors"], {"failure-registers.txt": "register observation unavailable"})
        self.assertEqual(qmp.deadline, 1.0)
        self.assertEqual([command for command, _ in qmp.commands],
                         ["human-monitor-command", "pmemsave", "pmemsave"])
        self.assertEqual([args["val"] for command, args in qmp.commands if command == "pmemsave"],
                         [0x40201000, 0x40600000])
        self.assertEqual([args["size"] for command, args in qmp.commands if command == "pmemsave"],
                         [4 * PAGE, PAGE])

    def test_failure_capture_errors_do_not_create_an_acceptance_result(self):
        class UnavailableQmp:
            deadline = 1.0

            def execute(self, _command, _args):
                raise TimeoutError("transport unavailable")

        locations = {"__exception_scratch": {"pa": 0x40201000},
                     "__exception_scratch_end": {"pa": 0x40205000},
                     "CYXIA_ASID_RETIRE_EVIDENCE": {"pa": 0x40600000}}
        with tempfile.TemporaryDirectory(prefix="cyx-retirement-oracle-") as directory:
            result = failure_diagnostics(UnavailableQmp(), locations, Path(directory), 4)
        self.assertEqual(result["captured"], {})
        self.assertEqual(len(result["errors"]), 3)
        self.assertNotIn("status", result)
        self.assertFalse(result["used_for_acceptance"])


if __name__ == "__main__":
    unittest.main()
