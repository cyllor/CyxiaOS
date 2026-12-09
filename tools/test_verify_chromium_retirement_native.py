"""Reject ASID retirement claims which lack matching architectural/owner evidence."""
import hashlib
import json
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_chromium_retirement_native import (
    CASES, FRAME_ROW, HIGH, MAGIC, PAGE, PROBE_WORDS, REQUEST, SEED,
    USER_RX, USER_RW_NX, failure_diagnostics, jit_inventory_binding_record,
    jit_inventory_protocol_binding, publication_contract_candidate,
    validate_probe_instructions, validate_retirement_record,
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


class PublicationContractCandidateTests(unittest.TestCase):
    """WP-08 v8.publication_contract migration-ACK candidate (host-only, BR-26)."""

    def test_candidate_binds_every_case_and_topology_without_a_gate_claim(self):
        for cpus in (1, 2, 4):
            for case in range(len(CASES)):
                with self.subTest(cpus=cpus, case=case):
                    result = validate(fixture(case, cpus))
                    candidate = publication_contract_candidate(result)
                    self.assertEqual(candidate["binding_key"], "v8.publication_contract")
                    self.assertEqual(candidate["status"], "CANDIDATE")
                    self.assertEqual(candidate["runtime_validation"], "NOT_RUN")
                    self.assertFalse(candidate["formal_verdict"])
                    self.assertFalse(candidate["target_jit_run"])
                    self.assertFalse(candidate["physical_cache_evidence"])
                    self.assertEqual(candidate["migration_ack"]["real_core_migration"], "NOT_RUN")
                    self.assertEqual(candidate["migration_ack"]["requirement"], "BR-26")
                    self.assertEqual(set(candidate["negative_coverage"]),
                                     {"missing-ack", "concurrent-rewrite", "premature-reclaim"})
                    self.assertEqual(candidate["state_machine"][0], "WRITABLE_NX")
                    self.assertEqual(candidate["state_machine"][-1], "RETIRED")
                    self.assertIn("single authority", candidate["owner_mapping"]["physical_authority"])

    def test_premature_reclaim_without_full_ack_is_rejected(self):
        result = validate(fixture(1))  # missing-ack: only the pending mask is accepted
        self.assertEqual(result["reclaimed_pages"], 0)
        result["reclaimed_pages"] = 4
        with self.assertRaises(ValueError):
            publication_contract_candidate(result)

    def test_premature_reclaim_with_retained_data_pin_is_rejected(self):
        result = validate(fixture(4))  # retained-pin: full ACK but a data Pin remains
        self.assertEqual(result["retained_data_pin"], 1)
        result["reclaimed_pages"] = 1
        with self.assertRaises(ValueError):
            publication_contract_candidate(result)

    def test_complete_reclaim_requires_the_full_ack_mask(self):
        result = validate(fixture(0))
        self.assertEqual(result["reclaimed_pages"], 4)
        result["accepted_ack_mask"] = result["expected_mask"] ^ 1
        with self.assertRaises(ValueError):
            publication_contract_candidate(result)

    def test_concurrent_rewrite_writable_retained_alias_is_rejected(self):
        for case in (1, 2, 3, 4):
            result = validate(fixture(case))
            retained = next(f for f in result["frames"] if not f["reclaimed"] and f["direct_alias"])
            retained["direct_alias"] &= ~0x80  # forge a writable alias while retained
            with self.subTest(case=case), self.assertRaises(ValueError):
                publication_contract_candidate(result)

    def test_candidate_never_writes_guest_or_authorizes_real_migration(self):
        candidate = publication_contract_candidate(validate(fixture(0)))
        self.assertFalse(candidate["guest_memory_or_register_writes"])
        self.assertEqual(candidate["migration_ack"]["status"], "CANDIDATE")
        self.assertIn("never reset", candidate["migration_ack"]["rule"])


# Synthetic fixtures mirror the DELIVERED WP-03 schema (schema_version 1,
# status CANDIDATE_NOT_FROZEN, v8_commit, wp08_interface stable contract,
# protocol_phase/enabled_on_target/nullable platform_branch junctions).
WP03_V8_COMMIT = "87d7094b57ea42ac78cc43b88db46808eca9829f"
WP03_PHASE_ENUM = ["allocate", "write", "seal", "publish", "execute", "modify",
                   "patch", "retire", "sync", "entry_switch", "metadata"]
WP03_PHASE_HINTS = {
    "allocate": "new object -> WRITABLE_NX",
    "write": "WRITABLE_NX (generation/relocation writes)",
    "seal": "WRITABLE_NX -> WRITE_SEALED",
    "publish": "WRITE_SEALED -> PUBLISHING -> EXECUTABLE",
    "execute": "EXECUTABLE (authorized set only)",
    "modify": "EXECUTABLE -> rewrite (execute revoked, or replacement object)",
    "patch": "EXECUTABLE -> rewrite (live/in-place patch path)",
    "entry_switch": "EXECUTABLE -> rewrite (replacement entry path)",
    "sync": "cache/TLB maintenance inside PUBLISHING and modify",
    "retire": "EXECUTABLE -> RETIRING -> RETIRED",
    "metadata": "ledger/bookkeeping supporting all transitions",
}


def jit_branch(condition="#if !defined(V8_OS_WIN) && !defined(V8_OS_IOS)", line=386):
    return {"condition": condition, "line": line, "line_sha256": "cd" * 32}


def jit_junction(jid, phase, symbol, line, *, enabled=True, branch=None,
                 row="code_write_scope"):
    return {"id": jid, "lifecycle_row": row, "protocol_phase": phase,
            "repository": "v8", "path": "src/heap/factory.cc", "symbol": symbol,
            "line": line, "line_sha256": "ab" * 32, "enabled_on_target": enabled,
            "behavior": "fixture junction", "native_obligation": "fixture obligation",
            "platform_branch": branch}


def jit_inventory(status="CANDIDATE_NOT_FROZEN", junctions=None):
    if junctions is None:
        junctions = [
            # JIT-A01 shape: no preprocessor branch, platform_branch is null.
            jit_junction("JIT-A01", "allocate", "CodeRange::InitReservation", 151,
                         row="allocation_and_codegen"),
            jit_junction("JIT-W01", "write", "WritableJitAllocation::Write", 88,
                         branch=jit_branch()),
            jit_junction("JIT-P01", "publish", "FlushICache", 132,
                         branch=jit_branch()),
            jit_junction("JIT-R01", "retire", "WasmCodeManager::Retire", 210,
                         branch=jit_branch()),
        ]
    return {"schema_version": 1, "kind": "v8.jit_write_inventory", "status": status,
            "v8_commit": WP03_V8_COMMIT, "junctions": junctions,
            "wp08_interface": {
                "consumer": "WP-08 publication/retirement protocol candidate",
                "stable_fields": ["id", "lifecycle_row", "protocol_phase", "path",
                                  "symbol", "line", "line_sha256", "platform_branch",
                                  "enabled_on_target", "native_obligation"],
                "protocol_phase_enum": list(WP03_PHASE_ENUM),
                "state_machine_states": ["WRITABLE_NX", "WRITE_SEALED", "PUBLISHING",
                                         "EXECUTABLE", "RETIRING", "RETIRED"],
                "phase_to_transition_hint": dict(WP03_PHASE_HINTS),
            }}


class JitInventoryProtocolBindingTests(unittest.TestCase):
    """WP-08 consumer of the delivered WP-03 jit_write_inventory interface (BA-02)."""

    def test_candidate_inventory_binds_every_enabled_junction_to_an_owner(self):
        result = jit_inventory_protocol_binding(jit_inventory())
        self.assertEqual(result["status"], "CANDIDATE")
        self.assertEqual(result["schema"], "WP03_WP08_INTERFACE_V1")
        self.assertEqual(result["dependency"], "WP-03 ports/chromium/jit_write_inventory.json")
        self.assertFalse(result["target_jit_run"])
        self.assertEqual(result["v8_commit"], WP03_V8_COMMIT)
        self.assertEqual(result["inventory_status"], "CANDIDATE_NOT_FROZEN")
        self.assertEqual(result["junctions_total"], 4)
        self.assertEqual(result["junctions_disabled_on_target"], 0)
        self.assertEqual(len(result["mapped_junctions"]), 4)
        for junction in result["mapped_junctions"]:
            self.assertTrue(junction["native_owner"])
            self.assertTrue(junction["protocol_transition"])
        # Nullable platform_branch is accepted, never treated as missing data.
        self.assertIsNone(result["mapped_junctions"][0]["platform_branch"])
        self.assertEqual(result["mapped_junctions"][0]["id"], "JIT-A01")

    def test_non_candidate_or_absent_inventory_stays_blocked(self):
        for status in ("INCOMPLETE", "FROZEN", "COMPLETE"):
            with self.subTest(status=status), self.assertRaises(ValueError):
                jit_inventory_protocol_binding(jit_inventory(status=status))
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(None)
        empty = jit_inventory()
        empty["junctions"] = []
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(empty)

    def test_missing_or_malformed_pinned_commit_is_rejected(self):
        inventory = jit_inventory()
        del inventory["v8_commit"]
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(inventory)
        inventory = jit_inventory()
        inventory["v8_commit"] = "87d7094b"  # short draft form is not the pinned commit
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(inventory)

    def test_unmapped_enabled_phase_is_rejected(self):
        inventory = jit_inventory(junctions=[
            jit_junction("JIT-X01", "unknown_scope", "Mystery", 1)])
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(inventory)

    def test_junction_requires_every_stable_field(self):
        for field in ("id", "lifecycle_row", "path", "symbol", "line", "line_sha256",
                      "native_obligation", "protocol_phase", "platform_branch",
                      "enabled_on_target"):
            junction = jit_junction("JIT-W01", "write", "S", 1, branch=jit_branch())
            del junction[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                jit_inventory_protocol_binding(jit_inventory(junctions=[junction]))

    def test_platform_branch_anchor_shape_is_checked(self):
        for branch in ("cyxiaos", {"condition": "#if X"},
                       {"condition": "#if X", "line": 1, "line_sha256": "zz" * 32}):
            with self.subTest(branch=branch), self.assertRaises(ValueError):
                jit_inventory_protocol_binding(jit_inventory(junctions=[
                    jit_junction("JIT-W01", "write", "S", 1, branch=branch)]))

    def test_enabled_on_target_must_be_boolean(self):
        junction = jit_junction("JIT-W01", "write", "S", 1)
        junction["enabled_on_target"] = "yes"
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(jit_inventory(junctions=[junction]))

    def test_disabled_junctions_are_skipped_not_silently_protected(self):
        junctions = [
            jit_junction("JIT-M01", "patch", "WasmPatch", 5, enabled=False,
                         branch=jit_branch()),
            jit_junction("JIT-P01", "publish", "FlushICache", 9, branch=jit_branch()),
        ]
        result = jit_inventory_protocol_binding(jit_inventory(junctions=junctions))
        self.assertEqual(len(result["mapped_junctions"]), 1)
        self.assertEqual(result["mapped_junctions"][0]["protocol_phase"], "publish")
        self.assertEqual(result["junctions_disabled_on_target"], 1)
        # An inventory with only disabled junctions maps nothing and fails closed.
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(jit_inventory(junctions=[junctions[0]]))

    def test_interface_contract_drift_is_rejected(self):
        missing = jit_inventory()
        del missing["wp08_interface"]
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(missing)
        shortened = jit_inventory()
        shortened["wp08_interface"]["protocol_phase_enum"].remove("retire")
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(shortened)
        reordered = jit_inventory()
        reordered["wp08_interface"]["state_machine_states"].reverse()
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(reordered)
        hintless = jit_inventory()
        del hintless["wp08_interface"]["phase_to_transition_hint"]["publish"]
        with self.assertRaises(ValueError):
            jit_inventory_protocol_binding(hintless)


class JitInventoryBindingRecordTests(unittest.TestCase):
    """WP-08 receipt-level consumption of the WP-03 inventory file (fail-closed)."""

    def test_absent_inventory_stays_blocked_without_fabricating_a_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = jit_inventory_binding_record(Path(tmp) / "jit_write_inventory.json")
        self.assertEqual(record["status"], "BLOCKED")
        self.assertEqual(record["binding_key"], "v8.jit_write_inventory")
        self.assertIn("not yet delivered", record["reason"])
        self.assertFalse(record["target_jit_run"])
        self.assertNotIn("mapped_junctions", record)

    def test_candidate_inventory_binds_and_records_the_file_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "jit_write_inventory.json"
            path.write_text(json.dumps(jit_inventory()))
            record = jit_inventory_binding_record(path)
            self.assertEqual(record["status"], "CANDIDATE")
            self.assertEqual(len(record["mapped_junctions"]), 4)
            self.assertEqual(record["v8_commit"], WP03_V8_COMMIT)
            self.assertRegex(record["inventory_sha256"], r"^[0-9a-f]{64}$")
            # A changed inventory file changes the bound digest.
            path.write_text(json.dumps(jit_inventory(status="INCOMPLETE")))
            blocked = jit_inventory_binding_record(path)
            self.assertEqual(blocked["status"], "BLOCKED")
            self.assertNotEqual(blocked["inventory_sha256"], record["inventory_sha256"])

    def test_malformed_or_promoted_inventory_never_claims_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "jit_write_inventory.json"
            for payload in ("{not json", json.dumps(jit_inventory(status="INCOMPLETE")),
                            json.dumps(jit_inventory(status="FROZEN")),
                            json.dumps({"kind": "v8.jit_write_inventory"})):
                path.write_text(payload)
                with self.subTest(payload=payload[:32]):
                    record = jit_inventory_binding_record(path)
                    self.assertEqual(record["status"], "BLOCKED")
                    self.assertTrue(record["reason"])
                    self.assertFalse(record["target_jit_run"])

    def test_repository_inventory_binds_at_the_delivered_candidate_boundary(self):
        # WP-03 has merged: the real inventory must bind as CANDIDATE against
        # the delivered stable interface, with the file digest bound verbatim.
        root = Path(__file__).resolve().parents[1]
        path = root / "ports/chromium/jit_write_inventory.json"
        record = jit_inventory_binding_record(path)
        self.assertEqual(record["status"], "CANDIDATE")
        self.assertEqual(record["v8_commit"], WP03_V8_COMMIT)
        self.assertEqual(record["inventory_status"], "CANDIDATE_NOT_FROZEN")
        self.assertTrue(record["mapped_junctions"])
        self.assertEqual(len(record["mapped_junctions"]), record["junctions_total"])
        self.assertEqual(record["inventory_sha256"],
                         hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertFalse(record["target_jit_run"])


if __name__ == "__main__":
    unittest.main()
