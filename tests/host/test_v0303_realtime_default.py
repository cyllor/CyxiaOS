"""Adversarial replay tests; synthetic records are never native evidence."""
import copy
import json
from pathlib import Path
import struct
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zlib

from tools.verify_v0303_realtime_default import (
    ANCHOR_PRIORITY, BUDGET_NS, DEADLINE_NS, EXIT_MARGIN_NS, PERIOD_NS,
    PROBE_MAGIC, ROOT, TARGET, attest_production_qemu, capture_failure_observations,
    check, checked_build, decode, verify_probe,
)


def frame(sequence, payload):
    header = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 7, sequence)
    value = header + payload
    return value + struct.pack("<I", zlib.crc32(value))


def rows(case="periodic"):
    anchor = 1_000_000_000
    result = [
        ("SMP_BOOT_OK", 4, 15, 0),
        ("CYXIA_CONTROL_PLANE", 0, 0, 13),
        ("V020_SIGNED_BUSINESS_READY", 13, 14, 0),
        ("RT_ADMIT", 2, 258, PERIOD_NS),
        ("RT_LIMIT", 2, BUDGET_NS, DEADLINE_NS),
        ("RT_ANCHOR", 2, anchor, ANCHOR_PRIORITY),
        ("V020_SIGNED_BUSINESS_PROGRESS", 1, 1, 1),
    ]
    if case == "periodic":
        for job in range(3):
            release = anchor + job * PERIOD_NS
            result += [("RT_RELEASE", 2, release, release + DEADLINE_NS),
                       ("RT_SETTLE", 2, 2_000_000, 2_000_000),
                       ("RT_SETTLE", 2, 1_000_000, 3_000_000),
                       ("RT_COMPLETE", 2, release + 4_000_000, release + PERIOD_NS)]
    else:
        result.append(("RT_RELEASE", 2, anchor, anchor + DEADLINE_NS))
        result += [("RT_SETTLE", 2, 2_000_000, i * 2_000_000) for i in range(1, 15)]
        result += [("RT_SETTLE", 2, 2_000_000 - EXIT_MARGIN_NS, BUDGET_NS - EXIT_MARGIN_NS),
                   ("RT_STOP", 2, 1, BUDGET_NS - EXIT_MARGIN_NS)]
    result += [("V020_SIGNED_BUSINESS_PROGRESS", 5, 5, 5),
               ("V020_SIGNED_BUSINESS_PROGRESS", 8, 5 if case == "budget" else 8, 8)]
    return result


def uart(events):
    return b"".join(frame(i, f"{name} a={a} b={b} c={c}\n".encode())
                    for i, (name, a, b, c) in enumerate(events, 1))


class RealtimeDefaultTests(unittest.TestCase):
    def test_public_catalog_matches_the_external_d01_controller(self):
        from tools.verify_v0303_realtime_default import control_rules
        rules = control_rules()
        self.assertEqual(struct.unpack_from("<IHHQIIQ", rules),
                         (0x43595255, 2, 32, 9, 1, len(rules), 0))
        self.assertEqual(struct.unpack_from("<IHHQHHHHII", rules, 32),
                         (1, 1, 1, 0x100, 0, 0, 2, 0, 48, 0))
        ranks = {ordinal: rank for ordinal, rank, _ in struct.iter_unpack("<HHI", rules[64:])}
        # DecisionRecord v3 in sec_s_control uses mask 3 and fallback 1.
        self.assertEqual(sum(1 << n for n in ranks), 3)
        self.assertEqual(min(ranks, key=ranks.get), 1)

    def test_scratch_error_elf_layout_rejects_missing_ambiguous_or_unsafe_objects(self):
        from tools.elf64 import decode as decode_elf
        from tools.verify_v0303_realtime_default import scratch_error_location

        def fixture(fault=None):
            raw = bytearray(4096)
            va, pa = 0x40000000, 0x100000
            struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0,
                             b"\x7fELF\x02\x01\x01" + bytes(9), 2, 183, 1, va,
                             64, 256, 0, 64, 56, 1, 64, 4, 0)
            struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4 if fault == "readonly" else 6,
                             0, va, pa, len(raw), 8192, 4096)
            labels = ("LAST_ERROR_CODE", "LAST_ERROR_SITE", "LAST_ERROR_SECTOR")
            strings = bytearray(b"\0")
            entries = [bytes(24)]
            for index, label in enumerate(labels):
                name = f"_ZN12cyxia_kernel3smp11scratch_blk{len(label)}{label}17h0123456789abcdefE.0"
                if fault == "missing" and index == 1:
                    name += "invalid"
                offset = len(strings)
                strings.extend(name.encode() + b"\0")
                address = va + 4096 + 8 * index
                if index == 2 and fault == "gap":
                    address += 8
                if index == 2 and fault == "unmapped":
                    address += 8192
                entries.append(struct.pack("<IBBHQQ", offset, 2 if fault == "function" and index == 1 else 1,
                                           0, 3, address, 4 if fault == "width" and index == 1 else 8))
            if fault == "duplicate":
                entries.append(entries[1])
            symtab = b"".join(entries)
            raw[512:512 + len(strings)] = strings
            raw[1024:1024 + len(symtab)] = symtab
            struct.pack_into("<IIQQQQIIQQ", raw, 320, 0, 3, 0, 0, 512, len(strings), 0, 0, 1, 0)
            struct.pack_into("<IIQQQQIIQQ", raw, 384, 0, 2, 0, 0, 1024, len(symtab), 1, 0, 8, 24)
            struct.pack_into("<IIQQQQIIQQ", raw, 448, 0, 8, 3, va + 4096, 4096, 24, 0, 0, 8, 0)
            return bytes(raw)

        raw = fixture()
        location = scratch_error_location(raw, decode_elf(raw)["segments"])
        self.assertEqual((location["pa"], location["size"]), (0x101000, 24))
        for fault in ("missing", "duplicate", "readonly", "gap", "unmapped", "width", "function"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                raw = fixture(fault)
                scratch_error_location(raw, decode_elf(raw)["segments"])

    def test_scratch_error_capture_preserves_partial_and_never_renews_allowance(self):
        from tools.verify_v0303_realtime_default import capture_scratch_error

        class FakeQmp:
            def __init__(self, fault):
                self.fault = fault
                self.deadline = time.monotonic() + 5
                self.commands = []

            def execute(self, command, args):
                self.commands.append((command, args))
                if self.fault == "timeout":
                    raise TimeoutError("original timeout")
                Path(args["filename"]).write_bytes(bytes(7 if self.fault == "partial" else args["size"]))

        for fault in (None, "partial", "timeout", "missing", "expired", "infinite"):
            with self.subTest(fault=fault), TemporaryDirectory() as temporary:
                qmp = FakeQmp(fault)
                if fault == "expired":
                    qmp.deadline = time.monotonic() - 1
                if fault == "infinite":
                    qmp.deadline = float("inf")
                original = qmp.deadline
                result = {"authoritative": False, "reports": {}, "errors": {}}
                with patch("tools.verify_v0303_realtime_default.scratch_error_location",
                           side_effect=ValueError("missing") if fault == "missing" else None,
                           return_value={"pa": 4096, "va": 4096, "size": 24}):
                    capture_scratch_error(qmp, b"", [], Path(temporary), result)
                self.assertEqual(qmp.deadline, original)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                self.assertEqual(len(qmp.commands), 0 if fault in ("missing", "expired", "infinite") else 1)
                if qmp.commands:
                    command, args = qmp.commands[0]
                    self.assertEqual((command, args["val"], args["size"]), ("pmemsave", 4096, 24))
                if fault is None:
                    self.assertTrue(result["reports"]["scratch-first-error"]["complete"])
                    self.assertFalse(result["reports"]["scratch-first-error"]["authoritative"])
                else:
                    self.assertIn("scratch-first-error", result["errors"])
                    if fault == "partial":
                        self.assertFalse(result["reports"]["scratch-first-error"]["complete"])

    def test_failure_observations_require_stopped_vm_and_do_not_renew_deadline(self):
        class FakeQmp:
            deadline = time.monotonic() + 5
            running = False
            reads = 0

            def execute(self, command, args=None):
                if command == "query-status":
                    return {"running": self.running}
                self.reads += 1
                Path(args["filename"]).write_bytes(bytes(args["size"]))
                return {}

        with TemporaryDirectory() as temporary:
            output = Path(temporary)
            kernel = output / "kernel.elf"
            kernel.write_bytes(b"exact-elf-input")
            qmp = FakeQmp()
            original_deadline = qmp.deadline
            with patch("tools.verify_v0303_realtime_default.decode_elf", return_value={"segments": []}), \
                 patch("tools.verify_v0303_realtime_default.symbol", return_value={"pa": 4096, "size": 64}):
                result = capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.deadline, original_deadline)
                self.assertEqual(qmp.reads, 2)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                qmp.running = True
                with self.assertRaises(ValueError):
                    capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.reads, 2)
                qmp.running = False
                for invalid in (None, float("inf"), float("nan"), time.monotonic() - 1):
                    qmp.deadline = invalid
                    with self.subTest(deadline=invalid), self.assertRaises(ValueError):
                        capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.reads, 2)

    def test_failure_role_probes_are_bounded_optional_and_share_original_allowance(self):
        from hashlib import sha256
        from verify_v020_role_recovery import PROBE_OFFSET, ROLE_BYTES, ROLES

        backing_pa = 0x50000000
        wanted = {role: backing_pa + ROLES.index(role) * ROLE_BYTES + PROBE_OFFSET
                  for role in (2, 8)}

        class FakeQmp:
            def __init__(self, fault):
                self.deadline = time.monotonic() + 5
                self.initial_deadline = self.deadline
                self.fault = fault
                self.commands = []

            def execute(self, command, args=None):
                self.commands.append((command, args))
                if command == "query-status":
                    return {"running": False}
                if args["val"] in wanted.values():
                    self.assert_role_read(args)
                    role = next(role for role, pa in wanted.items() if pa == args["val"])
                    if self.fault == "timeout" and role == 2:
                        raise TimeoutError("original diagnostic QMP timeout")
                    data = struct.pack("<8Q", 0x43595853434F4E00 | role,
                                       1, 2, 3, 4, (1 << 64) - 7, 6, 7)
                    if self.fault == "partial" and role == 2:
                        data = data[:24]
                    if self.fault == "exhausted" and role == 2:
                        self.deadline = time.monotonic() - 1
                else:
                    data = bytes(args["size"])
                Path(args["filename"]).write_bytes(data)
                return {}

            def assert_role_read(self, args):
                if args["size"] != 64:
                    raise AssertionError("must read only the existing eight-word probe prefix")

        for fault in (None, "missing", "layout", "partial", "timeout", "exhausted"):
            with self.subTest(fault=fault), TemporaryDirectory() as temporary:
                output = Path(temporary)
                kernel = output / "kernel.elf"
                kernel.write_bytes(b"synthetic-symbol-layout-seam")
                qmp = FakeQmp(fault)

                def location(raw, name, loads):
                    if name != "V020_SIGNED_ROLE_BACKING":
                        return {"pa": 4096, "size": 64}
                    if fault == "missing":
                        raise ValueError("missing symbol V020_SIGNED_ROLE_BACKING")
                    return {"pa": backing_pa, "size": len(ROLES) * ROLE_BYTES
                            + (4096 if fault == "layout" else 0)}

                with patch("tools.verify_v0303_realtime_default.decode_elf", return_value={"segments": []}), \
                     patch("tools.verify_v0303_realtime_default.symbol", side_effect=location):
                    result = capture_failure_observations(qmp, kernel, output)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                self.assertEqual(qmp.commands[0], ("query-status", None))
                self.assertTrue(all(command == "pmemsave" for command, _ in qmp.commands[1:]))
                reads = [args for _, args in qmp.commands[1:] if args["val"] in wanted.values()]
                expected = 0 if fault in ("missing", "layout") else 1 if fault == "exhausted" else 2
                self.assertEqual(len(reads), expected)
                if fault == "exhausted":
                    self.assertLess(qmp.deadline, qmp.initial_deadline)
                    self.assertIn("V020_SIGNED_ROLE_PROBE_8", result["errors"])
                else:
                    self.assertEqual(qmp.deadline, qmp.initial_deadline)
                if fault in ("missing", "layout"):
                    self.assertIn("V020_SIGNED_ROLE_BACKING", result["errors"])
                    continue
                for role in (2, 8):
                    name = f"V020_SIGNED_ROLE_PROBE_{role}"
                    if (fault == "timeout" and role == 2) or (fault == "exhausted" and role == 8):
                        self.assertNotIn(name, result["reports"])
                        self.assertIn(name, result["errors"])
                        continue
                    report = result["reports"][name]
                    data = (output / report["file"]).read_bytes()
                    self.assertEqual(report["location"], {"pa": wanted[role], "size": 64})
                    self.assertEqual(report["sha256"], sha256(data).hexdigest())
                    self.assertFalse(report["authoritative"])
                    partial = fault == "partial" and role == 2
                    self.assertEqual(report["complete"], not partial)
                    self.assertEqual(name in result["errors"], partial)

    def test_native_emulator_uses_production_qualification_without_selftest_fallback(self):
        from tools import linux_process_native_ci as production
        source, binary = Path("/registered/source"), Path("/registered/source/build/qemu-system-aarch64")
        receipt = {"upstream": production.QEMU_COMMIT, "patches": production.QEMU_PATCHES.copy(),
                   "binary_sha256": "ab" * 32, "changed_source_sha256": {}}
        with patch.object(production, "qemu_identity", return_value=receipt) as qualify, \
             patch("tools.verify_v0303_realtime_default.subprocess.check_output",
                   return_value="QEMU emulator version 10.2.2 (v10.2.2-dirty)\n"):
            self.assertTrue(attest_production_qemu(binary, source)["qemu_cntpct_patch_attested"])
            qualify.assert_called_once_with(source, binary)
            for name in production.QEMU_PATCHES:
                bad = copy.deepcopy(receipt)
                del bad["patches"][name]
                qualify.return_value = bad
                with self.assertRaises(ValueError):
                    attest_production_qemu(binary, source)
            qualify.side_effect = ValueError("source patch mismatch")
            with self.assertRaisesRegex(ValueError, "source patch mismatch"):
                attest_production_qemu(binary, source)

    def test_exact_periodic_and_exhaustion_contracts(self):
        complete = check(rows(), "periodic")
        self.assertEqual(complete["completed_jobs"], 3)
        self.assertEqual(complete["cpu_ns"], [3_000_000] * 3)
        self.assertFalse(complete["hardware_qualification"])
        stopped = check(rows("budget"), "budget")
        self.assertEqual(stopped["stop_reason"], "Budget")
        self.assertEqual(stopped["stopped_cpu_ns"], BUDGET_NS - EXIT_MARGIN_NS)
        self.assertEqual(decode(uart(rows())), rows())

    def test_reject_changed_identity_policy_clock_and_accounting(self):
        mutations = [
            (1, 1, 1), (1, 3, 0), (2, 1, 12), (2, 2, 6),
            (3, 1, 1), (3, 2, 259), (3, 3, PERIOD_NS + 1),
            (4, 2, BUDGET_NS + 1), (4, 3, DEADLINE_NS + 1),
            (5, 3, ANCHOR_PRIORITY + 1), (7, 2, 1_000_000_001),
            (7, 3, 1_400_000_001), (8, 1, 1), (8, 2, 0),
            (9, 3, 3_000_001), (10, 2, 1_400_000_001),
            (10, 2, 1_002_999_999),
            (10, 3, 1_500_000_001), (11, 2, 2_000_000_000),
        ]
        for index, field, value in mutations:
            with self.subTest(index=index, field=field):
                changed = rows()
                row = list(changed[index])
                row[field] = value
                changed[index] = tuple(row)
                with self.assertRaises(ValueError):
                    check(changed, "periodic")

    def test_order_and_transport_loss_are_fail_closed(self):
        good = rows()
        for bad in (good[1:], good + [good[3]], good[:8] + good[9:],
                    good[:10] + [good[10]] + good[10:],
                    good + [("RT_TRACE_LOST", 2, 1, 0)],
                    good + [("RT_PROFILE", 1, 2, 3)],
                    good + [("RT_RELEASE", 2, 2_500_000_000, 2_900_000_000)]):
            with self.subTest(bad=bad[-1]):
                with self.assertRaises(ValueError):
                    check(bad, "periodic")
        raw = uart(good)
        for bad in (raw[:-1], raw + b"x", raw + frame(1, b"same"),
                    frame(2, b"SMP_BOOT_OK a=4 b=15 c=0\n"),
                    raw + frame(len(good) + 1, b"RT_SETTLE a=2 b=-1 c=1\n"),
                    raw + frame(len(good) + 1, b"PANIC_STOP\n")):
            with self.assertRaises(ValueError):
                decode(bad)

    def test_stop_reserve_needs_a_matching_cancelled_tail_and_no_overrun(self):
        trial = rows("budget")
        pos = next(i for i, row in enumerate(trial) if row[0] == "RT_STOP")
        used = BUDGET_NS - 1_000_000
        trial[pos-1:pos+1] = [("RT_SETTLE", 2, 1_000_000, used),
                             ("RT_TAIL", 2, 1_000_000, 1_100_000_000),
                             ("RT_STOP", 2, 7, used)]
        self.assertEqual(check(trial, "budget")["stop_reason"], "StopReserve")
        for tail in ([], [trial[pos]] * 2, [("RT_TAIL", 2, 999_999, 1_100_000_000)],
                     [("RT_TAIL", 2, 1_000_000, 1_500_000_000)]):
            with self.assertRaises(ValueError):
                check(trial[:pos] + tail + trial[pos+1:], "budget")
        for left in (0, 100_000, 4_000_000, 4_000_001, -1):
            debit = BUDGET_NS - left
            with self.assertRaises(ValueError):
                before = [("RT_SETTLE", 2, 1_000_000, i * 1_000_000) for i in range(1, 26)]
                check(trial[:8] + before + [("RT_SETTLE", 2, 5_000_000 - left, debit),
                      ("RT_TAIL", 2, left, 1_100_000_000),
                      ("RT_STOP", 2, 7, debit)] + trial[pos+2:], "budget")

    def test_budget_stop_cannot_be_early_wrong_reason_or_resume(self):
        for field, value in ((2, 2), (3, BUDGET_NS - EXIT_MARGIN_NS - 1),
                             (3, BUDGET_NS + 1)):
            changed = rows("budget")
            row = list(changed[-3])
            row[field] = value
            changed[-3] = tuple(row)
            with self.assertRaises(ValueError):
                check(changed, "budget")
        for extra in (("RT_SETTLE", 2, 1, BUDGET_NS - EXIT_MARGIN_NS + 1),
                      ("RT_RELEASE", 2, 1_500_000_000, 1_900_000_000)):
            with self.assertRaises(ValueError):
                check(rows("budget") + [extra], "budget")
        stopped_general = rows("budget")
        stopped_general[-1] = stopped_general[-2]
        with self.assertRaises(ValueError):
            check(stopped_general, "budget")

    def test_per_cpu_trace_interleaving_does_not_change_job_order(self):
        interleaved = rows()
        limit, anchor = interleaved.pop(4), interleaved.pop(4)
        interleaved.insert(8, limit)
        interleaved.insert(10, anchor)
        self.assertEqual(check(interleaved, "periodic")["completed_jobs"], 3)

    def test_initial_zero_progress_is_not_execution_evidence(self):
        initial = rows()
        initial.insert(6, ("V020_SIGNED_BUSINESS_PROGRESS", 0, 0, 0))
        self.assertEqual(check(initial, "periodic")["completed_jobs"], 3)
        for index, row in enumerate(initial):
            if row[0] == "V020_SIGNED_BUSINESS_PROGRESS":
                initial[index] = (row[0], 0, row[2], row[3])
        with self.assertRaises(ValueError):
            check(initial, "periodic")

    def test_periodic_capture_spans_a_full_sleep_and_a_settled_job(self):
        from tools.verify_v0303_realtime_default import periodic_capture_ready
        complete = rows()
        # Two 400 ms observations can both fall inside one 500 ms sleep.
        two = complete[:6] + complete[7:]
        self.assertFalse(periodic_capture_ready(two))
        with self.assertRaises(ValueError):
            check(two, "periodic")
        self.assertTrue(periodic_capture_ready(complete))
        release = 1_000_000_000 + 3 * PERIOD_NS
        self.assertFalse(periodic_capture_ready(complete + [
            ("RT_RELEASE", 2, release, release + DEADLINE_NS)]))
        stalled = [(name, 1, b, c) if name == "V020_SIGNED_BUSINESS_PROGRESS"
                   else (name, a, b, c) for name, a, b, c in complete]
        self.assertTrue(periodic_capture_ready(stalled))
        with self.assertRaises(ValueError):
            check(stalled, "periodic")

    def test_default_on_requires_real_attachment_and_a_decision(self):
        enabled = rows()
        enabled[1] = ("CYXIA_CONTROL_PLANE", 1, 1, 13)
        enabled.insert(2, ("V020_SIGNED_CONTROL_READY", 13, 1, 7))
        self.assertEqual(check(enabled, "periodic", "on")["control_plane"], "on")
        for changed in (rows(), enabled[:2] + enabled[3:],
                        enabled[:1] + [("CYXIA_CONTROL_PLANE", 1, 0, 13)] + enabled[2:]):
            with self.assertRaises(ValueError):
                check(changed, "periodic", "on")
        with self.assertRaises(ValueError):
            check(enabled, "periodic", "off")

    def test_probe_is_real_work_not_a_guest_pass_string(self):
        terms = 1_000_000
        raw = struct.pack("<8Q", PROBE_MAGIC, 3, terms * (terms + 1) // 2,
                          2_500_000_000, terms, terms, 0, 0)
        self.assertEqual(verify_probe(raw, "periodic", 3)["completed"], 3)
        for index in (0, 2, 4, 6):
            altered = bytearray(raw)
            altered[index * 8] ^= 1
            with self.assertRaises(ValueError):
                verify_probe(altered, "periodic", 3)
        with self.assertRaises(ValueError):
            verify_probe(raw, "budget", 0)
        with self.assertRaises(ValueError):
            verify_probe(raw, "periodic", 4)

    def test_build_profile_rejects_selftest_and_unsigned_production(self):
        with TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            executable = base / TARGET / "release/cyxia-kernel"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"linked kernel")
            out = base / TARGET / "release/build/exact/out"
            roster = out / "startup-catalog/lifecycle-packages-to-sign.bin"
            roster.parent.mkdir(parents=True)
            roster.write_bytes(b"bound roster")
            records = [
                {"reason": "compiler-artifact", "package_id": "kernel-id",
                 "manifest_path": str(ROOT / "kernel/Cargo.toml"),
                 "target": {"name": "cyxia-kernel", "kind": ["bin"]},
                 "profile": {"test": False}, "executable": str(executable),
                 "features": ["default", "v0199-local-native", "v020-production", "v0303-realtime",
                              "legacy-desktop", "selftest", "smp-selftest"]},
                {"reason": "build-script-executed", "package_id": "kernel-id", "out_dir": str(out),
                 "cfgs": ["cyxia_startup_catalog", "cyxia_signed_resident", "cyxia_business_package",
                          "cyxia_business_realtime", "cyxia_control_plane_disabled",
                          "cyxia_lifecycle_package_signature"]},
                {"reason": "build-finished", "success": True},
            ]
            path = base / "cargo.jsonl"

            def write(value):
                path.write_text("".join(json.dumps(row) + "\n" for row in value))

            write(records)
            self.assertEqual(checked_build(path, base, signed=True)["executable"], str(executable))
            for forbidden in ("v0303-realtime-selftest", "v0303-realtime-strict-selftest",
                              "v020-production-diagnostic", "v0303-linux-process-trial"):
                changed = copy.deepcopy(records)
                changed[0]["features"].append(forbidden)
                write(changed)
                with self.assertRaises(ValueError):
                    checked_build(path, base, signed=True)
            write(records)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=False)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=True, control_plane="on")
            enabled = copy.deepcopy(records)
            enabled[1]["cfgs"].remove("cyxia_control_plane_disabled")
            enabled[1]["cfgs"].append("cyxia_role_services")
            write(enabled)
            self.assertEqual(checked_build(path, base, signed=True, control_plane="on")["executable"],
                             str(executable))


if __name__ == "__main__":
    unittest.main()
