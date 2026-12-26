"""Synthetic negative cases for the signed CPU-pool evidence reader."""

import base64
import copy
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zlib

from tools import verify_v0303_cpu_pool as pool
from tools import verify_v0303_realtime_default as rt


def boot():
    return [("SMP_BOOT_OK", 4, 15, 0), ("CYXIA_CONTROL_PLANE", 0, 0, 7),
            ("V020_SIGNED_BUSINESS_READY", 7, 14, 0)]


def periodic():
    anchor = 10_000_000_000
    events = boot() + [("RT_ADMIT", 0, 260, pool.PERIOD),
                       ("RT_LIMIT", 0, pool.BUDGET, pool.DEADLINE),
                       ("RT_ANCHOR", 0, anchor, rt.ANCHOR_PRIORITY)]
    for index in range(3):
        release = anchor + index * pool.PERIOD
        events.extend([("RT_RELEASE", 0, release, release + pool.DEADLINE),
                       ("RT_SETTLE", 0, 100_000, 100_000),
                       ("RT_SETTLE", 0, 200_000, 300_000),
                       ("RT_COMPLETE", 0, release + 400_000, release + pool.PERIOD),
                       ("V020_SIGNED_BUSINESS_PROGRESS", 1 + index, 2 + index, 3 + index)])
    return events + [("V0303_CPU0_RT_PROGRESS", 6, 3, 0)]


def probe(completed, *, migration=False, error=0):
    return struct.pack("<8Q", rt.PROBE_MAGIC, completed, pool.SUM,
                       completed if migration else 20_000_000_000, pool.TERMS, 42, 0, error)


def general():
    progress = [("V020_SIGNED_BUSINESS_PROGRESS", 10 + i, 20 + i, 30 + i) for i in range(4)]
    return boot() + [("V0303_CPU0_GENERAL_PROGRESS", 8, 3, 0)] + progress


def snapshot(second=False, override=None):
    count = 40 if second else 10
    masks = [15] * 4 if second else [1, 2, 4, 8]
    last = [1, 0, 2, 3] if second else list(range(4))
    rows = [[count, count * 10_000, masks[i], last[i], 6 if second else 0, 5 * count + i, 7, 0]
            for i in range(4)]
    if override:
        slot, field, value = override
        rows[slot][field] = value
    transfers = bytearray(12 * 80)
    if second:
        for index, (source, target) in enumerate((a, b) for a in range(4)
                                                 for b in range(4) if a != b):
            struct.pack_into("<10Q", transfers, 80 * index, 7, source, source, target,
                             source + 1, target + 1, 80 + 2 * index, 81 + 2 * index, 10, 50)
    return {**{str(i): probe(count, migration=True) for i in range(4)},
            "transfers": bytes(transfers),
            "progress": b"".join(struct.pack("<8Q", *row) for row in rows)}


class CpuPoolEvidence(unittest.TestCase):
    def test_domain_budget_trial_is_an_independent_migration_only_plan(self):
        self.assertEqual(pool.plan(pool.CASES)["kind"], "SIGNED_CPU_POOL")
        trial = pool.plan(("migration",), domain_budget_trial=True)
        self.assertEqual(trial["kind"], "SIGNED_DOMAIN_BUDGET_TRIAL")
        self.assertEqual(trial["migration"], pool.plan(pool.CASES)["migration"])
        self.assertFalse(trial["formal_verdict"])
        for cases in (pool.CASES, ("cpu0-rt",), ()):
            with self.assertRaises(ValueError):
                pool.plan(cases, domain_budget_trial=True)

    def check_rt(self, events=None, probes=None):
        return pool.check_guest("cpu0-rt", events or periodic(),
                                [probes or {str(i): probe(3) for i in range(4)}])

    def test_periodic_requires_real_slot_zero_and_preserves_old_verifier(self):
        result = self.check_rt()
        self.assertEqual(result["completed_jobs"], 3)
        self.assertEqual(result["jobs"][0]["cpu"], 300_000)
        with self.assertRaises(ValueError):
            rt.check(periodic(), "periodic")

    def test_reject_wrong_cpu_budget_release_and_deadline(self):
        for index, field, value in [(3, 2, 258), (4, 2, 0), (5, 3, 1), (6, 2, 1),
                                    (7, 1, 2), (8, 3, 1), (9, 2, 20_000_000_000),
                                    (9, 3, 0), (11, 2, 10_000_000_000)]:
            events = periodic()
            row = list(events[index])
            row[field] = value
            events[index] = tuple(row)
            with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                self.check_rt(events)
        for extra in [("RT_STOP", 0, 1, 1), ("RT_TRACE_LOST", 0, 1, 0),
                      ("RT_RELEASE", 0, 16_000_000_000, 16_000_000_000 + pool.DEADLINE)]:
            with self.assertRaises(ValueError):
                self.check_rt(periodic() + [extra])

    def test_reject_missing_or_wrong_local_execution_class(self):
        for row in ([], [("V0303_CPU0_GENERAL_PROGRESS", 6, 3, 0)],
                    [("V0303_CPU0_RT_PROGRESS", 6, 3, 1)]):
            with self.assertRaises(ValueError):
                self.check_rt(periodic()[:-1] + row)
        with self.assertRaises(ValueError):
            pool.check_guest("migration", general() + [("V0303_CPU0_RT_PROGRESS", 6, 3, 0)],
                             [snapshot(), snapshot(True)])

    def test_cpu0_stack_is_independent_of_three_worker_probes(self):
        for bad in [None, bytes(64), probe(2), probe(3, error=1), probe(3, migration=True)]:
            probes = {str(i): probe(3) for i in (1, 2, 3)}
            if bad is not None:
                probes["0"] = bad
            with self.assertRaises(ValueError):
                self.check_rt(probes=probes)

    def test_two_way_movement_requires_per_root_settlement(self):
        result = pool.check_guest("migration", general(), [snapshot(), snapshot(True)])
        self.assertEqual([row["cpu_mask"] for row in result["roots"]], [15] * 4)
        self.assertEqual(result["roots"][1]["migrations"], 6)
        self.assertEqual(len(result["transfers"]), 12)
        self.assertEqual(result["roots"][0]["probe"]["context_returns"], 40)
        for count in (0, 38, 41):
            missing = bytearray(probe(40, migration=True))
            struct.pack_into("<Q", missing, 24, count)
            with self.assertRaises(ValueError):
                pool.check_guest("migration", general(), [snapshot(), {**snapshot(True), "0": missing}])
        for edit in [(0, 0, 10), (0, 1, 0), (0, 2, 2), (0, 2, 19), (0, 3, 4), (2, 2, 7),
                     (0, 4, 0), (0, 5, 50), (0, 5, 201), (0, 6, 6), (0, 7, 1), (1, 2, 2)]:
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                pool.check_guest("migration", general(), [snapshot(), snapshot(True, edit)])

    def test_full_cpu_masks_cannot_substitute_for_direct_settled_transfers(self):
        first, last = snapshot(), snapshot(True)
        self.assertFalse(pool.migration_ready(last["progress"], first["progress"],
                                              first["transfers"]))
        # An all-CPU0 star, stale epoch, wrong incarnation, duplicate target
        # sequence or missing charge must fail even with four full masks.
        for field, value in [(0, 0), (0, 6), (1, 4), (2, 0), (3, 1), (4, 4), (5, 1),
                             (6, 89), (7, 91), (7, 201), (7, 202), (8, 0), (9, 0)]:
            transfers = bytearray(last["transfers"])
            struct.pack_into("<Q", transfers, 4 * 80 + field * 8, value)
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                pool.check_guest("migration", general(), [first, {**last, "transfers": transfers}])
        first["transfers"] = last["transfers"]
        with self.assertRaises(ValueError):
            pool.check_guest("migration", general(), [first, last])

    def test_static_placements_and_partial_or_corrupt_captures_are_inconclusive(self):
        for samples in [[], [snapshot()], [snapshot(), snapshot()], [snapshot(), {}]]:
            with self.assertRaises(ValueError):
                pool.check_guest("migration", general(), samples)
        for key, value in [("0", probe(30, migration=True, error=1)), ("2", probe(42, migration=True)),
                           ("progress", bytes(255)), ("1", probe(9, migration=True))]:
            with self.assertRaises(ValueError):
                pool.check_guest("migration", general(), [snapshot(), {**snapshot(True), key: value}])
        with self.assertRaises(ValueError):
            pool.check_guest("migration", general() + [("RT_ADMIT", 0, 260, pool.PERIOD)],
                             [snapshot(), snapshot(True)])

    def test_candidates_do_not_certify_movement_or_an_open_rt_job(self):
        self.assertTrue(pool.periodic_boundary(periodic()))
        self.assertFalse(pool.periodic_boundary(periodic() + [("RT_RELEASE", 0, 4, 5)]))
        self.assertFalse(pool.migration_ready(snapshot()["progress"], snapshot()["progress"],
                                              snapshot()["transfers"]))
        self.assertTrue(pool.migration_ready(snapshot(True)["progress"], snapshot()["progress"],
                                             snapshot(True)["transfers"]))

    def stopped_records(self):
        records = []

        def pair(command, result, **args):
            seq = len(records) // 2 + 1
            records.extend([{"direction": "send", "message": {"id": seq, "execute": command,
                                                               "arguments": args}},
                            {"direction": "receive", "message": {"id": seq, "return": result}}])

        loc = {"0": {"pa": 4096, "size": 64}}
        pair("ringbuf-read", base64.b64encode(b"serial").decode())
        for index in range(2):
            if index:
                pair("cont", {})
            pair("stop", {})
            pair("pmemsave", {}, val=4096, size=64, filename=f"sample-{index}-0.bin")
        pair("query-status", {"status": "paused", "running": False})
        pair("query-cpus-fast", [{"cpu-index": i, "thread-id": 100 + i, "target": "aarch64",
                                   "qom-type": "cortex-a53-arm-cpu"} for i in range(4)])
        return records, loc

    def test_stopped_addresses_must_match_the_probes_and_their_sampling_order(self):
        records, loc = self.stopped_records()
        summary = pool.stopped_inventory(records, b"serial", general(), loc, "migration")
        self.assertEqual(summary["online_mask"], 15)
        for key, value in [("size", 32), ("val", 123), ("filename", "sample-1-0.bin")]:
            bad = copy.deepcopy(records)
            bad[4]["message"]["arguments"][key] = value
            with self.assertRaises(ValueError):
                pool.stopped_inventory(bad, b"serial", general(), loc, "migration")
        with self.assertRaises(ValueError):
            pool.stopped_inventory(records, b"edited", general(), loc, "migration")
        records[-1]["message"]["return"][1]["thread-id"] = 100
        with self.assertRaisesRegex(ValueError, "duplicate CPU"):
            pool.stopped_inventory(records, b"serial", general(), loc, "migration")

    def test_darwin_pid_needs_two_independent_matching_tcg_snapshots(self):
        records, loc = self.stopped_records()
        cpus = records[-1]["message"]["return"]
        for cpu in cpus:
            cpu["thread-id"] = 1234
        with self.assertRaisesRegex(ValueError, "shared MTTCG thread"):
            pool.stopped_inventory(records, b"serial", general(), loc, "migration")
        snapshots = [{"pid": 1234, "monotonic_ns": t,
                      "threads": [{"name": f"CPU {i}/TCG", "tid": 4567 + i, "cpu_ns": t}
                                  for i in range(4)]} for t in (100, 200)]

        def check(data):
            return pool.stopped_inventory(records, b"serial", general(), loc, "migration",
                                          darwin=data)

        self.assertEqual(check(snapshots)["darwin_tcg_tids"], [4567, 4568, 4569, 4570])
        for key, value in (("pid", 1235), ("monotonic_ns", 100), ("threads", [])):
            bad = copy.deepcopy(snapshots)
            bad[1][key] = value
            with self.assertRaises(ValueError):
                check(bad)
        for key, value in (("tid", 4568), ("tid", 0), ("tid", 5678), ("name", "CPU 1/TCG"),
                           ("name", "CPU 0/KVM"), ("cpu_ns", 100)):
            bad = copy.deepcopy(snapshots)
            bad[1]["threads"][0][key] = value
            with self.assertRaises(ValueError):
                check(bad)
        cpus[0]["thread-id"] += 1
        with self.assertRaises(ValueError):
            check(snapshots)
        cpus[0]["thread-id"] -= 1
        cpus[0]["cpu-index"] = 1
        with self.assertRaises(ValueError):
            check(snapshots)

    def test_startup_deadline_context_preserves_incomplete_failed_uart(self):
        def frame(seq, data):
            raw = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(data), 1, seq) + data
            return raw + struct.pack("<I", zlib.crc32(raw))

        serial = (frame(1, b"V020_SEC_D_BOOT_RECONCILE_REFUSED a=1 b=6 c=0") +
                  frame(2, b"V020_SEC_D_BLOCK_RECOVERY_OP a=7 b=1 c=19012") +
                  frame(3, b"V020_SIGNED_RESIDENT_DEADLINE a=0 b=11710749008 c=11668985008") +
                  b"CYX1")
        context = pool.deadline_context(serial)
        self.assertEqual(context["phase"], "startup-media-reconcile")
        self.assertEqual(context["late_ns"], 41_764_000)
        self.assertEqual(context["retained_reads"], [19012])
        self.assertEqual(context["trailing_bytes"], 4)
        with self.assertRaises(rt.GuestContractFailure):
            rt.decode(serial)
        self.assertIsNone(pool.deadline_context(serial[1:]))

    def test_darwin_diagnostic_and_linux_runs_cannot_be_interchanged(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            (work / "capture").mkdir()
            for darwin in (False, True):
                rt.write_json(work / "capture/run.json", {"darwin_diagnostic": darwin})
                with self.assertRaisesRegex(ValueError, "replay mode differs"):
                    pool.replay(work, darwin_diagnostic=not darwin)
            with patch.object(pool.sys, "platform", "linux"):
                with self.assertRaisesRegex(ValueError, "Darwin migration diagnostic only"):
                    pool.capture(None, None, None, None, work, "migration", darwin_diagnostic=True)


class CpuPoolTreatmentValidityTests(unittest.TestCase):
    """The cpu-pool capture uses the same main-only treatment gate as rt-default."""

    def test_capture_treatment_invalid_is_fail_with_treatment_invalid_class(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "capture"
            kernel = root / "kernel.elf"
            kernel.write_bytes(b"kernel")
            qemu = root / "qemu"
            qemu.write_bytes(b"qemu")
            source = root / "source"
            (source / "pc-bios").mkdir(parents=True)
            fixture = root / "fixture"
            fixture.mkdir()

            class Qmp:
                def __init__(self, transport, deadline=None):
                    self.transcript = []
                    self.deadline = deadline

                def receive(self, deadline):
                    return "QMP greeting"

                def execute(self, command, args=None):
                    self.transcript.append(
                        {"direction": "send",
                         "message": {"execute": command, "id": len(self.transcript) // 2 + 1}})
                    self.transcript.append(
                        {"direction": "receive",
                         "message": {"return": {}, "id": len(self.transcript) // 2}})
                    return {}

            class Proc:
                returncode = 0
                pid = 4242

                def poll(self):
                    return None

            class Transport:
                def close(self):
                    pass

            clock = [0.0]
            partial = {"pid": 4242, "available": True, "at_monotonic": 0.0,
                       "threads": [{"tid": 4242, "comm": "qemu-system-aar", "state": "S",
                                    "priority": 120, "nice": 0, "num_threads": 5,
                                    "starttime": 1}],
                       "unreadable": 0}

            def sleep(seconds):
                clock[0] += 0.25

            with patch("v020_g1_genesis.verify_image"), \
                    patch("verify_v13_storage_faults.copy_sparse"), \
                    patch("v020_production_qemu.qemu_args",
                          return_value=["qemu", "-m", "128M"]), \
                    patch("v020_production_qemu.shutdown"), \
                    patch("verify_smp.boot_ram_mib", return_value=256), \
                    patch("qmp_stdio.PipeTransport", return_value=Transport()), \
                    patch("run_qemu.Qmp",
                          side_effect=lambda transport, deadline=None: Qmp(transport, deadline)), \
                    patch.object(pool.subprocess, "Popen", return_value=Proc()), \
                    patch.object(pool, "probe_locations", return_value={}), \
                    patch.object(pool.rt, "thread_nice_snapshot", return_value=partial), \
                    patch.object(pool.rt, "capture_failure_observations", return_value={}), \
                    patch.object(pool.rt.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(pool.rt.time, "sleep", side_effect=sleep):
                result = pool.capture(qemu, source, kernel, fixture, directory, "cpu0-rt")

            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["failure_class"], rt.TREATMENT_INVALID)
            self.assertEqual(result["error"], "main-only renice was not verified")
            self.assertFalse(result["qemu_treatment_valid"])
            self.assertFalse(result["qemu_main_only"])
            self.assertIn("vCPU threads", result["qemu_treatment_invalid_reason"])
            self.assertEqual(result["qemu_main_renice_wait_ms"], 1000.0)
            self.assertNotIn("verdict", result)
            self.assertNotIn("observations", result)
            self.assertTrue(result["guest_execution"])
            self.assertEqual(result["command"][result["command"].index("-name"):][:2],
                             ["-name", "debug-threads=on"])


if __name__ == "__main__":
    unittest.main()
