"""Reporting regressions with synthetic host fixtures, never native-run evidence.

These tests exercise the report boundary: observed results must remain separate
from formal acceptance, and missing or mismatched evidence must not become PASS.
The framed RT trace is the existing independent verifier's test vector; no QEMU
process, downloaded artifact, or production verdict is used by this suite.
"""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tracemalloc
import struct
import zlib
import unittest

from tests.host.test_v0303_realtime import events, frame
from tools import summarize_control_plane_runtime as reporting
from tools.verify_v0303_realtime import identity


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "a" * 40
TREE = "b" * 40
RUN_URL = "https://github.com/cyllor/CyxiaOS/actions/runs/12345"

# Fixed positive fixture from the PCI producer contract, not the report checker.
PCI_FAULT_FIXTURE = '''[set-state]
event = "write_aio"
state = "1"
new_state = "2"
[inject-error]
event = "flush_to_disk"
state = "2"
iotype = "flush"
errno = "5"
once = "on"
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


def put_json(path, content):
    return put(path, json.dumps(content, indent=2) + "\n")


class RuntimeReportingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="cp-report-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.evidence = self.root / "evidence"
        self.build = self.root / "build"
        self.evidence.mkdir()
        self.build.mkdir()
        self.registry = put_json(self.root / "registry.json", {
            "G0": "REVIEW_PENDING", "G1": "NOT_READY", "runtime_status": "NOT_RUN",
            "cases": [{"id": "V302-CP01", "runtime_status": "NOT_RUN"}],
        })

    def summary(self, suite="realtime", **overrides):
        arguments = dict(suite=suite, evidence_root=self.evidence,
                         source_sha=SOURCE, source_tree=TREE, run_url=RUN_URL, run_attempt=1,
                         job_result="success", registry=self.registry)
        if suite == "cdcf":
            arguments["build_root"] = self.build
        arguments.update(overrides)
        return reporting.build_summary(**arguments)

    def realtime(self, count=5):
        put(self.evidence / "tools/source.txt", SOURCE + "\n" + TREE + "\n")
        put(self.evidence / "tools/run.txt", "12345\n1\n")
        elf = put(self.evidence / "rt.elf", b"synthetic RT ELF fixture\n")
        qemu = put(self.evidence / "tools/qemu-system-aarch64", b"synthetic emulator identity\n")
        put(self.evidence / "tools/elf.sha256", digest(elf) + "  rt.elf\n")
        put(self.evidence / "tools/qemu.sha256", digest(qemu) + "  qemu-system-aarch64\n")
        uart = frame(1, b"SMP_BOOT_OK a=4 b=15 c=0\n")
        for sequence, (name, a, b, c) in enumerate(events(), 2):
            uart += frame(sequence, f"{name} a={a} b={b} c={c}\n".encode())
        for number in range(1, count + 1):
            directory = self.evidence / f"run-{number}"
            put(directory / "uart.bin", uart)
            inputs = identity()
            inputs.update(worktree_base=SOURCE, elf_sha256=digest(elf),
                          qemu_sha256=digest(qemu), qemu_pmu_patch_attested=True,
                          argv=[str(qemu), "-smp", "4", "-kernel", str(elf)])
            put_json(directory / "inputs.json", inputs)
            # Independent expected values from the committed synthetic vector.
            result = {
                "cpu_ns": [48, 21, 25],
                "response_ns": {"dag": 70, "serial": 70},
                "preemptions": [1, 1, 0, 1],
                "cpu0_aux_ns": [44, 15, 7],
                "stop_ns": 24, "overlap_lower_ns": 14,
                "released": 3, "completed": 2, "stopped": 1,
                "formal_verdict": False, "evidence_kind": "QEMU_NATIVE",
                "uart_sha256": digest(directory / "uart.bin"),
                "inputs_sha256": digest(directory / "inputs.json"),
            }
            put_json(directory / "result.json", result)
        put(self.evidence / "exit-status.txt",
            "".join(f"{number} 0\n" for number in range(1, count + 1)))

    def native_off(self):
        put(self.build / "source.txt", SOURCE + "\n" + TREE + "\n")
        build = self.build / "cdcf/native-off"
        elf = put(build / "kernel.elf", b"synthetic native OFF kernel fixture\n")
        receipt = {
            "configuration": {"control_plane": "off", "linux_ring_compat_compiled": False,
                              "port_rust_rng_compiled": False, "compiled_compat_registrations": []},
            "kernel_elf_sha256": digest(elf),
        }
        put_json(build / "receipt.json", receipt)
        directory = self.evidence / "cdcf/native-off/available"
        serial = put(directory / "terminal/serial.txt", "synthetic CDCF serial fixture\n")
        trace = put(directory / "terminal/mmio-writes.log", "synthetic MMIO trace fixture\n")
        qemu_sha = hashlib.sha256(b"synthetic CDCF QEMU fixture").hexdigest()
        put(self.evidence / "qemu.sha256", qemu_sha + "  /tmp/qemu-system-aarch64\n")
        terminal = {"status": "PASS", "formal_verdict": False, "proof_class": "RUNTIME_QEMU",
                    "elf_sha256": digest(elf), "qemu_sha256": qemu_sha,
                    "confirmed_mask": 15, "expected_mask": 15, "unknown_mask": 0,
                    "vcpu_count": 4, "dma": {"confirmed_mask": 7, "unknown_mask": 0}}
        put_json(directory / "terminal/summary.json", terminal)
        result = {"status": "PASS", "formal_verdict": False, "proof_class": "RUNTIME_QEMU",
                  "mode": "native", "without_event_idx": False, "vcpu_count": 4,
                  "elf_sha256": digest(elf), "qemu_sha256": qemu_sha,
                  "terminal": "terminal/summary.json", "confirmed_cpus": 15, "confirmed_dma": 7,
                  "serial_sha256": digest(serial), "mmio_trace_sha256": digest(trace)}
        return put_json(directory / "summary.json", result)

    def mutate_json(self, relative, mutate):
        path = self.evidence / relative
        document = json.loads(path.read_bytes())
        mutate(document)
        put_json(path, document)

    def test_five_observed_passes_remain_pass_with_formal_acceptance_not_run(self):
        self.realtime()
        original = self.registry.read_bytes()
        result = self.summary()
        self.assertEqual(result["execution"]["status"], "PASS")
        self.assertEqual(result["execution"]["counts"]["PASS"], 5)
        self.assertEqual(result["formal_acceptance"]["runtime_status"], "NOT_RUN")
        self.assertEqual(result["full_on_off_comparison"]["status"], "NOT_ASSESSED")
        self.assertEqual(self.registry.read_bytes(), original)

    def test_unrelated_job_failure_does_not_relabel_completed_runtime_passes(self):
        self.realtime()
        result = self.summary(job_result="failure")
        self.assertEqual(result["execution"]["status"], "PASS")
        self.assertEqual(result["execution"]["job_result"], "failure")
        self.assertEqual(result["execution"]["counts"]["PASS"], 5)
        self.assertEqual(result["execution"]["counts"]["FAIL"], 0)

    def test_missing_fifth_round_is_incomplete_and_preserves_four_passes(self):
        self.realtime(count=4)
        result = self.summary()
        self.assertEqual(result["execution"]["status"], "INCOMPLETE")
        self.assertEqual(result["execution"]["counts"]["PASS"], 4)
        self.assertEqual(len(result["execution"]["cases"]), 5)

    def test_no_execution_is_distinct_from_partial_output(self):
        empty = self.summary(job_result="skipped")
        self.assertEqual(empty["execution"]["status"], "NOT_RUN")
        put(self.evidence / "run-1/inputs.json", "{}\n")
        partial = self.summary(job_result="cancelled")
        self.assertEqual(partial["execution"]["status"], "INCOMPLETE")

    def test_successful_job_without_artifacts_means_unavailable_evidence(self):
        result = self.summary(job_result="success")
        self.assertEqual(result["execution"]["status"], "INCOMPLETE")
        self.assertEqual(result["execution"]["counts"]["PASS"], 0)

    def test_nonzero_exit_remains_failure_when_other_rounds_are_missing(self):
        self.realtime(count=1)
        put(self.evidence / "exit-status.txt", "1 2\n")
        result = self.summary(job_result="failure")
        self.assertEqual(result["execution"]["status"], "FAIL")
        self.assertEqual(result["execution"]["counts"]["FAIL"], 1)

    def test_exit_zero_without_result_is_incomplete_not_pass(self):
        self.realtime()
        (self.evidence / "run-3/result.json").unlink()
        result = self.summary()
        self.assertEqual(result["execution"]["status"], "INCOMPLETE")
        self.assertEqual(result["execution"]["counts"]["PASS"], 4)

    def test_source_or_run_mismatch_cannot_claim_pass(self):
        self.realtime()
        for override in ({"source_sha": "c" * 40},
                         {"run_url": RUN_URL.replace("12345", "12346")}):
            with self.subTest(override=override):
                result = self.summary(**override)
                self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")
                self.assertEqual(result["execution"]["counts"]["PASS"], 0)

    def test_evidence_from_a_future_attempt_cannot_claim_pass(self):
        self.realtime()
        put(self.evidence / "tools/run.txt", "12345\n2\n")
        result = self.summary(run_attempt=1)
        self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")
        self.assertEqual(result["execution"]["counts"]["PASS"], 0)

    def test_rerun_may_reuse_success_without_relabeling_its_capture_attempt(self):
        self.realtime()
        recorded = (self.evidence / "tools/run.txt").read_bytes()
        result = self.summary(run_attempt=2)
        self.assertEqual(result["execution"]["status"], "PASS")
        self.assertEqual(result["run_attempt"], 2)
        captures = [capture for case in result["execution"]["cases"]
                    for capture in case["capture_identity"]]
        self.assertTrue(captures)
        self.assertTrue(all(capture["capture_attempt"] == 1 for capture in captures))
        self.assertEqual((self.evidence / "tools/run.txt").read_bytes(), recorded)

    def test_corrupt_duplicate_or_mismatched_realtime_result_is_rejected(self):
        self.realtime()
        path = self.evidence / "run-2/result.json"
        original = path.read_bytes()
        for content in (b"{", original.replace(b'"formal_verdict": false',
                                               b'"formal_verdict": true, "formal_verdict": false'),
                        original.replace(b'"uart_sha256": "', b'"uart_sha256": "0')):
            with self.subTest(content=content[:70]):
                path.write_bytes(content)
                result = self.summary()
                self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")
                self.assertEqual(result["execution"]["counts"]["PASS"], 4)
        path.write_bytes(original)

    def test_realtime_trace_and_image_changes_cannot_reuse_old_pass(self):
        self.realtime()
        for relative in ("run-1/uart.bin", "rt.elf"):
            path = self.evidence / relative
            original = path.read_bytes()
            with self.subTest(relative=relative):
                path.write_bytes(original + b"changed")
                result = self.summary()
                self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")
                self.assertLess(result["execution"]["counts"]["PASS"], 5)
            path.write_bytes(original)

    def test_cdcf_single_pass_is_visible_without_claiming_complete_matrix(self):
        self.native_off()
        result = self.summary("cdcf")
        self.assertEqual(result["execution"]["status"], "INCOMPLETE")
        self.assertEqual(result["execution"]["counts"]["PASS"], 1)
        self.assertEqual(len(result["execution"]["cases"]), 15)
        self.assertEqual(result["full_on_off_comparison"]["status"], "NOT_ASSESSED")

    def test_large_cdcf_trace_is_streamed_and_rechecked_through_its_last_byte(self):
        report = self.native_off()
        trace = put(report.parent / "terminal/mmio-writes.log", b"x" * (8 * 1024 * 1024) + b"end")
        expected = digest(trace)
        self.mutate_json(report.relative_to(self.evidence), lambda row: row.update(mmio_trace_sha256=expected))

        measure = not tracemalloc.is_tracing()
        if measure:
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
        result = self.summary("cdcf")
        if measure:
            self.assertLess(tracemalloc.get_traced_memory()[1], trace.stat().st_size)
        case = result["execution"]["cases"][0]
        self.assertEqual(case["status"], "PASS")
        relative = trace.relative_to(self.evidence).as_posix()
        self.assertIn(dict(root="evidence_root", path=relative, sha256=expected), case["evidence"])

        with trace.open("r+b") as stream:
            stream.seek(-1, 2)
            stream.write(b"!")
        case = self.summary("cdcf")["execution"]["cases"][0]
        self.assertEqual(case["status"], "INVALID_EVIDENCE")
        self.assertIn("hash mismatch", case["reason"])
        self.assertIn(dict(root="evidence_root", path=relative, sha256=digest(trace)), case["evidence"])

    def test_recorded_cdcf_failure_wins_over_missing_receipt_and_missing_cases(self):
        path = self.native_off()
        result = json.loads(path.read_bytes())
        result.update(status="FAIL", error="fixture workload assertion failed")
        put_json(path, result)
        shutil.rmtree(self.build / "cdcf")
        result = self.summary("cdcf", job_result="failure")
        self.assertEqual(result["execution"]["status"], "FAIL")
        self.assertEqual(result["execution"]["counts"]["FAIL"], 1)

    def test_wrong_plane_or_hash_cannot_be_reported_as_cdcf_off_pass(self):
        self.native_off()
        receipt = self.build / "cdcf/native-off/receipt.json"
        original = json.loads(receipt.read_bytes())
        for change in ("plane", "elf"):
            modified = copy.deepcopy(original)
            if change == "plane":
                modified["configuration"]["control_plane"] = "on"
            else:
                modified["kernel_elf_sha256"] = "0" * 64
            put_json(receipt, modified)
            with self.subTest(change=change):
                result = self.summary("cdcf")
                self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")
                self.assertEqual(result["execution"]["counts"]["PASS"], 0)

    def test_wrong_well_formed_tree_cannot_claim_runtime_pass(self):
        self.realtime()
        put(self.evidence / "tools/source.txt", SOURCE + "\n" + "c" * 40 + "\n")
        result = self.summary()
        self.assertEqual(result["execution"]["counts"]["PASS"], 0)
        self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")

    def test_dma_unknown_cannot_coexist_with_complete_stop(self):
        self.native_off()
        relative = "cdcf/native-off/available/terminal/summary.json"
        for unknown in (1, None):
            with self.subTest(unknown=unknown):
                def mutate(row):
                    if unknown is None:
                        row["dma"].pop("unknown_mask", None)
                    else:
                        row["dma"]["unknown_mask"] = unknown
                self.mutate_json(relative, mutate)
                case = self.summary("cdcf")["execution"]["cases"][0]
                self.assertEqual(case["status"], "INVALID_EVIDENCE")

    def test_realtime_qemu_binary_mutation_cannot_reuse_pass(self):
        self.realtime()
        binary = self.evidence / "tools/qemu-system-aarch64"
        binary.write_bytes(binary.read_bytes() + b"changed")
        result = self.summary()
        self.assertEqual(result["execution"]["counts"]["PASS"], 0)
        self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")

    def test_realtime_qemu_binary_missing_cannot_reuse_pass(self):
        self.realtime()
        (self.evidence / "tools/qemu-system-aarch64").unlink()
        result = self.summary()
        self.assertEqual(result["execution"]["counts"]["PASS"], 0)
        self.assertEqual(result["execution"]["status"], "INVALID_EVIDENCE")

    def x86_storage_fixture(self, kind):
        # Synthetic receipt-boundary fixture only, not a native recovery proof.
        directory = self.evidence / "cdcf/x86-off" / kind
        put(self.build / "source.txt", SOURCE + "\n" + TREE + "\n")
        # Source and kernel bindings are exercised by the production case wrapper.
        build = self.evidence / "cdcf/x86-off/build"
        elf = put(build / "kernel.elf", b"synthetic x86 ELF")
        manifest = put_json(build / "build-manifest.json", {"control_plane": "off", "source_sha256": "c" * 64})
        report = {"status": "PASS", "formal_verdict": False, "physical_power_loss_verified": False,
                  "control_plane": "off", "source_sha256": "c" * 64,
                  "kernel_sha256": digest(elf), "build_manifest_sha256": digest(manifest)}
        blank = b"\0" * (2 * 1024 * 1024)

        width = 768 * 512
        old_value = b"cdcf-prior-committed"
        new_value = b"cdcf-second-uncommitted"

        def slot(generation, value):
            # Nonzero second half makes the torn payload distinguishable.
            payload = value.ljust(512, b"x")
            header = b"CYXSNAP1" + struct.pack("<IIQII", 1, 512, generation, len(payload), zlib.crc32(payload))
            header = header.ljust(508, b"\0")
            header += struct.pack("<I", zlib.crc32(header))
            return (header + payload).ljust(width, b"\0")

        seed_raw = slot(1, old_value) + blank[width:]
        stable_raw = seed_raw[:width] + slot(2, new_value) + seed_raw[2 * width:]

        def raw(name, data):
            return digest(put(directory / name, data))

        def guest(prefix):
            for name in ("argv.json", "commands.json", "qmp.json", "qemu-stderr.log", "serial.raw"):
                put(directory / prefix / name, "synthetic " + name)

        def counters(**values):
            result = dict.fromkeys(("rd_operations", "wr_operations", "wr_bytes", "flush_operations",
                                    "failed_rd_operations", "failed_wr_operations", "failed_flush_operations"), 0)
            result.update(values)
            return result

        def cold_guest(prefix, generation):
            guest(prefix)
            marker = f"STORAGE_RECOVERED generation={generation} slot={generation - 1} BOOTSTRAP\n".encode()
            value = old_value if generation == 1 else new_value
            put(directory / prefix / "serial.raw", marker + value + b"\r\n")
            put_json(directory / prefix / "commands.json", [{"command": "cat /cdcf-state", "serial_offset": len(marker)}])
            put_json(directory / prefix / "qmp.json", [
                {"direction": "send", "message": {"execute": "query-blockstats", "id": 2}},
                {"direction": "receive", "message": {"id": 2, "return": [
                    {"node-name": "cdcf-disk", "stats": dict(counters(rd_operations=3), account_failed=True)}]}}
            ])

        def wire_fixture(name, mutation, phase):
            # A synthetic, deterministic post-arm trace with real NBD bytes
            # and explicit completion/ACK records. No Guest execution here.
            prefix = directory / name / "nbd"
            inputs = put_json(directory / name / "inputs.json", {
                "phase": phase, "mutation": mutation, "seed_sha256": report["seed_disk_sha256"],
                "build_manifest_sha256": report["build_manifest_sha256"]})
            binding = digest(inputs)
            put_json(prefix / "start.json", dict(version=2, run_id="synthetic", size=len(seed_raw),
                     disk_initial_sha256=report["seed_disk_sha256"], phase=phase, cut=mutation,
                     unflushed="drop", max_pending_sectors=32768, trace_encoding="raw",
                     event_clock="host-monotonic-ns-v1", mutation_scope="post-arm-v1", arm_input_sha256=binding))
            rows, stream = [], bytearray()
            pending = {}
            flushes = acks = requests = raw_mutations = armed_mutations = 0
            stable = bytearray(seed_raw)
            cut = None

            def event(name, **fields):
                row = dict(event=name, monotonic_ns=len(rows), **fields)
                rows.append(row)
                return row

            def request(kind, offset, body, armed):
                nonlocal requests, raw_mutations, armed_mutations, flushes, acks, cut
                requests += 1
                raw_mutations += 1
                armed_mutations += int(armed)
                ordinal = armed_mutations if armed else 0
                header = struct.pack(">IHHQQI", 0x25609513, 0, kind, requests, offset, len(body))
                event("request", id=requests, kind=kind, handle=requests, offset=offset, length=len(body),
                      mutation=ordinal, raw_mutation=raw_mutations, scope="armed" if armed else "prepare",
                      wire_offset=len(stream), data_sha256=hashlib.sha256(body).hexdigest())
                stream.extend(header + body)
                selected = armed and mutation != 0 and ordinal == mutation
                if not (selected and phase == "before"):
                    if kind == 1:
                        pending[offset] = body
                    else:
                        for at, value in pending.items():
                            stable[at:at + 512] = value
                        pending.clear()
                        flushes += 1
                    event("complete", id=requests, pending_sectors=len(pending), flushes=flushes)
                    event("ack", id=requests, reply=struct.pack(">IIQ", 0x67446698, 0, requests).hex(),
                          data_sha256=hashlib.sha256(b"").hexdigest())
                    acks += 1
                if selected:
                    cut = event("cut", id=requests, mutation=ordinal, raw_mutation=raw_mutations,
                                phase=phase, surviving_offsets=[], discarded_sectors=len(pending),
                                acks=acks, flushes=flushes)
                    return False
                return True

            request(3, 0, b"", False)
            event("arm", input_sha256=binding, requests=requests, raw_mutations=raw_mutations,
                  acks=acks, flushes=flushes, pending_sectors=0)
            for kind, offset, body in ((1, width + 512, stable_raw[width + 512:width + 1024]),
                                       (3, 0, b""), (1, width, stable_raw[width:width + 512]), (3, 0, b"")):
                if not request(kind, offset, body, True):
                    break
            raw_bytes = bytes(stream)
            events = "".join(json.dumps(row) + "\n" for row in rows).encode()
            put(prefix / "requests.bin", raw_bytes)
            put(prefix / "events.jsonl", events)
            put_json(prefix / "capture.json", dict(version=1, events_raw_sha256=hashlib.sha256(events).hexdigest(),
                                                    requests_raw_sha256=hashlib.sha256(raw_bytes).hexdigest()))
            disk_hash = raw(name + "/disk.raw", bytes(stable))
            proof = dict(version=2, run_id="synthetic", requests=requests, mutations=armed_mutations,
                         flushes=flushes, acknowledged_flushes=flushes, reordered_replies=False, cut=cut,
                         disk_final_sha256=disk_hash, raw_mutations=raw_mutations, mutation_scope="post-arm-v1")
            return proof, disk_hash

        guest("seed")
        report["seed_disk_sha256"] = raw("committed.raw", seed_raw)
        if kind == "media-cut":
            report["stable_disk_sha256"] = raw("complete/disk.raw", stable_raw)
            report["second"] = {"length": 512}
            report["cases"] = {}
            for name in ("complete", "before-payload-flush", "before-header-flush", "after-header-flush-ack"):
                guest(name + "/guest")
            report["clean_trace"], _ = wire_fixture("complete", 0, "before")
            report["mutations"] = [[1, width + 512, 512], [3, 0, 0], [1, width, 512], [3, 0, 0]]
            for name, generation, phase, flushes in (
                ("before-payload-flush", 1, "before", 0), ("before-header-flush", 1, "before", 1),
                ("after-header-flush-ack", 2, "after-ack", 2),
                ("torn-header", 1, None, None), ("torn-payload", 1, None, None),
            ):
                cold_guest(name + "/reboot", generation)
                if name.startswith("torn-"):
                    offset = width + (512 if name == "torn-payload" else 0)
                    data = stable_raw[:offset + 256] + seed_raw[offset + 256:offset + 512] + stable_raw[offset + 512:]
                if phase:
                    proof, disk = wire_fixture(name, 2 if name == "before-payload-flush" else 4, phase)
                else:
                    disk = raw(name + "/disk.raw", data)
                case = {"cold": {"generation": generation, "slot": generation - 1,
                                 "disk_sha256": disk, "qmp": counters(rd_operations=3)}}
                if phase:
                    case["wire"] = proof
                report["cases"][name] = case
        else:
            guest("fault")
            cold_guest("reboot", 1)
            put(directory / "fault/blkdebug.ini", PCI_FAULT_FIXTURE)
            fault_raw = seed_raw[:width] + bytes(512) + stable_raw[width + 512:]
            report.update(final_disk_sha256=raw("fault.raw", fault_raw),
                          seed_stats=counters(flush_operations=2), before=counters(),
                          verified=counters(rd_operations=3, wr_operations=1, wr_bytes=512, failed_flush_operations=1),
                          rejected=counters(rd_operations=3, wr_operations=1, wr_bytes=512, failed_flush_operations=1),
                          reboot_stats=counters(rd_operations=3), committed={"length": 512}, attempted_bytes=512,
                          reset_observed_ns=42, block_io_error={"node-name": "cdcf-disk", "operation": "write", "action": "report"})

            def qmp_stats(prefix, values, fault=False):
                rows = []
                for i, value in enumerate(values, 1):
                    if fault and i == 2:
                        rows.append({"direction": "receive", "message": {"event": "BLOCK_IO_ERROR",
                                     "data": report["block_io_error"]}})
                    rows.extend([{"direction": "send", "message": {"execute": "query-blockstats", "id": i}},
                                 {"direction": "receive", "message": {"id": i, "return": [
                                     {"node-name": "cdcf-disk", "stats": dict(value, account_failed=True)}]}}])
                put_json(directory / prefix / "qmp.json", rows)

            qmp_stats("seed", [report["seed_stats"]])
            qmp_stats("fault", [report[k] for k in ("before", "verified", "rejected")], fault=True)
            attempt = (b"STORAGE_CHECKPOINT_BEGIN generation=2 bytes=512 \n"
                       b"STORAGE_RECOVERY operation=Flush result=unknown dma_stop=Ok(42) backend=ModernPci\n"
                       b"STORAGE_REBIND mode=read-only\nSTORAGE_VERIFIED_READ_ONLY generation=1 slot=0\n")
            put(directory / "fault/serial.raw", attempt + b"STORAGE_CHECKPOINT_REJECT read-only or absent\n")
            put_json(directory / "fault/commands.json", [{"command": "storage checkpoint", "serial_offset": 0},
                     {"command": "storage checkpoint", "serial_offset": len(attempt)}])
        report["evidence_sha256"] = {str(path.relative_to(directory)): digest(path)
                                     for path in directory.rglob("*") if path.is_file() and path.name not in ("disk.raw", "committed.raw", "fault.raw")}
        return directory, report

    def x86_storage_status(self, kind, directory, report):
        put_json(directory / "summary.json", report)
        context = dict(evidence_root=self.evidence, build_root=self.build,
                       source_sha=SOURCE, source_tree=TREE, run_id="12345", run_attempt=1,
                       job_result="success", compiled_source_sha256="c" * 64)
        spec = next(item for item in reporting.cdcf_specs() if item[0] == "x86-off-" + kind)
        return reporting.assess_cdcf(context, spec)["status"]

    def test_x86_storage_receipt_boundaries(self):
        kind = "media-cut"
        directory, original = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")
        for case in ("missing-index", "null-cases", "wrong-cold", "wrong-stage"):
            with self.subTest(case=case):
                report = copy.deepcopy(original)
                if case == "missing-index":
                    report["evidence_sha256"] = {"seed/serial.raw": report["evidence_sha256"]["seed/serial.raw"]}
                elif case == "null-cases":
                    report["cases"] = dict.fromkeys(report["cases"])
                elif case == "wrong-cold":
                    report["cases"]["after-header-flush-ack"]["cold"].update(generation=1, slot=0)
                else:
                    wire = report["cases"]["after-header-flush-ack"]["wire"]
                    wire["cut"]["phase"] = "before"
                    wire["acknowledged_flushes"] = 1
                self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")
        shutil.copyfile(directory / "before-header-flush/disk.raw", directory / "after-header-flush-ack/disk.raw")
        self.assertEqual(self.x86_storage_status(kind, directory, original), "INVALID_EVIDENCE")

    def test_x86_pci_storage_receipt_boundaries(self):
        kind = "pci-recovery"
        directory, report = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, report), "PASS")
        report["verified"].update(flush_operations=1, failed_flush_operations=0)
        report["rejected"] = report["verified"].copy()
        self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")

    def test_x86_storage_raw_semantics(self):
        kind = "media-cut"
        directory, original = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")
        for mutation in ("wrong-medium", "empty-wire", "empty-uart", "qmp-write", "untorn-medium"):
            with self.subTest(mutation=mutation):
                report = copy.deepcopy(original)
                name = "after-header-flush-ack"
                if mutation in ("wrong-medium", "untorn-medium"):
                    if mutation == "untorn-medium":
                        name = "torn-header"
                        source = directory / "complete/disk.raw"
                    else:
                        source = directory / "before-header-flush/disk.raw"
                    path = directory / name / "disk.raw"
                    old = path.read_bytes()
                    shutil.copyfile(source, path)
                    new_hash = digest(path)
                    report["cases"][name]["cold"]["disk_sha256"] = new_hash
                    if "wire" in report["cases"][name]:
                        report["cases"][name]["wire"]["disk_final_sha256"] = new_hash
                else:
                    relative = name + ("/nbd/requests.bin" if mutation == "empty-wire" else
                                       "/reboot/serial.raw" if mutation == "empty-uart" else "/reboot/qmp.json")
                    path = directory / relative
                    old = path.read_bytes()
                    if mutation == "qmp-write":
                        data = json.loads(old)
                        data[1]["message"]["return"][0]["stats"].update(wr_operations=1, flush_operations=1)
                        put_json(path, data)
                    else:
                        path.write_bytes(b"")
                    report["evidence_sha256"][relative] = digest(path)
                try:
                    self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")
                finally:
                    path.write_bytes(old)
                self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")

    def test_x86_nbd_raw_replay_negative_controls(self):
        kind = "media-cut"
        directory, original = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")
        prefix = "after-header-flush-ack/nbd/"
        for mutation in ("magic", "payload", "one-byte", "missing-events"):
            with self.subTest(mutation=mutation):
                report = copy.deepcopy(original)
                wire = directory / (prefix + "requests.bin")
                events_path = directory / (prefix + "events.jsonl")
                capture = directory / (prefix + "capture.json")
                old = {p: p.read_bytes() for p in (wire, events_path, capture)}
                try:
                    if mutation == "missing-events":
                        rows = [json.loads(line) for line in old[events_path].splitlines()]
                        put(events_path, "".join(json.dumps(r) + "\n" for r in rows if r["event"] in ("arm", "cut")))
                    elif mutation == "one-byte":
                        put(wire, b"x")
                    else:
                        modified = bytearray(old[wire])
                        # The first request is preparation FLUSH; the next
                        # header begins at byte 28 and WRITE data at byte 56.
                        modified[0 if mutation == "magic" else 56] ^= 1
                        put(wire, bytes(modified))
                    put_json(capture, dict(version=1, events_raw_sha256=digest(events_path), requests_raw_sha256=digest(wire)))
                    for p in old:
                        report["evidence_sha256"][str(p.relative_to(directory))] = digest(p)
                    self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")
                finally:
                    for p, data in old.items():
                        p.write_bytes(data)
                self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")

    def test_x86_pci_fault_raw_negative_controls(self):
        kind = "pci-recovery"
        directory, original = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")
        for relative, replacement in (("fault/qmp.json", b"[]"), ("fault/serial.raw", b""),
                                      ("fault/blkdebug.ini", b"[set-state]\nevent = \"write_aio\"\n")):
            with self.subTest(relative=relative):
                report = copy.deepcopy(original)
                path = directory / relative
                old = path.read_bytes()
                try:
                    put(path, replacement)
                    report["evidence_sha256"][relative] = digest(path)
                    self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")
                finally:
                    path.write_bytes(old)
                self.assertEqual(self.x86_storage_status(kind, directory, original), "PASS")

    def test_x86_pci_fault_config_rejects_nonce_with_updated_digest(self):
        kind = "pci-recovery"
        directory, report = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, report), "PASS")
        path = put(directory / "fault/blkdebug.ini",
                   PCI_FAULT_FIXTURE.replace('\nonce = "on"\n', '\nnonce = "on"\n'))
        report["evidence_sha256"]["fault/blkdebug.ini"] = digest(path)
        self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")

    def test_x86_pci_empty_raw_reboot(self):
        kind = "pci-recovery"
        directory, report = self.x86_storage_fixture(kind)
        self.assertEqual(self.x86_storage_status(kind, directory, report), "PASS")
        path = put(directory / "reboot/serial.raw", b"")
        report["evidence_sha256"]["reboot/serial.raw"] = digest(path)
        self.assertEqual(self.x86_storage_status(kind, directory, report), "INVALID_EVIDENCE")

    def test_markdown_identifies_raw_evidence_and_keeps_scope_separate(self):
        self.realtime()
        summary = self.summary()
        text = reporting.render_markdown(summary)
        self.assertIn(RUN_URL, text)
        self.assertIn(SOURCE, text)
        self.assertIn("run-1/result.json", text)
        self.assertIn("PASS", text)
        self.assertIn("NOT_RUN", text)
        self.assertIn("NOT_ASSESSED", text)

    def test_cli_success_means_report_written_while_failed_round_remains_fail(self):
        self.realtime(count=1)
        put(self.evidence / "exit-status.txt", "1 3\n")
        output = self.root / "summary.json"
        markdown = self.root / "summary.md"
        completed = subprocess.run([
            sys.executable, str(ROOT / "tools/summarize_control_plane_runtime.py"),
            "--suite", "realtime", "--evidence-root", str(self.evidence),
            "--source-sha", SOURCE, "--source-tree", TREE, "--run-url", RUN_URL, "--run-attempt", "1",
            "--job-result", "failure", "--registry", str(self.registry),
            "--json", str(output), "--markdown", str(markdown),
        ], cwd=ROOT, capture_output=True, text=True, timeout=20)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(markdown.is_file(), completed.stderr)
        self.assertEqual(json.loads(output.read_bytes())["execution"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
