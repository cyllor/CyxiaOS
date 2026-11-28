"""Unit regressions for the D08 semantic replay. All data here is synthetic."""

import base64
from copy import deepcopy
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zlib

import check_v0199_d08_verdict as judge
from verify_v0199_d08_flush import (COUNTERS, DRIVER_OK, ERROR_COUNTERS, FAILED, FLUSH,
                                    OTHER_COUNTERS, STARTUP, VERSION_1, reopen_argv)


def serial_frames(lines):
    data = bytearray()
    for seq, line in enumerate(lines, 1):
        payload = (line + "\n").encode("ascii")
        frame = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, seq) + payload
        data.extend(frame + struct.pack("<I", zlib.crc32(frame)))
    return bytes(data)


def capture(phase, original_paths):
    flush = phase == "with-flush"
    shared = ["SMP_BOOT_OK a=4 b=15 c=0"]
    lines = shared + (["V020_W11_MEDIA_STEP a=4 b=1 c=2", "V020_SIGNED_RESIDENT_BOOT a=2 b=8 c=0"] if flush
                      else ["V020_W11_MEDIA_ATTACH_ERROR a=3 b=0 c=0", STARTUP])
    serial = serial_frames(lines)
    records = [{"direction": "receive", "message": {"QMP": {"version": judge.QMP_VERSION}}}]
    call_id = 0

    def exchange(command, result, args=None):
        nonlocal call_id
        call_id += 1
        request = {"execute": command, "id": call_id}
        if args is not None:
            request["arguments"] = args
        records.extend((
            {"direction": "send", "message": request},
            {"direction": "receive", "message": {"id": call_id, "return": result}},
        ))

    def snapshot(count, status):
        exchange("x-query-virtio", [{"path": "/d08"}])
        features = [FLUSH] if flush else []
        exchange("x-query-virtio-status", {
            "device-id": 2,
            "host-features": {"dev-features": features, "transports": [VERSION_1]},
            "guest-features": {"dev-features": features},
            "status": {"statuses": status},
        }, {"path": "/d08"})
        exchange("query-block", [{"device": "scratch", "qdev": "d08", "inserted": {
            "file": str(original_paths["scratch_path"]), "ro": False, "drv": "raw",
            "image": {"virtual-size": judge.SCRATCH_BYTES}, "cache": {"no-flush": False},
        }}])
        stats = {**dict.fromkeys(COUNTERS, count), **dict.fromkeys(OTHER_COUNTERS + ERROR_COUNTERS, 0),
                 "account_failed": True, "account_invalid": True}
        exchange("query-blockstats", [{"device": "scratch", "stats": stats}])

    exchange("qmp_capabilities", {})
    exchange("query-cpus-fast", [{"cpu-index": i, "qom-type": "cortex-a53-arm-cpu"} for i in range(4)])
    exchange("query-memory-size-summary", {"base-memory": 1024**3, "plugged-memory": 0})
    snapshot(0, [])
    exchange("cont", {})
    exchange("ringbuf-read", base64.b64encode(serial).decode(),
             {"device": "cyxlog", "size": 65536, "format": "base64"})
    exchange("stop", {})
    snapshot(int(flush), [DRIVER_OK if flush else FAILED])
    exchange("quit", {})
    return serial, records


class D08VerdictTests(unittest.TestCase):
    def setUp(self):
        output = TemporaryDirectory()
        self.addCleanup(output.cleanup)
        self.root = Path(output.name)
        self.original_paths = {key: Path("/original") / key for key in judge.PATH_FIELDS}

    def stage(self, phase, serial, records, *, exit_code=0, argc_mutation=None):
        out = self.root / phase
        out.mkdir(exist_ok=True)
        argv = reopen_argv(self.original_paths["qemu_path"], self.original_paths["reopen_elf_path"],
                           self.original_paths["scratch_path"], flush=phase == "with-flush")
        if argc_mutation is not None:
            argv.append(argc_mutation)
        (out / "argv.json").write_text(json.dumps(argv))
        (out / "process-exit.json").write_text(json.dumps({"returncode": exit_code}))
        (out / "qmp.jsonl").write_text("\n".join(json.dumps(row) for row in records) + "\n")
        (out / "serial.bin").write_bytes(serial)
        return {f"{phase}/{name}": out / name for name in judge.PHASE_FILES}

    def replay(self, phase, evidence):
        before = "11" * 32
        after = "22" * 32 if phase == "with-flush" else before
        return judge._reopen(evidence, phase, self.original_paths, before, after)

    def test_relocated_paired_transcripts_replay_without_a_status_claim(self):
        for phase in judge.PHASES:
            with self.subTest(phase=phase):
                evidence = self.stage(phase, *capture(phase, self.original_paths))
                _, features = self.replay(phase, evidence)
                self.assertEqual(features, {FLUSH} if phase == "with-flush" else set())

    def test_frozen_argv_and_qmp_version_cannot_be_replaced(self):
        phase = "without-flush"
        raw, transcript = capture(phase, self.original_paths)
        with self.assertRaises(judge.D08VerdictError) as exc:
            self.replay(phase, self.stage(phase, raw, transcript, argc_mutation="-nodefaults"))
        self.assertEqual(exc.exception.reason_code, 3)
        transcript = deepcopy(transcript)
        transcript[0]["message"]["QMP"]["version"]["package"] = "different"
        with self.assertRaises(judge.D08VerdictError) as exc:
            self.replay(phase, self.stage(phase, raw, transcript))
        self.assertEqual(exc.exception.reason_code, 3)

    def test_capture_loss_and_device_progress_have_distinct_reasons(self):
        phase = "without-flush"
        raw, transcript = capture(phase, self.original_paths)
        with self.assertRaises(judge.D08VerdictError) as exc:
            self.replay(phase, self.stage(phase, raw, transcript, exit_code=-15))
        self.assertEqual(exc.exception.reason_code, 2)
        with self.assertRaises(judge.D08VerdictError) as exc:
            self.replay(phase, self.stage(phase, raw[:-1], transcript))
        self.assertEqual(exc.exception.reason_code, 5)
        statistics = [row["message"]["return"][0]["stats"] for row in transcript
                      if isinstance(row["message"].get("return"), list) and row["message"]["return"]
                      and "stats" in row["message"]["return"][0]]
        statistics[-1]["wr_operations"] = 1
        with self.assertRaises(judge.D08VerdictError) as exc:
            self.replay(phase, self.stage(phase, raw, transcript))
        self.assertEqual(exc.exception.reason_code, 4)

    def test_formal_replay_rejects_hidden_failed_or_invalid_io(self):
        phase = "without-flush"
        for key, value in (("failed_wr_operations", 1), ("invalid_flush_operations", 1),
                           ("account_failed", False), ("account_invalid", False)):
            raw, transcript = capture(phase, self.original_paths)
            stats = [row["message"]["return"][0]["stats"] for row in transcript
                     if isinstance(row["message"].get("return"), list) and row["message"]["return"]
                     and "stats" in row["message"]["return"][0]]
            stats[-1][key] = value
            with self.subTest(key=key), self.assertRaises(judge.D08VerdictError) as exc:
                self.replay(phase, self.stage(phase, raw, transcript))
            self.assertEqual(exc.exception.reason_code, 5)

    def test_missing_frozen_input_and_missing_capture_remain_not_run(self):
        with self.assertRaises(judge.D08VerdictError) as exc:
            judge.judge_d08({}, {}, {})
        self.assertEqual(exc.exception.reason_code, 1)
        test_artifact = self.root / "frozen_input"
        test_artifact.touch()
        inputs = dict.fromkeys(judge.INPUTS, test_artifact)
        with patch.object(judge, "_frozen_configuration", return_value=(None, {}, {}, 120)):
            with self.assertRaises(judge.D08VerdictError) as exc:
                judge.judge_d08({}, inputs, {})
        self.assertEqual(exc.exception.reason_code, 2)

    def test_capture_from_other_run_is_missing_proof(self):
        object_file = self.root / "raw_object"
        object_file.write_text(json.dumps({"run_id": 3, "pre_run_sha256": "22" * 32}))
        inputs = dict.fromkeys(judge.INPUTS, object_file)
        evidence = dict.fromkeys(judge.EVIDENCE, object_file)
        expected = {"run_id": 3, "pre_run_sha256": "11" * 32}
        with patch.object(judge, "_frozen_configuration", return_value=(None, {}, {}, 120)):
            with self.assertRaises(judge.D08VerdictError) as exc:
                judge.judge_d08(expected, inputs, evidence)
        self.assertEqual(exc.exception.reason_code, 2)


if __name__ == "__main__":
    unittest.main()
