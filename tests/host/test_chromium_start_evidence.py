"""Negative controls for the guest evidence parser and bounded runtime."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools import chromium_start_evidence as e

ROOT = Path(__file__).resolve().parents[2]


def trace(pc):
    return f"Trace 0: 0x10ad000 [00000000/{pc:016x}/00000001/ff028200] \n"


class EvidenceTests(unittest.TestCase):
    def test_pc_matches_only_exact_cpu_and_offset(self):
        self.assertEqual(e.checkpoints(trace(e.BASE+0x479eb00))[0]["symbol"], "_start")
        self.assertEqual(e.checkpoints(trace(e.BASE+e.CHILD+0x479ec14))[0]["pid"], 260)
        self.assertEqual(e.checkpoints(trace(e.BASE+0x479ec18)), [])
        for bad in ("main", trace(0), trace(e.BASE+0x479eb00).replace("Trace 0", "Trace 1")):
            with self.assertRaises(ValueError):
                e.checkpoints(bad)

    def test_no_forged_markers_from_user_log(self):
        # Userspace writes are hex-free, length-delimited integer packets.
        marker = b"V5_STOP a=0 b=0 c=0\n"
        packet = bytearray()
        for n in range(0, len(marker), 8):
            chunk = marker[n:n+8]
            packet += f"V5_OUT a={64+len(chunk)} b={int.from_bytes(chunk, 'little')} c=0\n".encode()
        records, output = e.records(bytes(packet))
        self.assertNotIn("STOP", records)
        self.assertEqual(output, marker.decode())

    def test_no_false_success_on_loader_or_quit(self):
        serial = b"V5_VERIFIED a=5334 b=95 c=213224\nV5_STOP a=0 b=0 c=9\n"
        for t in ("", trace(e.BASE+0x479ec14), trace(e.BASE+0x479eb00)+trace(e.BASE+0x479ec14)):
            result, _ = e.classify(serial, t, e.IMAGE_SHA256)
            for k in ("pinned_browser_entry", "zygote_request_handled", "desktop_verified"):
                self.assertFalse(result[k])
            self.assertEqual(result["runtime_status"], "INCOMPLETE")

    def test_missing_or_out_of_order_milestones(self):
        self.assertTrue(e.ordered(["ld", "start", "ctor", "main"], ["start", "main"]))
        self.assertFalse(e.ordered(["main", "start"], ["start", "main"]))
        self.assertFalse(e.ordered(["start", "main"], ["start", "main", "main"]))

    def test_malformed_transport(self):
        for bad in (b"V5_EXIT", b"V5_OUT a=83 b=9 c=1", b"V5_TASK a=18446744073709551616 b=0 c=0"):
            with self.assertRaises(ValueError):
                e.records(bad)

    def test_runtime_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            # The workspace profile uses abort. rustc's host test runner needs unwind.
            run = subprocess.run(
                ["cargo", "build", "--locked", "--offline", "--message-format=json",
                 "-p", "cyxia-posix", "--features", "linux-elf"],
                check=True, cwd=ROOT, capture_output=True, text=True,
                env=dict(os.environ, CARGO_PROFILE_DEV_PANIC="unwind", CARGO_TARGET_DIR=tmp),
            )
            library = next(Path(f) for d in map(json.loads, run.stdout.splitlines())
                           if d.get("target", {}).get("name") == "cyxia_posix"
                           for f in d["filenames"] if f.endswith(".rlib"))
            binary = Path(tmp)/"runtime"
            subprocess.run(
                ["rustc", "--edition", "2024", "--test", "tests/host/chromium_start_runtime.rs",
                 "--extern", "cyxia_posix="+str(library), "-L", "dependency="+str(library.parent/"deps"),
                 "-o", binary], check=True, cwd=ROOT,
            )
            subprocess.run([binary], check=True, cwd=ROOT)
