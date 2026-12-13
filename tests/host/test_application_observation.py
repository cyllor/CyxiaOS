"""Execute actual native application projection and ProcessRecord functions.

The owner storage/clock/lock seams are finite host fixtures. These results do
not claim guest execution, physical frame retirement or application support.
"""
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TASK = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services"
sys.path.insert(0, str(ROOT / "tools"))
import native_application_observation as decoder


def comment_module(source):
    return "\n".join("//" + line[3:] if line.startswith("//!") else line
                     for line in source.splitlines())


class ApplicationObservation(unittest.TestCase):
    def test_original_owner_projection_functions(self):
        source = Path(__file__).with_name("application_observation_harness.rs.in").read_text()
        scheduler = (ROOT / "crates/prototype/src/domains/tasks/scheduler/observation.rs").read_text()
        kind = scheduler[scheduler.index("#[derive"):scheduler.index("impl Scheduler")]
        arena = (TASK / "native_runtime/arena.rs").read_text()
        identities = arena[arena.index("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(in super::super) struct ProcessKey"):
                           arena.index("\nuse super::*;\nuse super::super::managed_roots")]
        inputs = {
            "ACTUAL_SCHEDULER_VIEW_TYPE": kind,
            "ACTUAL_ARENA_IDENTITIES": identities,
            "ACTUAL_RUNTIME_OBSERVATION": comment_module((TASK / "native_runtime/observation.rs").read_text()),
            "ACTUAL_APPLICATION_OBSERVATION": comment_module((TASK / "application_observation.rs").read_text()),
        }
        for marker, value in inputs.items():
            source = source.replace("// " + marker, value)
        with tempfile.TemporaryDirectory(prefix="cyx-app-observation-") as temporary:
            work = Path(temporary)
            harness = work / "observation.rs"
            binary = work / "observation"
            harness.write_text(source)
            compile_result = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                "--cfg", 'feature="v0303-group-arena-trial"', "--cfg", 'feature="v0303-native-ipc-trial"',
                str(harness), "-o", str(binary)],
                text=True, capture_output=True)
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            sample = work / "native-observation.bin"
            cpu_sample = work / "native-cpu-observation.bin"
            env = dict(os.environ, CYX_APPLICATION_SAMPLE_PATH=str(sample),
                       CYX_APPLICATION_CPU_SAMPLE_PATH=str(cpu_sample))
            result = subprocess.run([str(binary), "--test-threads=1", "--nocapture"], text=True, capture_output=True, env=env)
            print(result.stdout)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("5 passed", result.stdout)
            data = sample.read_bytes()
            decoded = decoder.decode_application(data)
            self.assertEqual(decoded["first"]["vm_usage"]["committed_pages"], 5)
            self.assertEqual(decoded["latest"]["vm_usage"]["committed_pages"], 0)
            self.assertEqual(decoded["latest"]["coverage"], "PARTIAL")
            self.assertIsNone(decoded["latest"]["physical_resident_pages"])
            self.assertEqual(decoded["latest"]["poll_continuations"], 1)
            self.assertFalse(decoded["whole_work_package_complete"])
            for position, value, message in [(0, 3, "torn"), (22, 4, "conserve"), (41, 0, "incarnation")]:
                damaged = bytearray(data)
                struct.pack_into("<Q", damaged, position * 8, value)
                with self.assertRaisesRegex(ValueError, message):
                    decoder.decode_application(bytes(damaged))
            self.assertIsNone(decoder.decode_application(bytes(decoder.APPLICATION_BYTES))["latest"])
            self.assertIsNone(decoder.decode_cpu(bytes(decoder.CPU_BYTES)))
            cpu_data = cpu_sample.read_bytes()
            cpu = decoder.decode_cpu(cpu_data)
            self.assertEqual(cpu["group"], {"id": 42, "generation": 7})
            self.assertEqual((cpu["sampled_ns"], cpu["owner_time_ns"]), (77, 65))
            self.assertEqual(cpu["retained_actual_cpu_ns"], 11)
            self.assertEqual((cpu["retained_threads"], cpu["blocked_threads"],
                              cpu["exited_retained_threads"]), (3, 1, 1))
            self.assertIsNone(cpu["current_ready_episode_union_ns"])
            self.assertFalse(cpu["atomic_with_native_snapshot"])
            self.assertFalse(cpu["historical_psi"])
            damaged_cpu = bytearray(cpu_data)
            struct.pack_into("<Q", damaged_cpu, 23 * 8, 4)
            with self.assertRaisesRegex(ValueError, "torn"):
                decoder.decode_cpu(bytes(damaged_cpu))


if __name__ == "__main__":
    unittest.main()
