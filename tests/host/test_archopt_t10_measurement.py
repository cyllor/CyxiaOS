"""Exercise the host-only checkpoint counter carrier without the kernel or QEMU.

The fixture substitutes only a sector-backed device and clock around the
production CPU0 checkpoint service. The recorded values are existing
STORAGE_STATUS/AI_DOMAIN counters plus foreground poll calls observed by the
harness. They are counter evidence for future measurements, not native timing or
guest execution evidence.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
SAMPLE_MARKER = "ARCHOPT_T10_SAMPLE "
STATUS_MARKER = "ARCHOPT_T10_STATUS "
AI_MARKER = "ARCHOPT_T10_AI "
REPORT_MARKER = "ARCHOPT_T10_REPORT "
TEST_NAME = "archopt_t10_checkpoint_counter_report"


def marker_payload(line, marker):
    at = line.find(marker)
    return None if at < 0 else line[at + len(marker):].strip()


def parse_pairs(payload):
    fields = {}
    for token in payload.split():
        key, separator, value = token.partition("=")
        if not separator:
            continue
        if value and (value.isdigit() or (value[0] == "-" and value[1:].isdigit())):
            fields[key] = int(value)
        else:
            fields[key] = value
    return fields


def parse_report(output):
    samples = {}
    current = None
    for line in output.splitlines():
        payload = marker_payload(line, SAMPLE_MARKER)
        if payload is not None:
            fields = parse_pairs(payload)
            label = fields.pop("label")
            if label in samples:
                raise AssertionError(f"duplicate checkpoint sample {label}")
            harness = {}
            for key in ("polls", "disk_writes", "disk_flushes"):
                harness[key] = fields.pop(key)
            samples[label] = {"harness": harness, "storage": {}, "ai": {}}
            current = label
            continue
        for marker, section in ((STATUS_MARKER, "storage"), (AI_MARKER, "ai")):
            payload = marker_payload(line, marker)
            if payload is not None:
                if current is None:
                    raise AssertionError(f"{section} counter line without a sample")
                samples[current][section] = parse_pairs(payload)
                break
    return samples


class ArchoptT10CheckpointCounters(unittest.TestCase):
    def write_fixture(self, directory):
        crates = ["contracts", "kernel-core", "ai-fs", "ai-runtime", "posix", "shell"]
        dependencies = [
            f'cyxia-{name}={{path={json.dumps(str(ROOT / "crates" / name))}}}'
            for name in crates
        ]
        driver = json.dumps(str(ROOT / "crates/driver-virtio"))
        dependencies.append(f'driver={{package="cyxia-driver-virtio",path={driver}}}')
        (directory / "Cargo.toml").write_text(
            '[package]\nname="archopt-t10-measurement"\nversion="0.1.0"\nedition="2024"\n'
            '[features]\nported=[]\n[lib]\npath="fixture.rs"\n[workspace]\n[dependencies]\n'
            + "\n".join(dependencies)
            + "\n"
        )
        (directory / "fixture.rs").write_text(
            Path(__file__).with_name("checkpoint_reuse_harness.rs").read_text()
        )
        source = (ROOT / "kernel/src/desktop/storage.rs").read_text()
        (directory / "storage.rs").write_text(
            source
            + '''
#[cfg(test)]
pub(super) fn reboot() {
    // This fixture serializes its tests like the sole CPU0 foreground owner.
    unsafe { *core::ptr::addr_of_mut!(SERVICE) = Service::new() };
}

#[cfg(test)]
pub(super) fn test_progress() -> (u64, u64, u64, bool, bool, Option<usize>) {
    let service = unsafe { &*core::ptr::addr_of!(SERVICE) };
    (
        service.reads,
        service.writes,
        service.flushes,
        service.pending.is_some(),
        service.phase == Phase::Ready,
        service.commit.as_ref().map(|commit| commit.header.length),
    )
}
'''
        )

    def run_carrier(self, directory):
        command = [
            "cargo", "test", "--offline", "--features", "ported", "--lib", "--",
            "--exact", "--nocapture", "--test-threads=1", TEST_NAME,
        ]
        environment = dict(
            os.environ,
            CARGO_INCREMENTAL="0",
            RUST_MIN_STACK="33554432",
            CARGO_TARGET_DIR=os.environ.get(
                "CARGO_TARGET_DIR", str(ROOT / "target/host-archopt-t10-measurement")
            ),
        )
        result = subprocess.run(
            command, cwd=directory, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=300, env=environment,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("test result: ok. 1 passed", result.stdout)
        return result.stdout

    def validate(self, samples):
        self.assertEqual(list(samples), ["boot", "fresh", "unchanged", "busy_rejected"])
        boot = samples["boot"]
        fresh = samples["fresh"]
        unchanged = samples["unchanged"]
        busy = samples["busy_rejected"]
        for sample in samples.values():
            self.assertEqual(sample["storage"]["state"], "Ready")
            self.assertEqual(sample["ai"]["state"], "Ready")

        self.assertEqual(boot["harness"], {"polls": 0, "disk_writes": 0, "disk_flushes": 0})
        self.assertEqual(boot["storage"]["generation"], 0)
        self.assertEqual(boot["storage"]["ai_grants"], 0)
        self.assertEqual(boot["storage"]["io_plan_decisions"], 0)
        self.assertEqual(boot["storage"]["writes"], 0)
        self.assertEqual(boot["storage"]["flushes"], 0)
        self.assertEqual(boot["ai"]["operator_checkpoints"], 0)
        self.assertEqual(boot["ai"]["checkpoint_rejected"], 0)
        self.assertGreater(boot["storage"]["reads"], 0)
        free_pages = boot["storage"]["free_pages"]

        self.assertEqual(fresh["storage"]["generation"], 1)
        self.assertEqual(fresh["ai"]["operator_checkpoints"], 1)
        self.assertEqual(fresh["ai"]["checkpoint_rejected"], 0)
        self.assertEqual(fresh["ai"]["failures"], 0)
        self.assertGreater(fresh["harness"]["polls"], 0)
        self.assertEqual(fresh["storage"]["ai_grants"], boot["storage"]["ai_grants"] + 1)
        self.assertEqual(fresh["storage"]["free_pages"], free_pages)
        self.assertEqual(
            fresh["storage"]["writes"] - boot["storage"]["writes"],
            fresh["harness"]["disk_writes"] - boot["harness"]["disk_writes"],
        )
        self.assertGreater(fresh["storage"]["flushes"] - boot["storage"]["flushes"], 0)
        self.assertEqual(
            fresh["storage"]["flushes"] - boot["storage"]["flushes"],
            fresh["harness"]["disk_flushes"] - boot["harness"]["disk_flushes"],
        )
        self.assertEqual(
            fresh["storage"]["io_submitted"] - boot["storage"]["io_submitted"],
            (fresh["storage"]["writes"] - boot["storage"]["writes"])
            + (fresh["storage"]["flushes"] - boot["storage"]["flushes"]),
        )
        self.assertEqual(
            fresh["ai"]["deferred_polls"], fresh["storage"]["deferred_polls"]
        )

        self.assertEqual(
            unchanged["harness"],
            {
                "polls": 0,
                "disk_writes": fresh["harness"]["disk_writes"],
                "disk_flushes": fresh["harness"]["disk_flushes"],
            },
        )
        self.assertEqual(unchanged["storage"], fresh["storage"])
        self.assertEqual(unchanged["ai"], fresh["ai"])

        self.assertEqual(busy["storage"]["generation"], 2)
        self.assertEqual(busy["ai"]["operator_checkpoints"], 2)
        self.assertEqual(busy["ai"]["checkpoint_rejected"], 1)
        self.assertEqual(busy["ai"]["failures"], 0)
        self.assertGreater(busy["harness"]["polls"], 0)
        self.assertEqual(busy["storage"]["ai_grants"], unchanged["storage"]["ai_grants"] + 1)
        self.assertEqual(busy["storage"]["free_pages"], free_pages)
        self.assertEqual(
            busy["storage"]["writes"] - unchanged["storage"]["writes"],
            busy["harness"]["disk_writes"] - unchanged["harness"]["disk_writes"],
        )
        self.assertGreater(
            busy["harness"]["disk_writes"] - unchanged["harness"]["disk_writes"], 0
        )
        self.assertEqual(
            busy["storage"]["flushes"] - unchanged["storage"]["flushes"],
            busy["harness"]["disk_flushes"] - unchanged["harness"]["disk_flushes"],
        )
        self.assertGreater(
            busy["storage"]["flushes"] - unchanged["storage"]["flushes"], 0
        )
        self.assertEqual(
            busy["storage"]["io_submitted"] - unchanged["storage"]["io_submitted"],
            (busy["storage"]["writes"] - unchanged["storage"]["writes"])
            + (busy["storage"]["flushes"] - unchanged["storage"]["flushes"]),
        )

    def test_checkpoint_counter_carrier_is_reproducible(self):
        with tempfile.TemporaryDirectory(prefix="cyx-archopt-t10-") as temporary:
            directory = Path(temporary)
            self.write_fixture(directory)
            first = parse_report(self.run_carrier(directory))
            second = parse_report(self.run_carrier(directory))
        self.validate(first)
        self.assertEqual(first, second)
        report = {
            "schema": "archopt-t10-checkpoint-counters-v1",
            "scope": (
                "host-fixture counters only; no kernel, QEMU, guest or native timing evidence"
            ),
            "counter_sources": ["STORAGE_STATUS", "AI_DOMAIN"],
            "harness_observed": ["polls", "disk_writes", "disk_flushes"],
            "repeat_runs": 2,
            "repeat_identical": True,
            "samples": first,
        }
        print(REPORT_MARKER + json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
