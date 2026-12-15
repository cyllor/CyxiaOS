"""Replay cold-boot refusals against the live Recovery and Coordination ledger.

These are stopped, unsealed CPU0 prefixes, never success witnesses. A positive
test requires the original refusal and an exact accounting of all PMU ticks.
"""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zlib

from tests.host.test_signed_recovery_admission import ROOT, source_program
from tools.v0199_budget_trace import (
    SIGNED_EARLY_CAPACITY, SIGNED_EARLY_TRACE_BYTES, SIGNED_FRAME_SPAN,
    SIGNED_HEADER, SIGNED_ROW, WINDOW,
)
from tools.verify_v0303_realtime_default import FrameDecoder, decode_startup_wait


SOURCE = "c2aa61bb75664bfad1998a38bf74171d1fb98179"
DATA = ROOT / "docs/implementation/evidence/f02-boot-c2aa61bb/captures.json"
DIGEST = "c77ffc8b603c2c6985e5ab09c3c71cf6d4504e1e5b89095d828291bf92d9da94"

# Run the production admission, gap, settlement and rollover methods. Input is
# generated only after validating the complete immutable capture set below.
DRIVER = r"""
fn replay(mut wall:u64, mut tick:u64, rows:&[[u64;8]]) {
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0,wall,||Ok(())).unwrap();
    let initial = tick;
    let mut first = None;
    for (index, &[end, counter, quota, deadline, scope, _, _, _]) in rows.iter().enumerate() {
        let used = counter.checked_sub(tick).unwrap();
        let receipt = match scope {
            0 => {
                assert_eq!((quota,deadline),(0,0));
                ledger.account_coordination_gap(0,wall,end,used).unwrap()
            },
            5 => {
                assert_eq!(quota,RECOVERY_NS);
                let grant = ledger.reserve_kernel_with_wall(0,Class::Recovery,
                    RECOVERY_NS,MAX_WALL_NS,wall).unwrap();
                assert_eq!(grant.deadline_ns(),deadline);
                ledger.settle(0,grant,used,end).unwrap()
            },
            _ => panic!("non-startup grant"),
        };
        assert_eq!(receipt.actual_ns,used);
        if receipt.overrun && first.is_none() { first=Some(index+1); }
        assert_eq!(ledger.ordinary_closed(),first.is_some());
        assert_eq!(counter-initial,ledger.lifetime_spent(Class::Coordination)
                   +ledger.lifetime_spent(Class::Recovery));
        wall=end;
        tick=counter;
    }
    println!("{} {} {}",first.expect("guest refusal disappeared"),rows.len(),tick-initial);
}
"""


class FailedStartupDebits(unittest.TestCase):
    def decode(self, name, case):
        self.assertEqual(case["source_head"], SOURCE)
        self.assertEqual(case["original_status"], "FAIL")

        def read(kind):
            part = case[kind]
            data = zlib.decompress(base64.b64decode(part["zlib_base64"], validate=True))
            self.assertEqual(sha256(data).hexdigest(), part["sha256"])
            return data

        decoder = FrameDecoder()
        frames = [frame.strip() for frame in decoder.feed(read("serial"))]
        self.assertFalse(decoder.loss or decoder.corrupt or decoder.buffer)
        self.assertEqual(case["transport"], dict(frames=len(frames), lost=0, corrupt=0, pending_bytes=0))
        self.assertIn(b"SMP_BOOT_OK a=4 b=15 c=0", frames)
        self.assertIn(b"SECURE_DEGRADED", frames[-1])
        self.assertFalse(any(b"BUSINESS_READY" in f for f in frames))
        data = read("budget")
        self.assertEqual(len(data), SIGNED_EARLY_TRACE_BYTES)
        magic, version, count, wall, tick, lower, *_ = SIGNED_HEADER.unpack_from(data)
        self.assertEqual((magic, version, count), (0, 0, 0))
        self.assertLess(lower, wall)
        offset = SIGNED_HEADER.size
        if name == "runtime-continuation":
            offset += SIGNED_FRAME_SPAN.size
        rows = []
        for _ in range(SIGNED_EARLY_CAPACITY):
            row = SIGNED_ROW.unpack_from(data, offset)
            if not any(row):
                break
            end, counter, _, _, _, before, actor, generation = row
            self.assertTrue(0 < before < end and before // WINDOW == end // WINDOW)
            self.assertEqual((actor, generation), (0, 0))
            self.assertGreaterEqual(end, rows[-1][0] if rows else wall)
            self.assertGreaterEqual(counter, rows[-1][1] if rows else tick)
            rows.append(row)
            offset += SIGNED_ROW.size
        self.assertFalse(any(data[offset:]))
        latest = decode_startup_wait(read("wait"), case["wait"]["sha256"])["latest"]
        points = {r[0]: r[1] for r in rows}
        self.assertEqual(points[latest["end_wall_ns"]] - points[latest["start_wall_ns"]], latest["cpu_ns"])
        used = rows[-1][1] - rows[-2][1]
        if rows[-1][4] == 5:
            marker = f"V020_SIGNED_RESIDENT_OVERRUN a=0 b={used} c={rows[-1][2]}"
        else:
            start = rows[-2][0]
            if latest["gap_fault"]:
                self.assertEqual(rows[-1][0], latest["end_wall_ns"])
                start, used = latest["start_wall_ns"], latest["cpu_ns"]
            crossing = int(start // WINDOW != max(start, rows[-1][0] - 1) // WINDOW)
            marker = f"V020_SIGNED_RESIDENT_COORD_OVERRUN a={used} b={rows[-1][0]} c={crossing}"
        self.assertEqual(frames.count(marker.encode()), 1)
        return f"replay({wall},{tick},&{[list(row) for row in rows]});", len(rows), rows[-1][1] - tick

    def test_all_original_failures_close_the_ledger_without_losing_the_last_charge(self):
        raw = DATA.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), DIGEST)
        cases = json.loads(raw)["cases"]
        self.assertEqual(tuple(cases), ("periodic-on", "periodic-off", "budget-off", "runtime-continuation"))
        # First refused row (one-based) independently identified from the
        # original UART and counter brackets. The last two columns are the
        # actual prefix length and endpoint PMU delta, including any tail.
        first_refused = {"periodic-on": 180, "periodic-off": 36,
                         "budget-off": 28, "runtime-continuation": 63}
        calls, expected = [], []
        for name, case in cases.items():
            call, count, delta = self.decode(name, case)
            calls.append(call)
            expected.append(f"{first_refused[name]} {count} {delta}")
        with tempfile.TemporaryDirectory(prefix="cyx-f02-startup-") as tmp:
            path = Path(tmp) / "replay.rs"
            path.write_text(source_program() + DRIVER + "fn main(){\n" + "\n".join(calls) + "\n}")
            binary = path.with_suffix("")
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", str(path),
                            "-o", str(binary)], check=True, timeout=60)
            result = subprocess.run([str(binary)], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.splitlines(), expected)
