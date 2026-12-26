"""Execute signed CPU0, ordinary and parallel worker deadline conversions.

Read the actual conversion and Request assignment from each path. A host
facade supplies the timer rate and current comparator. No timer precision is inferred.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import RESIDENT, function


def source():
    business = RESIDENT.with_name("signed_business.rs").read_text()
    kernel = (RESIDENT.parents[3] / "platform/virt/domain_platform.rs").read_text()
    root = business.index("fn root_turn(")
    end = business.index("pub(crate) fn worker(", root)
    rows = []
    for match in re.finditer(r"request\.deadline_ns = [^;]*;", business[root:]):
        here = root + match.start()
        left = business.rindex("let wall = remaining.min(", root, here)
        segment = business[left:here]
        begin = re.search(r"let (?:\(deadline_ns, deadline\)|deadline(?:_ns)?) =", segment).start()
        stop = "let mut entered =" if "let mut entered =" in segment else "let turn ="
        conversion = segment[begin:segment.index(stop, begin)]
        rows.append(f"""
#[test]
fn path_{len(rows)}() {{
    fn actual(now:u64,wall:u64,latest:u64)->Result<(u64,u64),Error> {{
        let mut request = Receipt::default();
        {conversion}
        {match.group()}
        Ok((request.deadline_ns, deadline as u64))
    }}
    assert_eq!(actual(1600, 33, 2000), Ok((1633, 102)));
    assert_eq!(actual(1600, 32, 1632), Ok((1632, 102)));
    assert_eq!(actual(1600, 0, 1500).unwrap().0, 1500);
}}
""")
    assert len(rows) == 3 and business.find("request.deadline_ns =", root) < end
    helper = function(business, "fn turn_deadline(") if "fn turn_deadline(" in business else ""
    return """
#![allow(dead_code,unused_variables)]
use core::sync::atomic::{AtomicU64, Ordering};
static ARMED_TICKS: [AtomicU64; 2] = [const { AtomicU64::new(u64::MAX) }; 2];
static NEXT_TIMER: AtomicU64 = AtomicU64::new(u64::MAX);
mod timer {
    std::thread_local! { pub static HZ: std::cell::Cell<u64> = const { std::cell::Cell::new(62_500_000) }; }
    std::thread_local! { pub static DEADLINE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) }; }
    pub fn frequency()->u64 { HZ.get() }
    pub fn active_deadline()->Option<u64> { DEADLINE.get() }
    pub unsafe fn arm(at:u64) { DEADLINE.set(Some(at)); }
}
#[derive(Debug,PartialEq,Eq)] enum Error { Clock, Overflow, Format }
#[derive(Default)] struct Receipt { deadline_ns:u64 }
const BUSINESS_FAULT:u64=0;
fn fatal(_:u64)->! { panic!() }
""" + helper + "\n".join(rows) + function(kernel, "fn ticks_from_ns(") + function(kernel, "fn refresh_deadline(") + """
#[test]
fn never_unmask_a_disabled_comparator_or_extend_an_earlier_parent() {
    ARMED_TICKS[0].store(121, Ordering::Release);
    ARMED_TICKS[1].store(103, Ordering::Release);
    for (current, expected) in [(None, None), (Some(102), Some(102)), (Some(120), Some(103))] {
        timer::DEADLINE.set(current);
        refresh_deadline();
        assert_eq!(timer::active_deadline(), expected);
        assert_eq!(NEXT_TIMER.load(Ordering::Acquire), 103);
    }
}
#[test]
fn wake_rounds_up_and_rejects_unknown_rate() {
    assert_eq!(ticks_from_ns(1633), Ok(103));
    timer::HZ.set(0);
    assert!(ticks_from_ns(1633).is_err());
    timer::HZ.set(1_000_000_000);
    assert_eq!(ticks_from_ns(u64::MAX - 1), Ok(u64::MAX - 1));
    assert_eq!(ticks_from_ns(u64::MAX), Err(Error::Overflow));
}
""" + ("""
#[test]
fn invalid_or_expired_run_does_not_authorize_entry() {
    assert_eq!(turn_deadline(1500, 500, 1650), (1650, 103));
    assert_eq!(turn_deadline(1700, 0, 1650), (1650, 0));
    assert_eq!(turn_deadline(u64::MAX, 1, u64::MAX), (u64::MAX, 0));
    timer::HZ.set(0);
    assert_eq!(turn_deadline(1600, 33, 2000), (1633, 0));
    timer::HZ.set(u64::MAX);
    assert_eq!(turn_deadline(1, u64::MAX-1, u64::MAX), (u64::MAX, 0));
}
""" if helper else "")


class SignedDeadlineUnits(unittest.TestCase):
    def test_signed_deadline_paths(self):
        with tempfile.TemporaryDirectory(prefix="cyx-deadline-") as tmp:
            path = Path(tmp) / "deadline.rs"
            path.write_text(source())
            binary = path.with_suffix("")
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                            "-o", str(binary)], check=True, timeout=60)
            result = subprocess.run([str(binary)], text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
