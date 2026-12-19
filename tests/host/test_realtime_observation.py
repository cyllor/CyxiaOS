"""Exercise the production RT observation producer and console consumer.

The scheduler and UART hardware are outside this harness. Queue code, event
selection and output commit are taken unchanged from the active adapter.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block


ADAPTER = ROOT / "kernel/src/arch/aarch64/production/signed_business/realtime.rs"


def source_program():
    source = ADAPTER.read_text()
    queue = source[source.index("const CPUS:"):source.index("pub(super) fn update_alarm(")]
    queue = queue.replace(
        '#[path = "realtime/observation.rs"]\nmod observation;',
        '#[path = "' + str(ADAPTER.with_suffix("") / "observation.rs") + '"] mod observation;',
    )
    # The guest's ELF section name is invalid on Mach-O. Preserve the
    # actual trace storage and producer, using host placement on Apple only.
    queue = queue.replace(
        '#[unsafe(link_section = ".bss.sec_n")]',
        '#[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".bss.sec_n"))]',
    )
    consumer = "\n".join(block(source, signature) for signature in (
        "pub(super) fn trace_pending(", "pub(super) fn queue_trace(",
    ))
    return HARNESS.replace("// ACTUAL_QUEUE", queue + consumer)


HARNESS = r'''
#![allow(dead_code, unused_imports)]
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
const BUSINESS_CORES:usize=3;
#[derive(Debug,PartialEq)] enum Error {Denied,Invalid}
mod cpu {
    use super::*;
    static SLOT:AtomicUsize=AtomicUsize::new(0);
    pub fn slot()->usize {SLOT.load(Ordering::Relaxed)}
    pub fn registered_slot()->Option<usize> {Some(slot())}
    pub fn select(slot:usize) {SLOT.store(slot,Ordering::Relaxed)}
}
struct OutputQueue<const N:usize> {
    rows:std::collections::VecDeque<String>, bytes:usize, reject:bool,
}
impl<const N:usize> OutputQueue<N> {
    fn new()->Self {Self{rows:std::collections::VecDeque::new(),bytes:0,reject:false}}
    fn pending(&self)->usize {self.bytes}
    fn preload(&mut self, payload:&str) {
        assert!(self.bytes+28+payload.len()<=N);
        self.bytes+=28+payload.len();self.rows.push_back(payload.to_owned());
    }
    fn take_row(&mut self)->Option<String> {
        let row=self.rows.pop_front()?;
        self.bytes-=28+row.len();
        Some(row)
    }
}
mod machine {
    use super::*;
    pub fn enqueue_resident_frame<const N:usize>(q:&mut OutputQueue<N>,p:&[u8])->Result<(),()> {
        if q.reject {return Err(())}
        let frame=28+p.len();
        if q.bytes+frame>N {return Err(())}
        q.bytes+=frame;q.rows.push_back(std::str::from_utf8(p).unwrap().to_owned());
        Ok(())
    }
}
fn report_payload<'a>(out:&'a mut [u8],label:&str,a:u64,b:u64,c:u64)->&'a [u8] {
    let text=format!("{label} a={a} b={b} c={c}");
    out[..text.len()].copy_from_slice(text.as_bytes());
    &out[..text.len()]
}
mod production {
    use super::*;
    mod adapter {
        use super::*;
        // ACTUAL_QUEUE
        pub(super) fn publish(cpu:usize,value:u64) {
            cpu::select(cpu);
            emit("RT_SETTLE",cpu,value,value);
        }
        pub(super) fn settle(cpu:usize,slot:usize,debit:u64,total:u64) {
            cpu::select(cpu);
            emit("RT_SETTLE",slot,debit,total);
        }
        pub(super) fn consume(out:&mut OutputQueue<128>)->Result<Option<String>,Error> {
            cpu::select(0);
            queue_trace(out)?;
            Ok(out.take_row())
        }
        pub(super) fn is_pending()->bool {trace_pending()}
    }
    #[test]
    fn persistent_overflow_cannot_starve_already_recorded_events() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..128 {adapter::publish(1,value);}
        let mut records=Vec::new();
        for value in 128..144 {
            adapter::publish(1,value); // keep adding loss while full
            if let Some(row)=adapter::consume(&mut out).unwrap() {
                if row.starts_with("RT_SETTLE") {records.push(row);}
            }
        }
        assert!(!records.is_empty(),"loss reporting starved all retained events");
        assert_eq!(records[0],"RT_SETTLE a=1 b=0 c=0");
    }
    #[test]
    fn output_rejection_preserves_the_exact_front_record() {
        let mut out=OutputQueue::<128>::new();
        adapter::publish(0,10);
        out.reject=true;
        assert_eq!(adapter::consume(&mut out),Err(Error::Denied));
        assert!(adapter::is_pending());
        out.reject=false;
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"RT_SETTLE a=0 b=10 c=10");
        assert!(!adapter::is_pending());
    }
    #[test]
    fn busy_output_does_not_retire_or_replace_an_observation() {
        let mut out=OutputQueue::<128>::new();
        adapter::publish(0,23);
        // 98 bytes are already pending, so the 59-byte RT_SETTLE frame cannot
        // fit the fixed 128-byte queue. The record must stay in its ring and
        // the pre-existing frame must not be replaced or retired.
        out.preload(&"x".repeat(70));
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"x".repeat(70));
        assert!(adapter::is_pending());
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"RT_SETTLE a=0 b=23 c=23");
        assert!(!adapter::is_pending());
    }
    #[test]
    fn short_suffix_leaves_room_to_pack_a_complete_record() {
        let mut out=OutputQueue::<128>::new();
        adapter::publish(0,23);
        // A short complete frame leaves room for the next whole record; the
        // console suffix is never retired while the new frame is admitted.
        out.preload("short");
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"short");
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"RT_SETTLE a=0 b=23 c=23");
        assert!(!adapter::is_pending());
    }
    #[test]
    fn recovery_and_worker_settlements_keep_the_same_jobs_debit_order() {
        let mut out=OutputQueue::<128>::new();
        // A deferred settlement can be completed on CPU0. The next
        // settlement for the same job can come from the worker again.
        for (cpu,b,c) in [(2,2065542,2065542), (0,1678750,3744292),
                          (2,1439996,5184288), (0,378084,5562372)] {
            adapter::settle(cpu,2,b,c);
        }
        out.reject=true;
        assert_eq!(adapter::consume(&mut out),Err(Error::Denied));
        out.reject=false;
        for (b,c) in [(2065542,2065542), (1678750,3744292),
                      (1439996,5184288), (378084,5562372)] {
            assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),
                       format!("RT_SETTLE a=2 b={b} c={c}"));
        }
        assert!(!adapter::is_pending());
    }
    #[test]
    fn full_cpu_does_not_starve_another_producer() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..129 {adapter::publish(0,value);}
        adapter::publish(1,999);
        // Batching may fill the queue with two CPU0 frames (loss report +
        // record) before the rotating NEXT_QUEUE reaches CPU1. It must still
        // reach the other producer once a complete frame fits, not starve it.
        let rows=(0..5).filter_map(|_|adapter::consume(&mut out).unwrap()).collect::<Vec<_>>();
        assert!(rows.iter().any(|r|r=="RT_SETTLE a=1 b=999 c=999"), "{rows:?}");
    }
}
'''


class RealtimeObservation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="cyxia-rt-observation-")
        cls.binary = Path(cls.temp.name) / "tests"
        source = Path(cls.temp.name) / "tests.rs"
        source.write_text(source_program())
        subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                        str(source), "-o", str(cls.binary)], check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_actual_production_observation_paths(self):
        # Each case is a separate process because the native buffers are static.
        for case in (
            "persistent_overflow_cannot_starve_already_recorded_events",
            "output_rejection_preserves_the_exact_front_record",
            "busy_output_does_not_retire_or_replace_an_observation",
            "short_suffix_leaves_room_to_pack_a_complete_record",
            "full_cpu_does_not_starve_another_producer",
            "recovery_and_worker_settlements_keep_the_same_jobs_debit_order",
        ):
            with self.subTest(case=case):
                result = subprocess.run([str(self.binary), "production::" + case, "--exact",
                                         "--nocapture"], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_ring_saturation_sequence_and_concurrent_retirement(self):
        result = subprocess.run([str(self.binary), "observation::tests::", "--nocapture"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("3 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
