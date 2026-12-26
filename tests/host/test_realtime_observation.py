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
    # Host layout pins read the actual production constants/structs. No
    # shadow capacity, event layout or trace byte total is declared below.
    capacity = (
        "\npub(super) const CAPACITY: usize = RECORDS;"
        "\npub(super) const EVENT_BYTES: usize = core::mem::size_of::<Event>();"
        "\npub(super) const RECORD_BYTES: usize = core::mem::size_of::<Trace<RECORDS>>();"
        "\npub(super) const RING_BYTES: usize = core::mem::size_of::<[Trace<RECORDS>; CPUS]>();"
    )
    return HARNESS.replace("// ACTUAL_QUEUE", queue + consumer + capacity)


HARNESS = r'''
#![allow(dead_code, unused_imports)]
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
const BUSINESS_RECORDS:usize=4;
#[derive(Debug,PartialEq)] enum Error {Denied,Invalid}
mod cpu {
    use super::*;
    static SLOT:AtomicUsize=AtomicUsize::new(0);
    pub fn slot()->usize {SLOT.load(Ordering::Relaxed)}
    pub fn registered_slot()->Option<usize> {Some(slot())}
    pub fn select(slot:usize) {SLOT.store(slot,Ordering::Relaxed)}
}
struct OutputQueue<const N:usize> {row:Option<String>, reject:bool}
impl<const N:usize> OutputQueue<N> {
    fn new()->Self {Self{row:None,reject:false}}
    fn pending(&self)->usize {usize::from(self.row.is_some())}
}
mod machine {
    use super::*;
    pub fn enqueue_resident_frame<const N:usize>(q:&mut OutputQueue<N>,p:&[u8])->Result<(),()> {
        if q.reject || q.pending()!=0 {return Err(())}
        q.row=Some(std::str::from_utf8(p).unwrap().to_owned());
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
        pub(super) fn skip(slot:usize,first:u64,count:u64) {
            cpu::select(0);
            emit("RT_MISSED",slot,first,count);
        }
        pub(super) fn consume(out:&mut OutputQueue<128>)->Result<Option<String>,Error> {
            cpu::select(0);
            queue_trace(out)?;
            Ok(out.row.take())
        }
        pub(super) fn is_pending()->bool {trace_pending()}
    }
    #[test]
    fn missed_releases_are_distinct_from_dropped_observations() {
        let mut out=OutputQueue::<128>::new();
        adapter::skip(2,60,4);
        for value in 1..adapter::CAPACITY as u64 {adapter::publish(2,value);}
        adapter::skip(2,900,7);
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"RT_TRACE_LOST a=2 b=1 c=0");
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"RT_MISSED a=2 b=60 c=4");
    }
    #[test]
    fn persistent_overflow_cannot_starve_already_recorded_events() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..adapter::CAPACITY as u64 {adapter::publish(1,value);}
        let mut records=Vec::new();
        for value in adapter::CAPACITY as u64..adapter::CAPACITY as u64+16 {
            adapter::publish(1,value); // keep adding loss while full
            if let Some(row)=adapter::consume(&mut out).unwrap() {
                if row.starts_with("RT_SETTLE") {records.push(row);}
            }
        }
        assert!(!records.is_empty(),"loss reporting starved all retained events");
        assert_eq!(records[0],"RT_SETTLE a=1 b=0 c=0");
    }
    #[test]
    fn capacity_pins_192_records_and_24812_trace_bytes() {
        // The owner-approved capacity is a real layout change, not a rename.
        // Each Event stays 4x u64; Trace<192> adds the four atomic counters,
        // the loss flag and alignment: 6,144 + 33 -> 6,184 B. Four CPUs are
        // 24,736 B; the adapter atomics add 76 B for 24,812 B total.
        assert_eq!(adapter::EVENT_BYTES,32);
        assert_eq!(adapter::CAPACITY,192);
        assert_eq!(adapter::RECORD_BYTES,6184);
        assert_eq!(adapter::RING_BYTES,24736);
        assert_eq!(adapter::TRACE_BYTES,24812);
        assert_eq!(adapter::TRACE_BYTES-adapter::RING_BYTES,76);
    }
    #[test]
    fn exactly_192_events_are_retained_without_loss() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..adapter::CAPACITY as u64 {adapter::publish(1,value);}
        let mut records=Vec::new();
        while let Some(row)=adapter::consume(&mut out).unwrap() {
            assert!(!row.starts_with("RT_TRACE_LOST"),"capacity records must stay loss-free: {row}");
            records.push(row);
        }
        assert_eq!(records.len(),192);
        assert_eq!(records[0],"RT_SETTLE a=1 b=0 c=0");
        assert_eq!(records[191],"RT_SETTLE a=1 b=191 c=191");
        assert!(!adapter::is_pending());
    }
    #[test]
    fn the_193rd_event_reports_loss_and_retained_records_stay_ordered() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..adapter::CAPACITY as u64 {adapter::publish(1,value);}
        adapter::publish(1,999); // 193rd event cannot be retained
        let mut rows=Vec::new();
        while let Some(row)=adapter::consume(&mut out).unwrap() {rows.push(row);}
        assert_eq!(rows.len(),193);
        // Loss is reported (never silently dropped) before the retained prefix.
        assert_eq!(rows[0],"RT_TRACE_LOST a=1 b=1 c=0");
        assert_eq!(rows[1],"RT_SETTLE a=1 b=0 c=0");
        assert_eq!(rows[192],"RT_SETTLE a=1 b=191 c=191");
        assert!(!rows.iter().any(|row|row.contains("b=999")),"the overflowing event is not retained");
        assert!(!adapter::is_pending(),"loss report and all retained records must retire");
    }
    #[test]
    fn overflow_beyond_capacity_keeps_an_exact_sticky_loss_count() {
        let mut out=OutputQueue::<128>::new();
        for value in 0..adapter::CAPACITY as u64+8 {adapter::publish(1,value);}
        let rows=(0..adapter::CAPACITY+8).filter_map(|_|adapter::consume(&mut out).unwrap()).collect::<Vec<_>>();
        assert_eq!(rows.len(),193);
        assert_eq!(rows[0],"RT_TRACE_LOST a=1 b=8 c=0");
        assert_eq!(rows[1],"RT_SETTLE a=1 b=0 c=0");
        assert_eq!(rows[192],"RT_SETTLE a=1 b=191 c=191");
        assert!(!adapter::is_pending());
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
        out.row=Some("existing frame".into());
        assert_eq!(adapter::consume(&mut out).unwrap().unwrap(),"existing frame");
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
        for value in 0..adapter::CAPACITY as u64+1 {adapter::publish(0,value);}
        adapter::publish(1,999);
        let rows=(0..3).filter_map(|_|adapter::consume(&mut out).unwrap()).collect::<Vec<_>>();
        assert!(rows.iter().any(|r|r=="RT_SETTLE a=1 b=999 c=999"));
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
            "missed_releases_are_distinct_from_dropped_observations",
            "persistent_overflow_cannot_starve_already_recorded_events",
            "capacity_pins_192_records_and_24812_trace_bytes",
            "exactly_192_events_are_retained_without_loss",
            "the_193rd_event_reports_loss_and_retained_records_stay_ordered",
            "overflow_beyond_capacity_keeps_an_exact_sticky_loss_count",
            "output_rejection_preserves_the_exact_front_record",
            "busy_output_does_not_retire_or_replace_an_observation",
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
