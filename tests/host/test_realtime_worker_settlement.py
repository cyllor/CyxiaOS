"""Run the actual native RT settlement adapter with the production Scheduler.

Only the epoch observation and bounded diagnostic sink are host seams. The
wrapper, post-settlement decisions, root selector and failure mapping are
extracted unchanged from production source on every run. This proves receipt
and completion semantics; it does not claim native execution or timer timing.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
ADAPTER = BUSINESS.with_suffix("") / "realtime.rs"


def source_program():
    native = ADAPTER.read_text()
    constants = "\n".join((
        declaration(BUSINESS.read_text(), "BUSINESS_CORES").replace("pub(super)", ""),
        declaration((ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs").read_text(),
                    "BUSINESS_THREAD_ID_BASE"),
    ))
    implementation = "\n".join(block(native, signature) for signature in (
        "fn root_slot(", "fn stopped(", "pub(super) fn settle_dispatch(", "fn settled(",
    ))
    return (HARNESS.replace("// ACTUAL_SCHEDULER", scheduler_source())
            .replace("// ACTUAL_CONSTANTS", constants)
            .replace("// ACTUAL_SETTLEMENT_ADAPTER", implementation))


HARNESS = r'''
#![allow(dead_code)]
// ACTUAL_SCHEDULER
use domains::{Error as ScheduleError,ObjectKey,PolicyStamp,
    tasks::{Scheduler,ThreadSpec,CpuLayout,RunState,Dispatch,PeriodicContract,
            RealtimeFailure,RealtimeStatus}};
use std::sync::{Mutex,atomic::{AtomicBool,Ordering}};
// ACTUAL_CONSTANTS
const MS:u64=1_000_000;
const SLOT:usize=2;
const EPOCH:u64=7;
static LIVE:AtomicBool=AtomicBool::new(true);
type Event=(&'static str,usize,u64,u64);
static EVENTS:Mutex<Vec<Event>>=Mutex::new(Vec::new());
fn is_live_epoch(epoch:u64)->bool {epoch==EPOCH && LIVE.load(Ordering::Acquire)}
mod adapter {
    use super::*;
    static STOPPED:[AtomicBool;BUSINESS_CORES+1]=[const {AtomicBool::new(false)};BUSINESS_CORES+1];
    fn emit(label:&'static str,slot:usize,b:u64,c:u64) {
        EVENTS.lock().unwrap().push((label,slot,b,c));
    }
    pub(super) fn reset() {
        for flag in &STOPPED {flag.store(false,Ordering::Release);}
    }
    // ACTUAL_SETTLEMENT_ADAPTER
}
fn key(id:u64)->ObjectKey {ObjectKey{id,generation:EPOCH}}
fn task()->ObjectKey {key(BUSINESS_THREAD_ID_BASE+SLOT as u64)}
fn group()->ObjectKey {key(900)}
fn layout()->CpuLayout {CpuLayout{business_mask:14,healthy_mask:15,generation:EPOCH}}
fn reset() {
    LIVE.store(true,Ordering::Release);
    EVENTS.lock().unwrap().clear();
    adapter::reset();
}
fn events()->Vec<Event> {EVENTS.lock().unwrap().clone()}
fn setup(rt:bool)->(Scheduler,Dispatch) {
    reset();
    let mut s=Scheduler::new();
    s.register_group(group()).unwrap();
    s.install_weight(group(),2,PolicyStamp::new(9,0,0).unwrap(),0).unwrap();
    let spec=ThreadSpec{key:task(),group:group(),cpu:SLOT as u16,
        allowed_mask:1<<SLOT,minimum_ns:0,budget_ns:30*MS};
    if rt {
        s.admit_realtime(spec,PeriodicContract{anchor_ns:0,period_ns:50*MS,
            deadline_ns:20*MS,budget_ns:10*MS,priority:10},layout(),0).unwrap();
    } else {s.admit(spec,layout(),0).unwrap();}
    let d=s.dispatch(SLOT,layout(),0,MS).unwrap().unwrap();
    (s,d)
}

#[test]
fn successful_native_sleep_completes_only_the_settled_job() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Blocked,
        true,false,Some(50*MS)),Ok(()));
    assert_eq!(s.active(SLOT),None);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert!(status.completed);
    assert_eq!(status.failure,None);
    assert_eq!(status.consumed_ns,MS/2);
    assert_eq!(s.policy_receipt(group()),Ok(0));
    assert_eq!(events(),vec![("RT_SETTLE",SLOT,MS/2,MS/2),
        ("RT_COMPLETE",SLOT,MS,50*MS)]);
}

#[test]
fn arbitrary_io_block_does_not_complete_a_periodic_job() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Blocked,
        true,false,None),Ok(()));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert!(!status.completed);
    assert_eq!(status.consumed_ns,MS/2);
    assert_eq!(events(),vec![("RT_SETTLE",SLOT,MS/2,MS/2)]);
}

#[test]
fn fault_exit_charges_real_cpu_but_never_reports_success() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Exited,
        true,true,Some(50*MS)),Err(ScheduleError::Expired));
    assert_eq!(s.active(SLOT),None);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert_eq!(status.failure,Some(RealtimeFailure::Revoked));
    assert!(!status.completed);
    assert_eq!(status.consumed_ns,MS/2);
    assert_eq!(events(),vec![("RT_SETTLE",SLOT,MS/2,MS/2),
        ("RT_STOP",SLOT,3,MS/2)]);
}

#[test]
fn entered_zero_measurement_including_a_fault_keeps_the_exact_reservation() {
    for failed in [false,true] {
        let(mut s,d)=setup(true);
        let state=if failed {RunState::Exited} else {RunState::Blocked};
        assert_eq!(adapter::settle_dispatch(&mut s,d,0,MS,state,
            true,failed,Some(50*MS)),Err(ScheduleError::Expired));
        assert_eq!(s.active(SLOT),Some(d));
        assert_eq!(s.cpu_spent_ns(SLOT),Ok(d.reserved_ns));
        let status=s.realtime_status(task()).unwrap().unwrap();
        assert_eq!(status.failure,Some(RealtimeFailure::Clock));
        assert!(!status.completed);
        assert_eq!(status.consumed_ns,0);
        assert_eq!(events(),vec![("RT_STOP",SLOT,5,0)]);
        assert_eq!(s.remove(task()),Err(ScheduleError::Busy));
    }
}

#[test]
fn proven_no_entry_cannot_manufacture_a_sleep_completion() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,0,MS,RunState::Blocked,
        false,false,Some(50*MS)),Ok(()));
    assert_eq!(s.active(SLOT),None);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(0));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert_eq!(status.failure,None);
    assert!(!status.completed);
    assert!(!events().iter().any(|event|event.0=="RT_COMPLETE"));
    assert_eq!(s.finish_realtime_job(task(),50*MS,MS),Err(ScheduleError::NotReady));
}

#[test]
fn closing_epoch_forbids_sleep_completion_without_refunding_cpu() {
    let(mut s,d)=setup(true);
    LIVE.store(false,Ordering::Release);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Blocked,
        true,false,Some(50*MS)),Err(ScheduleError::Expired));
    assert_eq!(s.active(SLOT),None);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert_eq!(status.failure,Some(RealtimeFailure::Revoked));
    assert!(!status.completed);
    assert!(!events().iter().any(|event|event.0=="RT_COMPLETE"));
}

#[test]
fn stale_fault_receipt_cannot_revoke_the_next_period_or_its_active_grant() {
    let(mut s,old)=setup(true);
    adapter::settle_dispatch(&mut s,old,MS/2,MS,RunState::Blocked,
        true,false,Some(50*MS)).unwrap();
    s.set_runnable(task(),true,50*MS).unwrap();
    let current=s.dispatch(SLOT,layout(),50*MS,MS).unwrap().unwrap();
    let before=s.realtime_status(task()).unwrap();
    let spent=s.cpu_spent_ns(SLOT);
    EVENTS.lock().unwrap().clear();
    assert_eq!(adapter::settle_dispatch(&mut s,old,MS/2,MS,RunState::Exited,
        true,true,None),Err(ScheduleError::Stale));
    assert_eq!(s.active(SLOT),Some(current));
    assert_eq!(s.cpu_spent_ns(SLOT),spent);
    assert_eq!(s.realtime_status(task()).unwrap(),before);
    assert!(events().is_empty());
}

#[test]
fn duplicate_settled_receipt_emits_no_additional_cpu_record() {
    let(mut s,d)=setup(true);
    adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Blocked,
        true,false,Some(50*MS)).unwrap();
    let before=s.realtime_status(task()).unwrap();
    EVENTS.lock().unwrap().clear();
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,RunState::Blocked,
        true,false,Some(50*MS)),Err(ScheduleError::Stale));
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2));
    assert_eq!(s.realtime_status(task()).unwrap(),before);
    assert!(events().is_empty());
}

#[test]
fn general_tasks_keep_original_accounting_and_policy_acknowledgement() {
    for (entered,failed,cost) in [(true,false,MS/2),(true,true,MS/2),
                                 (false,false,MS/2),(false,false,0),(true,true,0)] {
        let(mut adapted,d)=setup(false);
        let(mut baseline,original)=setup(false);
        let state=if failed {RunState::Exited} else {RunState::Runnable};
        let expected=baseline.settle_dispatch(original,cost,state,MS,entered&&!failed);
        assert_eq!(adapter::settle_dispatch(&mut adapted,d,cost,MS,state,
            entered,failed,None),expected);
        assert_eq!(adapted.active(SLOT),baseline.active(SLOT));
        assert_eq!(adapted.cpu_spent_ns(SLOT),baseline.cpu_spent_ns(SLOT));
        assert_eq!(adapted.thread_cpu_ns(task()),baseline.thread_cpu_ns(task()));
        assert_eq!(adapted.policy_receipt(group()),baseline.policy_receipt(group()));
        assert_eq!(adapted.realtime_status(task()),Ok(None));
        assert!(events().is_empty());
    }
}
'''


class RealtimeWorkerSettlement(unittest.TestCase):
    def test_actual_native_adapter_preserves_receipts_and_completion_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="cyx-rt-worker-settlement-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "worker.rs", directory / "worker"
            source.write_text(source_program())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                                    "--test", str(source), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
