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
        declaration(BUSINESS.read_text(), "MAX_SLICE_NS"),
        declaration(BUSINESS.read_text(), "HEADROOM_NS"),
        '#[path = "' + str(ADAPTER.with_name("native_turn.rs")) + '"] mod native_turn;',
        "use native_turn::NATIVE_TURN_NS;",
        declaration((ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs").read_text(),
                    "BUSINESS_THREAD_ID_BASE"),
        '#[path = "' + str(ADAPTER.with_name("unified_slots.rs")) + '"] mod unified_slots;',
        '#[path = "' + str(ADAPTER.with_suffix("") / "observation.rs") + '"] mod observation;',
    ))
    implementation = "\n".join(block(native, signature) for signature in (
        "pub(super) struct Turn {", "fn root_slot(", "fn stopped(", "pub(super) fn settle_dispatch(", "pub(super) fn settled(",
        "fn missed(", "pub(super) fn dispatched(", "pub(super) fn terminal(", "pub(super) fn unusable(",
    ))
    # Count status observations without substituting the scheduler's answer.
    sig = "pub fn realtime_status(&self, key: ObjectKey) -> Result<Option<RealtimeStatus>, Error> {"
    rt_path = ROOT / "crates/prototype/src/domains/tasks/scheduler/realtime.rs"
    rt = rt_path.read_text()
    assert rt.count(sig) == 1
    rt = rt.replace(sig, sig + "crate::QUERIES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);")
    active = "pub fn active_is_realtime(&self, dispatch: &Dispatch) -> Result<bool, Error> {"
    assert rt.count(active) == 1
    rt = rt.replace(active, active + "crate::CLASSIFICATIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);")
    scheduler = scheduler_source()
    marker = f'#[path = "{rt_path}"] mod realtime;'
    assert scheduler.count(marker) == 1
    scheduler = scheduler.replace(marker, "mod realtime {\n" + rt + "\n}", 1)
    return (HARNESS.replace("// ACTUAL_SCHEDULER", scheduler)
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
static CLASSIFICATIONS:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
static QUERIES:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
static LIVE:AtomicBool=AtomicBool::new(true);
type Event=(&'static str,usize,u64,u64);
static EVENTS:Mutex<Vec<Event>>=Mutex::new(Vec::new());
fn is_live_epoch(epoch:u64)->bool {epoch==EPOCH && LIVE.load(Ordering::Acquire)}
mod adapter {
    use super::*;
    use super::observation::ReleaseCursor;
    static RELEASES:[ReleaseCursor;BUSINESS_CORES+1]=[const {ReleaseCursor::new()};BUSINESS_CORES+1];
    static STOPPED:[AtomicBool;BUSINESS_CORES+1]=[const {AtomicBool::new(false)};BUSINESS_CORES+1];
    fn emit(label:&'static str,slot:usize,b:u64,c:u64) {
        EVENTS.lock().unwrap().push((label,slot,b,c));
    }
    pub(super) fn reset() {
        for flag in &STOPPED {flag.store(false,Ordering::Release);}
        for cursor in &RELEASES {cursor.admit(0);}
    }
    #[test]
    fn resolves_cpu0_by_immutable_thread_identity() {
        assert_eq!(root_slot(key(BUSINESS_THREAD_ID_BASE+4)),Some(0));
        assert_eq!(root_slot(key(BUSINESS_THREAD_ID_BASE)),None);
        assert_eq!(root_slot(key(BUSINESS_THREAD_ID_BASE+5)),None);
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
fn adapter_emits_one_missed_range_before_the_next_native_release() {
    let (mut s,first)=setup(true);
    adapter::dispatched(&s,first);
    s.complete(first,MS,RunState::Blocked,MS).unwrap();
    s.finish_realtime_job(task(),50*MS,MS).unwrap();
    s.set_runnable(task(),true,70*MS).unwrap();
    assert_eq!(s.dispatch(SLOT,layout(),70*MS,MS).unwrap(),None);
    assert!(!adapter::terminal(&s,task()));
    assert!(!adapter::terminal(&s,task()));
    assert_eq!(events(),vec![("RT_RELEASE",SLOT,0,20*MS),("RT_MISSED",SLOT,50*MS,1)]);
    let next=s.dispatch(SLOT,layout(),205*MS,MS).unwrap().unwrap();
    adapter::dispatched(&s,next);
    adapter::dispatched(&s,next);
    assert_eq!(&events()[2..],&[("RT_MISSED",SLOT,100*MS,2),("RT_RELEASE",SLOT,200*MS,220*MS)]);
    assert_eq!(s.active(SLOT),Some(next));
}

#[test]
fn coordination_pressure_defers_only_a_new_plain_general_selection() {
    for rt in [false,true] {
        let (mut s,grant)=setup(rt);
        s.cancel_unstarted(grant,0).unwrap();
        let before=s.realtime_status(task()).unwrap();
        assert!(!native_turn::defer_general(&s,task(),false));
        assert_eq!(native_turn::defer_general(&s,task(),true),!rt);
        assert_eq!(s.active(SLOT),None);
        assert_eq!(s.cpu_spent_ns(SLOT),Ok(0));
        assert_eq!(s.realtime_status(task()).unwrap(),before);
        let next=s.dispatch(SLOT,layout(),1,MS).unwrap().unwrap();
        assert_eq!(s.active_is_realtime(&next),Ok(rt));
    }
}

#[test]
fn stop_reserve_comes_from_the_same_ledger_and_never_extends_the_timer() {
    let(mut s,d)=setup(true);
    s.cancel_unstarted(d,0).unwrap();
    let original=s.dispatch(SLOT,layout(),0,MAX_SLICE_NS).unwrap().unwrap();
    assert_eq!(native_turn::reserve_stop(&mut s,original,key(444)),original);
    let enlarged=native_turn::reserve_stop(&mut s,original,task());
    assert_eq!(enlarged.reserved_ns,4*MS);
    assert_eq!(s.active(SLOT),Some(enlarged));
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(4*MS));
    assert_eq!(native_turn::timer_interval(4*MS-MS/10),MS);
    s.complete(enlarged,3*MS,RunState::Runnable,3*MS).unwrap();
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(3*MS));
    assert_eq!(s.realtime_status(task()).unwrap().unwrap().consumed_ns,3*MS);
    let next=s.dispatch(SLOT,layout(),3*MS,4*MS).unwrap().unwrap();
    s.complete(next,4*MS,RunState::Runnable,7*MS).unwrap();
    let last=s.dispatch(SLOT,layout(),7*MS,MAX_SLICE_NS).unwrap().unwrap();
    let tail=native_turn::reserve_stop(&mut s,last,task());
    assert_eq!(tail.reserved_ns,3*MS);
    s.cancel_unstarted(tail,7*MS).unwrap();
    assert!(adapter::unusable(&mut s,tail,MS/10,7*MS).unwrap());
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(7*MS));
    assert_eq!(events(),vec![("RT_TAIL",SLOT,3*MS,7*MS),("RT_STOP",SLOT,7,7*MS)]);
}

#[test]
fn plain_turn_prepayment_matches_split_grants_and_cancellations() {
    fn tail(rt:bool,remaining:u64)->(Scheduler,u64) {
        let (mut s,d)=setup(rt);
        s.cancel_unstarted(d,0).unwrap();
        let spent=(if rt {10*MS} else {30*MS})-remaining;
        let prev=s.dispatch(SLOT,layout(),0,spent).unwrap().unwrap();
        s.complete(prev,spent,RunState::Runnable,spent).unwrap();
        (s,spent)
    }
    assert!(native_turn::PLAIN_NATIVE);
    assert_eq!(native_turn::DISPATCH_NS,NATIVE_TURN_NS);
    for rt in [false,true] {
        for left in [1,2*MS-1,2*MS,2*MS+1,4*MS-1,4*MS,4*MS+1,8*MS] {
            let (mut split,now)=tail(rt,left);
            let (mut direct,_)=tail(rt,left);
            let original=split.dispatch_with_window_headroom(SLOT,layout(),now,
                MAX_SLICE_NS,HEADROOM_NS).unwrap().unwrap();
            let old=native_turn::reserve_stop(&mut split,original,task());
            let next=direct.dispatch_with_window_headroom(SLOT,layout(),now,
                native_turn::DISPATCH_NS,HEADROOM_NS).unwrap().unwrap();
            assert_eq!(next.reserved_ns,left.min(NATIVE_TURN_NS));
            if left<NATIVE_TURN_NS {
                // A short F12 tail may cap the two provisional grants at
                // different amounts. Neither may enter or retain a debit.
                assert!(old.reserved_ns<NATIVE_TURN_NS);
                split.cancel_unstarted(old,now).unwrap();
                direct.cancel_unstarted(next,now).unwrap();
                assert_eq!(adapter::unusable(&mut split,old,MS/10,now),
                           adapter::unusable(&mut direct,next,MS/10,now));
            } else {
                assert_eq!(next,old);
            }
            assert_eq!(direct.active(SLOT),split.active(SLOT));
            assert_eq!(direct.cpu_spent_ns(SLOT),split.cpu_spent_ns(SLOT));
            assert_eq!(direct.thread_cpu_ns(task()),split.thread_cpu_ns(task()));
            assert_eq!(direct.realtime_status(task()),split.realtime_status(task()));
        }
    }
}

#[test]
fn delayed_cancellation_is_a_deadline_failure_without_a_budget_tail() {
    let(mut s,d)=setup(true);
    s.cancel_unstarted(d,0).unwrap();
    let turn=s.dispatch(SLOT,layout(),0,9*MS).unwrap().unwrap();
    s.complete(turn,9*MS,RunState::Runnable,9*MS).unwrap();
    let tail=s.dispatch(SLOT,layout(),9*MS,MAX_SLICE_NS).unwrap().unwrap();
    s.cancel_unstarted(tail,20*MS).unwrap();
    assert!(adapter::unusable(&mut s,tail,MS/10,20*MS).unwrap());
    assert_eq!(events(),vec![("RT_STOP",SLOT,2,9*MS)]);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(9*MS));
}

#[test]
fn short_job_tail_is_cancelled_without_debit_and_an_early_alarm_does_not_close_a_job() {
    let(mut s,d)=setup(true);
    let margin=MS/10;
    assert_eq!(native_turn::timer_interval(MAX_SLICE_NS-margin),950_000);
    s.cancel_unstarted(d,0).unwrap();
    assert!(!adapter::unusable(&mut s,d,margin,0).unwrap());
    assert!(events().is_empty());
    let turn=s.dispatch(SLOT,layout(),0,9*MS).unwrap().unwrap();
    s.complete(turn,9*MS,RunState::Runnable,9*MS).unwrap();
    let tail=s.dispatch(SLOT,layout(),9*MS,MAX_SLICE_NS).unwrap().unwrap();
    assert_eq!(tail.reserved_ns,MS);
    s.cancel_unstarted(tail,9*MS).unwrap();
    assert!(adapter::unusable(&mut s,tail,margin,9*MS).unwrap());
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(9*MS));
    assert_eq!(events(),vec![("RT_TAIL",SLOT,MS,9*MS),("RT_STOP",SLOT,7,9*MS)]);
    assert!(s.dispatch(SLOT,layout(),10*MS,MS).unwrap().is_none());
}

#[test]
fn successful_native_sleep_completes_only_the_settled_job() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:Some(50*MS)}),Ok(()));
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
    QUERIES.store(0,Ordering::Relaxed);
    CLASSIFICATIONS.store(0,Ordering::Relaxed);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:None}),Ok(()));
    assert_eq!(CLASSIFICATIONS.load(Ordering::Relaxed),1,"classify the exact live dispatch once");
    assert_eq!(QUERIES.load(Ordering::Relaxed),1,"only read the full post-settlement status");
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert!(!status.completed);
    assert_eq!(status.consumed_ns,MS/2);
    assert_eq!(events(),vec![("RT_SETTLE",SLOT,MS/2,MS/2)]);
}

#[test]
fn fault_exit_charges_real_cpu_but_never_reports_success() {
    let(mut s,d)=setup(true);
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Exited,entered:true,failed:true,periodic_sleep:Some(50*MS)}),Err(ScheduleError::Expired));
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
        assert_eq!(adapter::settle_dispatch(&mut s,d,0,MS,
        adapter::Turn{state:state,entered:true,failed:failed,periodic_sleep:Some(50*MS)}),Err(ScheduleError::Expired));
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
    assert_eq!(adapter::settle_dispatch(&mut s,d,0,MS,
        adapter::Turn{state:RunState::Blocked,entered:false,failed:false,periodic_sleep:Some(50*MS)}),Ok(()));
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
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:Some(50*MS)}),Err(ScheduleError::Expired));
    assert_eq!(s.active(SLOT),None);
    assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2));
    let status=s.realtime_status(task()).unwrap().unwrap();
    assert_eq!(status.failure,Some(RealtimeFailure::Revoked));
    assert!(!status.completed);
    assert!(!events().iter().any(|event|event.0=="RT_COMPLETE"));
}

#[test]
fn closing_epoch_cannot_publish_an_exit_even_after_the_final_cpu_debit() {
    for close_after_debit in [false, true] {
        let(mut s,d)=setup(true);
        let result=if close_after_debit {
            s.cancel_unstarted(d,0).unwrap();
            let pair=s.dispatch_with_completion_reserve(SLOT,layout(),0,MS,0,MS/4).unwrap().unwrap();
            s.confirm_dispatch_stopped(pair.completion(), |_| Ok(domains::tasks::ExecutionStop::Returned)).unwrap();
            let turn=s.begin_completion(SLOT,pair.completion(),layout(),MS/2).unwrap();
            s.complete(pair.dispatch(),MS/2,RunState::Exited,MS/2).unwrap();
            let result=s.complete_completion(SLOT,turn,MS/4,MS);
            assert_eq!(result,Ok(()));
            LIVE.store(false,Ordering::Release);
            adapter::settled(&mut s,pair.dispatch(),MS/2,MS,RunState::Exited,None,result)
        } else {
            LIVE.store(false,Ordering::Release);
            adapter::settle_dispatch(&mut s,d,MS/2,MS,
                adapter::Turn{state:RunState::Exited,entered:true,failed:false,periodic_sleep:None})
        };
        assert_eq!(result,Err(ScheduleError::Expired));
        let status=s.realtime_status(task()).unwrap().unwrap();
        assert_eq!(status.failure,Some(RealtimeFailure::Revoked));
        assert!(!status.completed);
        assert_eq!(status.consumed_ns,MS/2);
        assert_eq!(s.cpu_spent_ns(SLOT),Ok(MS/2 + if close_after_debit {MS/4} else {0}));
        assert!(!events().iter().any(|event|event.0=="RT_COMPLETE"));
    }
}

#[test]
fn stale_fault_receipt_cannot_revoke_the_next_period_or_its_active_grant() {
    let(mut s,old)=setup(true);
    adapter::settle_dispatch(&mut s,old,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:Some(50*MS)}).unwrap();
    s.set_runnable(task(),true,50*MS).unwrap();
    let current=s.dispatch(SLOT,layout(),50*MS,MS).unwrap().unwrap();
    assert_eq!(s.active_is_realtime(&current),Ok(true));
    assert_eq!(s.active_is_realtime(&old),Err(ScheduleError::Stale));
    let mut forged = current;
    forged.reserved_ns += 1;
    assert_eq!(s.active_is_realtime(&forged),Err(ScheduleError::Stale));
    let before=s.realtime_status(task()).unwrap();
    let spent=s.cpu_spent_ns(SLOT);
    EVENTS.lock().unwrap().clear();
    assert_eq!(adapter::settle_dispatch(&mut s,old,MS/2,MS,
        adapter::Turn{state:RunState::Exited,entered:true,failed:true,periodic_sleep:None}),Err(ScheduleError::Stale));
    assert_eq!(s.active(SLOT),Some(current));
    assert_eq!(s.cpu_spent_ns(SLOT),spent);
    assert_eq!(s.realtime_status(task()).unwrap(),before);
    assert!(events().is_empty());
}

#[test]
fn duplicate_settled_receipt_emits_no_additional_cpu_record() {
    let(mut s,d)=setup(true);
    adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:Some(50*MS)}).unwrap();
    let before=s.realtime_status(task()).unwrap();
    EVENTS.lock().unwrap().clear();
    assert_eq!(adapter::settle_dispatch(&mut s,d,MS/2,MS,
        adapter::Turn{state:RunState::Blocked,entered:true,failed:false,periodic_sleep:Some(50*MS)}),Err(ScheduleError::Stale));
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
        assert_eq!(adapter::settle_dispatch(&mut adapted,d,cost,MS,
        adapter::Turn{state:state,entered:entered,failed:failed,periodic_sleep:None}),expected);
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
