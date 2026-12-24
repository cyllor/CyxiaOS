"""Exercise runtime FILE admission using the actual ledger and native helpers.

The clock seam supplies CPU/wall observations; it does not predict native
timing. Production RecoveryBatches executes admission, partial settlement,
full refills and failures. The driver custody test executes drive_metered
with an inert device so an exhausted meter cannot become a normal Busy yield.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_recovery_admission import ledger_source
from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))


def source_program():
    resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    scratch = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
    # Reuse the existing harness's real ledger declarations, not its clock
    # seam or cases. The native full-grant admission remains in this harness.
    ledger = ledger_source()
    constants = [re.search(r"const " + name + r":.*?;", resident, re.S)[0]
                 for name in ("STARTUP_OPERATION_MARGIN_NS", "MEDIA_OPERATION_MARGIN_NS",
                              "MIN_MEDIA_TOPUP_NS", "FILE_RECOVERY_RETRY_NS")]
    # The earlier implementation inlined this floor. Run the same cases
    # against either revision without substituting a test-only value.
    if floor := re.search(r"const MIN_FILE_RECOVERY_NS:.*?;", resident, re.S):
        constants.append(floor[0])
    methods = "\n".join(function(resident, signature) for signature in
                        ("fn reserve_recovery(", "fn try_reserve_runtime_recovery(",
                         "fn try_reserve_media_recovery("))
    native = "\n".join(function(resident, signature) for signature in
                       ("fn next_boundary(", "struct RecoveryBatches<'a>",
                        "impl<'a> RecoveryBatches<'a>", "struct RecoverySchedule {",
                        "impl RecoverySchedule {"))
    native += "\n" + function(resident, "fn request_scratch_idle")
    native += "\n" + function(resident, "fn scratch_idle_deadline(")
    # Compile the whole production branch: the former boolean-only seam
    # never executed mailbox checks, wake shortening, or idle/gap accounting.
    match = re.search(r"if\s+dispatch_ready\s+&&\s+ready_record\.is_none\(\)", resident)
    if match is None:
        raise AssertionError("production runtime extra-poll branch missing")
    extra_block = function(resident[match.start():], "if ")
    gate = extra_block[:extra_block.index("{")].removeprefix("if ").strip()
    native += ("\nfn runtime_extra_gate(dispatch_ready:bool,ready_record:Option<usize>)->bool {"
               + gate + "}\n")
    return (ledger + "\n".join(constants) + SEAM.replace("// BUDGET_METHODS", methods)
            + native + DEVICE + function(scratch, "fn drive_metered(") + CASES
            + EXTRA_POLL_SUPPORT.replace("// PRODUCTION_BLOCK", extra_block))


SEAM = r'''
use core::sync::atomic::{AtomicU64,Ordering};
#[derive(Clone,Copy,Debug,PartialEq,Eq)] struct Sample { wall:u64, cpu_tick:u64 }
#[derive(Debug,PartialEq,Eq)] enum Fault {
    Operation(Error), Coordination(u64), Budget(u64,u64), Deadline,
}
impl From<Error> for Fault { fn from(e:Error)->Self { Self::Operation(e) } }
#[derive(Clone,Copy,Debug,PartialEq,Eq)] enum SvcError { Busy, Unknown }
type SecurityError=SvcError;
thread_local! { static CLOCK:std::cell::Cell<Sample>=const {
    std::cell::Cell::new(Sample{wall:1,cpu_tick:1})
}; }
fn clock()->Sample { CLOCK.with(|c|c.get()) }
fn advance(wall:u64,cpu:u64) { CLOCK.with(|c| {
    let s=c.get();c.set(Sample{wall:s.wall+wall,cpu_tick:s.cpu_tick+cpu});
}); }
fn now_ns()->u64 { clock().wall }
mod timer {
    pub fn cpu_ticks()->u64 { super::clock().cpu_tick }
    pub fn cpu_ns(ticks:u64)->u64 {ticks}
}
mod cpu { pub fn slot()->usize {0} }
mod virtio_platform {
    pub mod block_budget_observation {
        pub fn recovery_budget_step(_:u8,_:u64,_:u64) {}
    }
}
struct CountedLedger { inner:Cpu0BudgetLedger, attempts:usize }
impl core::ops::Deref for CountedLedger {
    type Target=Cpu0BudgetLedger;
    fn deref(&self)->&Self::Target {&self.inner}
}
impl CountedLedger {
    fn reserve_kernel_with_wall(&mut self,cpu:usize,class:Class,amount:u64,wall:u64,now:u64)->Result<Turn,Error> {
        self.attempts+=1;
        self.inner.reserve_kernel_with_wall(cpu,class,amount,wall,now)
    }
}
struct Budget {
    ledger:CountedLedger, continuous:Option<()>, cursor:Sample,
    gap_costs:std::collections::VecDeque<u64>, waits:Vec<u64>, late_wake:u64,
    settled:Vec<(Turn,Sample,u64)>, settle_cost:u64,
}
impl Budget {
    fn seeded(spent:u64)->Self {
        let mut inner=Cpu0BudgetLedger::new();let mut now=1;
        inner.start_continuous(0,now,||Ok(())).unwrap();
        if spent!=0 {
            let grant=inner.reserve_kernel_with_wall(0,Class::Recovery,RECOVERY_NS,MAX_WALL_NS,now).unwrap();
            now+=spent;
            inner.settle(0,grant,spent,now).unwrap();
        }
        let cursor=Sample{wall:now,cpu_tick:now};CLOCK.with(|c|c.set(cursor));
        Self{ledger:CountedLedger{inner,attempts:0},continuous:Some(()),cursor,
             gap_costs:Default::default(),waits:Vec::new(),late_wake:0,settled:Vec::new(),settle_cost:0}
    }
    fn sample_gap(&mut self)->Result<Sample,Fault> {
        let cpu=self.gap_costs.pop_front().unwrap_or(0);advance(cpu,cpu);
        let end=clock();
        let elapsed=end.cpu_tick.checked_sub(self.cursor.cpu_tick).ok_or(Error::Clock)?;
        let receipt=self.ledger.inner.account_coordination_gap(0,self.cursor.wall,end.wall,elapsed)?;
        self.cursor=end;
        if receipt.overrun {return Err(Fault::Coordination(receipt.actual_ns));}
        Ok(end)
    }
    fn idle_until(&mut self,deadline:u64)->Result<(),Fault> {
        self.sample_gap()?;
        self.waits.push(deadline);
        CLOCK.with(|c|c.set(Sample{wall:deadline+std::mem::take(&mut self.late_wake),..c.get()}));
        self.sample_gap()?;
        Ok(())
    }
    fn settle(&mut self,grant:Turn,start:Sample,_returned:u64)->Result<u64,Fault> {
        let cost=std::mem::take(&mut self.settle_cost);
        advance(cost,cost);
        let end=clock();let actual=end.cpu_tick.checked_sub(start.cpu_tick).ok_or(Error::Clock)?;
        let receipt=self.ledger.inner.settle(0,grant,actual,end.wall)?;
        self.cursor=end;self.settled.push((grant,start,actual));
        if actual>grant.reserved_ns() {return Err(Fault::Budget(actual,grant.reserved_ns()));}
        if receipt.overrun || receipt.crossed_window {return Err(Fault::Deadline);}
        Ok(actual)
    }
    fn settle_observing(&mut self,grant:Turn,start:Sample,returned:u64,
                        observe:impl FnOnce(Sample,()))->Result<u64,Fault> {
        let result=self.settle(grant,start,returned);
        observe(clock(),());
        result
    }
    // BUDGET_METHODS
}
'''


DEVICE = r'''
#[derive(Default)] struct ScratchBlock { fenced:bool, retained:bool, finished:usize }
impl ScratchBlock { fn fence_for_recovery(&mut self) {self.fenced=true;} }
fn retain_for_recovery(device:&mut ScratchBlock) {device.retained=true;}
fn finish_io(device:&mut ScratchBlock,result:Result<(),SecurityError>,
             _checkpoint:&mut dyn FnMut()->Result<(),SecurityError>)->Result<(),SecurityError> {
    device.finished+=1;result
}
mod budget_observation {
    pub fn enter() {}
    pub fn checkpoint_enter(_:()) {}
    pub fn checkpoint_exit(_:(),_:Option<super::SecurityError>) {}
    pub fn leave(_:()) {}
}
'''


CASES = r'''
#[test] fn remaining_credit_is_reserved_without_waiting_and_keeps_original_sample() {
    let mut b=Budget::seeded(2_000_000);let original=clock();
    let mut work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
    let (start,grant)=work.active.unwrap();assert_eq!(start,original);
    assert_eq!(grant.reserved_ns(),6_000_000);
    advance(500_000,500_000);work.checkpoint().unwrap();
    advance(250_000,250_000);assert_eq!(work.finish(),Ok((1,750_000)));
    assert_eq!(b.ledger.attempts,1);assert!(b.waits.is_empty());
    assert_eq!(b.ledger.spent(Class::Recovery),2_750_000);
    assert_eq!(b.settled[0].1,original);
}
#[test] fn insufficient_or_negative_credit_refuses_before_media_and_never_idles() {
    for spent in [4_000_001,6_000_000,7_999_999,8_000_000,8_000_001] {
        let mut b=Budget::seeded(spent);let mut calls=0;
        if let Some(work)=RecoveryBatches::try_runtime(&mut b,0).unwrap() {
            calls+=1;work.finish().unwrap();
        }
        assert_eq!(calls,0);assert_eq!(b.ledger.attempts,0);assert!(b.waits.is_empty());
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery),spent);
    }
}
#[test] fn exact_two_margin_floor_retains_checkpoint_headroom() {
    let mut b=Budget::seeded(4_000_000);
    let mut work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
    assert_eq!(work.active.unwrap().1.reserved_ns(),4_000_000);
    advance(1_999_999,1_999_999);work.checkpoint().unwrap();
    assert_eq!(work.finish(),Ok((1,1_999_999)));assert!(b.waits.is_empty());
}
#[test] fn accepted_partial_batch_uses_original_paid_full_refill() {
    let mut b=Budget::seeded(2_000_000);
    let mut work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
    advance(4_200_000,4_200_000);work.checkpoint().unwrap();
    assert_eq!(work.active.unwrap().1.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.active.unwrap().0.wall,WINDOW_NS);
    advance(750_000,750_000);assert_eq!(work.finish(),Ok((2,4_950_000)));
    assert_eq!(b.waits,vec![WINDOW_NS]);assert_eq!(b.ledger.attempts,2);
    assert_eq!(b.settled[0].0.reserved_ns(),6_000_000);
    assert_eq!(b.settled[0].2,4_200_000);
    assert_eq!(b.ledger.spent(Class::Recovery),750_000);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),6_950_000);
}
#[test] fn wall_headroom_and_sample_crossing_refuse_the_new_window() {
    let mut b=Budget::seeded(0);advance(WINDOW_NS-40_000_001,0);
    assert_eq!(b.try_reserve_runtime_recovery(0),Ok(None));
    assert_eq!(b.ledger.attempts,0);assert!(b.waits.is_empty());
    let mut b=Budget::seeded(0);advance(WINDOW_NS-2,0);b.gap_costs.push_back(2);
    assert_eq!(b.try_reserve_runtime_recovery(0),Ok(None));
    assert_eq!(b.ledger.attempts,0);assert!(b.waits.is_empty());
    assert_eq!(b.ledger.aligned_window(),Some(1));
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination),2);
}
#[test] fn old_window_debits_do_not_hide_new_credit_after_roles_are_served() {
    let mut b=Budget::seeded(8_000_000);advance(WINDOW_NS-now_ns()+1,0);
    let (start,grant)=b.try_reserve_runtime_recovery(1).unwrap().unwrap();
    assert_eq!(start.wall,WINDOW_NS+1);assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    advance(1,1);b.settle(grant,start,0).unwrap();
}
#[test] fn early_file_return_still_settles_the_initial_grant() {
    let mut b=Budget::seeded(2_000_000);
    let work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
    advance(123,123);assert_eq!(work.finish(),Ok((1,123)));
    assert_eq!(b.ledger.spent(Class::Recovery),2_000_123);
    assert!(b.ledger.inner.active.is_none());
}
#[test] fn coordination_overrun_is_charged_and_propagated_before_media() {
    let mut b=Budget::seeded(2_000_000);b.gap_costs.push_back(2_082_767);
    assert_eq!(b.try_reserve_runtime_recovery(0),Err(Fault::Coordination(2_082_767)));
    assert_eq!(b.ledger.spent(Class::Coordination),2_082_767);
    assert_eq!(b.ledger.attempts,0);assert!(b.waits.is_empty());
    assert!(b.ledger.ordinary_closed());
}
#[test] fn clock_and_live_grant_errors_are_not_normalized_to_no_credit() {
    let mut b=Budget::seeded(0);CLOCK.with(|c|c.set(Sample{wall:0,cpu_tick:1}));
    assert_eq!(b.try_reserve_runtime_recovery(0),Err(Fault::Operation(Error::Clock)));
    let mut b=Budget::seeded(0);let _=b.reserve_recovery().unwrap();
    assert_eq!(b.try_reserve_runtime_recovery(0),Err(Fault::Operation(Error::Busy)));
}
// Split the observed 2026-12-12 CPU0 grant at the last poll entry
// (work_entry_wall_before at 62.5 MHz and work_entry_cpu at 1 GHz).
// This models a checkpoint at that boundary. It does not ascribe the
// entire final interval to the device or predict host scheduling.
#[test] fn slow_metered_io_settles_before_reentering_a_short_wall_tail() {
    for (media,offset,wall,cpu,tail,tail_cpu) in [
        (true,9_665_008,40_335_984,890_630,22_507_024,43_205), // pressure8/guest2
        (false,4_954_016,46_578_976,2_079_367,3_527_024,10_750), // pressure8/guest
        (true,2_264_016,45_888_976,2_873_323,5_542_016,50_586), // volume8/guest3
        (true,5_701_008,41_577_984,2_290_124,22_176_016,138_418), // staged8/guest
    ] {
        let mut b=Budget::seeded(0);advance(offset-now_ns(),0);
        let mut work=RecoveryBatches::new(&mut b);
        if media {work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;}
        let mut device=ScratchBlock::default();
        let status=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
            check()?;
            advance(wall,cpu);check()?;
            advance(tail,tail_cpu);check()
        });
        assert_eq!(status,Ok(()),"media={media} elapsed={wall}");
        assert!(!device.fenced && !device.retained);
        assert_eq!(work.finish(),Ok((2,cpu+tail_cpu)));
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery),cpu+tail_cpu);
        assert!(b.settled.iter().all(|(g,start,_)|g.deadline_ns()==start.wall+MAX_WALL_NS));
    }
}
#[test] fn slow_poll_can_reuse_only_remaining_paid_credit_in_the_same_window() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(25_000_000,1_000_000);work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,25_000_001);
    assert_eq!(grant.reserved_ns(),7_000_000);
    advance(1_000_000,500_000);work.checkpoint_io().unwrap();
    assert_eq!(work.finish(),Ok((2,1_500_000)));
    assert!(b.waits.is_empty());
    assert_eq!(b.ledger.spent(Class::Recovery),1_500_000);
    assert_eq!(b.ledger.attempts,2);
}
#[test] fn short_wall_tail_never_splits_non_io_or_discounts_signature_work() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.checkpoint().unwrap();
    advance(25_000_000,1_000_000);work.checkpoint().unwrap();
    assert_eq!(work.active.unwrap().0.wall,1);
    work.prepay_signature().unwrap();
    assert_eq!(work.active.unwrap().0.wall,WINDOW_NS);
    assert_eq!(work.active.unwrap().1.reserved_ns(),RECOVERY_NS);
    advance(400_000,400_000);
    assert_eq!(work.finish(),Ok((2,1_400_000)));
    assert_eq!(b.waits,vec![WINDOW_NS]);
}
#[test] fn low_credit_media_split_reclaims_almost_four_ms_in_same_window() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(25_000_000,4_000_001);work.checkpoint_io().unwrap();
    // The 3_999_999ns remainder is above the media top-up floor even though
    // it is below the dynamic FILE 4ms floor; the same window keeps it.
    assert_eq!(work.active.unwrap().0.wall,25_000_001);
    assert_eq!(work.active.unwrap().1.reserved_ns(),3_999_999);
    advance(100_000,100_000);assert_eq!(work.finish(),Ok((2,4_100_001)));
    assert!(b.waits.is_empty());
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),4_100_001);
}
#[test] fn an_uninterruptible_poll_beyond_the_wall_grant_still_seals_custody() {
    let mut b=Budget::seeded(0);let mut work=RecoveryBatches::new(&mut b);
    let mut device=ScratchBlock::default();
    let status=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
        check()?;
        advance(23_921_984,1_867_009);check()?;
        advance(157_120_016,76_211);check() // volume8/guest2
    });
    assert_eq!(status,Err(SvcError::Unknown));
    assert!(device.fenced && device.retained && device.finished==0);
    assert_eq!(work.finish(),Err(Fault::Deadline));
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),1_943_220);
    assert!(b.waits.is_empty());
}
// V4 fifth capture: the eighth empty zero-scan poll returned with
// 46.71 ms left. The first post-pause checkpoint arrived 50.85 ms later.
#[test] fn intentional_read_pause_keeps_the_physical_request_but_not_a_live_grant() {
    let mut b=Budget::seeded(0);advance(5_782_015,0);
    b.late_wake=50_600_016;
    b.gap_costs.extend([0,0,57_877]);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    let mut device=ScratchBlock::default();
    let result=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
        check()?;advance(3_289_984,1_779_685);
        // The first gap precedes the timer arm. Charge the next gap's wake.
        assert!(request_scratch_idle(now_ns()+250_000,&mut||check())?);
        check()?;advance(50_000,50_000);Ok(())
    });
    assert_eq!(result,Ok(()));
    assert_eq!(work.finish(),Ok((2,1_829_685)));
    assert_eq!(b.waits,vec![9_322_000,WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),1_829_685);
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination),57_877);
    assert!(!device.fenced && !device.retained);
}
// The pause is optional. If its earliest on-time wake could not obtain
// the original minimum refill, do not strand a usable paid turn.
#[test] fn read_hint_preserves_paid_work_when_either_refill_floor_is_missed() {
    for (prior,elapsed,deadline) in [
        (0,4_000_001,50_000_000), // one ns short of the minimum refill
        (2_000_000,2_000_001,50_000_000), // the active grant was partial
        (0,1_000_000,50_000_001), // one ns short of the wall headroom
    ] {
        let mut b=Budget::seeded(prior);
        advance(30_000_000-now_ns(),0);
        let mut work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
        work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
        let paid=work.active;
        advance(deadline-250_000-now_ns(),elapsed);
        assert_eq!(request_scratch_idle(deadline,&mut||work.checkpoint_io()),Ok(true));
        assert_eq!(work.active,paid);
        assert_eq!(scratch_idle_deadline().load(Ordering::Relaxed),0);
        advance(100_000,100_000);
        assert_eq!(work.finish(),Ok((1,elapsed+100_000)));
        assert!(b.waits.is_empty());
        assert_eq!(b.ledger.attempts,1);
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery),prior+elapsed+100_000);
    }
}
#[test] fn exact_read_refill_floors_still_allow_the_short_pause_and_real_admission() {
    let mut b=Budget::seeded(0);
    advance(30_000_000-now_ns(),0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(19_750_000,4_000_000);
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io()),Ok(true));
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,50_000_000);
    assert_eq!(grant.reserved_ns(),4_000_000);
    assert_eq!(grant.deadline_ns(),WINDOW_NS);
    advance(100_000,100_000);
    assert_eq!(work.finish(),Ok((2,4_100_000)));
    assert_eq!(b.waits,vec![50_000_000]);
    assert_eq!(b.ledger.attempts,2);
}
#[test] fn read_hint_at_media_threshold_keeps_the_partial_topup_without_a_wait() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(4_500_000,4_500_000); // exactly the media checkpoint threshold
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io()),Ok(true));
    let (start,grant)=work.active.unwrap();
    // Dynamic boot media now tops up the 3.5ms remainder at the same CPU
    // threshold. The read hint must not add a short wait or full refill.
    assert_eq!(start.wall,4_500_001);
    assert_eq!(grant.reserved_ns(),3_500_000);
    advance(100_000,100_000);
    assert_eq!(work.finish(),Ok((2,4_600_000)));
    assert!(b.waits.is_empty());
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),4_600_000);
}
#[test] fn actual_settlement_can_exhaust_the_hint_floor_or_fault_before_wait() {
    for cost in [1,4_000_001] {
        let mut b=Budget::seeded(0);b.settle_cost=cost;
        let mut work=RecoveryBatches::new(&mut b);
        work.checkpoint_io().unwrap();
        advance(4_000_000,4_000_000); // sufficient until the final PMU sample
        let result=request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io());
        if cost==1 {
            assert_eq!(result,Ok(true));
            assert_eq!(work.active.unwrap().0.wall,WINDOW_NS);
            advance(1,1);
            assert_eq!(work.finish(),Ok((2,4_000_002)));
            assert_eq!(b.waits,vec![WINDOW_NS]);
        } else {
            assert_eq!(result,Err(SvcError::Unknown));
            assert_eq!(work.finish(),Err(Fault::Budget(8_000_001,8_000_000)));
            assert_eq!(b.ledger.lifetime_spent(Class::Recovery),8_000_001);
            assert!(b.ledger.ordinary_closed() && b.waits.is_empty());
        }
    }
}
#[test] fn idle_coordination_overrun_fences_before_readmission() {
    let mut b=Budget::seeded(0);
    b.gap_costs.extend([0,0,2_000_001]);
    let mut work=RecoveryBatches::new(&mut b);
    let mut device=ScratchBlock::default();
    let result=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
        check()?;advance(1_000_000,100_000);
        request_scratch_idle(now_ns()+250_000,&mut||check())?;
        panic!("renewal failure must stop the transfer")
    });
    assert_eq!(result,Err(SvcError::Unknown));
    assert!(device.fenced && device.retained && device.finished==0);
    assert_eq!(work.finish(),Err(Fault::Coordination(2_000_001)));
    assert_eq!(b.ledger.attempts,1);
    assert_eq!(b.ledger.spent(Class::Recovery),100_000);
    assert_eq!(b.ledger.spent(Class::Coordination),2_000_001);
    assert_eq!(scratch_idle_deadline().load(Ordering::Relaxed),0);
}
#[test] fn a_late_device_checkpoint_is_not_reclassified_as_idle_time() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.checkpoint_io().unwrap();advance(50_000_001,400_000);
    let result=request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io());
    assert_eq!(result,Err(SvcError::Unknown));
    assert_eq!(work.finish(),Err(Fault::Deadline));
    assert!(b.waits.is_empty());
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),400_000);
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination),0);
}
#[test] fn idle_hint_skips_low_credit_and_never_leaks_to_another_operation() {
    let mut b=Budget::seeded(0);b.gap_costs.push_back(1_100_000);
    let mut work=RecoveryBatches::new(&mut b);
    work.checkpoint_io().unwrap();advance(500_000,100_000);
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io()),Ok(true));
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||Err(SvcError::Busy)),Err(SvcError::Busy));
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||Ok::<_,SvcError>(())),Ok(false));
    assert_eq!(scratch_idle_deadline().load(Ordering::Relaxed),0);
    work.checkpoint_io().unwrap();
    assert_eq!(work.finish(),Ok((1,100_000)));
    assert_eq!(b.ledger.attempts,1);
    assert!(b.waits.is_empty());
}
#[test] fn in_flight_overrun_keeps_unknown_fence_custody_and_actual_debit() {
    let mut b=Budget::seeded(2_000_000);
    let mut work=RecoveryBatches::try_runtime(&mut b,0).unwrap().unwrap();
    advance(6_000_001,6_000_001);
    let mut device=ScratchBlock::default();
    let result=drive_metered(&mut device,&mut||work.checkpoint(),|_,checkpoint|checkpoint());
    assert_eq!(result,Err(SvcError::Unknown));assert_ne!(result,Err(SvcError::Busy));
    assert!(device.fenced&&device.retained);assert_eq!(device.finished,0);
    assert_eq!(work.finish(),Err(Fault::Budget(6_000_001,6_000_000)));
    assert_eq!(b.ledger.spent(Class::Recovery),8_000_001);
    assert!(b.ledger.ordinary_closed());assert!(b.waits.is_empty());
}
#[test] fn extra_crossing_defers_recovery_election_but_not_role_first_turns() {
    let mut schedule=RecoverySchedule::new(0);let next_role_window=1;
    schedule.roles_completed(0);schedule.attempt_extra(0);
    schedule.extra_completed(1,750_000);
    assert!(!schedule.election_due(1));assert!(1>=next_role_window);
    assert!(!schedule.extra_eligible(WINDOW_NS+1,2,7_250_000,false));
    assert!(schedule.election_due(2));
    // A later wall sample alone cannot spend an uncharged window.
    let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
    schedule.attempt_extra(0);schedule.extra_completed(1,0);
    assert!(schedule.election_due(1));
}
#[test] fn competition_roles_wall_and_one_attempt_bound_extra_work() {
    let mut s=RecoverySchedule::new(0);let now=20_000_000;
    assert!(!s.extra_eligible(now,0,RECOVERY_NS,false));
    s.roles_completed(0);
    assert!(s.extra_eligible(now,1,6_000_000,false));
    assert!(!s.extra_eligible(now,1,6_000_000,true));
    assert!(!s.extra_eligible(now,1,3_999_999,false));
    assert!(!s.extra_eligible(50_000_001,1,6_000_000,false));
    s.attempt_extra(0);assert!(!s.extra_eligible(now,1,6_000_000,false));
    assert!(!s.extra_eligible(WINDOW_NS+1,1,RECOVERY_NS,false));
    assert!(s.extra_eligible(WINDOW_NS+1,2,RECOVERY_NS,false));
}
// Schedule arithmetic does not authorize a wake; production demand is tested below.
#[test] fn schedule_retry_deadlines_stop_at_the_original_wall_margin() {
    let mut s=RecoverySchedule::new(0);s.roles_completed(0);
    let mut now=1;let mut polls=0;
    while s.extra_eligible(now,1,6_000_000,false) {
        s.poll_again(now).unwrap();assert!(s.next_poll_ns>now);
        now=s.next_poll_ns;polls+=1;
    }
    assert_eq!(polls,25);assert!(!s.election_due(0));
    assert_eq!(s.extra_after,0,"observing no queued command is not an admission attempt");
}
#[test] fn runtime_retries_wait_until_the_boot_roster_has_drained() {
    setup_mailbox(true,false);
    for pending in 0..=8 {
        assert!(!runtime_extra_gate(true,Some(pending)),
                "extra FILE checks and retry wakes started before the boot roster drained");
    }
    assert!(!runtime_extra_gate(false,None));
    assert!(runtime_extra_gate(true,None));
    let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
    assert!(schedule.extra_eligible(1,1,6_000_000,false),
            "normal runtime opportunity remains available after roster completion");
}
'''


# These timing inputs construct an accounting counterexample. They are not
# native measurements and do not identify the separate startup-idle failure.
EXTRA_POLL_SUPPORT = r'''
thread_local! {
    static MAILBOX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AUDIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PENDING_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FILE_TURNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
fn setup_mailbox(queued:bool, competing:bool) {
    MAILBOX.with(|v|v.set(queued)); AUDIT.with(|v|v.set(competing));
    PENDING_READS.with(|v|v.set(0)); FILE_TURNS.with(|v|v.set(0));
}
mod signed_business {
    pub fn file_runtime_pending()->bool {
        super::PENDING_READS.with(|v|v.set(v.get()+1));
        super::MAILBOX.with(|v|v.get())
    }
    pub fn file_runtime_turn(_: &mut (), checkpoint:&mut dyn FnMut()->Result<(),super::SvcError>) {
        // This inert owner consumes only its admitted Recovery interval.
        checkpoint().unwrap();
        super::FILE_TURNS.with(|v|v.set(v.get()+1));
        super::advance(250_000,250_000);
        super::MAILBOX.with(|v|v.set(false));
    }
}
mod recovery { pub fn has_pending_persistence()->bool { super::AUDIT.with(|v|v.get()) } }
struct Task { recovery:RoleRecovery }
struct RoleRecovery;
impl RoleRecovery { fn pending(&self)->bool {false} }
struct Snapshot;
impl Snapshot { fn pending(&mut self,_:&mut (),_:u64)->bool {false} }
struct Services { snapshots:Option<Snapshot> }
fn report_recovery(_: &str,_:u64,_:u64,_:u64) {}
fn production_extra_iteration(
    budget:&mut Budget, recovery_schedule:&mut RecoverySchedule,
    next_window:u64, dispatch_ready:bool, ready_record:Option<usize>,
)->Result<u64,Fault> {
    let mut wake=next_boundary(now_ns())?;
    let tasks:[Task;0]=[];
    let mut services=Services{snapshots:None};
    let mut boot_storage=();
    let boot=&mut boot_storage;
    // PRODUCTION_BLOCK
    Ok(wake)
}
#[test] fn production_idle_mailbox_does_not_request_extra_wake() {
    let mut b=Budget::seeded(2_000_000);
    let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
    setup_mailbox(false,false);
    let normal=next_boundary(now_ns()).unwrap();
    let wake=production_extra_iteration(&mut b,&mut schedule,1,true,None).unwrap();
    eprintln!("IDLE_WAKE normal={} observed={} pending_reads={} file_turns={} next_poll={}",
              normal,wake,PENDING_READS.with(|v|v.get()),FILE_TURNS.with(|v|v.get()),schedule.next_poll_ns);
    assert_eq!(FILE_TURNS.with(|v|v.get()),0);
    assert_eq!(b.ledger.attempts,0);
    assert_eq!(wake,normal,"empty FILE mailbox must not create an extra retry wake");
}
#[test] fn production_idle_polls_do_not_close_ordinary_with_synthetic_costs() {
    let mut b=Budget::seeded(2_000_000);
    // Counterexample timing inputs, NOT measured native values:
    // 1.5ms legitimate Coordination already spent; each unnecessary wake
    // costs two 50us samples, still far below the 2ms class bound alone.
    advance(1_500_000,1_500_000);b.sample_gap().unwrap();
    let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
    setup_mailbox(false,false);
    let mut extra_wakes=0;let mut observed_fault=None;
    for _ in 0..30 {
        let normal=next_boundary(now_ns()).unwrap();
        let wake=production_extra_iteration(&mut b,&mut schedule,1,true,None).unwrap();
        if wake==normal {break;}
        assert!(wake>now_ns() && wake<normal);
        extra_wakes+=1;
        b.gap_costs.extend([50_000,50_000]);
        if let Err(fault)=b.idle_until(wake) {observed_fault=Some(fault);break;}
    }
    eprintln!("SYNTHETIC_COST initial_coord=1500000 per_extra_wake=100000 extra_wakes={} final_coord={} ordinary_closed={} fault={:?} file_turns={}",
              extra_wakes,b.ledger.spent(Class::Coordination),b.ledger.ordinary_closed(),
              observed_fault,FILE_TURNS.with(|v|v.get()));
    assert_eq!(FILE_TURNS.with(|v|v.get()),0);
    assert_eq!(b.ledger.attempts,0);
    assert!(!b.ledger.ordinary_closed(),"idle optional polling consumed remaining Coordination credit");
    assert!(observed_fault.is_none());
}
#[test] fn production_extra_keeps_real_queued_work_paid() {
    let mut b=Budget::seeded(2_000_000);
    let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
    setup_mailbox(true,false);
    let wake=production_extra_iteration(&mut b,&mut schedule,1,true,None).unwrap();
    assert_eq!(FILE_TURNS.with(|v|v.get()),1);
    assert_eq!(b.ledger.attempts,1);
    assert_eq!(b.ledger.spent(Class::Recovery),2_250_000);
    assert_eq!(schedule.extra_after,1);
    assert_eq!(wake,WINDOW_NS);
    assert!(!b.ledger.ordinary_closed());
}
#[test] fn production_extra_preserves_competing_work_and_roster_priority() {
    for (dispatch,roster,competing) in [(true,None,true),(true,Some(0),false),(false,None,false)] {
        let mut b=Budget::seeded(2_000_000);
        let mut schedule=RecoverySchedule::new(0);schedule.roles_completed(0);
        setup_mailbox(true,competing);
        let wake=production_extra_iteration(&mut b,&mut schedule,1,dispatch,roster).unwrap();
        assert_eq!(wake,WINDOW_NS);
        assert_eq!(FILE_TURNS.with(|v|v.get()),0);
        assert_eq!(b.ledger.attempts,0);
    }
}
#[test] fn dynamic_media_reuses_remaining_credit_at_half_wall_before_a_fresh_turn() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    let mut device=ScratchBlock::default();
    let status=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
        check()?;
        advance(MAX_WALL_NS/2-1,3_743_919);check()?;
        assert_eq!(now_ns(),MAX_WALL_NS/2);
        advance(1,1);check()?;
        assert_eq!(now_ns(),MAX_WALL_NS/2+1);
        advance(41_579_008,167_122);check()
    });
    assert_eq!(status,Ok(()));
    assert_eq!(work.finish(),Ok((3,3_911_042)));
    assert_eq!(b.waits,vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),3_911_042);
    assert_eq!(b.settled.len(),3);
    assert_eq!(b.settled[0].0.reserved_ns(),RECOVERY_NS);
    assert_eq!(b.settled[0].2,3_743_920);
    assert_eq!(b.settled[1].0.reserved_ns(),4_256_080);
    assert_eq!(b.settled[1].1.wall,MAX_WALL_NS/2+1);
    assert_eq!(b.settled[1].2,167_122);
    assert_eq!(b.settled[2].0.reserved_ns(),RECOVERY_NS);
    assert_eq!(b.settled[2].1.wall,WINDOW_NS);
    assert!(b.settled.iter().all(|(g,s,_)|g.deadline_ns()==s.wall+MAX_WALL_NS));
    assert!(!device.fenced && !device.retained);
}
#[test] fn dynamic_media_cpu_limited_split_reclaims_remaining_credit_in_same_window() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(4_500_000,4_500_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,4_500_001);
    assert_eq!(grant.reserved_ns(),3_500_000,"only the measured remainder is reclaimed");
    advance(1_750_000,1_750_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS);
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((3,6_250_000)));
    assert_eq!(b.ledger.attempts,3);
    assert_eq!(b.settled.len(),3);
    assert_eq!(b.settled[0].2,4_500_000);
    assert_eq!(b.settled[1].2,1_750_000);
    assert_eq!(b.waits,vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),6_250_000);
    assert!(b.settled.iter().all(|(g,s,_)|g.deadline_ns()==s.wall+MAX_WALL_NS));
}
#[test] fn dynamic_media_topup_floor_is_two_ms_and_never_borrows() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(6_000_000,6_000_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,6_000_001);
    assert_eq!(grant.reserved_ns(),2_000_000);
    advance(1_000_000,1_000_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS);
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((3,7_000_000)));
    assert_eq!(b.ledger.attempts,3);
    assert_eq!(b.waits,vec![WINDOW_NS]);
}
#[test] fn dynamic_file_margin_keeps_the_four_ms_topup_floor() {
    // Dynamic FILE keeps the default STARTUP margin and its original
    // try_reserve_runtime_recovery floor; only operation_margin_ns == MEDIA
    // (boot media and non-control snapshot I/O) selects the 2ms media top-up.
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    assert_eq!(work.operation_margin_ns,STARTUP_OPERATION_MARGIN_NS);
    work.checkpoint_io().unwrap();
    advance(25_000_000,4_000_001);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS,"3.5ms remainder is below the 4ms dynamic FILE floor");
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((2,4_000_001)));
    assert_eq!(b.ledger.attempts,2);
    assert_eq!(b.waits,vec![WINDOW_NS]);
}
'''


def signed_startup_program():
    """Use the actual no-trial cfg, with no runtime partial-credit helper."""
    resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    scratch = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
    constants = [re.search(r"const " + name + r":.*?;", resident, re.S)[0]
                 for name in ("STARTUP_OPERATION_MARGIN_NS", "MEDIA_OPERATION_MARGIN_NS",
                              "MIN_MEDIA_TOPUP_NS")]
    native = "\n".join(function(resident, signature) for signature in (
        "fn next_boundary(", "struct RecoveryBatches<'a>", "impl<'a> RecoveryBatches<'a>",
        "fn request_scratch_idle", "fn scratch_idle_deadline("))
    methods = "\n".join(function(resident, signature) for signature in
                        ("fn reserve_recovery(", "fn try_reserve_media_recovery("))
    return (ledger_source() + "\n".join(constants) + SEAM.replace("// BUDGET_METHODS", methods)
            + native + DEVICE + function(scratch, "fn drive_metered(") + STARTUP_CASES)


STARTUP_CASES = r'''
#[test] fn signed_media_reuses_remaining_credit_at_half_wall_before_a_fresh_turn() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    let mut device=ScratchBlock::default();
    let status=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
        check()?;
        advance(MAX_WALL_NS/2-1,3_743_919);check()?;
        assert_eq!(now_ns(),MAX_WALL_NS/2);
        advance(1,1);check()?;
        // The wall-limited split now reclaims the measured Recovery
        // remainder of this window instead of idling to the next one.
        assert_eq!(now_ns(),MAX_WALL_NS/2+1);
        advance(41_579_008,167_122);check()
    });
    // Model two separately interruptible portions of a 66.58 ms batch.
    // A single uninterrupted operation of the same length must still fail.
    assert_eq!(status,Ok(()));
    assert_eq!(work.finish(),Ok((3,3_911_042)));
    assert_eq!(b.waits,vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),3_911_042);
    assert_eq!(b.settled.len(),3);
    assert_eq!(b.settled[0].0.reserved_ns(),RECOVERY_NS);
    assert_eq!(b.settled[0].2,3_743_920);
    assert_eq!(b.settled[1].0.reserved_ns(),4_256_080);
    assert_eq!(b.settled[1].1.wall,MAX_WALL_NS/2+1);
    assert_eq!(b.settled[1].2,167_122);
    assert_eq!(b.settled[2].0.reserved_ns(),RECOVERY_NS);
    assert_eq!(b.settled[2].1.wall,WINDOW_NS);
    assert!(b.settled.iter().all(|(g,s,_)|g.deadline_ns()==s.wall+MAX_WALL_NS));
    assert!(!device.fenced && !device.retained);
}
#[test] fn signed_media_does_not_reclassify_a_late_checkpoint_or_forgive_cpu_excess() {
    for (wall,cpu,fault) in [
        (102_142_992,3_743_920,Fault::Deadline),
        (66_579_008,3_911_042,Fault::Deadline),
        (50_000_001,3_911_042,Fault::Deadline),
        (12_000_000,8_000_001,Fault::Budget(8_000_001,8_000_000)),
    ] {
        let mut b=Budget::seeded(0);
        let mut work=RecoveryBatches::new(&mut b);
        work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
        let mut device=ScratchBlock::default();
        let status=drive_metered(&mut device,&mut||work.checkpoint_io(),|_,check|{
            check()?; advance(wall,cpu);check()
        });
        assert_eq!(status,Err(SvcError::Unknown));
        assert_eq!(work.finish(),Err(fault));
        assert!(device.fenced && device.retained && device.finished==0);
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery),cpu);
        assert!(b.waits.is_empty());
        assert_eq!(b.ledger.attempts,1);
    }
}
#[test] fn signed_stalled_read_relinquishes_before_wait_and_renews_in_full() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(6_500_000,3_743_920);
    assert_eq!(request_scratch_idle(now_ns()+250_000,&mut||work.checkpoint_io()),Ok(true));
    let (start,grant)=work.active.unwrap();
    assert_eq!((start.wall,grant.reserved_ns()),(WINDOW_NS,RECOVERY_NS));
    assert_eq!(scratch_idle_deadline().load(Ordering::Relaxed),0);
    advance(500_000,167_122);work.checkpoint_io().unwrap();
    assert_eq!(work.finish(),Ok((2,3_911_042)));
    assert_eq!(b.waits,vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),3_911_042);
}
#[test] fn ordinary_signature_and_non_media_checkpoints_keep_the_original_margin() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.checkpoint().unwrap();
    advance(25_000_000,1_000_000);work.checkpoint_io().unwrap();
    assert_eq!(work.active.unwrap().0.wall,1);
    work.prepay_signature().unwrap();
    assert_eq!(work.active.unwrap().0.wall,WINDOW_NS);
    advance(25_000_000,1_000_000);work.checkpoint().unwrap();
    assert_eq!(work.finish(),Ok((2,2_000_000)));
    assert_eq!(b.waits,vec![WINDOW_NS]);
}
#[test] fn cpu_limited_media_split_reclaims_remaining_credit_in_same_window() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    // 8ms grant - 3.5ms media margin = 4.5ms checkpoint threshold.
    advance(4_500_000,4_500_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,4_500_001);
    assert_eq!(grant.reserved_ns(),3_500_000,"only the measured remainder is reclaimed");
    // Half of a partial reservation is its operation/settlement tail.
    advance(1_750_000,1_750_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS);
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((3,6_250_000)));
    assert_eq!(b.ledger.attempts,3);
    assert_eq!(b.settled.len(),3);
    assert_eq!(b.settled[0].2,4_500_000);
    assert_eq!(b.settled[1].2,1_750_000);
    assert_eq!(b.waits,vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),6_250_000);
    assert!(b.settled.iter().all(|(g,s,_)|g.deadline_ns()==s.wall+MAX_WALL_NS));
}
#[test] fn media_topup_floor_is_two_ms_and_never_borrows() {
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(6_000_000,6_000_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,6_000_001);
    assert_eq!(grant.reserved_ns(),2_000_000);
    advance(1_000_000,1_000_000);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS);
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((3,7_000_000)));
    assert_eq!(b.ledger.attempts,3);
    assert_eq!(b.waits,vec![WINDOW_NS]);

    // One nanosecond less than the floor waits for the next full turn.
    let mut b=Budget::seeded(0);
    let mut work=RecoveryBatches::new(&mut b);
    work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
    work.checkpoint_io().unwrap();
    advance(6_000_001,6_000_001);
    work.checkpoint_io().unwrap();
    let (start,grant)=work.active.unwrap();
    assert_eq!(start.wall,WINDOW_NS);
    assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    assert_eq!(work.finish(),Ok((2,6_000_001)));
    assert_eq!(b.ledger.attempts,2);
    assert_eq!(b.waits,vec![WINDOW_NS]);
}
'''


class SignedRuntimeRecoveryTests(unittest.TestCase):
    def test_migration_startup_replays_l1_partial_grants(self):
        # L1 run 51416366671. Replay the Recovery debits preceding each
        # captured migration failure and the actual next CPU interval.
        case = r"""
#[test] fn migration_does_not_admit_the_short_remainder() {
    for (partial, actual) in [(3_486_033,3_579_121),(3_493_711,3_503_053)] {
        let mut b=Budget::seeded(0);
        let mut work=RecoveryBatches::new(&mut b);
        work.operation_margin_ns=MEDIA_OPERATION_MARGIN_NS;
        work.checkpoint_io().unwrap();
        let debit=RECOVERY_NS-partial;
        advance(debit,debit);
        work.checkpoint_io().unwrap();
        let (start,grant)=work.active.unwrap();
        assert_eq!(grant.reserved_ns(),RECOVERY_NS);
        assert_eq!(start.wall,WINDOW_NS);
        advance(actual,actual);
        assert_eq!(work.finish(),Ok((2,debit+actual)));
        assert_eq!(b.waits,vec![WINDOW_NS]);
    }
}
"""
        self.compile_run(signed_startup_program().replace(STARTUP_CASES, case),
                         ["--cfg", "cyxia_startup_catalog", "--cfg", "cyxia_mobile_roots"])

    def test_signed_startup_recovery_without_dynamic_file_features(self):
        self.compile_run(signed_startup_program(), ["--cfg", "cyxia_startup_catalog"])

    def test_native_admission_refill_scheduling_and_custody(self):
        self.compile_run(source_program(), ["--cfg", "cyxia_startup_catalog",
                                             "--cfg", "cyxia_file_read_client",
                                             "--cfg", 'feature="v0303-dynamic-runtime-trial"'])

    def compile_run(self, program, flags):
        with tempfile.TemporaryDirectory(prefix="cyx-runtime-recovery-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "runtime.rs", directory / "runtime"
            source.write_text(program)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O",
                                    *flags, "--test", str(source), "-o", str(binary)],
                                   text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"], text=True,
                                 capture_output=True, timeout=20)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
