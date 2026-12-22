"""Exercise the signed D01 snapshot stages with real rows, candidates and ledger.

The scheduler observation, owner check and clock are host inputs. Elapsed
charges are chosen for the grant boundary cases, not native measurements.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
PRODUCTION = ROOT / "kernel/src/arch/aarch64/production"


def program():
    control = (PRODUCTION / "signed_control/native.rs").read_text()
    resident = (PRODUCTION / "signed_resident.rs").read_text()
    methods = control[control.index("pub(crate) fn snapshot_due("):control.index("fn sha(")]
    constants = [re.search(r"const " + name + r":.*?;", resident)[0]
                 for name in ("CONTROL_TURN_NS", "CONTROL_SNAPSHOT_PHASES", "MAX_WALL_NS",
                              "CONTROL_STARTUP_REGISTER_INGRESS_NS", "CONTROL_STARTUP_EXIT_NS",
                              "CONTROL_STARTUP_ENTRY_CREDIT_NS", "CONTROL_DECISION_EXIT_NS",
                              "DECISION_ROLE_QUANTUM_NS", "CONTROL_DECISION_TURN_NS")]
    quantum = function(resident, "fn run_quantum(")
    d01 = (PRODUCTION / "signed_d01.rs").read_text()
    observation = function(d01, "pub(super) struct D01Observation {")
    previous = function(d01, "impl D01Observation {")
    router = (PRODUCTION / "signed_control/native/observation.rs").read_text()
    routes = [function(router, "pub(super) fn " + name + "(").replace("pub(super) ", "")
              for name in ("check_scope", "domain", "sampled_ns", "current", "generations")]
    # Stop just before entry ownership changes. The page table harness
    # checks claim_role_entry against the process and role trap owners.
    # Supply the syscall result and two counter readings as host inputs.
    arm = quantum[quantum.index("for _ in 0..trap_limit {"):quantum.index("if !claim_role_entry(ttbr0)")]
    selector = quantum.index("let selector = task.context.regs[0];")
    assert selector < quantum.index("let action = task.syscall(")
    resume = (RESUME.replace("/*SELECTOR*/", quantum[selector:quantum.index(";", selector)+1])
              .replace("/*DISPATCH*/", function(quantum, "match action?"))
              .replace("/*ARM*/", arm.replace("#[cfg(cyxia_business_package)]", "")))
    refresh = function(resident, "fn refresh_control_snapshot_if_due(")
    # The historical entry had no expected window. Run it unchanged for RED.
    window = ", now / WINDOW_NS" if "window:" in refresh.split("{", 1)[0] else ""
    return "\n".join([HARNESS, *constants,
                      "#[derive(Clone, Copy)]", observation.replace("pub(super) ", ""),
                      previous.replace("pub(super) ", ""),
                      "#[derive(Clone, Copy)]", function(router, "pub(super) enum Observation {")
                          .replace("pub(super) ", ""),
                      "impl Observation {", *routes, "}",
                      "#[derive(Clone,Copy)]", function(control, "struct Sample {"),
                      function(control, "struct PreparedSample {"),
                      function(control, "enum PreparedSampleStage {"), methods,
                      function(control, "fn derive_candidates("),
                      function(resident, "fn publisher_input_pending("),
                      function(resident, "fn ordinary_role_order("),
                      function(resident, "fn publisher_rpc_continues("),
                      function(resident, "fn minimum_decision_grant("),
                      function(resident, "fn next_boundary("),
                      function(resident, "fn control_turn("), refresh,
                      CHARGES.replace("/*WINDOW*/", window), resume, CASES])


HARNESS = r'''
#![allow(dead_code)]
use std::cell::{Cell, RefCell};
use cyxia_control_model::native_v0199::MAX_AGE_NS;
use cyxia_kernel_core::control_plane::{
    Error, Identity, action_schema_v2::ActionV2,
    candidate_registry_v0199::{CatalogEntry, FrozenCandidates, PreparedCandidates},
    role_budget_v0199::{Class, Cpu0BudgetLedger, DECISION_DOMAIN_LIMIT_NS, KERNEL_COORDINATION_LIMIT_NS, Turn, WINDOW_NS},
    role_manifest_v0199::{ROLE_COUNT, ROLES, Role},
    snapshot_store_v3::{DomainObservation, PreparedSnapshot, SnapshotStore, Target},
};

const DOMAIN: u16 = 1;
const BOOT: u64 = 4;
const OBJECT: Identity = Identity { id: 256, generation: BOOT };
const TARGET: Target = Target { domain: DOMAIN, object: OBJECT, owner: Identity { id: 1, generation: BOOT } };

use cyxia_prototype::domains::{
    ObjectKey, tasks::{GroupObservation, GroupSchedulingObservation, D01_OBSERVATION_PROFILE},
};

#[derive(Clone, Copy)]
struct Setup { boot_epoch: u64, controller_epoch: u64, target: Target, catalog_digest: [u8; 32] }
impl Setup {
    fn observe(&self, now: u64, previous: Option<&Observation>) -> Result<Observation, Error> {
        OBSERVATIONS.set(OBSERVATIONS.get() + 1);
        let previous = previous.map(|Observation::Weight(old)| old);
        Ok(Observation::Weight(D01Observation {
            domain: DomainObservation { target: self.target, fields: [None; 4] },
            capacity_cpu_mask: 0b1110,
            scheduling: GroupSchedulingObservation {
                profile: D01_OBSERVATION_PROFILE,
                group: GroupObservation {
                    group: ObjectKey { id: OBJECT.id, generation: BOOT },
                    sampled_ns: now, threads: 2, runnable: 2, current_weight: 1, weight_version: 0,
                },
                queued_runnable: 2, active_cpus: 0, cumulative_actual_ns: Some(0),
                cumulative_wakeups: Some(0), wait_p99_ns: None,
                wait_samples_retained: 0, wait_samples_missing: 0,
                wait_samples_recorded: Some(0), wait_samples_unavailable: Some(0),
            },
            current_weight: 1, sampled_ns: now, ledger_generation: BOOT, core_generation: BOOT,
        }.with_previous(previous)))
    }
}

struct Desired(u64);
impl Desired { fn version(&self) -> u64 {self.0} }
enum Stage { Prepared, Published, Unknown }
struct Plan { stage: Stage, expires_ns: u64 }
struct NativeControl {
    setup: Option<Setup>,
    owners: Option<()>,
    desired: Desired,
    snapshots: SnapshotStore,
    sample: Option<Sample>,
    sample_candidates: Option<FrozenCandidates>,
    prepared_sample: Option<PreparedSample>,
    plan: Option<Plan>,
    last_weight_change_ns: Option<u64>,
}
fn fresh() -> NativeControl {
    let mut snapshots = SnapshotStore::new(BOOT).unwrap();
    snapshots.register_target(TARGET, |_| Ok(())).unwrap();
    NativeControl {
        setup: Some(Setup {boot_epoch: BOOT, controller_epoch: 1, target: TARGET, catalog_digest: [7;32]}),
        owners: Some(()), desired: Desired(0), snapshots, sample: None, sample_candidates: None,
        prepared_sample: None, plan: None, last_weight_change_ns: None,
    }
}
thread_local! {
    static CONTROL: RefCell<NativeControl> = RefCell::new(fresh());
    static CLOCK: Cell<u64> = Cell::new(0);
    static OBSERVATIONS: Cell<u64> = Cell::new(0);
    static SCOPE: Cell<Result<(),Error>> = Cell::new(Ok(()));
}
fn now_ns() -> u64 { CLOCK.get() }
fn with_control<T>(f: impl FnOnce(&mut NativeControl) -> T) -> T { CONTROL.with_borrow_mut(f) }
mod signed_control { pub(crate) use super::{snapshot_due, snapshot_phase, refresh_snapshot}; }
#[derive(Clone, Copy, PartialEq, Eq)]
enum DecisionServicePhase { Ingress, Resolve, Copyout }
#[derive(Clone, Copy)]
struct StoppedDecisionSvc {
    phase: DecisionServicePhase,
    startup_register: bool,
    snapshot_read: bool,
}
#[derive(Default)]
struct RegisterImage { regs: [u64; 9] }
#[derive(Default)]
struct Task { decision_svc: Option<StoppedDecisionSvc>, context: RegisterImage }
mod signed_business { pub fn is_staged_epoch(epoch:u64) -> bool {epoch == super::BOOT} }
mod signed_d01 {
    pub fn check_scope(epoch:u64, expected:super::Target) -> Result<(),super::Error> {
        assert_eq!(expected, super::TARGET);
        assert_eq!(epoch, super::BOOT);
        super::SCOPE.get()
    }
}
'''



RESUME = r'''
mod reentry {
    use super::*;
    struct Member { role: Role }
    const REQUEST:[u64;6]=[0x7c002,1,0x100,0x30100,264,0];
    struct Context { regs:[u64; 6] }
    struct Held { decision_svc:Option<StoppedDecisionSvc>, context:Context }
    #[derive(Default)]
    struct Charge { continue_decision:bool, returns:u64 }
    enum TaskAction { ContinueService(DecisionServicePhase), Resume, EndTurn, Exit(i32) }
    #[derive(Debug,PartialEq)]
    enum RoleStop { Exited(i32), Arm(u64) }
    struct Grant(u64,u64);
    impl Grant {
        fn reserved_ns(&self)->u64 { self.1 }
        fn deadline_ns(&self)->u64 { self.0 }
    }
    struct Start { cpu_tick:u64 }
    fn ns_from_ticks(t:u64)->u64 {t}
    mod timer {
        pub fn ticks()->u64 { 1000 }
        pub fn cpu_ticks()->u64 { 1_000_000 }
        pub fn frequency()->u64 { 1_000_000_000 }
        pub fn cpu_ns(t:u64)->u64 {t}
    }
    fn held()->Held {
        Held {decision_svc:Some(StoppedDecisionSvc {
            phase:DecisionServicePhase::Ingress, startup_register:false, snapshot_read:true,
        }),context:Context{regs:REQUEST}}
    }
    fn dispatch(task:&mut Held, staged_decision:bool, role:Role, number:u64, result:i64,
                used:u64, wall_left:u64, return_to_loop:bool)->Result<Option<RoleStop>,Error> {
        let member=Member {role};
        let stopped=task.decision_svc.unwrap();
        let mut charge=Charge::default();
        /*SELECTOR*/
        task.context.regs[0]=result as u64;
        let action:Result<TaskAction,Error>=Ok(TaskAction::Resume);
        let pending_read=/*DISPATCH*/;
        let grant=Grant(timer::ticks()+wall_left, if staged_decision {
            DECISION_DOMAIN_LIMIT_NS
        } else { CONTROL_DECISION_TURN_NS });
        let mut start=Start {cpu_tick:timer::cpu_ticks()-used};
        let exit_margin_ns=if staged_decision { CONTROL_STARTUP_EXIT_NS } else { CONTROL_DECISION_EXIT_NS };
        let trap_limit=4;
        /*ARM*/
            assert!(task.decision_svc.is_none() && !charge.continue_decision);
            assert_eq!(task.context.regs[0],if number == 4 { result as u64 } else { 0 });
            if return_to_loop {
                // A later iteration must leave the new EL0 register image alone.
                task.context.regs[0]=0xbeef;
                charge.returns+=1;
                start.cpu_tick=timer::cpu_ticks()-400000;
                continue;
            }
            return Ok(Some(RoleStop::Arm(deadline-timer::ticks())));
        }
        Ok(None)
    }
    #[test]
    fn successful_read_debits_both_clocks_and_retains_exit_reserve() {
        let arm=|cpu,wall|dispatch(&mut held(),true,Role::DeterministicController,0x40,0,cpu,wall,false).unwrap();
        // These three read costs previously left less than a new entry grant.
        for cpu in [226873,234999,205418] {
            assert_eq!(arm(cpu,500000),Some(RoleStop::Arm(300000-cpu)));
        }
        assert_eq!(arm(100000,200001),Some(RoleStop::Arm(1)));
        assert_eq!(arm(299999,500000),Some(RoleStop::Arm(1)));
        for cpu in [300000,316200,433100,500001] {assert_eq!(arm(cpu,500000),None);}
        assert_eq!(arm(0,200000),None);
    }
    #[test]
    fn no_first_entry_retains_only_the_original_read_until_a_fresh_grant() {
        let role=Role::DeterministicController;
        for (cpu,wall) in [(300000,500000),(409700,500000),(362542,500000),(0,200000)] {
            let mut task=held();
            assert_eq!(dispatch(&mut task,true,role,0x40,0,cpu,wall,false).unwrap(),None);
            assert_eq!(task.context.regs,REQUEST);
            let svc=task.decision_svc.unwrap();
            assert!(svc.snapshot_read && svc.phase==DecisionServicePhase::Ingress);
            assert_eq!(minimum_decision_grant(BOOT,role,&Task{decision_svc:Some(svc),..Task::default()},DECISION_DOMAIN_LIMIT_NS),
                       DECISION_DOMAIN_LIMIT_NS);
            assert_eq!(dispatch(&mut task,true,role,0x40,0,195919,500000,false).unwrap(),
                       Some(RoleStop::Arm(104081)));
            assert!(task.decision_svc.is_none());
        }
    }
    #[test]
    fn never_restore_after_entry_or_on_a_changed_phase_or_overrun() {
        let role=Role::DeterministicController;
        let mut task=held();
        assert_eq!(dispatch(&mut task,true,role,0x40,0,100000,500000,true).unwrap(),None);
        assert!(task.decision_svc.is_none());
        assert_eq!(task.context.regs[0],0xbeef);
        use DecisionServicePhase::{Ingress,Resolve,Copyout};
        for (phase,register,cpu,wall) in [
            (Resolve,false,400000,500000),(Copyout,false,400000,500000),
            (Ingress,true,400000,500000),(Ingress,false,500001,500000),(Ingress,false,0,0),
        ] {
            let mut task=held();
            let svc=task.decision_svc.as_mut().unwrap();
            svc.phase=phase;
            svc.startup_register=register;
            assert_eq!(dispatch(&mut task,true,role,0x40,0,cpu,wall,false).unwrap(),None);
            assert!(task.decision_svc.is_none());
            assert_eq!(task.context.regs[0],0);
        }
    }
    #[test]
    fn stopped_publisher_clock_returns_once_under_the_original_timer() {
        let mut task = held();
        task.decision_svc.as_mut().unwrap().snapshot_read = false;
        let now = 197_020_000;
        let result = dispatch(&mut task,false,Role::Publisher,4,now,40_000,170_000,false);
        assert_eq!(result.unwrap(),Some(RoleStop::Arm(20_000)));
        assert!(task.decision_svc.is_none());
        assert_eq!(task.context.regs[0],now as u64);
    }
    #[test]
    fn refused_and_unrelated_calls_never_resume_directly() {
        let controller=Role::DeterministicController;
        for (staged,role,no,flagged,status) in [
            (false,controller,0x40,true,0),(true,controller,0x40,true,-4),
            (true,controller,0x40,false,0),(true,controller,0x50,true,0),
            (true,Role::Publisher,0x40,true,0),
            (false,Role::Publisher,4,false,-4),(true,Role::Publisher,4,false,300),
            (false,controller,4,false,300),
        ] {
            for cpu in [0,400000] {
                let mut task=held();
                task.decision_svc.as_mut().unwrap().snapshot_read=flagged;
                assert_eq!(dispatch(&mut task,staged,role,no,status,cpu,500000,false).unwrap(),None);
                assert!(task.decision_svc.is_none());
                assert_eq!(task.context.regs[0],status as u64);
            }
        }
    }
}
'''

CHARGES = r'''
#[derive(Debug)]
enum Fault { Operation(Error), Budget {used:u64, prepaid:u64} }
impl From<Error> for Fault {fn from(e:Error)->Self { Self::Operation(e) }}
fn report(_: &str, _:u64, _:u64, _:u64) {panic!("unexpected overrun")}

struct Stamp { wall:u64, phase:u64 }
struct Budget<'a> {
    ledger: &'a mut Cpu0BudgetLedger,
    gaps: usize,
    delay: u64,
    billed: Vec<u64>,
}
impl Budget<'_> {
    fn sample_gap(&mut self) -> Result<Stamp,Fault> {
        self.gaps += 1;
        let wall = now_ns() + std::mem::take(&mut self.delay);
        CLOCK.set(wall);
        Ok(Stamp {wall,phase:snapshot_phase(wall).unwrap_or(0)})
    }
    fn settle(&mut self, turn:Turn, start:Stamp, returns:u64) -> Result<u64,Fault> {
        assert_eq!(returns,0);
        assert_eq!(turn.reserved_ns(),CONTROL_TURN_NS);
        CLOCK.set(start.wall + CONTROL_TURN_NS);
        let result = self.ledger.settle(0,turn,CONTROL_TURN_NS,now_ns())?;
        assert!(!result.overrun && !result.crossed_window);
        self.billed.push(start.phase);
        Ok(result.actual_ns)
    }
}

fn run(ledger:&mut Cpu0BudgetLedger, now:u64, delay:u64) -> (Vec<u64>,usize) {
    CLOCK.set(now);
    let mut budget = Budget { ledger, gaps:0, delay, billed:vec![] };
    refresh_control_snapshot_if_due(&mut budget/*WINDOW*/).unwrap();
    (budget.billed,budget.gaps)
}
fn phases(ledger:&mut Cpu0BudgetLedger, now:u64) -> Vec<u64> {
    run(ledger,now,0).0
}
'''


CASES = r'''
const START: u64 = 5 * WINDOW_NS + WINDOW_NS / 2;
fn verify_row(at:u64, seq:u64) {
    with_control(|state| {
        let sample = state.sample.unwrap();
        assert_eq!((sample.at, sample.seq), (at,seq));
        let row = state.sample_candidates.as_ref().unwrap().snapshot();
        assert_eq!((row.sampled_ns,row.snapshot_seq), (at,seq));
        let live = state.snapshots.frozen_for_owner(TARGET,BOOT,BOOT,now_ns(),|_|Ok(()));
        if now_ns() - at < MAX_AGE_NS {
            assert_eq!(live.unwrap(), row);
        } else {
            assert_eq!(live, Err(Error::Stale));
        }
    });
}

#[test]
fn partial_capture_restarts_in_exactly_three_new_funded_phases() {
    for done in [1,2] {
        with_control(|state| *state = fresh());
        OBSERVATIONS.set(0);
        let mut budget = Cpu0BudgetLedger::new();
        let spent = KERNEL_COORDINATION_LIMIT_NS - done * CONTROL_TURN_NS;
        let t = budget.reserve_kernel_with_wall(0,Class::Coordination,spent,MAX_WALL_NS,START-spent).unwrap();
        assert!(!budget.settle(0,t,spent,START).unwrap().overrun);
        assert_eq!(phases(&mut budget,START), (1..=done).collect::<Vec<_>>());
        assert!(with_control(|state| state.sample.is_none()));
        assert_eq!(phases(&mut budget,START+WINDOW_NS), [1,2,3]);
        verify_row(START+WINDOW_NS,1);
        assert_eq!(OBSERVATIONS.get(),2);
        assert_eq!(budget.lifetime_spent(Class::Coordination),
                   KERNEL_COORDINATION_LIMIT_NS + 3 * CONTROL_TURN_NS);
    }
}

#[test]
fn new_staged_read_needs_the_next_decision_window_but_existing_read_stays_valid() {
    let mut budget = Cpu0BudgetLedger::new();
    assert_eq!(phases(&mut budget,START), [1,2,3]);
    let boundary = START + WINDOW_NS / 2;
    assert!(!snapshot_due(boundary-1));
    // The already-read registration uses the original deadline, independent
    // of the refresh decision made for a *new* stopped ReadSnapshot.
    with_control(|state| {
        let read = |now|state.snapshots.frozen_for_owner(TARGET,BOOT,BOOT,now,|_|Ok(()));
        assert_eq!(read(boundary).unwrap().snapshot_seq,1);
        assert_eq!(read(START+MAX_AGE_NS-1).unwrap().snapshot_seq,1);
        assert_eq!(read(START+MAX_AGE_NS),Err(Error::Stale));
    });
    CLOCK.set(boundary);
    assert!(snapshot_due(boundary));
    verify_row(START,1);
    assert_eq!(phases(&mut budget, boundary + WINDOW_NS/2), [1,2,3]);
    verify_row(START+WINDOW_NS,2);
    with_control(|state| {
        assert_eq!(state.sample.unwrap().observation.domain().fields,
                   [Some(2), None, Some(0), Some(0)]);
    });
}

#[test]
fn publication_is_atomic_and_live_plans_protect_their_original_evidence() {
    let mut budget = Cpu0BudgetLedger::new();
    assert_eq!(phases(&mut budget,START), [1,2,3]);
    let now = START+WINDOW_NS;
    CLOCK.set(now);
    for (stage,expires_ns) in [(Stage::Prepared,now+1), (Stage::Published,now), (Stage::Unknown,now)] {
        with_control(|state| state.plan = Some(Plan {stage, expires_ns}));
        assert_eq!(phases(&mut budget,now), []);
        verify_row(START,1);
    }
    with_control(|state| state.plan = Some(Plan {stage:Stage::Prepared,expires_ns:now}));
    SCOPE.set(Err(Error::Busy));
    assert_eq!(phases(&mut budget,now), [1,2,3]);
    verify_row(START,1);
    SCOPE.set(Ok(()));
    // A 400_000 ns turn leaves only two of three phases in this window's
    // remaining 800_000 ns Coordination credit; a new capture needs the
    // next full window instead of reusing an exhausted one.
    let next = now + WINDOW_NS;
    assert_eq!(phases(&mut budget,next), [1,2,3]);
    verify_row(next,2);
}

#[test]
fn epoch_and_base_changes_require_new_observation_even_inside_a_window() {
    for change_epoch in [true, false] {
        with_control(|state| *state = fresh());
        refresh_snapshot(START).unwrap();
        refresh_snapshot(START+1).unwrap();
        with_control(|state| if change_epoch {
            state.setup.as_mut().unwrap().controller_epoch += 1;
        } else {
            state.desired.0 += 1;
        });
        assert_eq!(phases(&mut Cpu0BudgetLedger::new(),START+2), [1,2,3]);
        verify_row(START+2,1);
    }
}

#[test]
fn clock_regression_and_expiry_during_digest_never_publish() {
    refresh_snapshot(START).unwrap();
    assert_eq!(refresh_snapshot(START-1),Err(Error::Clock));
    with_control(|state| *state = fresh());
    for finished in [START-1, START+1, START+WINDOW_NS/2, START+MAX_AGE_NS] {
        refresh_snapshot(START).unwrap();
        refresh_snapshot(START+1).unwrap();
        CLOCK.set(finished);
        let expected = if finished < START+2 {Err(Error::Clock)} else {Ok(())};
        assert_eq!(refresh_snapshot(START+2),expected);
        assert!(with_control(|state| state.sample.is_none() && state.sample_candidates.is_none()));
    }
}

#[test]
fn stopped_read_cannot_start_the_sample_clock_on_a_partial_grant() {
    let task = Task { decision_svc:Some(StoppedDecisionSvc {
        phase: DecisionServicePhase::Ingress, startup_register:false, snapshot_read:true,
    }), ..Task::default() };
    // The initial trap used 80,912 ns in the failed native trace. Starting
    // a read on the 419,088 ns tail left no room to reach registration.
    let floor = minimum_decision_grant(BOOT,Role::DeterministicController,&task,DECISION_DOMAIN_LIMIT_NS);
    assert!(DECISION_DOMAIN_LIMIT_NS - 80_912 < floor);
    assert_eq!(floor,DECISION_DOMAIN_LIMIT_NS);
    // A runtime read was admitted on a 279,504 ns tail and ran over.
    // It must wait for its full ordinary turn, without taking startup credit.
    let runtime = minimum_decision_grant(BOOT+1,Role::DeterministicController,&task,DECISION_DOMAIN_LIMIT_NS);
    assert!(runtime > 279_504);
    assert_eq!(runtime, CONTROL_DECISION_TURN_NS);
    assert!(runtime < DECISION_DOMAIN_LIMIT_NS);
}

#[test]
fn publisher_input_rejects_the_observed_short_grant() {
    let mut task = Task::default();
    task.decision_svc = Some(StoppedDecisionSvc {
        phase:DecisionServicePhase::Ingress, startup_register:false, snapshot_read:false,
    });
    task.context.regs[8] = 0x50;
    let floor = |task:&Task| minimum_decision_grant(BOOT+1,Role::Publisher,task,DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(minimum_decision_grant(BOOT,Role::Publisher,&task,DECISION_DOMAIN_LIMIT_NS),DECISION_DOMAIN_LIMIT_NS);
    // The controller spent 156,335 ns before the 425,458 ns Publisher turn.
    assert!(DECISION_DOMAIN_LIMIT_NS - 156_335 < floor(&task));
    assert_eq!(floor(&task), CONTROL_DECISION_TURN_NS);
    assert_eq!(floor(&task), 400_000);
    // Do not impose that floor on the next leg or on SubmitPlan.
    task.decision_svc.as_mut().unwrap().phase = DecisionServicePhase::Resolve;
    assert_eq!(floor(&task), DECISION_ROLE_QUANTUM_NS);
    task.decision_svc.as_mut().unwrap().phase = DecisionServicePhase::Ingress;
    task.context.regs[8] = 0x41;
    assert_eq!(floor(&task), DECISION_ROLE_QUANTUM_NS);
    task.context.regs[8] = 4;
    assert_eq!(floor(&task), DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(floor(&task).min(CONTROL_DECISION_TURN_NS), 400_000);
}

#[test]
fn waiting_publisher_and_controller_each_get_first_access_to_shared_credit() {
    let mut tasks: [Task; ROLE_COUNT] = core::array::from_fn(|_| Task::default());
    let slot = |role| ROLES.iter().position(|&r| r == role).unwrap();
    let publisher = slot(Role::Publisher);
    let controller = slot(Role::DeterministicController);
    let normal = core::array::from_fn(|index| index);
    let mut rotated = normal;
    rotated.swap(controller, publisher);
    let mut led = false;
    for index in [publisher, controller] {
        tasks[index].decision_svc = Some(StoppedDecisionSvc {
            phase:DecisionServicePhase::Ingress, startup_register:false, snapshot_read:index==controller,
        });
        tasks[index].context.regs[8] = if index==publisher {0x50} else {0x40};
    }
    assert_eq!(ordinary_role_order(false), normal);
    for order in [rotated, normal, rotated, normal] {
        led = !led;
        assert_eq!(ordinary_role_order(led), order);
        // After a 156,335 ns debit only the first request can be admitted.
        let first = order[controller];
        let second = order[publisher];
        assert!(DECISION_DOMAIN_LIMIT_NS >= minimum_decision_grant(BOOT+1,ROLES[first],&tasks[first],DECISION_DOMAIN_LIMIT_NS));
        assert!(DECISION_DOMAIN_LIMIT_NS - 156_335
                < minimum_decision_grant(BOOT+1,ROLES[second],&tasks[second],DECISION_DOMAIN_LIMIT_NS));
    }
    // Clock and input fit. Interleaving a 150 us controller leg would
    // leave only 240 us for Resolve. Finish this admitted RPC first.
    let mut resume = [true; ROLE_COUNT];
    let after_clock = DECISION_DOMAIN_LIMIT_NS - 40_000;
    assert!(publisher_rpc_continues(&tasks, &resume));
    assert!(after_clock >= minimum_decision_grant(BOOT+1,Role::Publisher,&tasks[publisher],DECISION_DOMAIN_LIMIT_NS));
    tasks[publisher].decision_svc.as_mut().unwrap().phase = DecisionServicePhase::Resolve;
    let after_input = after_clock - 110_000;
    let resolve = minimum_decision_grant(BOOT+1,Role::Publisher,&tasks[publisher],DECISION_DOMAIN_LIMIT_NS);
    assert!(after_input >= resolve && after_input - 150_000 < resolve);
    assert!(publisher_rpc_continues(&tasks, &resume));
    resume[publisher] = false;
    assert!(!publisher_rpc_continues(&tasks, &resume));
    resume[publisher] = true;
    tasks[publisher].context.regs[8] = 0x41;
    assert!(!publisher_rpc_continues(&tasks, &resume));
    tasks[publisher].context.regs[8] = 0x50;
    tasks[publisher].decision_svc = None;
    assert!(!publisher_rpc_continues(&tasks, &resume));
}

#[test]
fn controller_resolve_keeps_the_captured_request_until_a_full_turn() {
    let mut task = Task::default();
    task.decision_svc = Some(StoppedDecisionSvc {
        phase:DecisionServicePhase::Resolve, startup_register:false, snapshot_read:false,
    });
    task.context.regs[8] = 0x50;
    let floor = |task:&Task| minimum_decision_grant(
        BOOT+1,Role::DeterministicController,task,DECISION_DOMAIN_LIMIT_NS);
    // The 349,917 ns turn observed on a 273,956 ns tail must be deferred.
    assert!(273_956 < floor(&task));
    assert_eq!(floor(&task), CONTROL_DECISION_TURN_NS);
    assert!(floor(&task) <= DECISION_DOMAIN_LIMIT_NS);
    task.decision_svc.as_mut().unwrap().phase = DecisionServicePhase::Ingress;
    assert_eq!(floor(&task), DECISION_ROLE_QUANTUM_NS);
    task.decision_svc.as_mut().unwrap().phase = DecisionServicePhase::Resolve;
    task.context.regs[8] = 0x41;
    assert_eq!(floor(&task), DECISION_ROLE_QUANTUM_NS);
}

#[test]
fn late_registration_cannot_spend_a_partial_window_on_an_unusable_row() {
    let mut budget = Cpu0BudgetLedger::new();
    assert_eq!(phases(&mut budget,START), [1,2,3]);
    let floor = |epoch,phase| minimum_decision_grant(epoch,Role::DeterministicController,
        &Task {decision_svc:Some(StoppedDecisionSvc {
            phase, startup_register:true, snapshot_read:false,
        }),..Task::default()},DECISION_DOMAIN_LIMIT_NS);
    use DecisionServicePhase::{Ingress,Resolve};
    assert_eq!(floor(BOOT,Ingress),CONTROL_STARTUP_REGISTER_INGRESS_NS);
    assert_eq!(floor(BOOT,Resolve),DECISION_DOMAIN_LIMIT_NS);
    // With Ingress in the next window, Resolve would miss this row's TTL.
    for now in [START+WINDOW_NS/2,START+MAX_AGE_NS,START+2*WINDOW_NS] {
        CLOCK.set(now);
        assert_eq!(floor(BOOT,Ingress),DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(floor(BOOT,Resolve),DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(floor(BOOT+1,Ingress),DECISION_ROLE_QUANTUM_NS);
        verify_row(START,1);
    }
}

#[test]
fn same_window_resume_keeps_original_row_and_late_capture_cannot_cross() {
    let boundary = START + WINDOW_NS/2;
    for at in [boundary-WINDOW_NS, boundary-3*CONTROL_TURN_NS-1, boundary-3*CONTROL_TURN_NS] {
        with_control(|state| *state = fresh());
        OBSERVATIONS.set(0);
        refresh_snapshot(at).unwrap();
        assert_eq!(phases(&mut Cpu0BudgetLedger::new(),at+CONTROL_TURN_NS), [2,3]);
        verify_row(at,1);
        assert_eq!(OBSERVATIONS.get(),1);
        assert!(!snapshot_due(boundary-1));
    }
    with_control(|state| *state = fresh());
    refresh_snapshot(boundary-1).unwrap();
    assert_eq!(phases(&mut Cpu0BudgetLedger::new(),boundary), [1,2,3]);
    verify_row(boundary,1);
    assert_eq!(refresh_snapshot(boundary-1),Err(Error::Clock));
}

#[test]
fn denied_grant_stops_without_repeated_coordination_gaps() {
    let mut budget = Cpu0BudgetLedger::new();
    let spent = KERNEL_COORDINATION_LIMIT_NS;
    let t = budget.reserve_kernel_with_wall(0,Class::Coordination,spent,MAX_WALL_NS,START-spent).unwrap();
    assert!(!budget.settle(0,t,spent,START).unwrap().overrun);
    assert_eq!(run(&mut budget,START,0), (vec![],1));
    assert_eq!(OBSERVATIONS.get(),0);
    assert_eq!(budget.lifetime_spent(Class::Coordination),spent);
}

#[test]
fn crossing_during_the_gap_cannot_borrow_a_new_window() {
    let mut budget = Cpu0BudgetLedger::new();
    assert_eq!(run(&mut budget,START,WINDOW_NS/2), (vec![],1));
    assert_eq!(OBSERVATIONS.get(),0);
    assert_eq!(budget.lifetime_spent(Class::Coordination),0);
}

#[test]
fn no_controller_needs_one_capture_and_no_setup_needs_none() {
    with_control(|state| state.owners = None);
    let mut budget = Cpu0BudgetLedger::new();
    assert_eq!(phases(&mut budget,START), [1]);
    with_control(|state| {
        assert_eq!(state.sample.unwrap().at, START);
        assert!(state.sample_candidates.is_none() && state.prepared_sample.is_none());
        state.setup = None;
    });
    assert!(phases(&mut budget,START+WINDOW_NS).is_empty());
    assert_eq!(OBSERVATIONS.get(),1);
}
'''


class SignedControlSnapshot(unittest.TestCase):
    def test_capture_lifetime(self):
        with tempfile.TemporaryDirectory(prefix="cyx-signed-control-") as directory:
            root = Path(directory)
            manifest = root / "Cargo.toml"
            manifest.write_text(
                '[workspace]\n[package]\nname="signed-control-snapshot"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="test.rs"\n[dependencies]\n'
                + "".join(f'cyxia-{name}={{path={json.dumps(str(ROOT / "crates" / name))}}}\n'
                          for name in ("kernel-core", "control-model", "prototype"))
            )
            (root / "test.rs").write_text(program())
            result = subprocess.run(
                [os.environ.get("CARGO", "cargo"), "test", "--offline", "--lib",
                 "--manifest-path", str(manifest)],
                cwd=ROOT, text=True, capture_output=True, timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("19 passed; 0 failed", result.stdout)
            print(result.stdout)
