//! L5 (S5) fixed GENERAL-only / RT mutual-exclusion boundary. The paired
//! stopped-completion supply and RT admission cannot coexist on one physical
//! CPU in either order, across every admitted-RT lifecycle state (staged,
//! active, blocked, revoked-but-retained). Host owner-state evidence only; this
//! is not native RT stop/publication-deadline proof and not CPU0 business
//! admission (NOT_RUN).
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        CompletionSupply, CpuLayout, DispatchReason, ExecutionStop, PeriodicContract, RunState,
        Scheduler, ThreadSpec,
    },
};

const JOB_NS: u64 = 2_000_000;
const COMPLETION_NS: u64 = 100_000;
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 7,
    }
}
fn contract() -> PeriodicContract {
    PeriodicContract {
        anchor_ns: 1,
        period_ns: 50_000_000,
        deadline_ns: 20_000_000,
        budget_ns: 10_000_000,
        priority: 3,
    }
}
fn rt_spec() -> ThreadSpec {
    ThreadSpec {
        key: key(257),
        group: key(900),
        cpu: 0,
        allowed_mask: 15,
        minimum_ns: 0,
        budget_ns: 30_000_000,
    }
}
fn scheduler() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(900)).unwrap();
    s.admit(
        ThreadSpec {
            key: key(256),
            group: key(900),
            cpu: 0,
            allowed_mask: 15,
            minimum_ns: 0,
            budget_ns: 50_000_000,
        },
        layout(),
        1,
    )
    .unwrap();
    s
}
fn reserve(s: &mut Scheduler, now: u64) -> Result<Option<CompletionSupply>, Error> {
    CompletionSupply::reserve(s, 0, layout(), now, JOB_NS, 5_000_000, COMPLETION_NS)
}

#[test]
fn staged_rt_contract_blocks_general_completion_supply() {
    let mut s = scheduler();
    s.stage_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    assert_eq!(reserve(&mut s, 1), Err(Error::Unsupported));
    assert_eq!(s.active(0), None);
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(s.stats().dispatches, 0);
}

#[test]
fn active_rt_contract_blocks_supply_and_keeps_its_own_deadline_path() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    assert_eq!(reserve(&mut s, 1), Err(Error::Unsupported));
    // The original RT entry still dispatches and settles on its own deadline.
    let d = s.dispatch(0, layout(), 1, JOB_NS).unwrap().unwrap();
    assert_eq!(d.reason, DispatchReason::Realtime);
    s.complete(d, 1_000_000, RunState::Blocked, 20_000_001)
        .unwrap();
    let status = s.realtime_status(key(257)).unwrap().unwrap();
    assert_eq!(status.consumed_ns, 1_000_000);
    assert!(!status.revoked);
}

#[test]
fn blocked_sleeping_rt_thread_still_blocks_supply() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    let d = s.dispatch(0, layout(), 1, JOB_NS).unwrap().unwrap();
    s.complete(d, 1_000_000, RunState::Blocked, 20_000_001)
        .unwrap();
    // Dormant but not removed: the admitted contract still occupies the CPU.
    assert_eq!(reserve(&mut s, 20_000_002), Err(Error::Unsupported));
}

#[test]
fn revoked_but_retained_rt_contract_still_blocks_supply() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    s.revoke_realtime(key(257)).unwrap();
    assert!(s.realtime_status(key(257)).unwrap().unwrap().revoked);
    // Revocation closes future selection but does not release the CPU identity.
    assert_eq!(reserve(&mut s, 1), Err(Error::Unsupported));
}

#[test]
fn pending_completion_supply_blocks_rt_admission_in_the_reverse_order() {
    let mut s = scheduler();
    let supply = reserve(&mut s, 1).unwrap().unwrap();
    // While the paired business credit / completion debt occupies the CPU, RT
    // admission is deferred (the converse fence).
    assert_eq!(
        s.admit_realtime(rt_spec(), contract(), layout(), 2),
        Err(Error::Busy)
    );
    assert_eq!(
        s.prepare_admission_realtime(rt_spec(), contract(), layout(), 2),
        Ok(None)
    );
    // Settle both receipts, then the same RT admission becomes eligible.
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = supply.begin_completion(&mut s, 0, layout(), 12).unwrap();
    supply
        .settle(
            &mut s,
            0,
            turn,
            cyxia_prototype::domains::tasks::BusinessReceipt {
                actual_ns: 10,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: true,
            },
            cyxia_prototype::domains::tasks::CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        )
        .unwrap();
    s.admit_realtime(rt_spec(), contract(), layout(), 33)
        .unwrap();
    // And now the GENERAL-only supply is refused again (RT present).
    assert_eq!(reserve(&mut s, 34), Err(Error::Unsupported));
}

#[test]
fn supply_returns_once_the_rt_identity_is_settled_and_removed() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    let d = s.dispatch(0, layout(), 1, JOB_NS).unwrap().unwrap();
    s.complete(d, 1_000_000, RunState::Exited, 20_000_001)
        .unwrap();
    s.remove(key(257)).unwrap();
    // The CPU is GENERAL-only again; the boundary tracks the live contract, not
    // a permanent CPU role (ADR-303-001: CPU number is not an authorization).
    let supply = reserve(&mut s, 20_000_002).unwrap().unwrap();
    assert_eq!(supply.dispatch().thread, key(256));
}
