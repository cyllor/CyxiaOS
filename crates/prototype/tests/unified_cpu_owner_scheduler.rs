#![cfg(feature = "unified-cpu-pool")]
//! Host-only W02 candidate tests: the default-off `unified-cpu-pool` feature
//! binds the pure `CpuRef`/`OwnerEpoch`/`StopProof` custody types to the real
//! `Scheduler` dispatch, settle and relocate boundary.
//!
//! These tests exercise the model on the host. They do not run a native task
//! body, capture a hardware stop, enable CPU0 business, or establish any
//! formal design gate (G1-IF-01 remains NOT_READY).

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::unified_cpu_pool::{
    CpuRef, OwnerEpoch, OwnerState, StopOutcome, validate_current_cpu,
};
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        CpuLayout, ExecutionStop, OwnerWiringError, RunState, Scheduler, StopReceipt, ThreadSpec,
    },
};

const JOB_NS: u64 = 2_000_000;
const THREAD_BUDGET_NS: u64 = 20_000_000;

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 11 }
}

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b11,
        healthy_mask: 0b11,
        generation: 7,
    }
}

fn identity(key: ObjectKey) -> Identity {
    Identity {
        id: key.id,
        generation: key.generation,
    }
}

fn cpu(id: u64, generation: u64) -> CpuRef {
    CpuRef::from_u64(id, generation).unwrap()
}

fn scheduler() -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: key(256),
                group: key(900),
                cpu: 0,
                allowed_mask: 0b11,
                minimum_ns: 0,
                budget_ns: THREAD_BUDGET_NS,
            },
            layout(),
            1,
        )
        .unwrap();
    scheduler
}

fn receipt(actual_ns: u64, state: RunState, finished_ns: u64, ran_workload: bool) -> StopReceipt {
    StopReceipt {
        actual_ns,
        state,
        finished_ns,
        ran_workload,
    }
}

fn admit_second(scheduler: &mut Scheduler) {
    scheduler
        .admit(
            ThreadSpec {
                key: key(257),
                group: key(900),
                cpu: 1,
                allowed_mask: 0b11,
                minimum_ns: 0,
                budget_ns: THREAD_BUDGET_NS,
            },
            layout(),
            1,
        )
        .unwrap();
}

#[test]
fn dispatch_owned_pins_exact_cpu_generation_and_owner_epoch_without_budget_change() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    assert_eq!(dispatch.thread, key(256));
    assert_eq!(dispatch.cpu, 0);
    assert_eq!(dispatch.core_generation, layout().generation);
    assert_eq!(dispatch.reserved_ns, JOB_NS);

    // The handle pins exactly the scheduler grant's thread, CPU instance and
    // owner epoch. CPU0 is not special-cased here.
    let owner = owned.owner();
    let in_flight = owner.in_flight().unwrap();
    assert_eq!(in_flight.thread(), identity(key(256)));
    assert_eq!(in_flight.cpu(), cpu(0, 7));
    assert_eq!(in_flight.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(in_flight.sequence().get(), 1);
    assert_eq!(
        owner.identity(),
        OwnerState::new(identity(key(256)), cpu(0, 7), OwnerEpoch::FIRST)
            .unwrap()
            .identity()
    );

    // The ordinary charging path is untouched: a second dispatch is Busy and
    // does not silently replace the owner's in-flight custody.
    assert_eq!(
        scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Busy)
    );
    assert_eq!(scheduler.dispatch(0, layout(), 1, JOB_NS), Err(Error::Busy));
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(owner.in_flight(), Some(in_flight));
}

#[test]
fn settle_owned_accepts_exact_proof_and_retires_active_custody() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(stopped.dispatch(), dispatch);
    assert_eq!(stopped.proof().outcome(), StopOutcome::Returned);
    assert_eq!(stopped.proof().dispatch().cpu(), cpu(0, 7));
    assert_eq!(stopped.proof().dispatch().owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(stopped.owner().cpu(), cpu(0, 7));

    let settled = scheduler
        .settle_owned(stopped, receipt(1_500, RunState::Runnable, 2_000, true))
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
    let owner = settled.owner();
    assert!(owner.is_stopped());
    assert_eq!(owner.in_flight(), None);
    assert_eq!(owner.cpu(), cpu(0, 7));
    assert_eq!(owner.owner_epoch(), OwnerEpoch::FIRST);

    // Same CPU, same owner epoch: a fresh owner-bound dispatch reuses the
    // ordinary accounting path and a fresh handle sequence.
    let next = scheduler
        .dispatch_owned(0, layout(), 2_001, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    assert_eq!(next.owner().in_flight().unwrap().sequence().get(), 1);
    assert_eq!(next.owner().cpu(), cpu(0, 7));
}

#[test]
fn stopped_proof_binds_exact_owner_epoch_and_cpu_generation() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let stopped = owned.stop(ExecutionStop::Returned);
    let proof = stopped.proof();
    let expected = proof.dispatch();
    assert_eq!(expected.thread(), identity(key(256)));
    assert_eq!(expected.cpu(), cpu(0, 7));

    // Another owner epoch on the same thread and CPU generation cannot use
    // this proof, even with its own in-flight dispatch identity.
    let mut other_epoch =
        OwnerState::new(identity(key(256)), cpu(0, 7), OwnerEpoch::new(2).unwrap()).unwrap();
    let other_handle = other_epoch.start_dispatch(cpu(0, 7)).unwrap();
    assert_eq!(
        other_epoch
            .identity()
            .validate_stop(other_handle.identity(), proof),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleOwner)
    );

    // The same CPU id with a different generation is also a different
    // instance; CPU0 receives no special rule.
    let mut stale_cpu = OwnerState::new(identity(key(256)), cpu(0, 8), OwnerEpoch::FIRST).unwrap();
    let stale_handle = stale_cpu.start_dispatch(cpu(0, 8)).unwrap();
    assert_eq!(
        stale_cpu
            .identity()
            .validate_stop(stale_handle.identity(), proof),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleDispatch)
    );
    assert_eq!(
        stale_cpu.identity().validate_stop(expected, proof),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleDispatch)
    );
}

#[test]
fn settle_owned_settles_only_the_token_dispatch_and_leaves_other_grant_active() {
    let mut scheduler = scheduler();
    admit_second(&mut scheduler);
    let first = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let second = scheduler
        .dispatch_owned(1, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let first_dispatch = first.dispatch();
    let second_dispatch = second.dispatch();
    assert_eq!(scheduler.active(0), Some(first_dispatch));
    assert_eq!(scheduler.active(1), Some(second_dispatch));

    let stopped = second.stop(ExecutionStop::NotEntered);
    let settled = scheduler
        .settle_owned(stopped, receipt(0, RunState::Runnable, 2_000, false))
        .unwrap();
    assert_eq!(scheduler.active(1), None);
    assert_eq!(scheduler.active(0), Some(first_dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    assert_eq!(
        settled.owner().in_flight(),
        None,
        "the settled owner token is the second dispatch's custody"
    );
    assert!(first.owner().in_flight().is_some());
}

#[test]
fn settle_owned_failed_accounting_does_not_retire_active_dispatch() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    // finished_ns precedes started_ns: the exact scheduler accounting path
    // rejects it before retiring the active grant.
    assert_eq!(
        scheduler
            .settle_owned(stopped, receipt(1_500, RunState::Blocked, 0, true))
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Range)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    // The grant remains the ordinary scheduler's active receipt and can be
    // settled through the unchanged default accounting path.
    scheduler
        .settle_dispatch(dispatch, 1_500, RunState::Blocked, 2_000, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
}

#[test]
fn settle_and_relocate_owned_requires_exact_owner_cpu_and_advances_epoch_once() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    // The ordinary relocation path still cannot move an active dispatch.
    assert_eq!(
        scheduler.relocate(dispatch.thread, 1, layout(), 2),
        Err(Error::Busy)
    );

    let moved = scheduler
        .settle_and_relocate_owned(
            stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
            1,
            layout(),
            cpu(1, 7),
            2_001,
        )
        .unwrap();
    assert_eq!(moved.dispatch(), dispatch);
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
    assert_eq!(moved.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(moved.owner().thread(), identity(key(256)));
    assert_eq!(moved.custody().cpu(), cpu(1, 7));
    assert_eq!(moved.custody().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert!(moved.custody().is_stopped());
    assert_eq!(scheduler.active(0), None);

    // The thread now dispatches on the target's exact CPU generation and the
    // old CPU has no runnable home thread.
    assert_eq!(scheduler.dispatch(0, layout(), 2_002, JOB_NS), Ok(None));
    let moved_dispatch = scheduler
        .dispatch(1, layout(), 2_002, JOB_NS)
        .unwrap()
        .unwrap();
    assert_eq!(moved_dispatch.thread, key(256));
    assert_eq!(moved_dispatch.cpu, 1);
    assert_eq!(moved_dispatch.core_generation, 7);
}

#[test]
fn settle_and_relocate_owned_refuses_stale_target_before_mutating_placement() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                stopped,
                receipt(1_500, RunState::Blocked, 2_000, true),
                1,
                layout(),
                cpu(1, 8),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::StaleCpu)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
}

#[test]
fn settle_and_relocate_owned_refuses_same_cpu_and_exited_state() {
    let mut first = scheduler();
    let owned = first
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(
        first
            .settle_and_relocate_owned(
                stopped,
                receipt(1_500, RunState::Blocked, 2_000, true),
                0,
                layout(),
                cpu(0, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::SameCpu)
    );
    assert_eq!(first.active(0), Some(dispatch));

    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                stopped,
                receipt(1_500, RunState::Exited, 2_000, true),
                1,
                layout(),
                cpu(1, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Stale)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
}

#[test]
fn dispatch_owned_keeps_the_layout_mask_and_sparse_cpu_ids_opaque() {
    let mut scheduler = scheduler();
    let no_cpu0 = CpuLayout {
        business_mask: 0b10,
        healthy_mask: 0b11,
        generation: 7,
    };
    assert_eq!(
        scheduler
            .dispatch_owned(0, no_cpu0, 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Auth)
    );
    assert_eq!(scheduler.active(0), None);

    // A sparse, non-zero CPU id is carried through the same exact reference
    // type; the owner CPU ref is not a dense slot index.
    let sparse = 40u64;
    let mask = 1u64 << sparse;
    let sparse_layout = CpuLayout {
        business_mask: mask,
        healthy_mask: mask,
        generation: 7,
    };
    let mut sparse_scheduler = Scheduler::new();
    sparse_scheduler.register_group(key(901)).unwrap();
    sparse_scheduler
        .admit(
            ThreadSpec {
                key: key(300),
                group: key(901),
                cpu: sparse as u16,
                allowed_mask: mask,
                minimum_ns: 0,
                budget_ns: 50_000_000,
            },
            sparse_layout,
            1,
        )
        .unwrap();
    let owned = sparse_scheduler
        .dispatch_owned(
            sparse as usize,
            sparse_layout,
            1,
            JOB_NS,
            0,
            OwnerEpoch::FIRST,
        )
        .unwrap()
        .unwrap();
    assert_eq!(owned.dispatch().cpu as u64, sparse);
    assert_eq!(owned.owner().cpu(), cpu(sparse, 7));
    assert_eq!(
        validate_current_cpu(owned.owner().cpu(), cpu(sparse, 8)),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleCpu)
    );
}
