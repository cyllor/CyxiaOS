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

fn layout8() -> CpuLayout {
    CpuLayout {
        business_mask: 0b11,
        healthy_mask: 0b11,
        generation: 8,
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
    let in_flight = owned.identity();
    assert_eq!(in_flight.thread(), identity(key(256)));
    assert_eq!(in_flight.cpu(), cpu(0, 7));
    assert_eq!(in_flight.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(in_flight.sequence().get(), 1);
    assert_eq!(owner.thread(), identity(key(256)));
    assert_eq!(owner.cpu(), cpu(0, 7));
    assert_eq!(owner.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(owner.instance(), in_flight.instance());

    // Repeating the public constructor's descriptive fields cannot reproduce
    // the live owner identity: the constructor allocates a fresh instance tag.
    let forged = OwnerState::new(identity(key(256)), cpu(0, 7), OwnerEpoch::FIRST).unwrap();
    assert_eq!(forged.identity().thread(), owner.thread());
    assert_eq!(forged.identity().cpu(), owner.cpu());
    assert_eq!(forged.identity().owner_epoch(), owner.owner_epoch());
    assert_ne!(forged.identity().instance(), owner.instance());
    assert_ne!(forged.identity(), owner);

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
}

#[test]
fn settle_owned_accepts_exact_proof_and_retires_active_custody() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(stopped.dispatch(), dispatch);
    assert_eq!(stopped.proof().unwrap().outcome(), StopOutcome::Returned);
    assert_eq!(stopped.proof().unwrap().dispatch().cpu(), cpu(0, 7));
    assert_eq!(
        stopped.proof().unwrap().dispatch().owner_epoch(),
        OwnerEpoch::FIRST
    );
    assert_eq!(stopped.owner().cpu(), cpu(0, 7));
    assert!(!stopped.is_consumed());

    let settled = scheduler
        .settle_owned(
            &mut stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
        )
        .unwrap();
    assert_eq!(settled.outcome(), StopOutcome::Returned);
    assert!(stopped.is_consumed());
    assert!(stopped.proof().is_none());
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
    let owner = settled.owner();
    assert_eq!(owner.cpu(), cpu(0, 7));
    assert_eq!(owner.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(owner.instance(), stopped.owner().instance());
    assert_eq!(settled.identity().sequence().get(), 1);

    // Same CPU, same owner instance and epoch: a fresh owner-bound dispatch
    // reuses the retained custody and advances the sequence monotonically.
    let next = scheduler
        .dispatch_owned(0, layout(), 2_001, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    assert_eq!(next.identity().sequence().get(), 2);
    assert_eq!(next.identity().instance(), owner.instance());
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
    let proof = stopped.proof().unwrap();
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
    // instance; CPU0 receives no special rule. A separately constructed owner
    // also has a foreign instance tag, so it is rejected as a stale owner.
    let mut stale_cpu = OwnerState::new(identity(key(256)), cpu(0, 8), OwnerEpoch::FIRST).unwrap();
    let stale_handle = stale_cpu.start_dispatch(cpu(0, 8)).unwrap();
    assert_eq!(
        stale_cpu
            .identity()
            .validate_stop(stale_handle.identity(), proof),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleOwner)
    );
    assert_eq!(
        stale_cpu.identity().validate_stop(expected, proof),
        Err(cyxia_kernel_core::unified_cpu_pool::Error::StaleOwner)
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

    let mut stopped = second.stop(ExecutionStop::NotEntered);
    let settled = scheduler
        .settle_owned(&mut stopped, receipt(0, RunState::Runnable, 2_000, false))
        .unwrap();
    assert_eq!(settled.outcome(), StopOutcome::NotEntered);
    assert!(stopped.is_consumed());
    assert_eq!(scheduler.active(1), None);
    assert_eq!(scheduler.active(0), Some(first_dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    assert_eq!(
        settled.owner().instance(),
        stopped.owner().instance(),
        "the settled owner token is the second dispatch's custody"
    );
    assert_eq!(first.identity().sequence().get(), 1);
}

#[test]
fn settle_owned_failed_accounting_keeps_token_and_retry_succeeds() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    let last_now = scheduler.last_now_ns();
    // finished_ns precedes started_ns: the exact scheduler accounting path
    // rejects it before retiring the active grant. The candidate must return
    // the same proof/custody token so the corrected receipt can be retried.
    assert_eq!(
        scheduler
            .settle_owned(&mut stopped, receipt(1_500, RunState::Blocked, 0, true))
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Range)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());
    assert_eq!(stopped.proof().unwrap().outcome(), StopOutcome::Returned);
    assert_eq!(stopped.owner().cpu(), cpu(0, 7));

    let settled = scheduler
        .settle_owned(&mut stopped, receipt(1_500, RunState::Blocked, 2_000, true))
        .unwrap();
    assert_eq!(settled.outcome(), StopOutcome::Returned);
    assert!(stopped.is_consumed());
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
    let mut stopped = owned.stop(ExecutionStop::Returned);
    // The ordinary relocation path still cannot move an active dispatch.
    assert_eq!(
        scheduler.relocate(dispatch.thread, 1, layout(), 2),
        Err(Error::Busy)
    );

    let moved = scheduler
        .settle_and_relocate_owned(
            &mut stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
            1,
            layout(),
            cpu(0, 7),
            cpu(1, 7),
            2_001,
        )
        .unwrap();
    assert_eq!(moved.dispatch(), dispatch);
    assert_eq!(moved.identity().sequence().get(), 1);
    assert_eq!(moved.outcome(), StopOutcome::Returned);
    assert!(stopped.is_consumed());
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
    assert_eq!(moved.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(moved.owner().thread(), identity(key(256)));
    assert_eq!(moved.custody().cpu(), cpu(1, 7));
    assert_eq!(moved.custody().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(moved.custody().instance(), stopped.owner().instance());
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
    let mut stopped = owned.stop(ExecutionStop::Returned);
    let committed0 = scheduler.committed_ns(0);
    let committed1 = scheduler.committed_ns(1);
    let observation0 = scheduler.admission_observation(0);
    let observation1 = scheduler.admission_observation(1);
    let last_now = scheduler.last_now_ns();
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Blocked, 2_000, true),
                1,
                layout(),
                cpu(0, 7),
                cpu(1, 8),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::StaleCpu)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    assert_eq!(scheduler.committed_ns(0), committed0);
    assert_eq!(scheduler.committed_ns(1), committed1);
    assert_eq!(scheduler.admission_observation(0), observation0);
    assert_eq!(scheduler.admission_observation(1), observation1);
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());

    // With the target reference corrected, the same proof still migrates.
    let moved = scheduler
        .settle_and_relocate_owned(
            &mut stopped,
            receipt(1_500, RunState::Blocked, 2_000, true),
            1,
            layout(),
            cpu(0, 7),
            cpu(1, 7),
            2_001,
        )
        .unwrap();
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
}

#[test]
fn settle_and_relocate_owned_refuses_same_cpu_and_exited_state() {
    let mut first = scheduler();
    let owned = first
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(
        first
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Blocked, 2_000, true),
                0,
                layout(),
                cpu(0, 7),
                cpu(0, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::SameCpu)
    );
    assert_eq!(first.active(0), Some(dispatch));
    assert!(!stopped.is_consumed());

    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Exited, 2_000, true),
                1,
                layout(),
                cpu(0, 7),
                cpu(1, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Stale)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert!(!stopped.is_consumed());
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

#[test]
fn settle_and_relocate_owned_epoch_exhaustion_is_a_noop_and_preserves_token() {
    let mut scheduler = scheduler();
    let epoch = OwnerEpoch::new(u64::MAX).unwrap();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, epoch)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    let committed0 = scheduler.committed_ns(0);
    let committed1 = scheduler.committed_ns(1);
    let observation0 = scheduler.admission_observation(0);
    let observation1 = scheduler.admission_observation(1);
    let last_now = scheduler.last_now_ns();
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Runnable, 2_000, true),
                1,
                layout(),
                cpu(0, 7),
                cpu(1, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::Exhausted)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    assert_eq!(scheduler.committed_ns(0), committed0);
    assert_eq!(scheduler.committed_ns(1), committed1);
    assert_eq!(scheduler.admission_observation(0), observation0);
    assert_eq!(scheduler.admission_observation(1), observation1);
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());
    assert_eq!(stopped.owner().owner_epoch(), epoch);

    // Settling without migration does not advance the epoch, so the preserved
    // token remains fully usable.
    let settled = scheduler
        .settle_owned(
            &mut stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
        )
        .unwrap();
    assert_eq!(settled.owner().owner_epoch(), epoch);
    assert_eq!(settled.outcome(), StopOutcome::Returned);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
}

#[test]
fn settle_and_relocate_owned_rejects_stale_source_generation_before_mutation() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    let committed0 = scheduler.committed_ns(0);
    let committed1 = scheduler.committed_ns(1);
    let last_now = scheduler.last_now_ns();

    // The dispatch carries source generation 7, but the authoritative source
    // reference and layout are now generation 8.
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Runnable, 2_000, true),
                1,
                layout8(),
                cpu(0, 8),
                cpu(1, 8),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::StaleCpu)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    assert_eq!(scheduler.committed_ns(0), committed0);
    assert_eq!(scheduler.committed_ns(1), committed1);
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());

    // An inconsistent layout generation with an old source reference is also
    // rejected: the current source and layout must name the same instance.
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Runnable, 2_000, true),
                1,
                layout8(),
                cpu(0, 7),
                cpu(1, 8),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::StaleCpu)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());

    // The preserved proof can still close the old grant through the plain
    // owner settlement path.
    let settled = scheduler
        .settle_owned(
            &mut stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
        )
        .unwrap();
    assert_eq!(settled.outcome(), StopOutcome::Returned);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
}

#[test]
fn settle_and_relocate_owned_target_credit_busy_preserves_source_and_is_retryable() {
    let mut scheduler = scheduler();
    admit_second(&mut scheduler);
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let target_dispatch = scheduler.dispatch(1, layout(), 1, JOB_NS).unwrap().unwrap();
    assert_eq!(target_dispatch.thread, key(257));
    let mut stopped = owned.stop(ExecutionStop::Returned);
    let last_now = scheduler.last_now_ns();

    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500, RunState::Runnable, 2_000, true),
                1,
                layout(),
                cpu(0, 7),
                cpu(1, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Busy)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.active(1), Some(target_dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(JOB_NS));
    assert_eq!(scheduler.last_now_ns(), last_now);
    assert!(!stopped.is_consumed());

    // Release the target credit, then the same preserved proof migrates.
    scheduler
        .settle_dispatch(target_dispatch, 500, RunState::Runnable, 2_000, true)
        .unwrap();
    assert_eq!(scheduler.active(1), None);
    let moved = scheduler
        .settle_and_relocate_owned(
            &mut stopped,
            receipt(1_500, RunState::Runnable, 2_000, true),
            1,
            layout(),
            cpu(0, 7),
            cpu(1, 7),
            2_001,
        )
        .unwrap();
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
    assert_eq!(moved.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(2_000));
}

#[test]
fn owner_custody_sequence_and_epoch_are_continuous_across_dispatches_and_migration() {
    let mut scheduler = scheduler();
    let first = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let first_identity = first.identity();
    let owner_instance = first.owner().instance();
    assert_eq!(first_identity.sequence().get(), 1);
    let mut stopped = first.stop(ExecutionStop::Returned);
    scheduler
        .settle_owned(&mut stopped, receipt(100, RunState::Runnable, 2, true))
        .unwrap();

    // Settling a dispatch does not relinquish the persistent execution owner.
    assert_eq!(
        scheduler.relocate(key(256), 1, layout(), 2),
        Err(Error::Unsupported)
    );
    assert_eq!(scheduler.thread_cpu(key(256)), Ok(0));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(100));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));

    let second = scheduler
        .dispatch_owned(0, layout(), 3, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    assert_eq!(second.identity().sequence().get(), 2);
    assert_eq!(second.identity().instance(), owner_instance);
    assert_ne!(second.identity(), first_identity);
    assert_eq!(second.owner().owner_epoch(), OwnerEpoch::FIRST);

    let mut stopped = second.stop(ExecutionStop::Returned);
    let moved = scheduler
        .settle_and_relocate_owned(
            &mut stopped,
            receipt(100, RunState::Runnable, 4, true),
            1,
            layout(),
            cpu(0, 7),
            cpu(1, 7),
            5,
        )
        .unwrap();
    assert_eq!(moved.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
    assert_eq!(moved.owner().instance(), owner_instance);
    assert_eq!(moved.identity().sequence().get(), 2);

    // A rollback to the old epoch (or skipping the advanced epoch) is refused
    // without leaving a dispatched reservation behind.
    assert_eq!(
        scheduler
            .dispatch_owned(1, layout(), 6, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap_err(),
        OwnerWiringError::Owner(cyxia_kernel_core::unified_cpu_pool::Error::StaleOwner)
    );
    assert_eq!(scheduler.active(1), None);
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(200));

    let third = scheduler
        .dispatch_owned(1, layout(), 6, JOB_NS, 0, OwnerEpoch::new(2).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(third.identity().sequence().get(), 3);
    assert_eq!(third.identity().instance(), owner_instance);
    assert_eq!(third.identity().cpu(), cpu(1, 7));
    assert_eq!(third.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
}

#[test]
fn not_entered_proof_rejects_actual_consumption_and_retry_succeeds() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::NotEntered);
    assert_eq!(stopped.proof().unwrap().outcome(), StopOutcome::NotEntered);

    assert_eq!(
        scheduler
            .settle_owned(
                &mut stopped,
                receipt(1_500, RunState::Runnable, 2_000, true)
            )
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Conflict)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert!(!stopped.is_consumed());

    assert_eq!(
        scheduler
            .settle_owned(&mut stopped, receipt(0, RunState::Runnable, 2_000, true))
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Conflict)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));

    assert_eq!(
        scheduler
            .settle_owned(&mut stopped, receipt(1, RunState::Runnable, 2_000, false))
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Conflict)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert!(!stopped.is_consumed());

    let settled = scheduler
        .settle_owned(&mut stopped, receipt(0, RunState::Runnable, 2_000, false))
        .unwrap();
    assert_eq!(settled.outcome(), StopOutcome::NotEntered);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
}

#[test]
fn not_entered_migration_rejects_ran_workload_before_mutating_placement() {
    let mut scheduler = scheduler();
    let owned = scheduler
        .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let dispatch = owned.dispatch();
    let mut stopped = owned.stop(ExecutionStop::NotEntered);
    assert_eq!(
        scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(0, RunState::Runnable, 2_000, true),
                1,
                layout(),
                cpu(0, 7),
                cpu(1, 7),
                2_001,
            )
            .unwrap_err(),
        OwnerWiringError::Scheduler(Error::Conflict)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS));
    assert_eq!(scheduler.committed_ns(1), 0);
    assert!(!stopped.is_consumed());

    let moved = scheduler
        .settle_and_relocate_owned(
            &mut stopped,
            receipt(0, RunState::Runnable, 2_000, false),
            1,
            layout(),
            cpu(0, 7),
            cpu(1, 7),
            2_001,
        )
        .unwrap();
    assert_eq!(moved.outcome(), StopOutcome::NotEntered);
    assert_eq!(moved.owner().cpu(), cpu(1, 7));
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
}

#[test]
fn settled_owner_stays_bound_to_the_stop_proof_transition() {
    use cyxia_prototype::domains::WINDOW_NS;
    let mut s = scheduler();
    admit_second(&mut s);
    let owned = s
        .dispatch_owned(0, layout(), 1, 20, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    let epoch = owned.owner();
    let mut stopped = owned.stop(ExecutionStop::Returned);
    s.settle_owned(&mut stopped, receipt(10, RunState::Runnable, 12, true))
        .unwrap();
    assert_eq!(
        s.exchange_runnable(key(256), 0, key(257), 1, layout(), WINDOW_NS),
        Err(Error::Unsupported)
    );
    let next = s
        .dispatch_owned(0, layout(), WINDOW_NS, 20, 0, OwnerEpoch::FIRST)
        .unwrap()
        .unwrap();
    assert_eq!(next.owner(), epoch);
}

#[cfg(feature = "unified-cpu-pool")]
mod domain_owner_lifecycle {
    use core::num::NonZeroU64;
    use cyxia_contracts::TimeNs;
    use cyxia_kernel_core::control_plane::Identity;
    use cyxia_kernel_core::unified_cpu_pool::Error as OwnerError;
    use cyxia_kernel_core::unified_cpu_pool::{CpuRef as OwnerCpuRef, OwnerEpoch, OwnerState};
    use cyxia_kernel_core::v0302::budget::{Cadence, GrantKey, GrantRegistry, Interval, Limit};
    use cyxia_kernel_core::v0302::time::{ExecutionSample, ExecutionTime, Instant};
    use cyxia_kernel_core::v0302::topology::CpuRef as DomainCpuRef;
    use cyxia_prototype::domains::{
        Error, ObjectKey,
        tasks::{
            CpuLayout, DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS,
            ExecutionStop, OwnerWiringError, RunState, Scheduler, SchedulerDomainBudget,
            SchedulingProfile, StopReceipt, ThreadSpec,
        },
    };

    const EPOCH: NonZeroU64 = NonZeroU64::MIN;
    const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();
    const PERIOD_NS: u64 = 100_000_000;
    const JOB_NS: u64 = 2_000_000;
    const THREAD_BUDGET_NS: u64 = 20_000_000;
    const TOTAL_NS: u64 = 45_000_000;
    const SUPPLY_NS: u64 = 45_000_000;
    const SUBJECT: Identity = Identity {
        id: 100,
        generation: 1,
    };
    const GRANT: Identity = Identity {
        id: 1,
        generation: 1,
    };

    fn at(ns: u64) -> Instant {
        Instant {
            timebase: EPOCH,
            time: TimeNs(ns),
        }
    }

    fn domain_cpu(id: u64) -> DomainCpuRef {
        DomainCpuRef::new(id, EPOCH)
    }

    fn owner_cpu(id: u64) -> OwnerCpuRef {
        OwnerCpuRef::from_u64(id, EPOCH.get()).unwrap()
    }

    fn layout() -> CpuLayout {
        CpuLayout {
            business_mask: 0b11,
            healthy_mask: 0b11,
            generation: EPOCH.get(),
        }
    }

    fn object(id: u64) -> ObjectKey {
        ObjectKey { id, generation: 11 }
    }

    fn sample(cpu_id: u64, ticks: u64) -> ExecutionSample {
        ExecutionSample {
            cpu: domain_cpu(cpu_id),
            counter_generation: EPOCH,
            ticks,
        }
    }

    fn interval(cpu_id: u64, start_ns: u64, end_ns: u64, ticks: u64) -> Interval {
        Interval {
            start: at(start_ns),
            end: at(end_ns),
            execution: Some(
                ExecutionTime::measure(sample(cpu_id, 0), sample(cpu_id, ticks), HZ).unwrap(),
            ),
        }
    }

    fn cadence() -> Cadence {
        Cadence {
            timebase: EPOCH,
            anchor_ns: 0,
            period_ns: NonZeroU64::new(PERIOD_NS).unwrap(),
        }
    }

    fn budget() -> SchedulerDomainBudget {
        let mut grants = GrantRegistry::<4>::new(EPOCH);
        let mut budget = grants
            .register_domain::<DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS>(
                GrantKey {
                    boot_epoch: EPOCH,
                    grant: GRANT,
                    config_epoch: EPOCH,
                    authority_epoch: EPOCH,
                },
                cadence(),
                Limit {
                    cpu_ns: TOTAL_NS,
                    parallel: 2,
                },
                EPOCH,
                at(0),
            )
            .unwrap();
        for id in [0u64, 1] {
            budget.register_cpu(domain_cpu(id), SUPPLY_NS, 0).unwrap();
        }
        budget
            .delegate_subject(
                SUBJECT,
                Limit {
                    cpu_ns: TOTAL_NS,
                    parallel: 2,
                },
            )
            .unwrap();
        budget
    }

    fn fixture() -> Scheduler {
        let mut scheduler = Scheduler::new_with_domain_budget(
            SchedulingProfile::LEGACY,
            cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
            budget(),
            SUBJECT,
        )
        .unwrap();
        scheduler.register_group(object(900)).unwrap();
        scheduler
            .admit(
                ThreadSpec {
                    key: object(256),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: THREAD_BUDGET_NS,
                },
                layout(),
                0,
            )
            .unwrap();
        scheduler
    }

    fn plain_fixture() -> Scheduler {
        let mut scheduler = Scheduler::new();
        scheduler.register_group(object(900)).unwrap();
        scheduler
            .admit(
                ThreadSpec {
                    key: object(256),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: THREAD_BUDGET_NS,
                },
                layout(),
                0,
            )
            .unwrap();
        scheduler
    }

    fn receipt(actual_ns: u64, finished_ns: u64) -> StopReceipt {
        StopReceipt {
            actual_ns,
            state: RunState::Runnable,
            finished_ns,
            ran_workload: true,
        }
    }

    fn stage_start(scheduler: &mut Scheduler, cpu: usize) {
        scheduler
            .stage_domain_start(cpu, sample(cpu as u64, 0))
            .unwrap();
    }

    fn settle_owned_at(
        scheduler: &mut Scheduler,
        owned: cyxia_prototype::domains::tasks::OwnedDispatch,
        actual_ns: u64,
        finished_ns: u64,
    ) -> cyxia_prototype::domains::tasks::SettledDispatch {
        let dispatch = owned.dispatch();
        let mut stopped = owned.stop(ExecutionStop::Returned);
        scheduler
            .stage_domain_measurement(
                dispatch,
                interval(
                    u64::from(dispatch.cpu),
                    dispatch.started_ns,
                    finished_ns,
                    actual_ns,
                ),
                None,
            )
            .unwrap();
        scheduler
            .settle_owned(&mut stopped, receipt(actual_ns, finished_ns))
            .unwrap()
    }

    #[test]
    fn terminal_parent_charge_retires_the_proof_without_moving_the_owner() {
        for move_requested in [false, true] {
            for actual in [1, JOB_NS + 1] {
                let mut scheduler = fixture();
                stage_start(&mut scheduler, 0);
                let owned = scheduler
                    .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
                    .unwrap()
                    .unwrap();
                let d = owned.dispatch();
                let mut stopped = owned.stop(ExecutionStop::Returned);
                let end = 2 + JOB_NS;
                scheduler
                    .stage_domain_measurement(d, interval(0, 1, end, actual), None)
                    .unwrap();
                let result = if move_requested {
                    scheduler
                        .settle_and_relocate_owned(
                            &mut stopped,
                            receipt(actual, end),
                            1,
                            layout(),
                            owner_cpu(0),
                            owner_cpu(1),
                            end,
                        )
                        .map(|_| ())
                } else {
                    scheduler
                        .settle_owned(&mut stopped, receipt(actual, end))
                        .map(|_| ())
                };
                assert_eq!(result, Err(OwnerWiringError::Scheduler(Error::Budget)));
                assert!(stopped.is_consumed());
                assert_eq!(scheduler.active(0), None);
                assert_eq!(scheduler.thread_cpu(d.thread), Ok(0));
                assert!(
                    scheduler
                        .settle_owned(&mut stopped, receipt(actual, end))
                        .is_err()
                );
                let parent = scheduler.domain_budget().unwrap();
                assert_eq!(parent.lifetime_actual_ns(), u128::from(actual));
                assert_eq!(parent.outstanding_turns(), 0);
                assert!(parent.admissions_closed());
                assert_eq!(parent.audit(), Ok(()));
            }
        }
    }

    #[test]
    fn domain_attached_owned_dispatch_settles_both_ledgers_and_rejects_duplicate() {
        let mut scheduler = fixture();

        stage_start(&mut scheduler, 0);
        let owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        let dispatch = owned.dispatch();
        assert_eq!(dispatch.thread, object(256));
        assert_eq!(dispatch.cpu, 0);
        assert_eq!(owned.identity().cpu(), owner_cpu(0));
        assert_eq!(owned.owner().cpu(), owner_cpu(0));
        assert_eq!(scheduler.active(0), Some(dispatch));
        {
            let parent = scheduler.domain_budget().unwrap();
            assert_eq!(parent.outstanding_turns(), 1);
            assert_eq!(parent.subject_account(SUBJECT).unwrap().held_ns, JOB_NS);
            assert_eq!(parent.cpu_account(domain_cpu(0)).unwrap().held_ns, JOB_NS);
        }

        let mut stopped = owned.stop(ExecutionStop::Returned);
        // The parent turn was armed (Running) by the ordinary dispatch path. Its
        // settlement requires the explicit staged measurement: without it the
        // attempt fails before either ledger changes and the token stays usable.
        assert_eq!(
            scheduler
                .settle_owned(&mut stopped, receipt(1_500_000, 1_500_001))
                .unwrap_err(),
            OwnerWiringError::Scheduler(Error::NotReady)
        );
        assert_eq!(scheduler.active(0), Some(dispatch));
        assert!(!stopped.is_consumed());
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .held_ns,
            JOB_NS
        );

        // A measurement attributed to CPU1 cannot settle the CPU0 grant. It is
        // refused before the parent turn moves and the exact proof is preserved.
        scheduler
            .stage_domain_measurement(dispatch, interval(1, 1, 1_500_001, 1_500_000), None)
            .unwrap();
        assert_eq!(
            scheduler
                .settle_owned(&mut stopped, receipt(1_500_000, 1_500_001))
                .unwrap_err(),
            OwnerWiringError::Scheduler(Error::Stale)
        );
        assert_eq!(scheduler.active(0), Some(dispatch));
        assert!(!stopped.is_consumed());
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
        assert_eq!(scheduler.domain_budget().unwrap().unknown_turns(), 0);

        scheduler
            .stage_domain_measurement(dispatch, interval(0, 1, 1_500_001, 1_500_000), None)
            .unwrap();
        let settled = scheduler
            .settle_owned(&mut stopped, receipt(1_500_000, 1_500_001))
            .unwrap();
        assert!(stopped.is_consumed());
        assert_eq!(settled.dispatch(), dispatch);
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500_000));
        {
            let parent = scheduler.domain_budget().unwrap();
            let subject = parent.subject_account(SUBJECT).unwrap();
            assert_eq!((subject.consumed_ns, subject.held_ns), (1_500_000, 0));
            assert_eq!(subject.actual_ns, 1_500_000);
            assert_eq!(
                parent.cpu_account(domain_cpu(0)).unwrap().consumed_ns,
                1_500_000
            );
            assert!(parent.audit().is_ok());
        }

        // A consumed one-shot token cannot charge either ledger twice.
        assert_eq!(
            scheduler
                .settle_owned(&mut stopped, receipt(1_500_000, 1_500_001))
                .unwrap_err(),
            OwnerWiringError::Owner(OwnerError::NoInFlight)
        );
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500_000));
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .actual_ns,
            1_500_000
        );
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());

        // The retained owner custody keeps its instance and epoch and advances
        // the sequence for the next parent-budgeted dispatch on the same CPU.
        stage_start(&mut scheduler, 0);
        let next = scheduler
            .dispatch_owned(0, layout(), 1_500_002, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        assert_eq!(next.identity().sequence().get(), 2);
        assert_eq!(next.owner().instance(), settled.owner().instance());
        assert_eq!(next.owner().owner_epoch(), OwnerEpoch::FIRST);
    }

    #[test]
    fn domain_attached_owner_setup_failure_rolls_back_parent_turn_and_local_grant() {
        let mut scheduler = fixture();

        stage_start(&mut scheduler, 0);
        let first = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        let settled = settle_owned_at(&mut scheduler, first, 1_500_000, 1_500_001);
        let retained_instance = settled.owner().instance();
        let spent_after_first = scheduler.cpu_spent_ns(0).unwrap();
        assert_eq!(spent_after_first, 1_500_000);

        // A stale owner epoch is rejected after the ordinary dispatch selected
        // and armed both ledgers. The parent turn (Running) and the local grant
        // must both be rolled back instead of keeping either reservation.
        stage_start(&mut scheduler, 0);
        let error = scheduler
            .dispatch_owned(
                0,
                layout(),
                1_500_002,
                JOB_NS,
                0,
                OwnerEpoch::new(2).unwrap(),
            )
            .unwrap_err();
        assert_eq!(error, OwnerWiringError::Owner(OwnerError::StaleOwner));
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.active(1), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(spent_after_first));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .held_ns,
            0
        );
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .cpu_account(domain_cpu(0))
                .unwrap()
                .held_ns,
            0
        );
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .consumed_ns,
            1_500_000
        );
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());

        // No owner sequence was consumed by the refused dispatch: the next
        // correct-epoch dispatch reuses the same instance with sequence 2.
        stage_start(&mut scheduler, 0);
        let next = scheduler
            .dispatch_owned(0, layout(), 1_500_003, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        assert_eq!(next.owner().instance(), retained_instance);
        assert_eq!(next.owner().owner_epoch(), OwnerEpoch::FIRST);
        assert_eq!(next.identity().sequence().get(), 2);
        assert_eq!(scheduler.active(0), Some(next.dispatch()));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
    }

    #[test]
    fn wrong_cpu_or_generation_start_sample_is_refused_before_any_grant() {
        let mut scheduler = fixture();

        // stage_domain_start refuses a sample whose opaque CPU id is not this CPU.
        assert_eq!(
            scheduler.stage_domain_start(0, sample(1, 0)),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);

        // A sample from the right CPU id but another CPU *layout generation*
        // passes staging and is refused by the domain preflight before any
        // reservation, because it names a different CPU instance.
        let wrong_generation = ExecutionSample {
            cpu: DomainCpuRef::new(0, NonZeroU64::new(8).unwrap()),
            counter_generation: EPOCH,
            ticks: 0,
        };
        scheduler.stage_domain_start(0, wrong_generation).unwrap();
        assert_eq!(
            scheduler
                .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
                .unwrap_err(),
            OwnerWiringError::Scheduler(Error::Stale)
        );
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.stats().dispatches, 0);
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());

        // A correct staged sample then takes the same path successfully once.
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        let owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        assert_eq!(scheduler.active(0), Some(owned.dispatch()));
    }

    #[test]
    fn domain_attached_settle_and_relocate_keeps_parent_and_owner_binding() {
        let mut scheduler = fixture();
        stage_start(&mut scheduler, 0);
        let owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        let dispatch = owned.dispatch();
        let mut stopped = owned.stop(ExecutionStop::Returned);
        scheduler
            .stage_domain_measurement(dispatch, interval(0, 1, 1_500_001, 1_500_000), None)
            .unwrap();
        let moved = scheduler
            .settle_and_relocate_owned(
                &mut stopped,
                receipt(1_500_000, 1_500_001),
                1,
                layout(),
                owner_cpu(0),
                owner_cpu(1),
                1_500_002,
            )
            .unwrap();
        assert_eq!(moved.owner().cpu(), owner_cpu(1));
        assert_eq!(moved.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.active(1), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500_000));
        // Relocation carries the thread's already-accounted spend to the
        // destination; it never manufactures free credit.
        assert_eq!(scheduler.cpu_spent_ns(1), Ok(1_500_000));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());

        // The next owner-bound dispatch on the relocated CPU consumes the new
        // epoch and the same single parent budget without a stale binding.
        stage_start(&mut scheduler, 1);
        let next = scheduler
            .dispatch_owned(
                1,
                layout(),
                1_500_003,
                JOB_NS,
                0,
                OwnerEpoch::new(2).unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.owner().cpu(), owner_cpu(1));
        assert_eq!(next.owner().owner_epoch(), OwnerEpoch::new(2).unwrap());
        assert_eq!(next.identity().sequence().get(), 2);
        assert_eq!(scheduler.active(1), Some(next.dispatch()));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
    }

    #[test]
    fn domain_cannot_attach_mid_grant_and_does_not_disrupt_its_owner() {
        let mut scheduler = plain_fixture();
        let owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        let mut stopped = owned.stop(ExecutionStop::Returned);
        assert_eq!(
            scheduler.attach_domain(budget(), SUBJECT),
            Err(cyxia_prototype::domains::Error::Busy)
        );
        assert_eq!(scheduler.domain_subject(), None);
        scheduler
            .settle_owned(&mut stopped, receipt(1_500_000, 1_500_001))
            .unwrap();
        assert!(stopped.is_consumed());
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_500_000));
        scheduler.attach_domain(budget(), SUBJECT).unwrap();
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());

        // An unstarted token issued before the attach is still cancellable:
        // the local cancel returns its grant without inventing a parent turn.
        let mut scheduler = plain_fixture();
        let mut owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        assert_eq!(
            scheduler.attach_domain(budget(), SUBJECT),
            Err(cyxia_prototype::domains::Error::Busy)
        );
        scheduler.cancel_owned_unstarted(&mut owned, 1).unwrap();
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
        scheduler.attach_domain(budget(), SUBJECT).unwrap();
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
        assert!(scheduler.domain_budget().unwrap().audit().is_ok());
    }

    #[test]
    fn cancel_owned_unstarted_returns_both_ledgers_and_keeps_owner_custody() {
        let mut scheduler = fixture();

        stage_start(&mut scheduler, 0);
        let mut owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        let dispatch = owned.dispatch();
        let instance = owned.owner().instance();
        assert_eq!(scheduler.active(0), Some(dispatch));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .held_ns,
            JOB_NS
        );

        // A refused cancellation must leave the token and both reservations
        // intact: the caller can correct the stale instant and retry.
        assert_eq!(
            scheduler.cancel_owned_unstarted(&mut owned, 0),
            Err(OwnerWiringError::Scheduler(Error::Stale))
        );
        assert_eq!(scheduler.active(0), Some(dispatch));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .held_ns,
            JOB_NS
        );

        scheduler.cancel_owned_unstarted(&mut owned, 1).unwrap();
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
        assert_eq!(scheduler.stats().actual_ns, 0);
        {
            let parent = scheduler.domain_budget().unwrap();
            assert_eq!(parent.outstanding_turns(), 0);
            assert_eq!(parent.unknown_turns(), 0);
            let subject = parent.subject_account(SUBJECT).unwrap();
            assert_eq!((subject.consumed_ns, subject.held_ns), (0, 0));
            assert_eq!(subject.actual_ns, 0);
            assert_eq!(parent.cpu_account(domain_cpu(0)).unwrap().held_ns, 0);
            assert_eq!(parent.lifetime_actual_ns(), 0);
            assert!(parent.audit().is_ok());
        }

        // The consumed handle cannot be stopped into a usable proof later.
        let mut stopped = owned.stop(ExecutionStop::NotEntered);
        assert!(stopped.proof().is_none());
        assert_eq!(
            scheduler
                .settle_owned(&mut stopped, receipt(0, 2))
                .unwrap_err(),
            OwnerWiringError::Owner(OwnerError::NoInFlight)
        );
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
        assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);

        // The cancelled dispatch consumed the owner's first sequence but kept the
        // same instance and epoch for the next parent-budgeted dispatch.
        stage_start(&mut scheduler, 0);
        let next = scheduler
            .dispatch_owned(0, layout(), 2, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        assert_eq!(next.owner().instance(), instance);
        assert_eq!(next.owner().owner_epoch(), OwnerEpoch::FIRST);
        assert_eq!(next.identity().sequence().get(), 2);
        assert_eq!(scheduler.active(0), Some(next.dispatch()));
    }

    #[test]
    fn default_scheduler_without_domain_keeps_local_cancel_and_settle() {
        // The same cancel/rollback helpers must not change the historical
        // no-domain owner path: cancel still returns the local grant.
        let mut scheduler = Scheduler::new();
        scheduler.register_group(object(900)).unwrap();
        scheduler
            .admit(
                ThreadSpec {
                    key: object(256),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: THREAD_BUDGET_NS,
                },
                layout(),
                0,
            )
            .unwrap();
        assert!(scheduler.domain_budget().is_none());
        let mut owned = scheduler
            .dispatch_owned(0, layout(), 1, JOB_NS, 0, OwnerEpoch::FIRST)
            .unwrap()
            .unwrap();
        scheduler.cancel_owned_unstarted(&mut owned, 1).unwrap();
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));

        // The ordinary (non-owner) default scheduler path is untouched too.
        let ordinary = scheduler
            .dispatch_with_window_headroom(0, layout(), 2, JOB_NS, 0)
            .unwrap()
            .unwrap();
        scheduler
            .settle_dispatch(ordinary, 1_000_000, RunState::Runnable, 1_000_001, true)
            .unwrap();
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_000_000));
    }

    #[test]
    fn owner_state_type_is_still_the_public_owner_core_type() {
        // The owner custody type is the kernel-core candidate type, not a local
        // reimplementation.
        let forged = OwnerState::new(
            Identity {
                id: 256,
                generation: 11,
            },
            owner_cpu(0),
            OwnerEpoch::FIRST,
        )
        .unwrap();
        assert!(forged.is_stopped());
    }
}
