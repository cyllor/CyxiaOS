//! Two stopped GENERAL roots exchange their existing scheduler placements.
//! The native owner separately proves the architectural return and handoff.
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{
        BusinessReceipt, CPU_BUDGET_NS, CompletionSupply, CpuLayout, ExecutionStop,
        PeriodicContract, RunState, Scheduler, SchedulingProfile, ThreadSpec,
    },
};

const LAYOUT: CpuLayout = CpuLayout {
    business_mask: 0b1111,
    healthy_mask: 0b1111,
    generation: 7,
};
const fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 11 }
}
const A: ObjectKey = key(0x104);
const B: ObjectKey = key(0x101);

fn root(k: ObjectKey, cpu: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: k,
        group: key(64),
        cpu,
        allowed_mask: 0b1111,
        minimum_ns: 0,
        budget_ns,
    }
}

fn pair(budget: u64) -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(64)).unwrap();
    s.admit(root(A, 0, budget), LAYOUT, 0).unwrap();
    s.admit(root(B, 1, budget), LAYOUT, 0).unwrap();
    s
}

#[test]
fn each_root_visits_cpu0_without_reissuing_a_budget_or_losing_its_identity() {
    let mut s = pair(CPU_BUDGET_NS);
    let mut homes = [A, B, key(0x102), key(0x103)];
    for (cpu, &thread) in homes.iter().enumerate() {
        if cpu >= 2 {
            s.admit(root(thread, cpu as u16, CPU_BUDGET_NS), LAYOUT, 0)
                .unwrap();
        }
        s.check_initial_placement(thread, cpu, 15, LAYOUT).unwrap();
    }
    for cpu in 0..homes.len() {
        let d = s.dispatch(cpu, LAYOUT, 1, 1).unwrap().unwrap();
        s.complete(d, 1, RunState::Runnable, 1).unwrap();
    }
    for (round, peer) in [1, 2, 3, 1].into_iter().enumerate() {
        let now = (round as u64 + 1) * WINDOW_NS + 1;
        let (first, second) = (homes[0], homes[peer]);
        s.exchange_runnable(first, 0, second, peer, LAYOUT, now)
            .unwrap();
        homes.swap(0, peer);
        assert_eq!(
            s.exchange_runnable(first, 0, second, peer, LAYOUT, now),
            Err(Error::Stale)
        );
        for (cpu, &thread) in homes.iter().enumerate() {
            assert_eq!(s.thread_cpu(thread), Ok(cpu));
            assert_eq!(s.thread_affinity(thread), Ok(15));
            assert_eq!(s.thread_cpu_ns(thread), Ok(round as u64 + 1));
            assert_eq!(s.committed_ns(cpu), CPU_BUDGET_NS);
            let d = s
                .dispatch(cpu, LAYOUT, now, CPU_BUDGET_NS)
                .unwrap()
                .unwrap();
            assert_eq!((d.thread, d.reserved_ns), (thread, CPU_BUDGET_NS));
            s.complete(d, 1, RunState::Runnable, now).unwrap();
        }
    }
    assert_eq!(homes[0], A);
    assert_eq!(s.stats().actual_ns, 20);
    assert_eq!(s.thread_count(), 4);
}

#[test]
fn late_receipt_is_neither_lost_nor_rolled_forward_by_a_rejected_exchange() {
    let mut s = pair(CPU_BUDGET_NS);
    let first = s.dispatch(0, LAYOUT, 0, 1).unwrap().unwrap();
    s.complete(first, 1, RunState::Runnable, 1).unwrap();
    let d = s.dispatch(1, LAYOUT, 1, 800).unwrap().unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::Busy)
    );
    assert_eq!(s.last_now_ns(), 1);
    assert_eq!(s.active(1), Some(d));
    s.complete(d, 800, RunState::Runnable, WINDOW_NS + 1)
        .unwrap();
    let now = WINDOW_NS + 2;
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, now),
        Err(Error::Budget)
    );
    assert_eq!(s.thread_cpu(A), Ok(0));
    assert_eq!(s.thread_cpu(B), Ok(1));
    // Even the first CPU's earlier window was not rolled on refusal.
    assert_eq!(s.cpu_spent_ns(0), Ok(1));
    assert_eq!(s.cpu_spent_ns(1), Ok(800));
    s.exchange_runnable(A, 0, B, 1, LAYOUT, 2 * WINDOW_NS)
        .unwrap();
    assert_eq!(s.thread_cpu_ns(B), Ok(800));
    assert_eq!(
        s.complete(d, 800, RunState::Runnable, 2 * WINDOW_NS),
        Err(Error::Stale)
    );
    assert_eq!(s.stats().actual_ns, 801);
}

#[test]
fn fresh_health_affinity_and_exact_thread_incarnations_are_required() {
    let mut s = pair(CPU_BUDGET_NS);
    for mask in [1, 2] {
        for layout in [
            CpuLayout {
                business_mask: mask,
                ..LAYOUT
            },
            CpuLayout {
                healthy_mask: mask,
                ..LAYOUT
            },
        ] {
            assert_eq!(s.exchange_runnable(A, 0, B, 1, layout, 1), Err(Error::Auth));
        }
    }
    let stale = ObjectKey {
        generation: B.generation - 1,
        ..B
    };
    assert_eq!(s.thread_cpu(stale), Err(Error::Stale));
    assert_eq!(
        s.exchange_runnable(A, 0, stale, 1, LAYOUT, 1),
        Err(Error::Stale)
    );
    assert_eq!(
        s.exchange_runnable(A, 0, B, 64, LAYOUT, 1),
        Err(Error::Auth)
    );
    assert_eq!(
        s.exchange_runnable(A, 0, A, 1, LAYOUT, 1),
        Err(Error::Conflict)
    );
    assert_eq!(
        s.exchange_runnable(A, 0, B, 0, LAYOUT, 1),
        Err(Error::Conflict)
    );
    s.bind_affinity(B, 2, LAYOUT).unwrap();
    assert_eq!(s.exchange_runnable(A, 0, B, 1, LAYOUT, 1), Err(Error::Auth));
    assert_eq!(s.last_now_ns(), 0);
    assert_eq!(s.thread_cpu(A), Ok(0));
    assert_eq!(s.thread_cpu(B), Ok(1));
}

#[test]
fn quarantine_then_recovery_rejects_the_old_layout() {
    let mut s = pair(CPU_BUDGET_NS);
    let d = s.dispatch(0, LAYOUT, 0, 100).unwrap().unwrap();
    assert_eq!(
        s.complete(d, 101, RunState::Runnable, 101),
        Err(Error::Budget)
    );
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::NotReady)
    );
    let recovered = CpuLayout {
        generation: 8,
        ..LAYOUT
    };
    s.recover_cpu(0, recovered, WINDOW_NS).unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::Stale)
    );
    s.exchange_runnable(A, 0, B, 1, recovered, WINDOW_NS)
        .unwrap();
    assert_eq!(s.thread_cpu_ns(A), Ok(101));
}

#[test]
fn settled_business_cannot_leave_its_paired_completion_debt_behind() {
    let mut s = pair(10_000);
    let supply = CompletionSupply::reserve(&mut s, 1, LAYOUT, 1, 1_000, 5_000, 500)
        .unwrap()
        .unwrap();
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let _turn = supply.begin_completion(&mut s, 1, LAYOUT, 20).unwrap();
    supply
        .settle_business(
            &mut s,
            BusinessReceipt {
                actual_ns: 10,
                state: RunState::Runnable,
                finished_ns: 20,
                ran_workload: true,
            },
        )
        .unwrap();
    assert_eq!(s.active(1), None);
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::Busy)
    );
    assert_eq!(s.thread_cpu(B), Ok(1));
}

#[test]
fn blocked_remote_service_control_credit_and_other_homes_fence_the_exchange() {
    let mut s = pair(10_000);
    s.set_runnable(A, false, 1).unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, 1),
        Err(Error::NotReady)
    );
    let service = s.dispatch_service(A, 3, LAYOUT, 2, 100).unwrap().unwrap();
    assert_eq!(s.exchange_runnable(A, 0, B, 1, LAYOUT, 3), Err(Error::Busy));
    s.complete(service, 1, RunState::Runnable, 4).unwrap();
    // The service charged CPU3 and thread A, but no physical time on CPU0.
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, 5),
        Err(Error::Budget)
    );
    let control = CpuLayout {
        business_mask: 1,
        ..LAYOUT
    };
    let d = s.reserve_control(1, control, 6, 100).unwrap().unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::Busy)
    );
    s.complete_control(d, 100, 106).unwrap();
    s.admit(root(key(99), 1, 100), LAYOUT, WINDOW_NS).unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, WINDOW_NS),
        Err(Error::Busy)
    );
    assert_eq!(s.thread_cpu(A), Ok(0));
}

#[test]
fn stale_request_and_refused_realtime_migration_leave_the_job_live() {
    let mut s = pair(CPU_BUDGET_NS);
    s.remove(A).unwrap();
    let rt = PeriodicContract {
        anchor_ns: 0,
        period_ns: WINDOW_NS,
        deadline_ns: WINDOW_NS,
        budget_ns: 10_000_000,
        priority: 9,
    };
    s.admit_realtime(root(A, 0, CPU_BUDGET_NS), rt, LAYOUT, 10)
        .unwrap();
    let before = s.realtime_status(A).unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, 9),
        Err(Error::Stale)
    );
    assert_eq!(
        s.exchange_runnable(B, 1, A, 0, LAYOUT, 11),
        Err(Error::Unsupported)
    );
    assert_eq!(s.realtime_status(A).unwrap(), before);
    assert_eq!(s.last_now_ns(), 10);
}

#[test]
fn custom_window_must_still_cover_the_incoming_minimum() {
    let mut s = Scheduler::new_with_profile(SchedulingProfile::from_window_ns(1_000).unwrap());
    s.register_group(key(64)).unwrap();
    s.admit(root(A, 0, 900), LAYOUT, 0).unwrap();
    s.admit(
        ThreadSpec {
            minimum_ns: 40,
            ..root(B, 1, 900)
        },
        LAYOUT,
        0,
    )
    .unwrap();
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, 961),
        Err(Error::Budget)
    );
    assert_eq!(
        s.exchange_runnable(A, 0, B, 1, LAYOUT, u64::MAX),
        Err(Error::Overflow)
    );
    s.exchange_runnable(A, 0, B, 1, LAYOUT, 1_960).unwrap();
    assert_eq!(s.minimum_ns(0), 40);
}

#[path = "../../../kernel/src/arch/aarch64/production/signed_business/pool/affinity.rs"]
mod affinity;

#[test]
fn retiring_an_unrelated_cpu_narrows_real_placement_without_issuing_credit() {
    let mut s = pair(CPU_BUDGET_NS);
    let signed = CpuLayout {
        generation: A.generation,
        ..LAYOUT
    };
    let d = s.dispatch(0, signed, 1, 250).unwrap().unwrap();
    let reduced = CpuLayout {
        business_mask: 0b1011,
        healthy_mask: 0b1011,
        ..signed
    };
    assert_eq!(
        affinity::restrict(&mut s, A, 0, reduced, 4),
        Err(Error::Busy)
    );
    assert_eq!(s.active(0), Some(d));
    s.complete(d, 250, RunState::Runnable, 251).unwrap();
    affinity::restrict(&mut s, A, 0, reduced, 4).unwrap();
    affinity::restrict(&mut s, B, 1, reduced, 4).unwrap();
    assert_eq!(s.thread_affinity(A), Ok(0b1011));
    assert_eq!(s.thread_affinity(B), Ok(0b1011));
    assert_eq!(s.thread_cpu_ns(A), Ok(250));
    assert_eq!(s.committed_ns(0), CPU_BUDGET_NS);
    // A later broader topology observation cannot restore the retired slot.
    affinity::restrict(&mut s, A, 0, signed, 0).unwrap();
    assert_eq!(s.relocate(A, 2, signed, WINDOW_NS), Err(Error::Auth));
    s.exchange_runnable(A, 0, B, 1, reduced, WINDOW_NS).unwrap();
    assert_eq!(s.thread_cpu(A), Ok(1));
    assert_eq!(s.thread_affinity(A), Ok(0b1011));
    assert_eq!(s.thread_cpu_ns(A), Ok(250));
}

#[test]
fn retired_slot_is_physical_after_exchange_and_stale_bindings_cannot_move_a_root() {
    let mut s = pair(CPU_BUDGET_NS);
    let signed = CpuLayout {
        generation: A.generation,
        ..LAYOUT
    };
    s.exchange_runnable(A, 0, B, 1, signed, WINDOW_NS).unwrap();
    let reduced = CpuLayout {
        business_mask: 0b1110,
        healthy_mask: 0b1110,
        ..signed
    };
    for (slot, placement, retired) in [
        (0, reduced, 1),
        (1, LAYOUT, 1),
        (1, reduced, 2),
        (1, signed, 1),
        (64, reduced, 1),
    ] {
        assert!(affinity::restrict(&mut s, A, slot, placement, retired).is_err());
        assert_eq!(s.thread_cpu(A), Ok(1));
        assert_eq!(s.thread_affinity(A), Ok(15));
    }
    affinity::restrict(&mut s, A, 1, reduced, 1).unwrap();
    assert_eq!(s.thread_affinity(A), Ok(14));
    assert_eq!(s.thread_affinity(B), Ok(15));
    assert_eq!(
        s.exchange_runnable(B, 0, A, 1, signed, WINDOW_NS),
        Err(Error::Auth)
    );
}
