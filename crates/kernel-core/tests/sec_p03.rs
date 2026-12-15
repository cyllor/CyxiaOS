//! E02-02, revised SEC-P03, REF-A53-QEMU-4 boundary only.
//! F02 SHA-256 8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b
//! 03 SHA-256 8dd4db1726a0c1f6b3fc4e90483c6c9ec0d31527bca2eec2b9d84f7ed7566f00
//! Host composition of the signed D02 owner, D01 scheduler and kernel recovery
//! budget. The fixture supplies authorization, time and task identities. No
//! model or policy is installed. This does not boot an OFF guest, construct
//! EL0 address spaces, or establish native recovery or a formal verdict.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    cpu0_v0199::{BUSINESS_MASK, CONTROL_CPU, ONLINE},
    d02_owner_v0199::{Completion, MAX_PENDING, MAX_THREADS, Outcome, Owner, Request, State},
    role_budget_v0199::{CLASS_LIMITS, Class, Cpu0BudgetLedger, WINDOW_NS},
};
use cyxia_prototype::domains::{
    Error as SchedulerError, ObjectKey,
    tasks::{CpuLayout, DispatchReason, RunState, Scheduler, ThreadSpec},
};

const LAYOUT: CpuLayout = CpuLayout {
    business_mask: BUSINESS_MASK,
    healthy_mask: ONLINE,
    generation: 1,
};
fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}
fn key(i: Identity) -> ObjectKey {
    ObjectKey {
        id: i.id,
        generation: i.generation,
    }
}
fn request(id: u64) -> Request {
    Request {
        caller: identity(100),
        request_id: id,
        package: identity(101),
        group: identity(1 + (id - 1) % 16),
        digest: [7; 32],
    }
}
fn thread(req: Request) -> ThreadSpec {
    ThreadSpec {
        key: key(identity(1_000 + req.request_id)),
        group: key(req.group),
        cpu: 1 + ((req.request_id - 1) % 3) as u16,
        allowed_mask: BUSINESS_MASK,
        minimum_ns: 0,
        budget_ns: 1_000_000,
    }
}

// Use the full scheduler count, just as the fixed and arena constructors do.
fn create(owner: &mut Owner, scheduler: &mut Scheduler, id: u64, now: u64) {
    let started = owner
        .start_one_with_registry(
            now,
            scheduler.thread_count(),
            |actor| scheduler.thread_affinity(key(actor)).is_ok(),
            |_| Ok(()),
        )
        .unwrap()
        .unwrap_or_else(|| {
            panic!(
                "refused request {id} at {} registered threads",
                scheduler.thread_count()
            )
        });
    assert_eq!(started.request, request(id));
    assert_eq!(started.policy_version, 0);
    let spec = thread(started.request);
    let reservation = scheduler
        .prepare_admission(spec, LAYOUT, now)
        .unwrap()
        .unwrap();
    let actor = identity(spec.key.id);
    let done = Completion {
        outcome: Outcome::Created(actor),
        completed_ns: now,
    };
    assert_eq!(
        owner.complete_started(started, done, now, |ticket, result| {
            assert_eq!(thread(ticket.request).key, reservation.key());
            assert_eq!(result.outcome, Outcome::Created(actor));
            assert_eq!(scheduler.thread_cpu_ns(reservation.key()), Ok(0));
            Ok(())
        }),
        Ok(State::Created(actor))
    );
}

#[test]
fn ref_64_live_and_64_pending_preserve_existing_work_and_recovery_without_policy() {
    assert_eq!((MAX_THREADS, MAX_PENDING), (64, 64));
    let mut owner = Owner::empty();
    owner.bind(1, 1, || Ok(())).unwrap();
    let mut scheduler = Scheduler::new();
    for group in (1..=16).map(identity) {
        owner.register_group(group, || Ok(())).unwrap();
        scheduler.register_group(key(group)).unwrap();
    }
    // Two baseline starts per group per window. Each group only holds four
    // slots, so the per-group ceiling cannot explain the global refusal.
    for id in 1..=64 {
        let now = 1 + ((id - 1) / 32) * WINDOW_NS;
        assert_eq!(
            owner.submit(request(id), now, |_| Ok(())),
            Ok(State::Queued)
        );
        create(&mut owner, &mut scheduler, id, now);
    }
    let now = 2 * WINDOW_NS + 1;
    for id in 65..=128 {
        assert_eq!(
            owner.submit(request(id), now, |_| Ok(())),
            Ok(State::Queued)
        );
    }
    assert_eq!(owner.counts(), (64, 64, 0));
    assert_eq!(scheduler.thread_count(), 64);
    let full = owner.receipt_capacity();
    assert_eq!(
        owner.submit(request(129), now, |_| Ok(())),
        Err(Error::Busy)
    );
    assert_eq!(owner.query(request(129).caller, 129), Err(Error::Stale));
    assert_eq!(
        owner.submit(request(65), now, |_| Ok(())),
        Ok(State::Queued)
    );
    assert_eq!(
        owner.start_one(now, 0, |_| panic!("constructor reached while full")),
        Ok(None)
    );
    assert_eq!(
        scheduler.admit(thread(request(65)), LAYOUT, now),
        Err(SchedulerError::Capacity)
    );

    let mut recovery = Cpu0BudgetLedger::new();
    recovery
        .start_continuous(CONTROL_CPU, now, || Ok(()))
        .unwrap();
    let limit = CLASS_LIMITS[Class::Recovery as usize];
    let turn = recovery
        .reserve_kernel(CONTROL_CPU, Class::Recovery, limit, now)
        .unwrap();
    let dispatch = scheduler.dispatch(1, LAYOUT, now, 1_000).unwrap().unwrap();
    assert_eq!(dispatch.reason, DispatchReason::FairRecovery);
    let actor = identity(dispatch.thread.id);
    assert_eq!(
        owner.query(request(1).caller, actor.id - 1_000),
        Ok(State::Created(actor))
    );
    scheduler
        .complete(dispatch, 500, RunState::Exited, now + 500)
        .unwrap();
    assert_eq!(scheduler.thread_cpu_ns(dispatch.thread), Ok(500));
    let settled = recovery.settle(CONTROL_CPU, turn, 500, now + 500).unwrap();
    assert!(!settled.overrun && !settled.crossed_window);
    assert_eq!(
        recovery.settle(CONTROL_CPU, turn, 500, now + 500),
        Err(Error::Stale)
    );
    assert_eq!(recovery.spent(Class::Recovery), 500);
    assert_eq!(owner.receipt_capacity(), full);

    // Exit alone cannot replace a live slot. Once removal is confirmed,
    // exactly the oldest waiting request can use it, without a policy update.
    let end = now + 500;
    assert_eq!(
        owner.exited(actor, end, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(owner.receipt_capacity(), full);
    assert_eq!(owner.start_one(end, 0, |_| panic!()), Ok(None));
    owner
        .exited(actor, end, || {
            scheduler
                .remove(dispatch.thread)
                .map_err(|_| Error::NotReady)
        })
        .unwrap();
    create(&mut owner, &mut scheduler, 65, end);
    assert_eq!(owner.counts(), (63, 64, 0));
    assert_eq!(scheduler.thread_count(), 64);
    assert_eq!(owner.start_one(end, 0, |_| panic!()), Ok(None));
    assert_eq!(owner.query(request(66).caller, 66), Ok(State::Queued));
    assert_eq!(owner.receipt_capacity().retired, 1);
}

#[test]
fn shared_inventory_deducts_only_the_exact_registered_generation() {
    let mut owner = Owner::empty();
    owner.bind(1, 1, || Ok(())).unwrap();
    let mut scheduler = Scheduler::new();
    for group in (1..=3).map(identity) {
        owner.register_group(group, || Ok(())).unwrap();
        scheduler.register_group(key(group)).unwrap();
    }
    owner.submit(request(1), 1, |_| Ok(())).unwrap();
    create(&mut owner, &mut scheduler, 1, 1);
    let original = thread(request(1)).key;
    scheduler.remove(original).unwrap();
    owner.submit(request(2), 2, |_| Ok(())).unwrap();
    // The scheduler slot was reused, but D02 has not confirmed the exit.
    let successor = ObjectKey {
        generation: 2,
        ..original
    };
    scheduler
        .admit(
            ThreadSpec {
                key: successor,
                ..thread(request(1))
            },
            LAYOUT,
            2,
        )
        .unwrap();
    // Fill the rest with real scheduler entries outside the D02 group.
    for id in 2_000..2_062 {
        scheduler
            .admit(
                ThreadSpec {
                    key: key(identity(id)),
                    group: key(identity(3)),
                    ..thread(request(1))
                },
                LAYOUT,
                2,
            )
            .unwrap();
    }
    assert_eq!(scheduler.thread_count(), 63);
    let contains = |actor| scheduler.thread_affinity(key(actor)).is_ok();
    assert!(contains(Identity {
        id: original.id,
        generation: 2
    }));
    assert_eq!(
        owner.start_one_with_registry(2, scheduler.thread_count(), contains, |_| panic!()),
        Ok(None)
    );
    assert_eq!(owner.counts(), (1, 1, 0));
    owner.exited(identity(original.id), 2, || Ok(())).unwrap();
    let unresolved = owner
        .start_one_with_registry(2, scheduler.thread_count(), contains, |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(unresolved.request, request(2));
    owner.submit(request(3), 2, |_| Ok(())).unwrap();
    assert_eq!(
        owner.start_one_with_registry(
            2,
            scheduler.thread_count(),
            |_| panic!("unknown has no actor"),
            |_| panic!()
        ),
        Ok(None)
    );
    assert_eq!(owner.counts(), (1, 0, 1));
}
