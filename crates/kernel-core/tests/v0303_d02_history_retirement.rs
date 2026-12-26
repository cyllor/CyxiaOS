//! Real serialized D02 owner; constructor, recipient and physical retirement
//! callbacks are named host seams. These tests grant no native actor reuse.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    d02_owner_v0199::{
        Completion, HISTORY_METADATA_BYTES, MAX_HISTORY_CALLERS, MAX_RETAINED_RECEIPTS,
        MAX_RETIRED_TASK_IDENTITIES, Outcome, Owner, Request, State,
    },
};

const CALLER: Identity = Identity {
    id: 1,
    generation: 7,
};
const GROUP: Identity = Identity {
    id: 2,
    generation: 7,
};
const WINDOW: u64 = 100_000_000;

fn request(id: u64) -> Request {
    Request {
        caller: CALLER,
        request_id: id,
        group: GROUP,
        package: Identity {
            id: 3,
            generation: 7,
        },
        digest: [9; 32],
    }
}
fn actor(id: u64, generation: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation,
    }
}
fn owner() -> Owner {
    let mut owner = Owner::empty();
    owner.bind(7, 7, || Ok(())).unwrap();
    owner.register_group(GROUP, || Ok(())).unwrap();
    owner
}
fn complete(owner: &mut Owner, req: Request, outcome: Outcome, now: u64) -> State {
    assert_eq!(owner.submit(req, now, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, req);
    owner
        .complete_started(
            started,
            Completion {
                outcome,
                completed_ns: now,
            },
            now,
            |_, _| Ok(()),
        )
        .unwrap()
}

#[test]
fn only_exact_terminal_receipt_with_recipient_and_resource_proof_can_retire() {
    let mut o = owner();
    let task = actor(1, 7);
    assert_eq!(
        complete(&mut o, request(1), Outcome::Created(task), 1),
        State::Created(task)
    );
    assert_eq!(
        o.retire_acknowledged(request(1), State::Created(task), 2, |_, _| panic!()),
        Err(Error::Busy)
    );
    o.exited(task, 2, || Ok(())).unwrap();
    let before = o.receipt_capacity();
    let history = o.history_capacity();
    assert_eq!(
        o.retire_acknowledged(request(1), State::Created(task), 3, |_, _| Err(
            Error::NotReady
        )),
        Err(Error::NotReady)
    );
    assert_eq!(o.receipt_capacity(), before);
    assert_eq!(o.history_capacity(), history);
    assert_eq!(
        o.retire_acknowledged(
            Request {
                digest: [8; 32],
                ..request(1)
            },
            State::Created(task),
            3,
            |_, _| panic!()
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        o.retire_acknowledged(request(1), State::Created(actor(1, 8)), 3, |_, _| panic!()),
        Err(Error::Stale)
    );
    o.retire_acknowledged(request(1), State::Created(task), 3, |req, state| {
        assert_eq!(req, request(1));
        assert_eq!(state, State::Created(task));
        Ok(())
    })
    .unwrap();
    assert_eq!(o.receipt_capacity().retained, 0);
    assert_eq!(o.history_capacity().caller_fences, 1);
    assert_eq!(o.history_capacity().retired_task_fences, 1);
}

#[test]
fn a_confirmed_successor_preserves_unknown_queued_and_unconfirmed_original_rows() {
    let mut o = owner();
    o.submit(request(10), 1, |_| Ok(())).unwrap();
    let before = o.receipt_capacity();
    assert_eq!(
        o.retire_acknowledged(request(10), State::Rejected, 1, |_, _| panic!()),
        Err(Error::Busy)
    );
    assert_eq!(o.receipt_capacity(), before);
    let started = o.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(
        complete(&mut o, request(20), Outcome::NoEffect, 2),
        State::Rejected
    );
    let before = o.receipt_capacity();
    assert_eq!(
        o.retire_acknowledged(request(10), State::Rejected, 3, |_, _| panic!()),
        Err(Error::Busy)
    );
    o.retire_acknowledged(request(20), State::Rejected, 3, |_, _| Ok(()))
        .unwrap();
    assert_eq!(o.receipt_capacity().unknown, before.unknown);
    assert_eq!(o.submit(request(10), 3, |_| Ok(())), Ok(State::Unknown));
    assert_eq!(
        o.submit(
            Request {
                digest: [4; 32],
                ..request(10)
            },
            3,
            |_| Ok(())
        ),
        Err(Error::Denied)
    );
    assert_eq!(o.submit(request(15), 3, |_| Ok(())), Err(Error::Stale));
    // An actual constructor no-effect reconciliation precedes confirmation.
    o.complete_started(
        started,
        Completion {
            outcome: Outcome::NoEffect,
            completed_ns: 3,
        },
        3,
        |_, _| Ok(()),
    )
    .unwrap();
    o.retire_acknowledged(request(10), State::Rejected, 4, |_, _| Ok(()))
        .unwrap();
    o.retire_acknowledged(request(10), State::Rejected, 4, |_, _| panic!())
        .unwrap();
    assert_eq!(o.counts(), (0, 0, 0));
    assert_eq!(o.submit(request(15), 4, |_| Ok(())), Err(Error::Stale));
}

#[test]
fn queued_and_live_predecessors_keep_exact_replay_before_frontier_rejection() {
    let mut o = owner();
    o.submit(request(10), 1, |_| Ok(())).unwrap();
    o.submit(request(20), 1, |_| Ok(())).unwrap();
    o.cancel_queued(CALLER, 20, 1, |_| Ok(())).unwrap();
    o.retire_acknowledged(request(20), State::Rejected, 2, |_, _| Ok(()))
        .unwrap();
    assert_eq!(o.submit(request(10), 2, |_| Ok(())), Ok(State::Queued));
    assert_eq!(
        o.submit(
            Request {
                digest: [1; 32],
                ..request(10)
            },
            2,
            |_| Ok(())
        ),
        Err(Error::Denied)
    );
    let t = o.start_one(2, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(t.request, request(10));
    let task = actor(1, 7);
    o.complete_started(
        t,
        Completion {
            outcome: Outcome::Created(task),
            completed_ns: 2,
        },
        2,
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(
        o.submit(request(10), 2, |_| Ok(())),
        Ok(State::Created(task))
    );
    assert_eq!(o.receipt_capacity().live, 1);
    assert_eq!(o.submit(request(15), 2, |_| Ok(())), Err(Error::Stale));
    o.exited(task, 3, || Ok(())).unwrap();
    o.retire_acknowledged(request(10), State::Created(task), 3, |_, _| Ok(()))
        .unwrap();
    assert_eq!(o.submit(request(15), 3, |_| Ok(())), Err(Error::Stale));
}

#[test]
fn malformed_result_clock_and_owner_incarnation_never_release_a_row() {
    let mut o = owner();
    complete(&mut o, request(1), Outcome::NoEffect, 10);
    assert_eq!(
        o.retire_acknowledged(request(1), State::Rejected, 9, |_, _| panic!()),
        Err(Error::Clock)
    );
    assert_eq!(
        o.retire_acknowledged(request(1), State::Unknown, 10, |_, _| panic!()),
        Err(Error::Stale)
    );
    assert_eq!(
        o.retire_acknowledged(
            Request {
                caller: Identity {
                    generation: 8,
                    ..CALLER
                },
                ..request(1)
            },
            State::Rejected,
            10,
            |_, _| panic!()
        ),
        Err(Error::Stale)
    );
    assert_eq!(o.receipt_capacity().rejected, 1);
    assert_eq!(o.history_capacity().caller_fences, 0);
    let mut unbound = Owner::empty();
    assert_eq!(
        unbound.retire_acknowledged(request(1), State::Rejected, 10, |_, _| panic!()),
        Err(Error::NotReady)
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn history_storage_is_charged_separately_from_full_receipt_rows() {
    use cyxia_contracts::task_capacity::TaskCapacity;
    let storage = TaskCapacity::STORAGE;
    assert_eq!(MAX_RETAINED_RECEIPTS, storage.retained_receipts());
    assert_eq!(MAX_HISTORY_CALLERS, storage.groups());
    assert_eq!(MAX_RETIRED_TASK_IDENTITIES, storage.threads());
    assert_eq!(
        HISTORY_METADATA_BYTES,
        120 * storage.groups() + 24 * storage.threads()
    );
    if storage == TaskCapacity::BASELINE {
        assert_eq!(HISTORY_METADATA_BYTES, 3456);
    }
    println!(
        "D02 owner bytes={} new history bytes={} full rows={}",
        core::mem::size_of::<Owner>(),
        HISTORY_METADATA_BYTES,
        MAX_RETAINED_RECEIPTS
    );
    assert!(core::mem::size_of::<Owner>() <= 64 * 1024);
}

#[test]
fn confirmed_no_effect_cycles_exceed_row_capacity_without_erasing_replay_fence() {
    let mut o = owner();
    for id in 1..=4 * MAX_RETAINED_RECEIPTS as u64 {
        let now = id * WINDOW;
        assert_eq!(
            complete(&mut o, request(id), Outcome::NoEffect, now),
            State::Rejected
        );
        o.retire_acknowledged(request(id), State::Rejected, now + 1, |_, _| Ok(()))
            .unwrap();
        assert_eq!(o.receipt_capacity().available, MAX_RETAINED_RECEIPTS);
        assert_eq!(o.history_capacity().caller_fences, 1);
        assert_eq!(o.history_capacity().retired_task_fences, 0);
        assert_eq!(o.submit(request(1), now + 1, |_| Ok(())), Err(Error::Stale));
    }
}

#[test]
fn summarized_actor_generation_rejects_late_old_identity_from_any_caller() {
    let mut o = owner();
    for id in 1..=4 * MAX_RETAINED_RECEIPTS as u64 {
        let now = id * WINDOW;
        let task = actor(1, id);
        assert_eq!(
            complete(&mut o, request(id), Outcome::Created(task), now),
            State::Created(task)
        );
        o.exited(task, now + 1, || Ok(())).unwrap();
        o.retire_acknowledged(request(id), State::Created(task), now + 2, |_, _| Ok(()))
            .unwrap();
        assert_eq!(o.receipt_capacity().retained, 0);
        assert_eq!(o.history_capacity().retired_task_fences, 1);
    }
    let other = Request {
        caller: Identity {
            id: 8,
            generation: 7,
        },
        ..request(1)
    };
    let last = 4 * MAX_RETAINED_RECEIPTS as u64;
    let now = (last + 1) * WINDOW;
    assert_eq!(
        complete(&mut o, other, Outcome::Created(actor(1, last)), now),
        State::Unknown
    );
    assert_eq!(o.receipt_capacity().unknown, 1);
    assert_eq!(
        o.retire_acknowledged(other, State::Created(actor(1, last)), now, |_, _| panic!()),
        Err(Error::Busy)
    );
    assert_eq!(
        o.reconcile(
            other.caller,
            other.request_id,
            Completion {
                outcome: Outcome::Created(actor(1, last + 1)),
                completed_ns: now,
            },
            now,
            |_, _, _, _| Ok(())
        ),
        Ok(State::Created(actor(1, last + 1)))
    );
}

#[test]
fn confirmation_retry_is_exact_and_never_recreates_a_constructor() {
    let mut o = owner();
    complete(&mut o, request(1), Outcome::NoEffect, 1);
    o.retire_acknowledged(request(1), State::Rejected, 2, |_, _| Ok(()))
        .unwrap();
    let history = o.history_capacity();
    o.retire_acknowledged(request(1), State::Rejected, 2, |_, _| panic!())
        .unwrap();
    assert_eq!(o.history_capacity(), history);
    assert_eq!(
        o.retire_acknowledged(
            Request {
                digest: [4; 32],
                ..request(1)
            },
            State::Rejected,
            2,
            |_, _| panic!()
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        o.retire_acknowledged(request(1), State::Created(actor(1, 1)), 2, |_, _| panic!()),
        Err(Error::Denied)
    );
    assert_eq!(o.submit(request(1), 2, |_| Ok(())), Err(Error::Stale));
    assert_eq!(o.query(CALLER, 1), Err(Error::Stale));
    assert_eq!(o.start_one(2, 0, |_| panic!()), Ok(None));
}

#[test]
fn confirmation_does_not_refund_rate_tokens_or_authorize_a_caller_generation_change() {
    let mut o = owner();
    for id in 1..=2 {
        complete(&mut o, request(id), Outcome::NoEffect, id);
        o.retire_acknowledged(request(id), State::Rejected, id, |_, _| Ok(()))
            .unwrap();
    }
    o.submit(request(3), 3, |_| Ok(())).unwrap();
    assert_eq!(o.start_one(3, 0, |_| panic!()), Ok(None));
    assert_eq!(o.receipt_capacity().queued, 1);
    for generation in [6, 8] {
        assert_eq!(
            o.submit(
                Request {
                    caller: Identity {
                        generation,
                        ..CALLER
                    },
                    ..request(4)
                },
                3,
                |_| Ok(())
            ),
            Err(Error::Stale)
        );
    }
    assert_eq!(o.receipt_capacity().queued, 1);
}

#[test]
fn caller_fence_exhaustion_retains_the_exact_unconfirmed_receipt() {
    let mut o = owner();
    for id in 1..=MAX_HISTORY_CALLERS as u64 {
        let req = Request {
            caller: Identity {
                id: 100 + id,
                generation: 7,
            },
            ..request(1)
        };
        complete(&mut o, req, Outcome::NoEffect, id * WINDOW);
        o.retire_acknowledged(req, State::Rejected, id * WINDOW + 1, |_, _| Ok(()))
            .unwrap();
    }
    let req = Request {
        caller: Identity {
            id: 500,
            generation: 7,
        },
        ..request(1)
    };
    let now = (MAX_HISTORY_CALLERS as u64 + 1) * WINDOW;
    complete(&mut o, req, Outcome::NoEffect, now);
    assert_eq!(
        o.retire_acknowledged(req, State::Rejected, now + 1, |_, _| panic!()),
        Err(Error::Exhausted)
    );
    assert_eq!(o.query(req.caller, 1), Ok(State::Rejected));
    assert_eq!(o.receipt_capacity().retained, 1);
    assert_eq!(o.history_capacity().available_caller_fences, 0);
}

#[test]
fn actor_summary_exhaustion_retains_history_and_existing_actor_floor_can_advance() {
    let mut o = owner();
    for id in 1..=MAX_RETIRED_TASK_IDENTITIES as u64 {
        let now = id * WINDOW;
        let task = actor(id, 1);
        complete(&mut o, request(id), Outcome::Created(task), now);
        o.exited(task, now + 1, || Ok(())).unwrap();
        o.retire_acknowledged(request(id), State::Created(task), now + 2, |_, _| Ok(()))
            .unwrap();
    }
    let id = MAX_RETIRED_TASK_IDENTITIES as u64 + 1;
    let task = actor(id, 1);
    let now = id * WINDOW;
    complete(&mut o, request(id), Outcome::Created(task), now);
    o.exited(task, now + 1, || Ok(())).unwrap();
    assert_eq!(
        o.retire_acknowledged(request(id), State::Created(task), now + 2, |_, _| panic!()),
        Err(Error::Exhausted)
    );
    assert_eq!(o.query(CALLER, id), Ok(State::Created(task)));
    assert_eq!(o.history_capacity().available_retired_task_fences, 0);
    let req = Request {
        caller: Identity {
            id: 8,
            generation: 7,
        },
        ..request(1)
    };
    let next = actor(1, 2);
    complete(&mut o, req, Outcome::Created(next), now + 3);
    o.exited(next, now + 4, || Ok(())).unwrap();
    o.retire_acknowledged(req, State::Created(next), now + 5, |_, _| Ok(()))
        .unwrap();
    assert_eq!(o.receipt_capacity().retained, 1);
    assert_eq!(
        o.history_capacity().retired_task_fences,
        MAX_RETIRED_TASK_IDENTITIES
    );
}

#[test]
fn older_retired_generation_cannot_lower_an_existing_actor_floor() {
    let mut o = owner();
    let older = actor(1, 1);
    complete(&mut o, request(1), Outcome::Created(older), 1);
    o.exited(older, 2, || Ok(())).unwrap();
    let other = Request {
        caller: Identity {
            id: 8,
            generation: 7,
        },
        ..request(1)
    };
    let newer = actor(1, 2);
    complete(&mut o, other, Outcome::Created(newer), 3);
    o.exited(newer, 4, || Ok(())).unwrap();
    o.retire_acknowledged(other, State::Created(newer), 5, |_, _| Ok(()))
        .unwrap();
    o.retire_acknowledged(request(1), State::Created(older), 5, |_, _| Ok(()))
        .unwrap();
    assert_eq!(
        complete(&mut o, request(2), Outcome::Created(newer), WINDOW),
        State::Unknown
    );
}

#[test]
fn compact_serial_history_rejects_all_retired_points_without_closing_gaps() {
    let mut o = owner();
    for id in 1..=512 {
        // Leave a gap in the native ID stream, not a gap in request IDs.
        let task = actor(if id > 257 { id + 1 } else { id }, 7);
        let now = id * WINDOW;
        assert_eq!(
            complete(&mut o, request(id), Outcome::Created(task), now),
            State::Created(task)
        );
        o.exited(task, now + 1, || Ok(())).unwrap();
        o.retire_acknowledged_thread(request(id), task, now + 2, |_, _| Ok(()))
            .unwrap();
        assert_eq!(o.receipt_capacity().retained, 0);
        assert_eq!(
            o.history_capacity().retired_task_fences,
            if id > 257 { 2 } else { 1 }
        );
    }
    let other = |id| Request {
        caller: Identity {
            id: 8,
            generation: 7,
        },
        ..request(id)
    };
    for id in [1, 32, 64, 128, 256, 257, 259, 513] {
        let now = (513 + id) * WINDOW;
        let old = actor(id, 7);
        assert_eq!(
            complete(&mut o, other(id), Outcome::Created(old), now),
            State::Unknown
        );
        assert_eq!(o.query(other(id).caller, id), Ok(State::Unknown));
        assert_eq!(
            o.reconcile(
                other(id).caller,
                id,
                Completion {
                    outcome: Outcome::Created(actor(id, 6)),
                    completed_ns: now
                },
                now,
                |_, _, _, _| Ok(())
            ),
            Ok(State::Unknown)
        );
        assert_eq!(
            o.reconcile(
                other(id).caller,
                id,
                Completion {
                    outcome: Outcome::NoEffect,
                    completed_ns: now
                },
                now,
                |_, _, _, _| Ok(())
            ),
            Ok(State::Rejected)
        );
    }
    let gap = actor(258, 7);
    assert_eq!(
        complete(&mut o, request(513), Outcome::Created(gap), 1027 * WINDOW),
        State::Created(gap)
    );
    let newer = actor(32, 8);
    let now = 1028 * WINDOW;
    assert_eq!(
        complete(&mut o, request(514), Outcome::Created(newer), now),
        State::Created(newer)
    );
    o.exited(newer, now + 1, || Ok(())).unwrap();
    // Serial native confirmations never mix an actor from a different boot
    // into the current boot's interval. Ordinary D02 floors remain available.
    assert_eq!(
        o.retire_acknowledged_thread(request(514), newer, now + 2, |_, _| panic!()),
        Err(Error::Stale)
    );
    o.retire_acknowledged(request(514), State::Created(newer), now + 2, |_, _| Ok(()))
        .unwrap();
    assert_eq!(
        complete(&mut o, request(515), Outcome::Created(newer), now + WINDOW),
        State::Unknown
    );
    let neighbor = actor(33, 8);
    assert_eq!(
        complete(
            &mut o,
            request(516),
            Outcome::Created(neighbor),
            now + 2 * WINDOW
        ),
        State::Created(neighbor)
    );
}

#[test]
fn failed_serial_confirmation_leaves_exact_receipt_and_previous_boundary() {
    let mut o = owner();
    for id in 1..=2 {
        let task = actor(id, 7);
        let now = id * WINDOW;
        assert_eq!(
            complete(&mut o, request(id), Outcome::Created(task), now),
            State::Created(task)
        );
        o.exited(task, now + 1, || Ok(())).unwrap();
        if id == 2 {
            let before = o.history_capacity();
            assert_eq!(
                o.retire_acknowledged_thread(request(id), task, now + 2, |_, _| Err(Error::Busy)),
                Err(Error::Busy)
            );
            assert_eq!(o.history_capacity(), before);
            assert_eq!(o.query(CALLER, id), Ok(State::Created(task)));
            assert_eq!(o.receipt_capacity().retired, 1);
        }
        o.retire_acknowledged_thread(request(id), task, now + 2, |_, _| Ok(()))
            .unwrap();
        o.retire_acknowledged_thread(request(id), task, now + 3, |_, _| panic!())
            .unwrap();
        assert_eq!(o.history_capacity().retired_task_fences, 1);
    }
}

// E02-02, SEC-P08, F02 8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b.
// Host composition without an AI policy, model or publisher. The harness owns
// time, static authorization, physical stop and generation issuance. It tests
// the deterministic fallback, not a native cold-OFF boot or a TID extension.
#[test]
fn deterministic_creation_and_recovery_need_no_model_or_policy_refresh() {
    use cyxia_prototype::domains::{
        Error as ScheduleError, ObjectKey,
        tasks::{CpuLayout, RunState, Scheduler, ThreadSpec},
    };
    let mut d02 = owner();
    let mut scheduler = Scheduler::new();
    let group = ObjectKey {
        id: GROUP.id,
        generation: GROUP.generation,
    };
    scheduler.register_group(group).unwrap();
    let mut layout = CpuLayout {
        generation: 7,
        business_mask: 1,
        healthy_mask: 1,
    };
    let mut last = None;
    let mut charged = 0;
    let mut recoveries = 0;
    // Two creations exhaust deterministic supply for the current window.
    // The next queued request must progress on the next aligned refill.
    let count = 4 * MAX_RETAINED_RECEIPTS as u64;
    for seq in 1..=count {
        let req = request(seq);
        let now = (seq - 1) / 2 * WINDOW + (seq - 1) % 2 * 1_000_000 + 1;
        if seq == 1 || seq % 2 == 0 {
            assert_eq!(d02.submit(req, now, |_| Ok(())), Ok(State::Queued));
        } else {
            assert_eq!(d02.query(CALLER, seq), Ok(State::Queued));
        }
        let ticket = d02
            .start_one(now, scheduler.thread_count(), |_| Ok(()))
            .unwrap()
            .unwrap();
        assert_eq!((ticket.request, ticket.policy_version), (req, 0));
        let task = actor(1, seq);
        let key = ObjectKey {
            id: task.id,
            generation: seq,
        };
        let spec = ThreadSpec {
            key,
            group,
            cpu: 0,
            allowed_mask: 1,
            minimum_ns: 0,
            budget_ns: 100_000,
        };
        scheduler.admit(spec, layout, now).unwrap();
        scheduler.set_runnable(key, false, now).unwrap();
        let completed = Completion {
            outcome: Outcome::Created(task),
            completed_ns: now,
        };
        if seq % 8 == 0 {
            // Constructor effect exists but confirmation is unresolved.
            assert_eq!(
                d02.complete_started(
                    ticket,
                    Completion {
                        outcome: Outcome::Unknown,
                        ..completed
                    },
                    now,
                    |_, _| Ok(())
                ),
                Ok(State::Unknown)
            );
            assert_eq!(d02.counts(), (0, 0, 1));
            assert_eq!(d02.submit(req, now, |_| Ok(())), Ok(State::Unknown));
            assert!(
                scheduler
                    .dispatch(0, layout, now, 10_000)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                d02.reconcile(
                    CALLER,
                    seq,
                    completed,
                    now,
                    |original, start, version, proof| {
                        assert_eq!((original, start, version, proof), (req, now, 0, completed));
                        Ok(())
                    }
                ),
                Ok(State::Created(task))
            );
        } else {
            assert_eq!(
                d02.complete_started(ticket, completed, now, |_, _| Ok(())),
                Ok(State::Created(task))
            );
        }
        scheduler.set_runnable(key, true, now).unwrap();
        let grant = scheduler.dispatch(0, layout, now, 10_000).unwrap().unwrap();
        assert_eq!(grant.thread, key);
        assert_eq!(scheduler.remove(key), Err(ScheduleError::Busy));
        if let Some(old) = last {
            assert_eq!(
                scheduler.complete(old, 1, RunState::Exited, now),
                Err(ScheduleError::Stale)
            );
            assert_eq!(scheduler.active(0), Some(grant));
        }
        let fault = seq % 16 == 0;
        let used = grant.reserved_ns + u64::from(fault);
        let end = now + used;
        charged += used;
        let result = scheduler.complete(grant, used, RunState::Exited, end);
        if fault {
            assert_eq!(result, Err(ScheduleError::Budget));
            assert_eq!(scheduler.stats().quarantine_mask, 1);
            assert_eq!(
                scheduler.recover_cpu(0, layout, end),
                Err(ScheduleError::Stale)
            );
            layout.generation += 1;
            scheduler.recover_cpu(0, layout, end).unwrap();
            assert_eq!(scheduler.stats().quarantine_mask, 0);
            recoveries += 1;
        } else {
            result.unwrap();
        }
        scheduler.remove(key).unwrap();
        d02.exited(task, end, || Ok(())).unwrap();
        d02.retire_acknowledged(req, State::Created(task), end, |_, _| Ok(()))
            .unwrap();
        assert_eq!(d02.submit(req, end, |_| Ok(())), Err(Error::Stale));
        assert_eq!(scheduler.stats().actual_ns, charged);
        assert_eq!(scheduler.thread_count(), 0);
        assert_eq!(d02.receipt_capacity().retained, 0);
        assert_eq!(d02.history_capacity().retired_task_fences, 1);
        if seq % 2 == 0 && seq < count {
            assert_eq!(
                d02.submit(request(seq + 1), end, |_| Ok(())),
                Ok(State::Queued)
            );
            assert_eq!(
                d02.start_one(end, 0, |_| panic!("creation token refunded")),
                Ok(None)
            );
        }
        last = Some(grant);
    }
    assert_eq!(scheduler.stats().dispatches, count);
    assert_eq!(recoveries, count / 16);
    assert_eq!(scheduler.stats().overruns, recoveries);
    assert_eq!(d02.counts(), (0, 0, 0));
}
