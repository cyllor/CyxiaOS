//! Host regression for receive sequence, D05 ACK forwarding and admission evidence.
use cyxia_kernel_core::{
    control_plane::{
        Error as OwnerError, Identity, control_rpc_v1::Error as RpcError, d05_owner_v0199::Owner,
    },
    security::ipc_receive_v3::{DirectionalEndpoint, Endpoint, FRAME_BYTES},
};
use std::cell::Cell;

const S: Identity = Identity {
    id: 6,
    generation: 2,
};
const R: Identity = Identity {
    id: 2,
    generation: 3,
};
const EP: Endpoint = Endpoint {
    id: 9,
    generation: 4,
    receiver: R,
};

fn gap(done: bool) {
    let mut q = DirectionalEndpoint::<2>::new(EP, S).unwrap();
    q.send(S, 4, 1, b"x").unwrap();
    q.send(S, 4, 2, b"y").unwrap();
    let t = q
        .reserve_receive(R, 4, 1, FRAME_BYTES, true, 0, 1, || Ok(()))
        .unwrap();
    if done {
        q.finish_copy(t, true).unwrap();
    }
    let before = q.pending();
    assert_eq!(
        q.reserve_receive(R, 4, 1, FRAME_BYTES, true, 0, 2, || panic!("repeat credit")),
        Ok(t)
    );
    assert_eq!(
        q.reserve_receive(R, 4, 2, FRAME_BYTES, true, 0, 2, || panic!("next credit")),
        Err(RpcError::Busy)
    );
    let got = q.reserve_receive(R, 4, 3, FRAME_BYTES, true, 0, 2, || panic!("gap credit"));
    assert_eq!(q.pending(), before);
    assert_eq!(got, Err(RpcError::Again));
}

#[test]
fn core_gap_reserved_should_again() {
    gap(false);
}

#[test]
fn core_gap_done_should_again() {
    gap(true);
}

#[test]
fn d05_retired_ack_while_next_reserved_should_be_idempotent() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(batch, first, 5, |_| Ok(())).unwrap();
    let releases = Cell::new(0);
    o.ack(
        batch,
        R,
        1,
        6,
        || Ok(()),
        || {
            releases.set(releases.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    let second = o.reserve(batch, R, 2, 7, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        o.ack(
            batch,
            R,
            1,
            8,
            || Err(OwnerError::Denied),
            || panic!("unauthorized release")
        ),
        Err(OwnerError::Denied)
    );
    assert_eq!(
        o.ack(batch, R, 3, 8, || Ok(()), || panic!("future release")),
        Err(OwnerError::Stale)
    );
    let got = o.ack(batch, R, 1, 8, || Ok(()), || panic!("duplicate release"));
    assert_eq!(o.pending(), 1);
    assert_eq!(releases.get(), 1);
    assert_eq!(o.end_batch(batch, 9), Err(OwnerError::Busy));
    assert_eq!(o.finish_copy(batch, second, 9, |_| Ok(())), Ok(41));
    o.ack(
        batch,
        R,
        2,
        10,
        || Ok(()),
        || {
            releases.set(releases.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(o.end_batch(batch, 11), Ok(2));
    assert_eq!(o.pending(), 0);
    assert_eq!(releases.get(), 2);
    assert_eq!(got, Ok(()));
}

fn owner_sequence_gap(done: bool) {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let ticket = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    if done {
        o.finish_copy(batch, ticket, 5, |_| Ok(())).unwrap();
    }
    let before = o.pending();
    assert_eq!(
        o.reserve(batch, R, 1, 6, || Ok(()), || panic!("repeat credit")),
        Ok(ticket)
    );
    assert_eq!(
        o.reserve(batch, R, 2, 7, || Ok(()), || panic!("next credit")),
        Err(OwnerError::Busy)
    );
    let result = o.reserve(batch, R, 3, 8, || Ok(()), || panic!("gap credit"));
    assert_eq!(o.pending(), before);
    assert_eq!(result, Err(OwnerError::NotReady));
}

#[test]
fn d05_owner_reserved_gap_is_not_ready() {
    owner_sequence_gap(false);
}

#[test]
fn d05_owner_done_gap_is_not_ready() {
    owner_sequence_gap(true);
}

#[test]
fn d05_owner_retired_receive_is_stale_while_next_reserved() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(batch, first, 5, |_| Ok(())).unwrap();
    o.ack(batch, R, 1, 6, || Ok(()), || Ok(())).unwrap();
    let second = o.reserve(batch, R, 2, 7, || Ok(()), || Ok(())).unwrap();
    let result = o.reserve(batch, R, 1, 8, || Ok(()), || panic!("old credit"));
    assert_eq!(o.pending(), 1);
    assert_eq!(
        o.reserve(batch, R, 2, 9, || Ok(()), || panic!("repeat credit")),
        Ok(second)
    );
    assert_eq!(result, Err(OwnerError::Stale));
}

#[test]
fn d05_owner_inflight_gap_still_requires_holder_authorization() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    let batch = o.start_batch(2).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 3, || Ok(()), || Ok(())).unwrap();
    let wrong = o.reserve(batch, S, 3, 4, || Ok(()), || panic!("wrong holder"));
    let denied = o.reserve(
        batch,
        R,
        3,
        4,
        || Err(OwnerError::Denied),
        || panic!("denied credit"),
    );
    assert_eq!(o.pending(), 1);
    assert_eq!(
        o.reserve(batch, R, 1, 5, || Ok(()), || panic!("repeat credit")),
        Ok(first)
    );
    assert_eq!(wrong, Err(OwnerError::Denied));
    assert_eq!(denied, Err(OwnerError::Denied));
}

fn retire_first(o: &mut Owner) -> cyxia_kernel_core::control_plane::d05_owner_v0199::Batch {
    o.send(S, 1, b"first", 1, || Ok(())).unwrap();
    let batch = o.start_batch(2).unwrap().unwrap();
    let t = o.reserve(batch, R, 1, 3, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(batch, t, 4, |_| Ok(())).unwrap();
    o.ack(batch, R, 1, 5, || Ok(()), || Ok(())).unwrap();
    o.end_batch(batch, 6).unwrap();
    batch
}

#[test]
fn d05_restarted_batch_cannot_inherit_a_retired_batch_token() {
    let mut old = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    let previous = retire_first(&mut old);
    for (boot, executor, endpoint) in [
        (2, 1, EP),
        (1, 2, EP),
        (
            1,
            1,
            Endpoint {
                generation: 5,
                ..EP
            },
        ),
        (1, 1, Endpoint { id: 10, ..EP }),
        (
            1,
            1,
            Endpoint {
                receiver: Identity { generation: 4, ..R },
                ..EP
            },
        ),
    ] {
        let receiver = endpoint.receiver;
        let mut owner = Box::new(Owner::bind(boot, executor, endpoint, S, |_, _| Ok(())).unwrap());
        owner.send(S, 1, b"fresh", 1, || Ok(())).unwrap();
        let current = owner.start_batch(2).unwrap().unwrap();
        assert_eq!(
            owner.reserve(previous, receiver, 1, 3, || Ok(()), || Ok(())),
            Err(OwnerError::Stale)
        );
        let ticket = owner
            .reserve(current, receiver, 1, 4, || Ok(()), || Ok(()))
            .unwrap();
        owner.finish_copy(current, ticket, 5, |_| Ok(())).unwrap();
        assert_eq!(
            owner.ack(
                previous,
                receiver,
                1,
                6,
                || Ok(()),
                || panic!("old batch credit")
            ),
            Err(OwnerError::Stale)
        );
        owner
            .ack(current, receiver, 1, 7, || Ok(()), || Ok(()))
            .unwrap();
        assert_eq!(owner.end_batch(current, 8), Ok(1));
        assert_eq!(
            owner.ack(previous, receiver, 1, 9, || Ok(()), || panic!("old replay")),
            Err(OwnerError::Stale)
        );
        owner
            .ack(current, receiver, 1, 10, || Ok(()), || panic!("duplicate"))
            .unwrap();
    }
}

#[test]
fn d05_idle_batch_requires_verified_stop_before_fifo_handoff_or_drain() {
    for queued in [false, true] {
        let mut owner = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
        owner.send(S, 1, b"first", 1, || Ok(())).unwrap();
        let batch = owner.start_batch(2).unwrap().unwrap();
        let ticket = owner.reserve(batch, R, 1, 3, || Ok(()), || Ok(())).unwrap();
        owner.finish_copy(batch, ticket, 4, |_| Ok(())).unwrap();
        owner.ack(batch, R, 1, 5, || Ok(()), || Ok(())).unwrap();
        if queued {
            owner.send(S, 2, b"second", 6, || Ok(())).unwrap();
        }
        owner.fence();
        assert!(!owner.drained());
        assert_eq!(
            owner.recover_idle_batch(|| Err(OwnerError::Denied)),
            Err(OwnerError::Denied)
        );
        assert_eq!(
            owner.recover_head(|_| panic!("no stop proof")),
            Err(OwnerError::Busy)
        );
        owner.recover_idle_batch(|| Ok(())).unwrap();
        if queued {
            assert_eq!(
                owner.recover_head(|_| Err(RpcError::Busy)),
                Err(OwnerError::Busy)
            );
            assert!(!owner.drained());
            owner
                .recover_head(|m| {
                    assert_eq!(m.request_id(), 2);
                    Ok(())
                })
                .unwrap();
        }
        assert!(owner.drained());
    }
}

#[test]
fn d05_failed_handoff_preserves_original_ticket_and_ordered_backlog() {
    for copied in [false, true] {
        let mut owner = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
        for id in 1..=32 {
            owner.send(S, id, &id.to_le_bytes(), id, || Ok(())).unwrap();
        }
        let batch = owner.start_batch(33).unwrap().unwrap();
        let ticket = owner
            .reserve(batch, R, 1, 34, || Ok(()), || Ok(()))
            .unwrap();
        if copied {
            owner.finish_copy(batch, ticket, 35, |_| Ok(())).unwrap();
            owner.send(S, 33, b"tail", 36, || Ok(())).unwrap();
        }
        owner.fence();
        assert_eq!(
            owner.recover_receive(|_, _| Err(RpcError::Busy)),
            Err(OwnerError::Busy)
        );
        assert_eq!(owner.recover_idle_batch(|| panic!()), Err(OwnerError::Busy));
        assert_eq!(owner.recover_head(|_| panic!()), Err(OwnerError::Busy));
        assert_eq!(owner.pending(), 32);
        owner
            .recover_receive(|retained, done| {
                assert_eq!((retained, done), (ticket, copied));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            owner.recover_receive(|_, _| panic!()),
            Err(OwnerError::Stale)
        );
        for index in 1..=32 {
            owner
                .recover_head(|m| {
                    assert_eq!(m.request_id(), index + u64::from(copied));
                    Ok(())
                })
                .unwrap();
        }
        assert!(owner.drained());
    }
}

#[test]
fn d05_retired_ack_after_empty_batch_is_idempotent() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    let old = retire_first(&mut o);
    assert_eq!(o.start_batch(7), Ok(None));
    let checks = Cell::new(0);
    for now in 8..40 {
        assert_eq!(
            o.ack(
                old,
                R,
                1,
                now,
                || {
                    checks.set(checks.get() + 1);
                    Ok(())
                },
                || panic!("duplicate credit release"),
            ),
            Ok(())
        );
    }
    assert_eq!(checks.get(), 32);
    assert_eq!(o.pending(), 0);
    assert_eq!(o.start_batch(40), Ok(None));
    assert_eq!(
        o.ack(old, R, 1, 38, || Ok(()), || panic!("backwards time")),
        Err(OwnerError::Clock)
    );
}

#[test]
fn d05_old_batch_ack_does_not_clear_next_reserved_or_done() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    let old = retire_first(&mut o);
    o.send(S, 2, b"second", 7, || Ok(())).unwrap();
    let current = o.start_batch(8).unwrap().unwrap();
    let t = o.reserve(current, R, 2, 9, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        o.ack(old, R, 1, 10, || Ok(()), || panic!("old credit")),
        Ok(())
    );
    assert_eq!(o.pending(), 1);
    assert_eq!(o.end_batch(current, 11), Err(OwnerError::Busy));
    assert_eq!(
        o.ack(old, R, 2, 11, || Ok(()), || panic!("wrong batch")),
        Err(OwnerError::Stale)
    );
    assert_eq!(o.finish_copy(current, t, 12, |_| Ok(())), Ok(46));
    assert_eq!(
        o.ack(old, R, 1, 13, || Ok(()), || panic!("old credit")),
        Ok(())
    );
    assert_eq!(
        o.ack(old, R, 2, 14, || Ok(()), || panic!("wrong batch")),
        Err(OwnerError::Stale)
    );
    assert_eq!(o.end_batch(current, 14), Err(OwnerError::Busy));
    let releases = Cell::new(0);
    o.ack(
        current,
        R,
        2,
        15,
        || Ok(()),
        || {
            releases.set(releases.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(o.end_batch(current, 16), Ok(1));
    assert_eq!(
        o.ack(old, R, 1, 17, || Ok(()), || panic!("older sequence")),
        Err(OwnerError::Stale)
    );
    assert_eq!(
        o.ack(current, R, 2, 18, || Ok(()), || panic!("duplicate credit")),
        Ok(())
    );
    assert_eq!(releases.get(), 1);
    assert_eq!(o.pending(), 0);
}

#[test]
fn d05_retired_ack_without_batch_still_checks_authority_and_clock() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    let old = retire_first(&mut o);
    let wrong_generation = Identity {
        id: R.id,
        generation: R.generation + 1,
    };
    for (actor, seq, expect) in [
        (S, 1, OwnerError::Denied),
        (wrong_generation, 1, OwnerError::Stale),
        (R, 0, OwnerError::Stale),
        (R, 2, OwnerError::Stale),
    ] {
        assert_eq!(
            o.ack(old, actor, seq, 7, || Ok(()), || panic!("invalid release")),
            Err(expect)
        );
    }
    assert_eq!(
        o.ack(
            old,
            R,
            1,
            7,
            || Err(OwnerError::Denied),
            || panic!("denied release")
        ),
        Err(OwnerError::Denied)
    );
    for now in [0, 5] {
        assert_eq!(
            o.ack(
                old,
                R,
                1,
                now,
                || panic!("invalid clock authorization"),
                || panic!("invalid clock release")
            ),
            Err(OwnerError::Clock)
        );
    }
    assert_eq!(
        o.ack(old, R, 1, 8, || Ok(()), || panic!("duplicate release")),
        Ok(())
    );
    o.fence();
    assert_eq!(
        o.ack(
            old,
            R,
            1,
            9,
            || panic!("fenced authorization"),
            || panic!("fenced release")
        ),
        Err(OwnerError::NotReady)
    );
}

#[test]
fn d05_zero_watermark_is_not_a_retired_ack() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"pending", 1, || Ok(())).unwrap();
    let old = o.start_batch(2).unwrap().unwrap();
    assert_eq!(o.end_batch(old, 3), Ok(0));
    for seq in [0, 1] {
        assert_eq!(
            o.ack(old, R, seq, 4, || Ok(()), || panic!("unretired credit")),
            Err(OwnerError::Stale)
        );
    }
    assert_eq!(o.pending(), 1);
}

#[test]
fn d05_retired_ack_after_policy_expiry_does_not_renew_or_change_report() {
    use cyxia_kernel_core::control_plane::{
        apply_report_v1::{MAX_APPLY_REPORT_BYTES, PlanKey},
        apply_work_v1::ApplyWorkV1,
    };
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    for id in 1..=5 {
        o.send(S, id, &[id as u8], 1, || Ok(())).unwrap();
    }
    let work = ApplyWorkV1 {
        key: PlanKey {
            boot_epoch: 1,
            controller_epoch: 1,
            plan_seq: 1,
        },
        action_index: 0,
        domain: 5,
        target: Identity {
            id: EP.id,
            generation: EP.generation,
        },
        executor_generation: 1,
        plan_version: 1,
        payload: &[8, 0, 1],
    };
    o.accept(&work, 0, 20, 2, || Ok(())).unwrap();
    let old = o.start_batch(3).unwrap().unwrap();
    let t = o.reserve(old, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(old, t, 5, |_| Ok(())).unwrap();
    o.ack(old, R, 1, 6, || Ok(()), || Ok(())).unwrap();
    assert_eq!(o.end_batch(old, 7), Ok(1));
    let mut before = [0; MAX_APPLY_REPORT_BYTES];
    let n = o.report(&mut before).unwrap();
    assert_eq!(
        o.ack(
            old,
            R,
            1,
            20,
            || Ok(()),
            || panic!("expired duplicate release")
        ),
        Ok(())
    );
    let mut after = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(o.report(&mut after), Ok(n));
    assert_eq!(before, after);
    // Expiry still restores the baseline batch of four, not the expired one.
    let current = o.start_batch(21).unwrap().unwrap();
    for seq in 2..=5 {
        let now = 22 + 3 * (seq - 2);
        let t = o
            .reserve(current, R, seq, now, || Ok(()), || Ok(()))
            .unwrap();
        assert_eq!(t.message().request_id(), seq);
        o.finish_copy(current, t, now + 1, |_| Ok(())).unwrap();
        o.ack(current, R, seq, now + 2, || Ok(()), || Ok(()))
            .unwrap();
    }
    assert_eq!(o.end_batch(current, 34), Ok(4));
    assert_eq!(o.pending(), 0);
    assert_eq!(o.report(&mut after), Ok(n));
    assert_eq!(before, after);
}

fn admission_work(
    seq: u64,
    payload: &[u8],
) -> cyxia_kernel_core::control_plane::apply_work_v1::ApplyWorkV1<'_> {
    use cyxia_kernel_core::control_plane::{apply_report_v1::PlanKey, apply_work_v1::ApplyWorkV1};
    ApplyWorkV1 {
        key: PlanKey {
            boot_epoch: 1,
            controller_epoch: 7,
            plan_seq: seq,
        },
        action_index: 2,
        domain: 5,
        target: Identity {
            id: EP.id,
            generation: EP.generation,
        },
        executor_generation: 1,
        plan_version: seq,
        payload,
    }
}

fn fill_admission_baseline(o: &mut Owner, now: u64) {
    for i in 1..=32u64 {
        o.send(S, i, &i.to_le_bytes(), now, || Ok(())).unwrap();
    }
}

#[test]
fn d05_admission_only_effect_survives_expiry_and_drain() {
    use cyxia_kernel_core::control_plane::apply_report_v1::{
        ActionStatus, ApplyReportV1, MAX_APPLY_REPORT_BYTES,
    };
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    fill_admission_baseline(&mut o, 10);
    assert_eq!(
        o.send(S, 33, &33u64.to_le_bytes(), 10, || Ok(())),
        Err(OwnerError::NotReady)
    );
    let work = admission_work(1, &[64, 0, 8]);
    o.accept(&work, 0, 100, 11, || Ok(())).unwrap();
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    o.send(S, 32, &32u64.to_le_bytes(), 12, || Ok(())).unwrap();
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    o.send(S, 33, &33u64.to_le_bytes(), 13, || Ok(())).unwrap();
    assert_eq!(o.pending(), 33);
    let n = o
        .report(&mut raw)
        .expect("real above-baseline admission needs a receipt");
    let receipt = ApplyReportV1::decode(&raw[..n]).unwrap();
    assert_eq!(
        receipt,
        ApplyReportV1 {
            key: work.key,
            action_index: work.action_index,
            domain_id: 5,
            state: ActionStatus::Applied,
            target: work.target,
            executor_generation: work.executor_generation,
            plan_version: work.plan_version,
            result: 0,
            completed_ns: 13,
            action: work.payload,
        }
    );
    o.send(S, 33, &33u64.to_le_bytes(), 14, || Ok(())).unwrap();
    assert_eq!(o.pending(), 33);
    assert_eq!(
        o.expire(100, || panic!("cannot cancel actual effect")),
        Err(OwnerError::Busy)
    );
    assert_eq!(
        o.send(S, 34, b"new", 101, || Ok(())),
        Err(OwnerError::NotReady)
    );
    o.send(S, 33, &33u64.to_le_bytes(), 101, || Ok(())).unwrap();
    let mut now = 102;
    let mut seq = 1;
    let mut releases = 0;
    let mut batches = 0;
    while o.pending() != 0 {
        let k = o.start_batch(now).unwrap().unwrap();
        now += 1;
        let mut count = 0;
        for _ in 0..4 {
            if o.pending() == 0 {
                break;
            }
            let t = o.reserve(k, R, seq, now, || Ok(()), || Ok(())).unwrap();
            now += 1;
            o.finish_copy(k, t, now, |m| {
                assert_eq!(m.request_id(), seq);
                Ok(())
            })
            .unwrap();
            now += 1;
            o.ack(
                k,
                R,
                seq,
                now,
                || Ok(()),
                || {
                    releases += 1;
                    Ok(())
                },
            )
            .unwrap();
            now += 1;
            seq += 1;
            count += 1;
        }
        assert_eq!(o.end_batch(k, now), Ok(count));
        now += 1;
        batches += 1;
    }
    assert_eq!((seq, releases, batches, o.pending()), (34, 33, 9, 0));
    let mut after = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(o.report(&mut after), Ok(n));
    assert_eq!(after, raw);
    assert_eq!(
        o.retire(&receipt, || Err(OwnerError::Denied)),
        Err(OwnerError::Denied)
    );
    assert_eq!(o.report(&mut after), Ok(n));
    assert_eq!(after, raw);
    let next = admission_work(2, &[32, 0, 4]);
    assert_eq!(
        o.accept(&next, 1, now + 100, now, || panic!("not retired")),
        Err(OwnerError::Busy)
    );
    o.retire(&receipt, || Ok(())).unwrap();
    assert_eq!(o.report(&mut after), Err(OwnerError::Stale));
    o.accept(&next, 1, now + 100, now, || Ok(())).unwrap();
}

#[test]
fn d05_admission_replay_full_denied_and_expired_are_not_effects() {
    use cyxia_kernel_core::control_plane::apply_report_v1::{
        ActionStatus, ApplyReportV1, MAX_APPLY_REPORT_BYTES,
    };
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    o.accept(&admission_work(1, &[64, 0, 8]), 0, 100, 10, || Ok(()))
        .unwrap();
    fill_admission_baseline(&mut o, 11);
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    assert_eq!(
        o.send(S, 33, b"denied", 12, || Err(OwnerError::Denied)),
        Err(OwnerError::Denied)
    );
    assert!(o.send(R, 33, b"wrong holder", 12, || Ok(())).is_err());
    assert!(o.send(S, 32, b"conflicting replay", 12, || Ok(())).is_err());
    assert_eq!(o.pending(), 32);
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    o.send(S, 33, &33u64.to_le_bytes(), 13, || Ok(())).unwrap();
    for i in 34..=64u64 {
        o.send(S, i, &i.to_le_bytes(), 14, || Ok(())).unwrap();
    }
    let n = o.report(&mut raw).unwrap();
    let r = ApplyReportV1::decode(&raw[..n]).unwrap();
    assert_eq!((r.state, r.completed_ns), (ActionStatus::Applied, 13));
    o.retire(&r, || Ok(())).unwrap();
    // Renew identical parameters while the queue is still full; replays do not
    // create evidence for the new apply identity, even above baseline depth.
    o.accept(&admission_work(2, &[64, 0, 8]), 1, 200, 15, || Ok(()))
        .unwrap();
    o.send(S, 64, &64u64.to_le_bytes(), 16, || Ok(())).unwrap();
    o.send(S, 33, &33u64.to_le_bytes(), 17, || Ok(())).unwrap();
    assert_eq!(
        o.send(S, 65, b"full", 18, || Ok(())),
        Err(OwnerError::NotReady)
    );
    assert!(o.send(S, 64, b"conflict", 19, || Ok(())).is_err());
    assert_eq!(o.pending(), 64);
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    assert_eq!(
        o.send(S, 65, b"expired", 200, || Ok(())),
        Err(OwnerError::NotReady)
    );
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    o.expire(200, || Ok(())).unwrap();
    let n = o.report(&mut raw).unwrap();
    let r = ApplyReportV1::decode(&raw[..n]).unwrap();
    assert_eq!(
        (r.key.plan_seq, r.state, r.completed_ns),
        (2, ActionStatus::Cancelled, 200)
    );
    assert_eq!(o.pending(), 64);
}

#[test]
fn d05_admission_at_exact_lease_end_never_uses_expired_budget() {
    use cyxia_kernel_core::control_plane::apply_report_v1::MAX_APPLY_REPORT_BYTES;
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    fill_admission_baseline(&mut o, 10);
    o.accept(&admission_work(1, &[64, 0, 8]), 0, 100, 11, || Ok(()))
        .unwrap();
    assert_eq!(
        o.send(S, 33, b"expired", 100, || Ok(())),
        Err(OwnerError::NotReady)
    );
    o.send(S, 32, &32u64.to_le_bytes(), 100, || Ok(())).unwrap();
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
    assert_eq!(o.pending(), 32);
    assert_eq!(
        o.expire(100, || Err(OwnerError::Denied)),
        Err(OwnerError::Denied)
    );
    assert_eq!(o.report(&mut raw), Err(OwnerError::NotReady));
}
