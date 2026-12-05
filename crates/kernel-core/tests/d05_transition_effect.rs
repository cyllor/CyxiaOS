//! Host regression for effect attribution on the existing ordinary D05 endpoint.
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity,
        apply_report_v1::{ActionStatus, ApplyReportV1, MAX_APPLY_REPORT_BYTES, PlanKey},
        apply_work_v1::ApplyWorkV1,
        d05_owner_v0199::Owner,
    },
    security::ipc_receive_v3::{Endpoint, PAYLOAD_BYTES},
};

const SENDER: Identity = Identity {
    id: 6,
    generation: 2,
};
const RECEIVER: Identity = Identity {
    id: 2,
    generation: 3,
};
const TARGET: Identity = Identity {
    id: 9,
    generation: 4,
};
const SWITCH: u64 = 100_000_020;
const PREVIOUS_UNTIL: u64 = 200_000_000;
const UNTIL: u64 = 300_000_000;

fn owner() -> Box<Owner> {
    let endpoint = Endpoint {
        id: TARGET.id,
        generation: TARGET.generation,
        receiver: RECEIVER,
    };
    Box::new(Owner::bind(1, 1, endpoint, SENDER, |_, _| Ok(())).unwrap())
}

fn work(version: u64, payload: &[u8]) -> ApplyWorkV1<'_> {
    ApplyWorkV1 {
        key: PlanKey {
            boot_epoch: 1,
            controller_epoch: 7,
            plan_seq: version,
        },
        action_index: 2,
        domain: 5,
        target: TARGET,
        executor_generation: 1,
        plan_version: version,
        payload,
    }
}

fn action(limit: u16) -> [u8; 3] {
    let [lo, hi] = limit.to_le_bytes();
    [lo, hi, (limit / 8) as u8]
}

fn install_predecessor(owner: &mut Owner, limit: u16, until: u64) {
    owner.send(SENDER, 1, b"initial", 1, || Ok(())).unwrap();
    owner
        .accept(&work(1, &action(limit)), 0, until, 20, || Ok(()))
        .unwrap();
    let batch = owner.start_batch(21).unwrap().unwrap();
    let ticket = owner
        .reserve(batch, RECEIVER, 1, 22, || Ok(()), || Ok(()))
        .unwrap();
    owner.finish_copy(batch, ticket, 23, |_| Ok(())).unwrap();
    owner
        .ack(batch, RECEIVER, 1, 24, || Ok(()), || Ok(()))
        .unwrap();
    assert_eq!(owner.end_batch(batch, 25), Ok(1));
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    let size = owner.report(&mut raw).unwrap();
    let receipt = ApplyReportV1::decode(&raw[..size]).unwrap();
    assert_eq!(
        (receipt.state, receipt.completed_ns),
        (ActionStatus::Applied, 23)
    );
    owner.retire(&receipt, || Ok(())).unwrap();
}

fn fill(owner: &mut Owner, first_request: u64, depth: u16, now: u64) -> u64 {
    let next = first_request + u64::from(depth);
    for request in first_request..next {
        owner
            .send(SENDER, request, &request.to_le_bytes(), now, || Ok(()))
            .unwrap();
    }
    assert_eq!(owner.pending(), usize::from(depth));
    next
}

#[test]
fn all_twelve_budget_transitions_witness_only_a_real_difference() {
    let levels = [8, 32, 64, 128];
    let mut completed = 0;
    let mut missing = Vec::new();
    for old in levels {
        for new in levels {
            if old == new {
                continue;
            }
            let mut owner = owner();
            install_predecessor(&mut owner, old, PREVIOUS_UNTIL);
            let depth = old.min(new);
            let next = fill(&mut owner, 2, depth, SWITCH - 1);
            let payload = action(new);
            let approved = work(2, &payload);
            owner
                .accept(&approved, 1, UNTIL, SWITCH, || Ok(()))
                .unwrap();
            let mut raw = [0; MAX_APPLY_REPORT_BYTES];
            let time = SWITCH + 2;
            // The last exact replay is accepted without changing custody.
            let last = next - 1;
            owner
                .send(SENDER, last, &last.to_le_bytes(), time - 1, || Ok(()))
                .unwrap();
            assert_eq!(owner.report(&mut raw), Err(Error::NotReady));
            let result = owner.send(SENDER, next, b"fresh", time, || Ok(()));
            let expected = if old < new {
                Ok(())
            } else {
                Err(Error::NotReady)
            };
            assert_eq!(result, expected, "{old} -> {new}");
            assert_eq!(
                owner.pending(),
                usize::from(depth) + usize::from(result.is_ok())
            );
            let size = match owner.report(&mut raw) {
                Err(Error::NotReady) => {
                    missing.push((old, new));
                    continue;
                }
                result => result.unwrap_or_else(|error| panic!("{old} -> {new}: {error:?}")),
            };
            let receipt = ApplyReportV1::decode(&raw[..size]).unwrap();
            assert!(approved.matches_report(receipt));
            assert_eq!(
                (receipt.state, receipt.result, receipt.completed_ns),
                (ActionStatus::Applied, 0, time)
            );
            assert_eq!(
                owner.send(SENDER, next + 1, b"old time", time - 1, || panic!()),
                Err(Error::Clock)
            );
            assert_eq!(
                owner.retire(
                    &ApplyReportV1 {
                        completed_ns: time - 1,
                        ..receipt
                    },
                    || panic!()
                ),
                Err(Error::Denied)
            );
            owner.retire(&receipt, || Ok(())).unwrap();
            completed += 1;
        }
    }
    assert!(missing.is_empty(), "missing receipts for {missing:?}");
    assert_eq!(completed, 12);
}

#[test]
fn only_a_fresh_authorized_quota_denial_can_witness_shrink() {
    let mut owner = owner();
    install_predecessor(&mut owner, 64, PREVIOUS_UNTIL);
    let next = fill(&mut owner, 2, 8, SWITCH - 1);
    owner
        .accept(&work(2, &action(8)), 1, UNTIL, SWITCH, || Ok(()))
        .unwrap();
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    let time = SWITCH + 1;
    let stale_sender = Identity {
        generation: 1,
        ..SENDER
    };
    assert_eq!(
        owner.send(SENDER, next, b"refused", time, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(
        owner.send(RECEIVER, next, b"wrong sender", time, || Ok(())),
        Err(Error::Denied)
    );
    assert_eq!(
        owner.send(stale_sender, next, b"old holder", time, || Ok(())),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.send(SENDER, 0, b"bad request", time, || Ok(())),
        Err(Error::Invalid)
    );
    assert_eq!(
        owner.send(SENDER, next, &[0; PAYLOAD_BYTES + 1], time, || Ok(())),
        Err(Error::Invalid)
    );
    assert_eq!(
        owner.send(SENDER, 1, b"retired", time, || Ok(())),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.send(SENDER, next - 1, b"conflict", time, || Ok(())),
        Err(Error::Invalid)
    );
    assert_eq!(owner.report(&mut raw), Err(Error::NotReady));
    assert_eq!(owner.pending(), 8);
    assert_eq!(
        owner.send(SENDER, next, b"fresh at expiry", UNTIL, || Ok(())),
        Ok(())
    );
    assert_eq!(owner.report(&mut raw), Err(Error::NotReady));
    owner.expire(UNTIL, || Ok(())).unwrap();
    let size = owner.report(&mut raw).unwrap();
    let receipt = ApplyReportV1::decode(&raw[..size]).unwrap();
    assert_eq!(
        (receipt.state, receipt.completed_ns),
        (ActionStatus::Cancelled, UNTIL)
    );
}

#[test]
fn shared_full_capacity_or_an_unchanged_limit_is_not_an_effect() {
    for new in [8, 128] {
        let mut owner = owner();
        install_predecessor(&mut owner, 128, PREVIOUS_UNTIL);
        let next = fill(&mut owner, 2, 128, SWITCH - 1);
        owner
            .accept(&work(2, &action(new)), 1, UNTIL, SWITCH, || Ok(()))
            .unwrap();
        assert_eq!(
            owner.send(SENDER, next, b"full either way", SWITCH + 1, || Ok(())),
            Err(Error::NotReady)
        );
        let mut raw = [0; MAX_APPLY_REPORT_BYTES];
        assert_eq!(owner.pending(), 128);
        assert_eq!(owner.report(&mut raw), Err(Error::NotReady));
    }
}

#[test]
fn predecessor_custody_is_bound_to_its_effective_interval() {
    let mut expired_during_action = owner();
    install_predecessor(&mut expired_during_action, 8, PREVIOUS_UNTIL);
    let next = fill(&mut expired_during_action, 2, 8, SWITCH - 1);
    expired_during_action
        .accept(&work(2, &action(64)), 1, UNTIL, SWITCH, || Ok(()))
        .unwrap();
    expired_during_action
        .send(
            SENDER,
            next,
            b"previous lease ended",
            PREVIOUS_UNTIL,
            || Ok(()),
        )
        .unwrap();
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(expired_during_action.report(&mut raw), Err(Error::NotReady));

    let mut expired_before_action = owner();
    install_predecessor(&mut expired_before_action, 8, SWITCH - 2);
    let next = fill(&mut expired_before_action, 2, 8, SWITCH - 1);
    expired_before_action
        .accept(&work(2, &action(64)), 1, UNTIL, SWITCH, || Ok(()))
        .unwrap();
    // The effective predecessor at installation was the default 32 slots.
    expired_before_action
        .send(
            SENDER,
            next,
            b"still within baseline",
            SWITCH + 1,
            || Ok(()),
        )
        .unwrap();
    assert_eq!(expired_before_action.report(&mut raw), Err(Error::NotReady));
}

#[test]
fn default_to_growth_receipt_survives_expiry_fifo_and_credit_release() {
    let mut owner = owner();
    let next = fill(&mut owner, 1, 32, 10);
    assert_eq!(
        owner.send(SENDER, next, b"fresh", 10, || Ok(())),
        Err(Error::NotReady)
    );
    let payload = action(64);
    let approved = work(1, &payload);
    owner.accept(&approved, 0, 100, 11, || Ok(())).unwrap();
    let mut raw = [0; MAX_APPLY_REPORT_BYTES];
    owner
        .send(SENDER, 32, &32u64.to_le_bytes(), 12, || Ok(()))
        .unwrap();
    assert_eq!(owner.report(&mut raw), Err(Error::NotReady));
    owner.send(SENDER, next, b"fresh", 13, || Ok(())).unwrap();
    let size = owner.report(&mut raw).unwrap();
    let receipt = ApplyReportV1::decode(&raw[..size]).unwrap();
    assert!(approved.matches_report(receipt));
    assert_eq!(
        (receipt.state, receipt.completed_ns),
        (ActionStatus::Applied, 13)
    );
    assert_eq!(owner.expire(100, || panic!()), Err(Error::Busy));
    assert_eq!(
        owner.send(SENDER, next + 1, b"fallback full", 100, || Ok(())),
        Err(Error::NotReady)
    );

    let mut time = 101;
    let mut credits_released = 0;
    for first in (1..=next).step_by(4) {
        let batch = owner.start_batch(time).unwrap().unwrap();
        let last = (first + 3).min(next);
        for seq in first..=last {
            let ticket = owner
                .reserve(batch, RECEIVER, seq, time, || Ok(()), || Ok(()))
                .unwrap();
            owner
                .finish_copy(batch, ticket, time, |message| {
                    assert_eq!(message.request_id(), seq);
                    Ok(())
                })
                .unwrap();
            owner
                .ack(
                    batch,
                    RECEIVER,
                    seq,
                    time,
                    || Ok(()),
                    || {
                        credits_released += 1;
                        Ok(())
                    },
                )
                .unwrap();
            time += 1;
        }
        assert_eq!(owner.end_batch(batch, time), Ok((last - first + 1) as u8));
    }
    assert_eq!(credits_released, 33);
    assert_eq!(owner.pending(), 0);
    assert_eq!(owner.start_batch(time), Ok(None));
    let mut after = [0; MAX_APPLY_REPORT_BYTES];
    assert_eq!(owner.report(&mut after), Ok(size));
    assert_eq!(after, raw);
    assert_eq!(
        owner.retire(&receipt, || Err(Error::Denied)),
        Err(Error::Denied)
    );
    assert_eq!(owner.report(&mut after), Ok(size));
    owner.retire(&receipt, || Ok(())).unwrap();
    owner
        .accept(&work(2, &action(32)), 1, time + 100, time, || Ok(()))
        .unwrap();
}
