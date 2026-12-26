use super::{Scheduler, recovery};
// Compile the production mailbox and paid peer consumer. Only the architectural
// stop, PMU and qualification samples below are supplied by the host.
#[allow(unexpected_cfgs, dead_code)]
#[path = "../../../../kernel/src/arch/aarch64/production/signed_business/settlement/mailbox.rs"]
mod mailbox;
#[path = "../../../../kernel/src/arch/aarch64/production/signed_business/settlement/peer.rs"]
mod peer;
use cyxia_prototype::domains::tasks::Dispatch;

#[derive(Clone, Copy)]
struct Request {
    dispatch: Dispatch,
    domain_stop: Option<u64>,
}

type Receipt = Dispatch;
const QUOTA: peer::Envelope = peer::Envelope {
    cpu_ns: 100,
    wall_ns: 100,
};

fn apply(scheduler: &mut Scheduler, request: Request) -> Receipt {
    recovery::settle_ordinary(scheduler, request.dispatch, request.domain_stop.unwrap());
    request.dispatch
}

type Slot = mailbox::Mailbox<Request, Receipt>;

fn pending(stale: bool) -> (Scheduler, Slot, Dispatch) {
    let mut scheduler = recovery::fixture();
    scheduler
        .stage_domain_start(0, recovery::sample(0, 0))
        .unwrap();
    let dispatch = scheduler
        .dispatch(0, recovery::layout(), 1, 200)
        .unwrap()
        .unwrap();
    let slot = Slot::new();
    slot.publish(
        mailbox::Key {
            generation: dispatch.core_generation,
            sequence: dispatch.sequence + u64::from(stale),
        },
        Request {
            dispatch,
            domain_stop: Some(50),
        },
    )
    .unwrap();
    (scheduler, slot, dispatch)
}

fn attempt<'a>(
    scheduler: &mut Scheduler,
    slot: &'a Slot,
    eligible: impl FnMut() -> Option<(usize, u64)>,
    actual: u64,
) -> Result<Option<mailbox::Applied<'a, Request, Receipt>>, cyxia_prototype::domains::Error> {
    let mut cpu = [0, actual].into_iter();
    peer::recover(
        scheduler,
        0,
        slot,
        QUOTA,
        eligible,
        || 51,
        || cpu.next().unwrap(),
    )
}

#[test]
fn idle_peer_pays_from_the_sealed_reserve_and_cannot_replay_a_late_receipt() {
    let (mut scheduler, slot, dispatch) = pending(false);
    let applied = attempt(&mut scheduler, &slot, || Some((1, 1)), 12)
        .unwrap()
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(50));
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 12);
    assert!(slot.take().is_none());
    assert!(
        attempt(&mut scheduler, &slot, || Some((1, 1)), 12)
            .unwrap()
            .is_none()
    );
    applied.complete().unwrap();
    assert_eq!(slot.take(), Some(dispatch));
    assert!(slot.take().is_none());
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 12);
    scheduler.audit_recovery_pool().unwrap();
}

#[test]
fn rejected_peer_preserves_pending_and_pays_for_revalidation() {
    let (mut scheduler, slot, dispatch) = pending(false);
    for candidate in [None, Some((0, 1)), Some((1, 2)), Some((7, 1))] {
        assert!(
            attempt(&mut scheduler, &slot, || candidate, 12)
                .unwrap()
                .is_none()
        );
    }
    assert!(slot.pending());
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 0);
    let mut samples = [Some((1, 1)), None].into_iter();
    assert!(
        attempt(&mut scheduler, &slot, || samples.next().unwrap(), 7)
            .unwrap()
            .is_none()
    );
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 7);
    let held = scheduler.reserve_recovery(1, 1, 51, 300).unwrap();
    assert!(
        attempt(&mut scheduler, &slot, || Some((1, 1)), 12)
            .unwrap()
            .is_none()
    );
    scheduler.consume_recovery(held, 1, 1, 300).unwrap();
    assert!(
        attempt(&mut scheduler, &slot, || Some((1, 1)), 12)
            .unwrap()
            .is_none()
    );
    assert!(slot.pending());
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 307);
}

#[test]
fn failed_peer_retains_the_only_claim_or_applied_record() {
    for (stale, actual) in [(true, 12), (false, 101), (false, 0)] {
        let (mut scheduler, slot, dispatch) = pending(stale);
        assert!(attempt(&mut scheduler, &slot, || Some((1, 1)), actual).is_err());
        assert!(slot.occupied());
        assert!(!slot.pending());
        assert!(slot.take().is_none());
        assert_eq!(scheduler.active(0), stale.then_some(dispatch));
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 100);
    }
}

#[path = "../../../../kernel/src/arch/aarch64/production/role_loader/retirement.rs"]
mod retirement;
use retirement::Retirement;

#[test]
fn stopped_role_is_returned_only_after_the_peer_turn_settles() {
    let mut scheduler = recovery::fixture();
    let role = Retirement::new();
    assert!(!role.offer(0));
    assert!(role.offer(7));
    assert!(!role.offer(8));
    let mut cpu = [7, 17].into_iter();
    peer::retire(
        &mut scheduler,
        QUOTA,
        || Some((1, 1)),
        || 51,
        || cpu.next().unwrap(),
        |pay| {
            let owner = role.claim().unwrap();
            assert_eq!(owner.generation, 7);
            assert!(!role.local());
            assert!(role.claim().is_none());
            assert!(!role.acknowledge(7));
            assert!(pay());
            owner.complete();
            true
        },
    )
    .unwrap();
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 10);
    assert!(!role.acknowledge(6));
    assert!(role.acknowledge(7));
    assert!(role.local());
    assert!(!role.offer(7));
    assert!(role.offer(8));
    assert!(!role.acknowledge(7));
}

#[test]
fn stopped_role_with_no_worker_or_expired_eligibility_can_be_reclaimed_once() {
    let mut scheduler = recovery::fixture();
    let role = Retirement::new();
    assert!(role.offer(9));
    let mut cpu = [1, 4].into_iter();
    for candidate in [None, Some((1, 1))] {
        let mut checks = [candidate, None].into_iter();
        peer::retire(
            &mut scheduler,
            QUOTA,
            || checks.next().unwrap(),
            || 51,
            || cpu.next().unwrap(),
            |_| panic!("denied worker must not disconnect a stopped root"),
        )
        .unwrap();
        assert!(role.offered());
    }
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 3);
    let original = role.claim().unwrap();
    assert_eq!(original.generation, 9);
    assert!(role.claim().is_none());
    original.complete();
    assert!(role.acknowledge(9));
    assert!(!role.acknowledge(9));
    assert!(role.local());
}

#[test]
fn stopped_role_unknown_or_excess_cost_keeps_the_generation_fenced() {
    for cost in [0, 101] {
        let mut scheduler = recovery::fixture();
        let role = Retirement::new();
        assert!(role.offer(9));
        let mut cpu = [0, cost].into_iter();
        assert!(
            peer::retire(
                &mut scheduler,
                QUOTA,
                || Some((1, 1)),
                || 51,
                || cpu.next().unwrap(),
                |pay| {
                    let _writer = role.claim().unwrap();
                    pay()
                },
            )
            .is_err()
        );
        assert!(!role.acknowledge(9));
        assert!(!role.local());
        assert!(!role.offered());
        assert!(role.claim().is_none());
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 100);
    }
}

#[test]
fn peer_reserves_wall_headroom_but_enforces_the_smaller_execution_cap() {
    for (actual, finished, allowed) in [(40, 201, true), (101, 201, false), (40, 252, false)] {
        let (mut scheduler, slot, _) = pending(false);
        let mut wall = [51, 61, finished].into_iter();
        let mut cpu = [0, actual].into_iter();
        let result = peer::recover(
            &mut scheduler,
            0,
            &slot,
            peer::Envelope {
                cpu_ns: 100,
                wall_ns: 200,
            },
            || Some((1, 1)),
            || wall.next().unwrap(),
            || cpu.next().unwrap(),
        );
        if allowed {
            result.unwrap().unwrap().complete().unwrap();
            assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), actual);
            assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
            assert!(slot.take().is_some());
        } else {
            assert!(result.is_err());
            assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 200);
            assert!(slot.take().is_none());
        }
    }
}

#[test]
fn peer_expiry_before_claim_charges_observation_without_losing_custody() {
    let (mut scheduler, slot, dispatch) = pending(false);
    let mut cpu = [0, 12].into_iter();
    let mut wall = [51, 173, 175].into_iter();
    let attempt = peer::recover(
        &mut scheduler,
        0,
        &slot,
        QUOTA,
        || Some((1, 1)),
        || wall.next().unwrap(),
        || cpu.next().unwrap(),
    )
    .unwrap();
    assert!(attempt.is_none());
    assert!(slot.pending());
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 12);
    assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
}
