//! Host-model tests for the additive independent recovery pool candidate.
//!
//! These are pure model tests: no QEMU, native scheduler, independent oracle,
//! formal profile freeze or gate result is claimed. The canonical
//! REF-A53-QEMU-4 candidate artifact is unchanged; the split is a separate
//! candidate-only partition used to exercise the recovery-pool model.

use super::super::domain_budget::DomainBudget;
use super::super::reference_profile::{
    REF_A53_ACCOUNTING_PERIOD_NS, REF_A53_CPU_GENERATION, REF_A53_ORDINARY_SUBJECT_PARALLEL,
    REF_A53_ORDINARY_SUBJECT_QUOTA_NS, REF_A53_OWNER_EPOCH_ID, REF_A53_PROFILE_DIGEST,
    REF_A53_RECOVERY_CPU_RESERVE_NS, REF_A53_RECOVERY_PARALLEL, REF_A53_SUBJECT,
    REF_A53_SUBJECT_QUOTA_NS, REF_A53_TIMEBASE_ID, REF_A53_TOTAL_PARALLEL, reference_a53_qemu4,
    reference_a53_recovery_split_checked,
};
use super::super::{Cadence, Error, GrantKey, GrantRegistry, Limit};
use super::RecoveryPool;
use crate::control_plane::Identity;
use crate::v0302::time::Instant;
use crate::v0302::topology::CpuRef;
use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;

const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const STANDALONE_PERIOD_NS: u64 = 1_000;

fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn limit(cpu_ns: u64, parallel: usize) -> Limit {
    Limit { cpu_ns, parallel }
}

fn cadence(period_ns: u64) -> Cadence {
    Cadence {
        timebase: EPOCH,
        anchor_ns: 0,
        period_ns: NonZeroU64::new(period_ns).unwrap(),
    }
}

fn at(now_ns: u64) -> Instant {
    Instant {
        timebase: EPOCH,
        time: TimeNs(now_ns),
    }
}

fn cpu(id: u64) -> CpuRef {
    CpuRef::new(id, EPOCH)
}

fn grant_key() -> GrantKey {
    GrantKey {
        boot_epoch: EPOCH,
        grant: identity(1),
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    }
}

/// Small checked partition used by the standalone model tests:
/// parent 1000/2 = ordinary 600/1 + recovery 400/1 in a 1000 ns period.
fn split_pool() -> RecoveryPool<2> {
    RecoveryPool::new(
        cadence(STANDALONE_PERIOD_NS),
        limit(1_000, 2),
        limit(600, 1),
        limit(400, 1),
        at(0),
    )
    .unwrap()
}

fn snapshot(pool: &RecoveryPool<2>) -> (u64, u64, usize, u128, usize) {
    (
        pool.consumed_ns(),
        pool.held_ns(),
        pool.permits_in_use(),
        pool.lifetime_charged_ns(),
        pool.outstanding_turns(),
    )
}

#[test]
fn recovery_pool_reserve_consume_deny_and_exhaustion() {
    let mut pool = split_pool();
    assert!(pool.audit().is_ok());
    assert_eq!(pool.parent_total_limit(), limit(1_000, 2));
    assert_eq!(pool.ordinary_limit(), limit(600, 1));
    assert_eq!(pool.recovery_limit(), limit(400, 1));
    assert_eq!(pool.available_ns(), 400);
    assert_eq!(pool.window_start_ns(), 0);
    assert_eq!(pool.window_end_ns(), STANDALONE_PERIOD_NS);

    let turn = pool.reserve_exact(at(0), 300).unwrap();
    assert_eq!(turn.reserved_ns(), 300);
    assert_eq!(turn.deadline(), at(300));
    assert_eq!(turn.ledger_id(), pool.ledger_id());
    assert_eq!(pool.held_ns(), 300);
    assert_eq!(pool.consumed_ns(), 0);
    assert_eq!(pool.permits_in_use(), 1);
    assert_eq!(pool.available_ns(), 100);
    assert_eq!(pool.outstanding_turns(), 1);
    assert!(pool.audit().is_ok());

    // Only one recovery permit exists: a second reservation is denied by
    // both admission entry points and changes nothing.
    let before = snapshot(&pool);
    assert_eq!(pool.reserve_exact(at(0), 1), Err(Error::Capacity));
    assert_eq!(pool.reserve(at(0), 1), Err(Error::Capacity));
    assert_eq!(snapshot(&pool), before);
    assert!(pool.audit().is_ok());

    // Consuming part of the reservation releases the unused held credit and
    // charges only the used part exactly once.
    pool.consume(turn, 250).unwrap();
    assert_eq!(pool.consumed_ns(), 250);
    assert_eq!(pool.held_ns(), 0);
    assert_eq!(pool.permits_in_use(), 0);
    assert_eq!(pool.lifetime_charged_ns(), 250);
    assert_eq!(pool.available_ns(), 150);
    assert_eq!(pool.outstanding_turns(), 0);
    assert_eq!(pool.consume(turn, 0), Err(Error::Stale));
    assert_eq!(pool.release(turn), Err(Error::Stale));
    assert!(pool.audit().is_ok());

    // Exhaust the reserve exactly; any further request is denied without
    // changing the consumed account.
    let turn = pool.reserve_exact(at(0), 150).unwrap();
    pool.consume(turn, 150).unwrap();
    assert_eq!(pool.consumed_ns(), 400);
    assert_eq!(pool.available_ns(), 0);
    assert_eq!(pool.lifetime_charged_ns(), 400);
    let before = snapshot(&pool);
    assert_eq!(pool.reserve_exact(at(0), 1), Err(Error::Capacity));
    assert_eq!(pool.reserve(at(0), 1), Err(Error::Capacity));
    assert_eq!(snapshot(&pool), before);
    assert!(pool.audit().is_ok());
}

#[test]
fn recovery_pool_partial_grant_and_overrun_are_checked() {
    let mut pool = split_pool();
    // A huge request cannot wrap or borrow: reserve grants only the remaining
    // recovery credit, and it is capped by the remaining window too.
    let turn = pool.reserve(at(900), u64::MAX).unwrap();
    assert_eq!(turn.reserved_ns(), 100);
    assert_eq!(pool.held_ns(), 100);
    assert_eq!(pool.available_ns(), 300);
    assert_eq!(pool.window_end_ns(), STANDALONE_PERIOD_NS);
    assert!(pool.audit().is_ok());

    // The minimal model refuses an overrun instead of charging it silently:
    // the reservation and every counter stay unchanged after the refusal.
    let before = snapshot(&pool);
    assert_eq!(pool.consume(turn, 101), Err(Error::Capacity));
    assert_eq!(snapshot(&pool), before);
    assert!(pool.audit().is_ok());
    pool.consume(turn, 100).unwrap();
    assert_eq!(pool.consumed_ns(), 100);
    assert_eq!(pool.held_ns(), 0);

    // An exact request larger than any recoverable amount is denied without
    // advancing the clock or touching the turn slots.
    let before = snapshot(&pool);
    assert_eq!(pool.reserve_exact(at(900), u64::MAX), Err(Error::Capacity));
    assert_eq!(snapshot(&pool), before);
    assert!(pool.audit().is_ok());
}

#[test]
fn recovery_pool_release_and_rollover() {
    let mut pool = split_pool();
    let turn = pool.reserve_exact(at(0), 300).unwrap();
    assert_eq!(pool.available_ns(), 100);
    pool.release(turn).unwrap();
    assert_eq!(pool.consumed_ns(), 0);
    assert_eq!(pool.held_ns(), 0);
    assert_eq!(pool.permits_in_use(), 0);
    assert_eq!(pool.lifetime_charged_ns(), 0);
    assert_eq!(pool.available_ns(), 400);
    assert!(pool.audit().is_ok());

    // Rollover is refused while a reservation is held, and it does not move
    // the window or clear the held reservation.
    let turn = pool.reserve_exact(at(0), 300).unwrap();
    assert_eq!(pool.roll_window(at(STANDALONE_PERIOD_NS)), Err(Error::Busy));
    assert_eq!(pool.window_start_ns(), 0);
    assert_eq!(pool.held_ns(), 300);
    assert!(pool.audit().is_ok());
    pool.consume(turn, 300).unwrap();

    assert_eq!(pool.roll_window(at(STANDALONE_PERIOD_NS)), Ok(()));
    assert_eq!(pool.window_start_ns(), STANDALONE_PERIOD_NS);
    assert_eq!(pool.window_end_ns(), 2 * STANDALONE_PERIOD_NS);
    assert_eq!(pool.consumed_ns(), 0);
    // Lifetime charged time survives rollover; the per-window charge resets.
    assert_eq!(pool.lifetime_charged_ns(), 300);
    assert_eq!(pool.available_ns(), 400);
    assert!(pool.audit().is_ok());

    let turn = pool.reserve_exact(at(STANDALONE_PERIOD_NS), 400).unwrap();
    pool.consume(turn, 400).unwrap();
    assert_eq!(pool.consumed_ns(), 400);
    assert_eq!(pool.lifetime_charged_ns(), 700);
    assert_eq!(
        pool.reserve_exact(at(STANDALONE_PERIOD_NS), 1),
        Err(Error::Capacity)
    );

    // The ledger clock never runs backwards.
    assert_eq!(pool.roll_window(at(500)), Err(Error::Clock));
    assert!(pool.audit().is_ok());
}

#[test]
fn recovery_pool_rejects_partitions_outside_the_parent_total() {
    // Recovery + ordinary exceeds the parent cpu time: rejected as Invalid.
    assert_eq!(
        RecoveryPool::<2>::new(
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 2),
            limit(700, 1),
            limit(400, 1),
            at(0),
        )
        .err(),
        Some(Error::Invalid)
    );
    // Parallel split does not add up to the parent permits.
    assert_eq!(
        RecoveryPool::<2>::new(
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 2),
            limit(600, 1),
            limit(400, 2),
            at(0),
        )
        .err(),
        Some(Error::Invalid)
    );
    // A zero recovery reserve is not a pool.
    assert_eq!(
        RecoveryPool::<2>::new(
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 2),
            limit(1_000, 2),
            limit(0, 0),
            at(0),
        )
        .err(),
        Some(Error::Invalid)
    );
    // The recovery limit itself must fit the period for its permits.
    assert_eq!(
        RecoveryPool::<1>::new(
            cadence(STANDALONE_PERIOD_NS),
            limit(3_000, 3),
            limit(1_500, 2),
            limit(1_500, 1),
            at(0),
        )
        .err(),
        Some(Error::Invalid)
    );
    // More in-flight recovery permits than TURNS slots is refused.
    assert_eq!(
        RecoveryPool::<0>::new(
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 2),
            limit(600, 1),
            limit(400, 1),
            at(0),
        )
        .err(),
        Some(Error::Invalid)
    );
}

#[test]
fn recovery_pool_never_borrows_the_ordinary_subject_quota() {
    // Same Q = O + R partition in a real DomainBudget: Q=1000/2, O=600/1,
    // R=400/1, two CPUs with 600 and 400 ns of supply.
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let mut ledger: DomainBudget<2, 1, 2> = grants
        .register_domain::<2, 1, 2>(
            grant_key(),
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 2),
            EPOCH,
            at(0),
        )
        .unwrap();
    ledger.register_cpu(cpu(1), 600, 0).unwrap();
    ledger.register_cpu(cpu(2), 400, 0).unwrap();
    let s1 = identity(10);
    ledger.delegate_subject(s1, limit(600, 1)).unwrap();
    assert_eq!(ledger.delegated_limit().unwrap(), limit(600, 1));
    assert_eq!(ledger.undelegated_limit(), limit(400, 1));
    assert!(ledger.audit().is_ok());

    let token = ledger.seal_recovery_remainder().unwrap();
    assert_eq!(token.parent_total_limit(), limit(1_000, 2));
    assert_eq!(token.ordinary_limit(), limit(600, 1));
    assert_eq!(token.recovery_limit(), limit(400, 1));
    assert!(ledger.recovery_remainder_sealed());
    assert_eq!(
        ledger.seal_recovery_remainder().err(),
        Some(Error::Conflict)
    );

    // Once sealed, the remaining parent credit can no longer be delegated to
    // an ordinary subject: no second, ordinary consumer of the same 400 ns.
    assert_eq!(
        ledger.delegate_subject(identity(11), limit(1, 1)),
        Err(Error::Busy)
    );
    assert_eq!(ledger.undelegated_limit(), limit(400, 1));

    let mut pool = RecoveryPool::<2>::from_sealed(token, at(0)).unwrap();
    assert_eq!(pool.parent_total_limit(), limit(1_000, 2));
    assert_eq!(pool.ordinary_limit(), limit(600, 1));
    assert_eq!(pool.recovery_limit(), limit(400, 1));
    assert!(pool.audit_against(&ledger).is_ok());

    // Ordinary side holds its full 600 ns quota on CPU1.
    let ordinary_turn = ledger.reserve_exact(s1, cpu(1), at(0), 600).unwrap();
    assert_eq!(ordinary_turn.reserved_ns(), 600);
    assert_eq!(ledger.subject_account(s1).unwrap().available_ns(), 0);
    assert!(pool.audit_against(&ledger).is_ok());

    // Recovery still owns its full 8 ms-equivalent slice: it is not reduced
    // by the ordinary subject's charge and it cannot take more than its own
    // limit. 600 + 400 == 1000 parent total.
    let recovery_turn = pool.reserve_exact(at(0), 400).unwrap();
    assert_eq!(recovery_turn.reserved_ns(), 400);
    assert_eq!(pool.available_ns(), 0);
    assert_eq!(ledger.window_accounted_ns().unwrap(), 600);
    assert_eq!(
        ledger.window_accounted_ns().unwrap() + u128::from(pool.held_ns()),
        1_000
    );
    assert!(pool.audit_against(&ledger).is_ok());

    // Both pools are at their own limit and at the parent total: neither may
    // borrow from the other. The ordinary subject has no quota left (and its
    // one permit is used), and the recovery pool has no credit left.
    let before = (
        ledger.window_accounted_ns().unwrap(),
        ledger.root_permits_in_use(),
        pool.consumed_ns(),
        pool.held_ns(),
        pool.permits_in_use(),
    );
    assert_eq!(
        ledger.reserve_exact(s1, cpu(2), at(0), 1),
        Err(Error::Capacity)
    );
    assert_eq!(pool.reserve_exact(at(0), 1), Err(Error::Capacity));
    assert_eq!(
        (
            ledger.window_accounted_ns().unwrap(),
            ledger.root_permits_in_use(),
            pool.consumed_ns(),
            pool.held_ns(),
            pool.permits_in_use(),
        ),
        before
    );
    assert!(pool.audit_against(&ledger).is_ok());

    // Consuming the recovery reservation keeps the combined charge at the
    // parent total, and releasing the ordinary reservation restores only the
    // ordinary credit; recovery stays accounted separately.
    pool.consume(recovery_turn, 400).unwrap();
    assert_eq!(pool.consumed_ns(), 400);
    assert!(pool.audit_against(&ledger).is_ok());
    ledger.cancel(ordinary_turn, cpu(1)).unwrap();
    assert_eq!(ledger.window_accounted_ns().unwrap(), 0);
    assert_eq!(pool.consumed_ns(), 400);
    assert!(pool.audit_against(&ledger).is_ok());
}

#[test]
fn recovery_pool_reference_split_binds_the_8ms_reserve() {
    assert_eq!(REF_A53_RECOVERY_CPU_RESERVE_NS, 8_000_000);
    assert_eq!(REF_A53_ACCOUNTING_PERIOD_NS, 100_000_000);
    assert_eq!(REF_A53_TOTAL_PARALLEL, 4);
    assert_eq!(REF_A53_SUBJECT_QUOTA_NS, 70_000_000);
    assert_eq!(REF_A53_ORDINARY_SUBJECT_QUOTA_NS, 62_000_000);
    assert_eq!(REF_A53_ORDINARY_SUBJECT_PARALLEL, 3);
    assert_eq!(REF_A53_RECOVERY_PARALLEL, 1);
    assert_eq!(
        REF_A53_ORDINARY_SUBJECT_QUOTA_NS + REF_A53_RECOVERY_CPU_RESERVE_NS,
        70_000_000
    );
    assert_eq!(
        REF_A53_ORDINARY_SUBJECT_PARALLEL + REF_A53_RECOVERY_PARALLEL,
        REF_A53_TOTAL_PARALLEL
    );
    assert_eq!(REF_A53_ORDINARY_SUBJECT_QUOTA_NS, 70_000_000 - 8_000_000);

    let split = reference_a53_recovery_split_checked().unwrap();
    assert_eq!(split.parent_total_limit(), limit(70_000_000, 4));
    assert_eq!(split.ordinary_limit(), limit(62_000_000, 3));
    assert_eq!(split.recovery_limit(), limit(8_000_000, 1));
    assert_eq!(
        split.recovery_limit().cpu_ns,
        REF_A53_RECOVERY_CPU_RESERVE_NS
    );

    // The original candidate deployment is unchanged: one subject still owns
    // the full parent total and binds the canonical candidate digest.
    let original = reference_a53_qemu4();
    assert_eq!(original.total(), limit(70_000_000, 4));
    assert_eq!(original.subjects().len(), 1);
    assert_eq!(original.subjects()[0].limit, limit(70_000_000, 4));
    assert_eq!(original.profile_digest(), REF_A53_PROFILE_DIGEST);
    assert_eq!(
        original.subjects()[0].limit,
        limit(REF_A53_SUBJECT_QUOTA_NS, REF_A53_TOTAL_PARALLEL)
    );

    // Install the additive split into a real DomainBudget and carve the
    // 8 ms reserve out of its undelegated parent remainder.
    let epoch = NonZeroU64::new(REF_A53_OWNER_EPOCH_ID).unwrap();
    let timebase = NonZeroU64::new(REF_A53_TIMEBASE_ID).unwrap();
    let now = Instant {
        timebase,
        time: TimeNs(0),
    };
    let key = GrantKey {
        boot_epoch: epoch,
        grant: Identity {
            id: 77,
            generation: 1,
        },
        config_epoch: epoch,
        authority_epoch: epoch,
    };
    let mut grants = GrantRegistry::<1>::new(epoch);
    let mut ledger: DomainBudget<4, 1, 4> = grants
        .register_domain::<4, 1, 4>(
            key,
            original.cadence(),
            split.parent_total_limit(),
            original.owner_epoch(),
            now,
        )
        .unwrap();
    for supply in original.cpus().iter() {
        ledger
            .register_cpu(supply.cpu, supply.supply_ns, supply.system_reserve_ns)
            .unwrap();
        assert_eq!(supply.cpu.generation().get(), REF_A53_CPU_GENERATION);
    }
    ledger
        .delegate_subject(REF_A53_SUBJECT, split.ordinary_limit())
        .unwrap();
    assert_eq!(ledger.delegated_limit().unwrap(), split.ordinary_limit());
    assert_eq!(ledger.undelegated_limit(), split.recovery_limit());
    assert_eq!(
        ledger.subject_account(REF_A53_SUBJECT).unwrap().limit,
        split.ordinary_limit()
    );
    assert!(ledger.audit().is_ok());

    let token = ledger.seal_recovery_remainder().unwrap();
    let pool = RecoveryPool::<4>::from_sealed(token, now).unwrap();
    assert_eq!(
        pool.recovery_limit().cpu_ns,
        REF_A53_RECOVERY_CPU_RESERVE_NS
    );
    assert_eq!(pool.recovery_limit(), split.recovery_limit());
    assert_eq!(pool.parent_total_limit(), split.parent_total_limit());
    assert_eq!(pool.ordinary_limit(), split.ordinary_limit());
    assert_eq!(pool.cadence().period_ns.get(), REF_A53_ACCOUNTING_PERIOD_NS);
    assert!(pool.audit_against(&ledger).is_ok());
}

#[test]
fn sealing_requires_a_nonzero_undelegated_remainder() {
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let mut ledger: DomainBudget<1, 1, 1> = grants
        .register_domain::<1, 1, 1>(
            grant_key(),
            cadence(STANDALONE_PERIOD_NS),
            limit(1_000, 1),
            EPOCH,
            at(0),
        )
        .unwrap();
    ledger.register_cpu(cpu(1), 1_000, 0).unwrap();
    ledger
        .delegate_subject(identity(10), limit(1_000, 1))
        .unwrap();
    assert_eq!(ledger.undelegated_limit(), limit(0, 0));
    assert_eq!(ledger.seal_recovery_remainder().err(), Some(Error::Invalid));
    assert!(!ledger.recovery_remainder_sealed());
    assert!(ledger.audit().is_ok());
}

#[test]
fn a_matching_partition_cannot_substitute_for_the_sealing_ledger() {
    let pair = || {
        let mut grants = GrantRegistry::<1>::new(EPOCH);
        let mut ledger: DomainBudget<2, 1, 2> = grants
            .register_domain::<2, 1, 2>(
                grant_key(),
                cadence(STANDALONE_PERIOD_NS),
                limit(1_000, 2),
                EPOCH,
                at(0),
            )
            .unwrap();
        ledger.register_cpu(cpu(1), 600, 0).unwrap();
        ledger.register_cpu(cpu(2), 400, 0).unwrap();
        let s1 = identity(10);
        ledger.delegate_subject(s1, limit(600, 1)).unwrap();
        assert_eq!(ledger.delegated_limit().unwrap(), limit(600, 1));
        assert_eq!(ledger.undelegated_limit(), limit(400, 1));
        assert!(ledger.audit().is_ok());

        let pool = RecoveryPool::<2>::from_sealed(ledger.seal_recovery_remainder().unwrap(), at(0))
            .unwrap();
        (ledger, pool)
    };
    let (parent, pool) = pair();
    let (other, another) = pair();
    assert_eq!(pool.audit_against(&parent), Ok(()));
    assert_eq!(pool.audit_against(&other), Err(Error::Invalid));
    assert_eq!(another.check_parent(&parent), Err(Error::Invalid));
    assert_eq!(split_pool().audit_against(&parent), Err(Error::Invalid));
}
