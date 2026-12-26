//! Default-path regression plus feature-only host checks for the additive
//! `Scheduler` independent recovery-pool entry point.
//!
//! These are host model checks. They do not run recovery work through the
//! existing GENERAL dispatch path (that path still never selects recovery),
//! do not exercise native timing and do not close any G1/G2 gate.

use cyxia_prototype::domains::ObjectKey;
use cyxia_prototype::domains::tasks::{CpuLayout, RunState, Scheduler, ThreadSpec};

fn default_layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b1,
        healthy_mask: 0b1,
        generation: 1,
    }
}

fn default_object(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 11 }
}

#[test]
fn default_scheduler_without_domain_or_recovery_keeps_its_local_path() {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(default_object(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: default_object(256),
                group: default_object(900),
                cpu: 0,
                allowed_mask: 0b1,
                minimum_ns: 0,
                budget_ns: 10_000_000,
            },
            default_layout(),
            0,
        )
        .unwrap();
    let dispatch = scheduler
        .dispatch(0, default_layout(), 1, 2_000_000)
        .unwrap()
        .unwrap();
    scheduler
        .settle_dispatch(dispatch, 1_000_000, RunState::Runnable, 1_000_001, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_000_000));
}

#[cfg(feature = "unified-cpu-pool")]
mod recovery {
    use super::*;
    use core::num::NonZeroU64;
    use cyxia_contracts::TimeNs;
    use cyxia_kernel_core::control_plane::Identity;
    use cyxia_kernel_core::v0302::budget::reference_profile::{
        REF_A53_CPU_GENERATION, REF_A53_SUBJECT, reference_a53_qemu4,
    };
    use cyxia_kernel_core::v0302::budget::{
        Cadence, Error as BudgetError, GrantKey, GrantRegistry, Interval, Limit,
    };
    use cyxia_kernel_core::v0302::time::{ExecutionSample, ExecutionTime, Instant};
    use cyxia_kernel_core::v0302::topology::CpuRef;
    use cyxia_prototype::domains::Error;
    use cyxia_prototype::domains::tasks::{
        BudgetProfile, DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS,
        SCHEDULER_RECOVERY_TURNS, SchedulingProfile,
    };

    const EPOCH: NonZeroU64 = NonZeroU64::MIN;
    const WINDOW_NS: u64 = 1_000;
    const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();
    const SUBJECT: Identity = Identity {
        id: 100,
        generation: 1,
    };
    fn at(ns: u64) -> Instant {
        Instant {
            timebase: EPOCH,
            time: TimeNs(ns),
        }
    }

    fn cpu_ref(id: u64) -> CpuRef {
        CpuRef::new(id, EPOCH)
    }

    fn cadence() -> Cadence {
        Cadence {
            timebase: EPOCH,
            anchor_ns: 0,
            period_ns: NonZeroU64::new(WINDOW_NS).unwrap(),
        }
    }

    fn profile() -> SchedulingProfile {
        SchedulingProfile::new(WINDOW_NS, BudgetProfile::new(100, 700).unwrap()).unwrap()
    }

    pub(super) fn layout() -> CpuLayout {
        CpuLayout {
            business_mask: 0b11,
            healthy_mask: 0b11,
            generation: EPOCH.get(),
        }
    }

    fn object(id: u64) -> ObjectKey {
        ObjectKey { id, generation: 11 }
    }

    fn grant_key(id: u64) -> GrantKey {
        GrantKey {
            boot_epoch: EPOCH,
            grant: Identity { id, generation: 1 },
            config_epoch: EPOCH,
            authority_epoch: EPOCH,
        }
    }

    pub(super) fn sample(cpu_id: u64, ticks: u64) -> ExecutionSample {
        ExecutionSample {
            cpu: cpu_ref(cpu_id),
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

    /// Q=1000/2, ordinary subject 600/1, sealed recovery 400/1, two CPU
    /// supplies of 900 each, one window of 1000 ns.
    pub(super) fn fixture() -> Scheduler {
        let mut grants = GrantRegistry::<4>::new(EPOCH);
        let mut budget = grants
            .register_domain::<DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS>(
                grant_key(1),
                cadence(),
                Limit {
                    cpu_ns: 1_000,
                    parallel: 2,
                },
                EPOCH,
                at(0),
            )
            .unwrap();
        for id in 0..2u64 {
            budget.register_cpu(cpu_ref(id), 900, 0).unwrap();
        }
        budget
            .delegate_subject(
                SUBJECT,
                Limit {
                    cpu_ns: 600,
                    parallel: 1,
                },
            )
            .unwrap();
        let pool = Scheduler::seal_scheduler_recovery_pool(&mut budget, at(0)).unwrap();
        let mut scheduler = Scheduler::new_with_domain_budget_and_recovery(
            profile(),
            cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
            budget,
            SUBJECT,
            pool,
        )
        .unwrap();
        scheduler.register_group(object(900)).unwrap();
        for (id, home) in [(256u64, 0u16), (257, 1)] {
            scheduler
                .admit(
                    ThreadSpec {
                        key: object(id),
                        group: object(900),
                        cpu: home,
                        allowed_mask: 0b11,
                        minimum_ns: 0,
                        budget_ns: 600,
                    },
                    layout(),
                    0,
                )
                .unwrap();
        }
        scheduler
    }

    pub(super) fn settle_ordinary(
        scheduler: &mut Scheduler,
        dispatch: cyxia_prototype::domains::tasks::Dispatch,
        actual_ns: u64,
    ) {
        let before = interval(
            u64::from(dispatch.cpu),
            dispatch.started_ns,
            dispatch.started_ns + actual_ns,
            actual_ns,
        );
        scheduler
            .stage_domain_measurement(dispatch, before, None)
            .unwrap();
        scheduler
            .settle_dispatch(
                dispatch,
                actual_ns,
                RunState::Runnable,
                dispatch.started_ns + actual_ns,
                true,
            )
            .unwrap();
    }

    #[test]
    fn default_scheduler_rejects_recovery_additions_without_changing_dispatch() {
        let mut scheduler = Scheduler::new();
        assert!(scheduler.recovery_pool().is_none());
        assert_eq!(scheduler.audit_recovery_pool(), Err(Error::Unsupported));
        assert_eq!(
            scheduler.reserve_recovery(0, EPOCH.get(), 0, 100),
            Err(Error::Unsupported)
        );
        assert_eq!(scheduler.roll_recovery_window(0), Err(Error::Unsupported));
        scheduler.register_group(object(900)).unwrap();
        scheduler
            .admit(
                ThreadSpec {
                    key: object(256),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b1,
                    minimum_ns: 0,
                    budget_ns: 10_000_000,
                },
                CpuLayout {
                    business_mask: 0b1,
                    healthy_mask: 0b1,
                    generation: 1,
                },
                0,
            )
            .unwrap();
        let dispatch = scheduler
            .dispatch(
                0,
                CpuLayout {
                    business_mask: 0b1,
                    healthy_mask: 0b1,
                    generation: 1,
                },
                1,
                2_000_000,
            )
            .unwrap()
            .unwrap();
        scheduler
            .complete(dispatch, 1_000_000, RunState::Runnable, 1_000_001)
            .unwrap();
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_000_000));
    }

    #[test]
    fn reference_split_seals_the_8ms_reserve_and_attaches_an_audited_pool() {
        assert_eq!(SCHEDULER_RECOVERY_TURNS, DOMAIN_SCHEDULER_TURNS);
        let original = reference_a53_qemu4();
        assert_eq!(original.subjects()[0].limit.cpu_ns, 70_000_000);
        assert_eq!(original.subjects().len(), 1);

        let mut grants = GrantRegistry::<1>::new(EPOCH);
        let (mut budget, pool) =
            Scheduler::reference_domain_budget_with_recovery(&mut grants, grant_key(2), at(0))
                .unwrap();
        assert_eq!(
            budget.total_limit(),
            Limit {
                cpu_ns: 70_000_000,
                parallel: 4
            }
        );
        assert_eq!(
            budget.delegated_limit().unwrap(),
            Limit {
                cpu_ns: 62_000_000,
                parallel: 3
            }
        );
        assert_eq!(
            budget.undelegated_limit(),
            Limit {
                cpu_ns: 8_000_000,
                parallel: 1
            }
        );
        assert!(budget.recovery_remainder_sealed());
        assert_eq!(
            pool.parent_total_limit(),
            Limit {
                cpu_ns: 70_000_000,
                parallel: 4
            }
        );
        assert_eq!(
            pool.ordinary_limit(),
            Limit {
                cpu_ns: 62_000_000,
                parallel: 3
            }
        );
        assert_eq!(
            pool.recovery_limit(),
            Limit {
                cpu_ns: 8_000_000,
                parallel: 1
            }
        );
        assert!(pool.audit_against(&budget).is_ok());
        // Sealing is one-shot: the remainder can never be delegated to an
        // ordinary subject after the recovery reserve is carved out.
        assert_eq!(
            budget.seal_recovery_remainder().err(),
            Some(BudgetError::Conflict)
        );

        let scheduler = Scheduler::new_with_domain_budget_and_recovery(
            SchedulingProfile::LEGACY,
            cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
            budget,
            REF_A53_SUBJECT,
            pool,
        )
        .unwrap();
        assert_eq!(scheduler.domain_subject(), Some(REF_A53_SUBJECT));
        assert_eq!(
            scheduler.recovery_pool().unwrap().recovery_limit().cpu_ns,
            8_000_000
        );
        assert!(scheduler.audit_recovery_pool().is_ok());
        // The reference path binds the candidate CPU generation by default.
        assert!(
            scheduler
                .domain_budget()
                .unwrap()
                .cpu_account(cpu_ref(0))
                .is_ok()
        );
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .cpu_account(cpu_ref(0))
                .unwrap()
                .cpu
                .generation()
                .get(),
            REF_A53_CPU_GENERATION
        );
    }

    #[test]
    fn reference_split_rebinds_the_live_cpu_generation() {
        let mut grants = GrantRegistry::<1>::new(EPOCH);
        let live = NonZeroU64::new(7).unwrap();
        let (budget, pool) = Scheduler::reference_domain_budget_with_recovery_and_cpu_generation(
            &mut grants,
            grant_key(3),
            at(0),
            live,
        )
        .unwrap();
        assert!(budget.cpu_account(CpuRef::new(0, live)).is_ok());
        assert_eq!(
            budget.cpu_account(cpu_ref(0)).err(),
            Some(BudgetError::Stale)
        );
        assert!(pool.audit_against(&budget).is_ok());
        let mut scheduler = Scheduler::new_with_domain_budget_and_recovery(
            SchedulingProfile::LEGACY,
            cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
            budget,
            REF_A53_SUBJECT,
            pool,
        )
        .unwrap();
        assert_eq!(
            scheduler.reserve_recovery(0, EPOCH.get(), 1, 8_000_000),
            Err(Error::Stale)
        );
        let reservation = scheduler
            .reserve_recovery(0, live.get(), 1, 8_000_000)
            .unwrap();
        assert_eq!(reservation.core_generation(), 7);
        assert_eq!(
            scheduler.consume_recovery(reservation, 0, live.get(), 8_000_000),
            Ok(())
        );
        assert!(scheduler.audit_recovery_pool().is_ok());
    }

    #[test]
    fn recovery_reservation_occupies_the_cpu_and_rejects_wrong_identity_or_repeat() {
        let mut scheduler = fixture();

        // Wrong generation / over-limit reservation is refused before any
        // credit is issued.
        assert_eq!(scheduler.reserve_recovery(0, 2, 1, 100), Err(Error::Stale));
        assert_eq!(
            scheduler.reserve_recovery(0, EPOCH.get(), 1, 401),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 0);

        let reservation = scheduler.reserve_recovery(0, EPOCH.get(), 1, 400).unwrap();
        assert_eq!(reservation.cpu(), 0);
        assert_eq!(reservation.core_generation(), EPOCH.get());
        assert_eq!(reservation.reserved_ns(), 400);
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 400);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 1);
        assert_eq!(scheduler.recovery_pool().unwrap().available_ns(), 0);
        assert!(scheduler.audit_recovery_pool().is_ok());

        // A recovery reservation occupies its physical CPU for ordinary work.
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        assert_eq!(
            scheduler.dispatch_with_window_headroom(0, layout(), 2, 100, 0),
            Err(Error::Busy)
        );
        assert_eq!(scheduler.active(0), None);
        // ...and a second recovery reservation on the same CPU.
        assert_eq!(
            scheduler.reserve_recovery(0, EPOCH.get(), 2, 1),
            Err(Error::Busy)
        );

        // Wrong CPU and wrong generation settlement are stale and leave the
        // outstanding reservation intact.
        assert_eq!(
            scheduler.consume_recovery(reservation, 1, EPOCH.get(), 100),
            Err(Error::Stale)
        );
        assert_eq!(
            scheduler.consume_recovery(reservation, 0, 2, 100),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 400);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 1);

        assert_eq!(
            scheduler.consume_recovery(reservation, 0, EPOCH.get(), 100),
            Ok(())
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 100);
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 0);
        assert_eq!(scheduler.recovery_pool().unwrap().available_ns(), 300);

        // Repeated settlement/release is refused and never double-charges.
        assert_eq!(
            scheduler.consume_recovery(reservation, 0, EPOCH.get(), 100),
            Err(Error::Stale)
        );
        assert_eq!(
            scheduler.release_recovery(reservation, 0, EPOCH.get()),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 100);
        assert!(scheduler.audit_recovery_pool().is_ok());

        // The CPU is free again and the ordinary path charges only the parent.
        let dispatch = scheduler
            .dispatch_with_window_headroom(0, layout(), 2, 100, 0)
            .unwrap()
            .unwrap();
        assert_eq!(dispatch.reserved_ns, 100);
        settle_ordinary(&mut scheduler, dispatch, 100);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .consumed_ns,
            100
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 100);
        assert!(scheduler.audit_recovery_pool().is_ok());
    }

    #[test]
    fn own_mailbox_needs_the_exact_stopped_credit_and_keeps_both_receipts_separate() {
        use cyxia_prototype::domains::tasks::ExecutionStop;
        let mut scheduler = fixture();
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        let grant = scheduler.dispatch(0, layout(), 1, 200).unwrap().unwrap();
        assert_eq!(scheduler.reserve_recovery(0, 1, 51, 100), Err(Error::Busy));
        let mut other = grant;
        other.sequence += 1;
        assert_eq!(
            scheduler.reserve_stopped_recovery(other, 51, 100, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            scheduler.reserve_stopped_recovery(grant, 51, 100, |_| Err(Error::Auth)),
            Err(Error::Auth)
        );
        assert!(!scheduler.dispatch_stopped(grant).unwrap());
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
        let turn = scheduler
            .reserve_stopped_recovery(grant, 51, 100, |live| {
                assert_eq!(live, grant);
                Ok(ExecutionStop::Returned)
            })
            .unwrap();
        assert!(scheduler.dispatch_stopped(grant).unwrap());
        assert_eq!(
            scheduler.reserve_stopped_recovery(grant, 51, 100, |_| Ok(ExecutionStop::NotEntered)),
            Err(Error::Conflict)
        );
        settle_ordinary(&mut scheduler, grant, 50);
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.dispatch(0, layout(), 52, 50), Err(Error::Busy));
        scheduler.consume_recovery(turn, 0, 1, 12).unwrap();
        assert_eq!(
            scheduler.consume_recovery(turn, 0, 1, 12),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 12);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(50));
        scheduler.audit_recovery_pool().unwrap();
    }

    #[test]
    fn ordinary_subject_cannot_borrow_the_recovery_reserve() {
        let mut scheduler = fixture();
        scheduler
            .admit(
                ThreadSpec {
                    key: object(258),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: 100,
                },
                layout(),
                0,
            )
            .unwrap();
        // Reserve the full independent recovery slice on CPU1 first.
        let reservation = scheduler.reserve_recovery(1, EPOCH.get(), 1, 400).unwrap();
        assert_eq!(reservation.reserved_ns(), 400);
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 400);

        // The ordinary subject still owns its full 600 ns quota on CPU0;
        // both outstanding reservations can coexist on different CPUs.
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        let dispatch = scheduler
            .dispatch_with_window_headroom(0, layout(), 1, 600, 0)
            .unwrap()
            .unwrap();
        assert_eq!(dispatch.reserved_ns, 600);
        settle_ordinary(&mut scheduler, dispatch, 600);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .consumed_ns,
            600
        );
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 400);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .window_accounted_ns()
                .unwrap()
                + u128::from(scheduler.recovery_pool().unwrap().held_ns()),
            1_000
        );
        assert!(scheduler.audit_recovery_pool().is_ok());

        // The ordinary subject has no quota left: another ordinary dispatch
        // is refused by the parent and its local grant is fully refunded.
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        assert_eq!(
            scheduler.dispatch_with_window_headroom(0, layout(), 602, 100, 0),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(600));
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
                .subject_account(SUBJECT)
                .unwrap()
                .available_ns(),
            0
        );

        // The sealed recovery reserve is untouched by ordinary exhaustion.
        // Consuming it keeps ordinary 600 + recovery 400 == Q 1000.
        assert_eq!(
            scheduler.consume_recovery(reservation, 1, EPOCH.get(), 400),
            Ok(())
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 400);
        assert!(scheduler.audit_recovery_pool().is_ok());
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .window_accounted_ns()
                .unwrap()
                + u128::from(scheduler.recovery_pool().unwrap().consumed_ns()),
            1_000
        );

        // Neither account can exceed its own sealed limit.
        assert_eq!(
            scheduler.reserve_recovery(0, EPOCH.get(), 602, 1),
            Err(Error::Budget)
        );
        scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
        assert_eq!(
            scheduler.dispatch_with_window_headroom(0, layout(), 603, 100, 0),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.active(0), None);
        assert!(scheduler.audit_recovery_pool().is_ok());
    }

    #[test]
    fn recovery_consume_release_roll_and_wrong_amount_checks() {
        let mut scheduler = fixture();
        let reservation = scheduler.reserve_recovery(0, EPOCH.get(), 1, 400).unwrap();

        // Rollover while a turn is held is Busy; ordinary dispatch on another
        // CPU also cannot roll the parent across that boundary.
        assert_eq!(scheduler.roll_recovery_window(1001), Err(Error::Busy));
        assert_eq!(scheduler.roll_domain_window(1001), Err(Error::Busy));
        scheduler.audit_recovery_pool().unwrap();
        scheduler.stage_domain_start(1, sample(1, 0)).unwrap();
        assert_eq!(
            scheduler.dispatch_with_window_headroom(1, layout(), 1001, 100, 0),
            Err(Error::Busy)
        );
        assert_eq!(scheduler.active(1), None);
        assert_eq!(scheduler.recovery_pool().unwrap().window_start_ns(), 0);
        assert_eq!(scheduler.domain_budget().unwrap().window_start_ns(), 0);

        // More than the reservation is refused with the turn still usable.
        assert_eq!(
            scheduler.consume_recovery(reservation, 0, EPOCH.get(), 401),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 400);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 1);
        assert_eq!(
            scheduler.consume_recovery(reservation, 0, EPOCH.get(), 400),
            Ok(())
        );
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 400);
        assert_eq!(
            scheduler.recovery_pool().unwrap().lifetime_charged_ns(),
            400
        );

        // Now the pair rolls together: per-window usage clears, lifetime and
        // sealed partition survive, and the parent audit still agrees.
        assert_eq!(scheduler.roll_recovery_window(1001), Ok(()));
        let pool = scheduler.recovery_pool().unwrap();
        assert_eq!(pool.window_start_ns(), 1_000);
        assert_eq!(pool.consumed_ns(), 0);
        assert_eq!(pool.lifetime_charged_ns(), 400);
        assert_eq!(pool.held_ns(), 0);
        assert_eq!(pool.permits_in_use(), 0);
        assert_eq!(scheduler.domain_budget().unwrap().window_start_ns(), 1_000);
        assert!(scheduler.audit_recovery_pool().is_ok());

        // The previously refused ordinary dispatch can now proceed.
        let dispatch = scheduler
            .dispatch_with_window_headroom(1, layout(), 1001, 100, 0)
            .unwrap()
            .unwrap();
        assert_eq!(dispatch.window, 1);
        assert_eq!(dispatch.reserved_ns, 100);
        settle_ordinary(&mut scheduler, dispatch, 100);
        assert_eq!(
            scheduler
                .domain_budget()
                .unwrap()
                .subject_account(SUBJECT)
                .unwrap()
                .consumed_ns,
            100
        );

        // Release cancels without charging and re-enables the held credit;
        // wrong identity is stale and leaves the binding intact.
        let second = scheduler
            .reserve_recovery(0, EPOCH.get(), 1102, 100)
            .unwrap();
        assert_eq!(
            scheduler.release_recovery(second, 1, EPOCH.get()),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.release_recovery(second, 0, 2), Err(Error::Stale));
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 100);
        assert_eq!(scheduler.release_recovery(second, 0, EPOCH.get()), Ok(()));
        assert_eq!(scheduler.recovery_pool().unwrap().held_ns(), 0);
        assert_eq!(scheduler.recovery_pool().unwrap().consumed_ns(), 0);
        assert_eq!(scheduler.recovery_pool().unwrap().permits_in_use(), 0);
        assert_eq!(
            scheduler.release_recovery(second, 0, EPOCH.get()),
            Err(Error::Stale)
        );
        assert!(scheduler.audit_recovery_pool().is_ok());

        // The released credit is usable again in the same window.
        let third = scheduler
            .reserve_recovery(0, EPOCH.get(), 1103, 400)
            .unwrap();
        assert_eq!(
            scheduler.consume_recovery(third, 0, EPOCH.get(), 400),
            Ok(())
        );
        assert!(scheduler.audit_recovery_pool().is_ok());
    }
}

#[cfg(feature = "unified-cpu-pool")]
#[path = "support/r712_peer.rs"]
mod handoff;
