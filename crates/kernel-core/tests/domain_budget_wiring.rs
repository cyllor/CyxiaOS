#![cfg(feature = "unified-cpu-pool")]

//! Host tests for the default-off A09/W07 `DomainBudget` wiring slice.
//!
//! These exercise the real `Cpu0BudgetLedger` handoff boundary and host-model
//! admission/settlement over one parent-domain ledger. They do not run native
//! scheduling, QEMU or the independent G1 oracle and do not establish
//! G1-IF-01. The default ledger path is also checked unchanged.

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::{
        Error as ControlError, Identity,
        role_budget_v0199::{
            Class, Cpu0BudgetLedger,
            domain_candidate::{DomainBudgetLedger, DomainProfile},
        },
        role_manifest_v0199::{
            CONTROL_MASK, NativeRole, NativeRoleManifest, PAGE_SIZE, PrivateRegion,
            REQUIRED_ONLINE_MASK, ROLES, Role,
        },
    },
    v0302::{
        budget::{Cadence, Error as ModelError, GrantKey, GrantRegistry, Interval, Limit},
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::CpuRef,
    },
};

const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();

const fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn manifest() -> NativeRoleManifest {
    let members = core::array::from_fn(|i| NativeRole {
        role: ROLES[i],
        actor: identity(i as u64 + 1),
        ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
        private_rw: PrivateRegion {
            base: 0x200000 + i as u64 * PAGE_SIZE * 16,
            bytes: PAGE_SIZE * 16,
        },
        caps: ROLES[i].allowed_caps(),
        control_ns_per_100ms: 2_000_000,
        cpu_mask: CONTROL_MASK,
        thread_count: 1,
        endpoint_id: i as u64 + 10,
    });
    NativeRoleManifest {
        online_mask: REQUIRED_ONLINE_MASK,
        members,
        other_protected_pool_bytes: 5 * 1024 * 1024,
        other_control_ns_per_100ms: 45_000_000,
    }
}

fn grant_key() -> GrantKey {
    GrantKey {
        boot_epoch: EPOCH,
        grant: identity(1),
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    }
}

fn limit(cpu_ns: u64, parallel: usize) -> Limit {
    Limit { cpu_ns, parallel }
}

fn profile(period_ns: u64, total: Limit) -> DomainProfile {
    DomainProfile {
        key: grant_key(),
        cadence: Cadence {
            timebase: EPOCH,
            anchor_ns: 0,
            period_ns: NonZeroU64::new(period_ns).unwrap(),
        },
        total,
        owner_epoch: EPOCH,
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

fn sample(cpu: CpuRef, ticks: u64) -> ExecutionSample {
    ExecutionSample {
        cpu,
        counter_generation: EPOCH,
        ticks,
    }
}

fn interval(cpu: CpuRef, start_ns: u64, end_ns: u64, actual_ns: u64) -> Interval {
    Interval {
        start: at(start_ns),
        end: at(end_ns),
        execution: Some(
            ExecutionTime::measure(sample(cpu, 0), sample(cpu, actual_ns), HZ).unwrap(),
        ),
    }
}

fn fresh_ledger<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>(
    legacy: Cpu0BudgetLedger,
    profile: DomainProfile,
    now: Instant,
) -> DomainBudgetLedger<CPUS, SUBJECTS, TURNS> {
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    match legacy.into_domain_ledger::<CPUS, SUBJECTS, TURNS, 4>(profile, now, &mut registry) {
        Ok(ledger) => ledger,
        Err((error, _)) => panic!("pristine handoff failed: {error:?}"),
    }
}

fn operations_index(manifest: &NativeRoleManifest) -> usize {
    manifest
        .members
        .iter()
        .position(|member| member.role == Role::Operations)
        .unwrap()
}

#[test]
fn candidate_handoff_uses_one_parent_domain_ledger_across_cpus() {
    let manifest = manifest();
    let validated = manifest.validated().unwrap();
    let index = operations_index(&manifest);
    let actor = manifest.members[index].actor;
    let cpu_a = cpu(1);
    let cpu_b = cpu(2);
    let mut ledger: DomainBudgetLedger<4, 3, 4> = fresh_ledger(
        Cpu0BudgetLedger::new(),
        profile(10_000_000, limit(8_000_000, 4)),
        at(0),
    );
    ledger.register_cpu(cpu_a, 3_000_000, 500_000).unwrap();
    ledger.register_cpu(cpu_b, 2_500_000, 250_000).unwrap();
    ledger.delegate_subject(actor, limit(4_000_000, 2)).unwrap();
    // Subject quotas are deducted once from the single parent limit.
    assert_eq!(ledger.parent().direct_account().limit, limit(4_000_000, 2));
    assert!(ledger.audit().is_ok());

    let first = ledger
        .admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_a,
            Class::Operations,
            1,
            1_000_000,
            9_000_000,
            at(0),
        )
        .unwrap();
    assert_eq!(first.admitted_ns(), 1_000_000);
    assert_eq!(first.subject(), actor);
    assert_eq!(first.cpu(), cpu_a);
    ledger
        .dispatch_role(first, at(0), sample(cpu_a, 0), |armed, deadline| {
            assert_eq!(armed, cpu_a);
            assert_eq!(deadline, first.deadline());
            Ok(())
        })
        .unwrap();
    let settled_a = ledger
        .settle_role(
            first,
            cpu_a,
            interval(cpu_a, 0, 300_000, 120_000),
            None,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        (settled_a.actual_ns, settled_a.charged_ns, settled_a.debt_ns),
        (120_000, 120_000, 0)
    );
    assert!(!settled_a.late);

    // The same subject executes on a second CPU. Its single subject account
    // keeps accumulating, while each actual interval is attributed to the CPU
    // that ran it.
    let second = ledger
        .admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_b,
            Class::Operations,
            1,
            800_000,
            9_000_000,
            at(300_000),
        )
        .unwrap();
    ledger
        .dispatch_role(second, at(300_000), sample(cpu_b, 0), |_, _| Ok(()))
        .unwrap();
    let settled_b = ledger
        .settle_role(
            second,
            cpu_b,
            interval(cpu_b, 300_000, 500_000, 80_000),
            None,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(settled_b.cpu, cpu_b);
    assert_eq!(
        (settled_b.actual_ns, settled_b.charged_ns, settled_b.debt_ns),
        (80_000, 80_000, 0)
    );

    let subject = ledger.parent().subject_account(actor).unwrap();
    let account_a = ledger.parent().cpu_account(cpu_a).unwrap();
    let account_b = ledger.parent().cpu_account(cpu_b).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.actual_ns, subject.debt_ns),
        (200_000, 200_000, 0)
    );
    assert_eq!((account_a.actual_ns, account_a.debt_ns), (120_000, 0));
    assert_eq!((account_b.actual_ns, account_b.debt_ns), (80_000, 0));
    assert_eq!(ledger.parent().lifetime_actual_ns(), 200_000);
    assert_eq!(ledger.parent().lifetime_charged_ns(), 200_000);
    assert_eq!(ledger.parent().direct_account().consumed_ns, 0);
    assert_eq!(account_a.actual_ns + account_b.actual_ns, subject.actual_ns);
    assert_eq!(ledger.parent().outstanding_turns(), 0);
    assert!(ledger.audit().is_ok());
}

#[test]
fn actual_cpu_binding_and_overrun_debt_close_cross_cpu_admission() {
    let manifest = manifest();
    let validated = manifest.validated().unwrap();
    let index = operations_index(&manifest);
    let actor = manifest.members[index].actor;
    let cpu_a = cpu(1);
    let cpu_b = cpu(2);
    let mut ledger: DomainBudgetLedger<2, 1, 2> = fresh_ledger(
        Cpu0BudgetLedger::new(),
        profile(1_000_000, limit(300_000, 1)),
        at(0),
    );
    ledger.register_cpu(cpu_a, 300_000, 0).unwrap();
    ledger.register_cpu(cpu_b, 300_000, 0).unwrap();
    ledger.delegate_subject(actor, limit(300_000, 1)).unwrap();

    let turn = ledger
        .admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_a,
            Class::Operations,
            1,
            100_000,
            1_000_000,
            at(0),
        )
        .unwrap();
    assert_eq!(turn.deadline(), at(100_000));
    ledger
        .dispatch_role(turn, at(0), sample(cpu_a, 0), |_, _| Ok(()))
        .unwrap();

    // A settlement claim on the other CPU is refused and leaves the hold.
    assert_eq!(
        ledger.settle_role(
            turn,
            cpu_b,
            interval(cpu_a, 0, 150_000, 50_000),
            None,
            |_| panic!("a wrong-CPU claim must not reach the stop proof"),
        ),
        Err(ModelError::Unauthorized)
    );
    assert_eq!(ledger.parent().outstanding_turns(), 1);
    assert_eq!(ledger.parent().cpu_account(cpu_a).unwrap().held_ns, 100_000);

    // 150us measured CPU time against a 100us reservation: the complete
    // actual interval belongs to CPU A and this subject; 100us is charged and
    // 50us remains debt. It is not rounded away or charged to CPU B.
    let settled = ledger
        .settle_role(
            turn,
            cpu_a,
            interval(cpu_a, 0, 400_000, 150_000),
            None,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        (settled.actual_ns, settled.charged_ns, settled.debt_ns),
        (150_000, 100_000, 50_000)
    );
    assert!(settled.late);
    assert_eq!(ledger.parent().debt_ns(), 50_000);
    assert_eq!(ledger.parent().lifetime_actual_ns(), 150_000);
    assert_eq!(ledger.parent().lifetime_charged_ns(), 100_000);
    let subject = ledger.parent().subject_account(actor).unwrap();
    let account_a = ledger.parent().cpu_account(cpu_a).unwrap();
    let account_b = ledger.parent().cpu_account(cpu_b).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.actual_ns, subject.debt_ns),
        (100_000, 150_000, 50_000)
    );
    assert_eq!(
        (
            account_a.consumed_ns,
            account_a.actual_ns,
            account_a.debt_ns
        ),
        (100_000, 150_000, 50_000)
    );
    assert_eq!((account_b.actual_ns, account_b.debt_ns), (0, 0));
    assert_eq!(account_a.actual_ns + account_b.actual_ns, subject.actual_ns);
    assert!(ledger.parent().admissions_closed());
    // Debt is not per-CPU: a different CPU cannot admit while it is open.
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_b,
            Class::Operations,
            1,
            100_000,
            1_000_000,
            at(400_000),
        ),
        Err(ModelError::Busy)
    );
    assert!(ledger.audit().is_ok());
}

#[test]
fn manifest_checks_and_pristine_handoff_keep_the_legacy_path_unless_selected() {
    let manifest = manifest();
    let validated = manifest.validated().unwrap();
    let index = operations_index(&manifest);
    let actor = manifest.members[index].actor;
    let security_actor = manifest.members[1].actor;

    // The default ledger still rejects CPU1 for ordinary business even when
    // the candidate feature is compiled, and still accepts its CPU0 turn.
    let mut legacy = Cpu0BudgetLedger::new();
    assert_eq!(
        legacy.reserve_indexed_role_with_wall(
            &validated,
            index,
            actor,
            1,
            Class::Operations,
            1,
            100_000,
            1_000_000,
            0,
        ),
        Err(ControlError::Denied)
    );
    let legacy_turn = legacy
        .reserve_indexed_role_with_wall(
            &validated,
            index,
            actor,
            0,
            Class::Operations,
            1,
            100_000,
            1_000_000,
            0,
        )
        .unwrap();
    legacy.settle(0, legacy_turn, 50_000, 50_000).unwrap();
    // A used legacy ledger cannot silently hand over to a fresh parent ledger.
    // The refused handoff returns custody unchanged.
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let legacy = match legacy.into_domain_ledger::<4, 3, 4, 4>(
        profile(1_000_000, limit(500_000, 1)),
        at(0),
        &mut registry,
    ) {
        Err((ModelError::Busy, legacy)) => legacy,
        _ => panic!("a used legacy ledger must fail with Busy and return custody"),
    };
    assert_eq!(legacy.aligned_window(), Some(0));
    assert_eq!(legacy.spent(Class::Operations), 50_000);
    assert_eq!(legacy.lifetime_spent(Class::Operations), 50_000);
    assert_eq!(legacy.total_spent(), Ok(50_000));
    assert_eq!(legacy.lifetime_total(), Ok(50_000));

    let cpu_a = cpu(1);
    let cpu_b = cpu(2);
    let mut ledger: DomainBudgetLedger<4, 3, 4> = fresh_ledger(
        Cpu0BudgetLedger::new(),
        profile(1_000_000, limit(500_000, 1)),
        at(0),
    );
    ledger.register_cpu(cpu_a, 500_000, 0).unwrap();
    ledger.register_cpu(cpu_b, 500_000, 0).unwrap();
    ledger.delegate_subject(actor, limit(500_000, 1)).unwrap();

    // A substituted holder or a role/class outside the manifest mapping is
    // refused before touching the domain ledger.
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            index,
            security_actor,
            cpu_a,
            Class::Operations,
            1,
            100_000,
            100_000,
            at(0),
        ),
        Err(ModelError::Unauthorized)
    );
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            4,
            actor,
            cpu_a,
            Class::Operations,
            1,
            100_000,
            100_000,
            at(0),
        ),
        Err(ModelError::Unauthorized)
    );
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_a,
            Class::Operations,
            0,
            100_000,
            100_000,
            at(0),
        ),
        Err(ModelError::Invalid)
    );
    // A manifest-valid Security actor has no delegated subject account yet;
    // missing subject credit is not silently created.
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            1,
            security_actor,
            cpu_a,
            Class::Security,
            1,
            100_000,
            100_000,
            at(0),
        ),
        Err(ModelError::Stale)
    );
    assert!(ledger.audit().is_ok());

    // Subject parallelism is one root permit: a reservation on CPU A blocks
    // the same subject on CPU B until it is cancelled, not per-CPU credit.
    let first = ledger
        .admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_a,
            Class::Operations,
            1,
            100_000,
            100_000,
            at(0),
        )
        .unwrap();
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_b,
            Class::Operations,
            1,
            100_000,
            100_000,
            at(0),
        ),
        Err(ModelError::Capacity)
    );
    ledger.cancel_role(first, cpu_a).unwrap();
    assert_eq!(ledger.parent().subject_account(actor).unwrap().held_ns, 0);
    assert!(ledger.audit().is_ok());
}

#[test]
fn used_ledger_handoff_failure_returns_custody_and_original_turn_settles() {
    let manifest = manifest();
    let validated = manifest.validated().unwrap();
    let index = operations_index(&manifest);
    let actor = manifest.members[index].actor;
    let mut legacy = Cpu0BudgetLedger::new();
    let turn = legacy
        .reserve_indexed_role_with_wall(
            &validated,
            index,
            actor,
            0,
            Class::Operations,
            1,
            100_000,
            1_000_000,
            0,
        )
        .unwrap();
    // The active reservation already owns a used ledger even though no time
    // has been charged yet.
    assert_eq!(legacy.aligned_window(), Some(0));
    assert_eq!(legacy.total_spent(), Ok(0));
    assert_eq!(legacy.lifetime_total(), Ok(0));

    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let (error, mut legacy) = match legacy.into_domain_ledger::<4, 3, 4, 4>(
        profile(1_000_000, limit(500_000, 1)),
        at(0),
        &mut registry,
    ) {
        Err((error, legacy)) => (error, legacy),
        Ok(_) => panic!("a ledger with an active turn must not hand over"),
    };
    assert_eq!(error, ModelError::Busy);
    // The refusal returns exactly the same accounting state, including the
    // active reservation, rather than a fresh ledger with released credit.
    assert_eq!(legacy.aligned_window(), Some(0));
    assert_eq!(legacy.total_spent(), Ok(0));
    assert_eq!(legacy.lifetime_total(), Ok(0));
    assert_eq!(legacy.spent(Class::Operations), 0);
    assert_eq!(legacy.lifetime_spent(Class::Operations), 0);
    assert!(!legacy.ordinary_closed());
    assert_eq!(
        legacy.reserve_kernel(0, Class::Recovery, 10, 60_000),
        Err(ControlError::Busy)
    );

    // The original handle remains the unique active turn and settles once.
    let settled = legacy.settle(0, turn, 50_000, 50_000).unwrap();
    assert_eq!(settled.actual_ns, 50_000);
    assert_eq!(legacy.total_spent(), Ok(50_000));
    assert_eq!(legacy.lifetime_total(), Ok(50_000));
    assert_eq!(legacy.spent(Class::Operations), 50_000);
    assert_eq!(legacy.lifetime_spent(Class::Operations), 50_000);
    assert_eq!(
        legacy.settle(0, turn, 50_000, 50_000),
        Err(ControlError::Stale)
    );

    // The other refusal path (invalid DomainProfile) also returns the exact
    // pristine ledger instead of dropping it; it can still make a later valid
    // handoff with no state loss.
    let pristine = Cpu0BudgetLedger::new();
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let (error, pristine) = match pristine.into_domain_ledger::<4, 3, 4, 4>(
        profile(1_000, limit(2_000, 1)),
        at(0),
        &mut registry,
    ) {
        Err((error, ledger)) => (error, ledger),
        Ok(_) => panic!("a profile exceeding its period must not hand over"),
    };
    assert_eq!(error, ModelError::Invalid);
    assert_eq!(pristine.aligned_window(), None);
    assert_eq!(pristine.total_spent(), Ok(0));
    assert_eq!(pristine.lifetime_total(), Ok(0));
    assert!(!pristine.ordinary_closed());
    let domain = pristine
        .into_domain_ledger::<4, 3, 4, 4>(profile(1_000, limit(500, 1)), at(0), &mut registry)
        .map_err(|(error, _)| error)
        .unwrap();
    assert_eq!(domain.parent().total_limit(), limit(500, 1));
    assert!(domain.audit().is_ok());
}

#[test]
fn candidate_limits_follow_the_caller_profile_not_legacy_per_core_constants() {
    let manifest = manifest();
    let validated = manifest.validated().unwrap();
    let index = operations_index(&manifest);
    let actor = manifest.members[index].actor;
    let cpu_a = cpu(10);
    let cpu_b = cpu(20);
    let period = 250_000_000u64;
    let total = limit(300_000_000, 3);
    let mut ledger: DomainBudgetLedger<4, 5, 4> =
        fresh_ledger(Cpu0BudgetLedger::new(), profile(period, total), at(0));
    assert_eq!(ledger.parent().cadence().period_ns.get(), period);
    assert_eq!(ledger.parent().total_limit(), total);
    ledger.register_cpu(cpu_a, 111_000_000, 7_000_000).unwrap();
    ledger.register_cpu(cpu_b, 92_000_000, 13_000_000).unwrap();
    ledger
        .delegate_subject(actor, limit(200_000_000, 2))
        .unwrap();

    // This 60ms request on a 250ms profile cadence would not fit the legacy
    // fixed class/per-CPU constants; the candidate reserves it
    // from the profile-supplied root, subject and CPU supply instead.
    let admitted = ledger
        .admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_a,
            Class::Operations,
            1,
            60_000_000,
            120_000_000,
            at(0),
        )
        .unwrap();
    assert_eq!(admitted.requested_ns(), 60_000_000);
    assert_eq!(admitted.admitted_ns(), 60_000_000);
    assert_eq!(admitted.deadline(), at(60_000_000));

    // Credit is never silently truncated: CPU B has only 92ms free against
    // the 150ms request, so the partial reservation is cancelled atomically.
    assert_eq!(
        ledger.admit_indexed_role(
            &validated,
            index,
            actor,
            cpu_b,
            Class::Operations,
            1,
            150_000_000,
            200_000_000,
            at(0),
        ),
        Err(ModelError::Capacity)
    );
    assert_eq!(ledger.parent().outstanding_turns(), 1);
    assert_eq!(
        ledger.parent().subject_account(actor).unwrap().held_ns,
        60_000_000
    );
    assert_eq!(ledger.parent().cpu_account(cpu_b).unwrap().held_ns, 0);
    ledger.cancel_role(admitted, cpu_a).unwrap();
    assert_eq!(ledger.parent().outstanding_turns(), 0);
    assert!(ledger.audit().is_ok());
}

#[test]
fn used_legacy_handoff_failure_returns_the_ledger_and_its_turn_settleable() {
    let mut legacy = Cpu0BudgetLedger::new();
    let turn = legacy
        .reserve_kernel(0, Class::Coordination, 100_000, 0)
        .unwrap();
    let before = (
        legacy.aligned_window(),
        legacy.spent(Class::Coordination),
        legacy.lifetime_spent(Class::Coordination),
        legacy.kernel_coordination_spent(),
        legacy.total_spent().unwrap(),
    );
    assert_eq!(before, (Some(0), 0, 0, 0, 0));
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let mut returned = match legacy.into_domain_ledger::<4, 3, 4, 4>(
        profile(1_000_000, limit(500_000, 1)),
        at(0),
        &mut registry,
    ) {
        Err((ModelError::Busy, ledger)) => ledger,
        _ => panic!("a used legacy ledger must fail with Busy and return custody"),
    };
    assert_eq!(
        (
            returned.aligned_window(),
            returned.spent(Class::Coordination),
            returned.lifetime_spent(Class::Coordination),
            returned.kernel_coordination_spent(),
            returned.total_spent().unwrap(),
        ),
        before
    );
    // The exactly returned ledger still owns the in-flight turn. Settling it
    // on CPU0 succeeds once and charges the measured time instead of losing it.
    let settled = returned.settle(0, turn, 40_000, 100_000).unwrap();
    assert_eq!(settled.actual_ns, 40_000);
    assert!(!settled.overrun);
    assert_eq!(returned.spent(Class::Coordination), 40_000);
    assert_eq!(returned.lifetime_spent(Class::Coordination), 40_000);
    assert_eq!(returned.total_spent().unwrap(), 40_000);
}

#[test]
fn invalid_profile_handoff_failure_returns_the_pristine_ledger_for_retry() {
    let legacy = Cpu0BudgetLedger::new();
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let mut invalid = profile(1_000_000, limit(500_000, 1));
    invalid.total = limit(0, 1);
    let returned = match legacy.into_domain_ledger::<4, 3, 4, 4>(invalid, at(0), &mut registry) {
        Err((ModelError::Invalid, ledger)) => ledger,
        _ => panic!("an invalid domain profile must fail and return the ledger"),
    };
    // The failed issue did not burn the registry slot: retrying the same key
    // with valid parameters succeeds and the ledger was pristine throughout.
    let ledger: DomainBudgetLedger<4, 3, 4> = match returned.into_domain_ledger(
        profile(1_000_000, limit(500_000, 1)),
        at(0),
        &mut registry,
    ) {
        Ok(ledger) => ledger,
        Err((error, _)) => panic!("retry after Invalid must succeed: {error:?}"),
    };
    assert!(ledger.audit().is_ok());
}

#[test]
fn duplicate_grant_handoff_returns_the_pristine_ledger_and_refuses_conflict() {
    let mut registry = GrantRegistry::<4>::new(EPOCH);
    let first: DomainBudgetLedger<2, 1, 2> = match Cpu0BudgetLedger::new().into_domain_ledger(
        profile(1_000_000, limit(200_000, 1)),
        at(0),
        &mut registry,
    ) {
        Ok(ledger) => ledger,
        Err((error, _)) => panic!("first grant must issue: {error:?}"),
    };
    assert!(first.audit().is_ok());
    let returned = match Cpu0BudgetLedger::new().into_domain_ledger::<2, 1, 2, 4>(
        profile(1_000_000, limit(200_000, 1)),
        at(0),
        &mut registry,
    ) {
        Err((ModelError::Conflict, legacy)) => legacy,
        _ => panic!("a duplicate grant key must fail with Conflict and return custody"),
    };
    let mut fresh = profile(1_000_000, limit(200_000, 1));
    fresh.key.grant = identity(2);
    let retried: DomainBudgetLedger<2, 1, 2> =
        match returned.into_domain_ledger(fresh, at(0), &mut registry) {
            Ok(ledger) => ledger,
            Err((error, _)) => {
                panic!("returned pristine ledger must issue for a fresh grant: {error:?}")
            }
        };
    assert_eq!(retried.parent().key(), fresh.key);
    assert!(retried.audit().is_ok());
}
