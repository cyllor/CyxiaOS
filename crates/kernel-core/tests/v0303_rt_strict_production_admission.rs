//! Production `RT_STRICT` admission gate tests.
//!
//! All keys and evidence here are synthetic. They exercise the protected
//! verification logic only; they are not hardware qualification evidence and
//! do not enable `RT_STRICT` on any production path.
use core::num::NonZeroU64 as Nz;
use cyxia_contracts::{Generation, TaskId, TimeNs};
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{Cadence, GrantKey, GrantRegistry, Interval},
        scheduling::{
            Owner,
            realtime::{
                Contract, Exit, Model, Node,
                strict::{
                    self, Action, Approval, Demand, Dispatch, Epochs, Fault, Mode, Periodic,
                    Profile, Schedule, Supply, production,
                },
            },
        },
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::{CpuRef, CpuTopology, Qualification},
    },
};
use ed25519_dalek::{Signer, SigningKey};

#[path = "../../../kernel/src/arch/aarch64/production/strict_realtime.rs"]
mod native;

use native as strict_realtime;
#[path = "../../../kernel/src/arch/aarch64/production/realtime_policy.rs"]
mod policy;
#[path = "v0303_rt_strict_production_admission/selection.rs"]
mod selection;

#[path = "v0303_rt_strict_production_admission/driver.rs"]
mod driver;

const ONE: Nz = Nz::MIN;
const HZ: Nz = Nz::new(1_000_000_000).unwrap();
const SEED: [u8; 32] = [7; 32];
/// Inclusive validity cutoff of the default fixture. The profile's first
/// release at 100 ns is deliberately later than this cutoff.
const VALID_UNTIL: u64 = 50;

fn at(t: u64) -> Instant {
    Instant {
        timebase: ONE,
        time: TimeNs(t),
    }
}

fn setup<const N: usize>() -> (CpuTopology<3>, CpuRef, CpuRef, Profile<N>) {
    let mut top = CpuTopology::<3>::new(0, ONE);
    let cpu0 = top.discover(0, 0).unwrap();
    let cpu1 = top.discover(1, 0).unwrap();
    for cpu in [cpu0, cpu1] {
        top.qualify(Qualification {
            cpu,
            protection_verified: true,
            clock_verified: true,
            resources_reserved: true,
            code_ack: ONE,
        })
        .unwrap();
    }
    let tasks = core::array::from_fn(|i| {
        let id = i as u64 + 1;
        Periodic {
            contract: Contract {
                grant: GrantKey {
                    boot_epoch: ONE,
                    config_epoch: ONE,
                    authority_epoch: ONE,
                    grant: Identity { id, generation: 1 },
                },
                cadence: Cadence {
                    timebase: ONE,
                    anchor_ns: 100,
                    period_ns: Nz::new(1000).unwrap(),
                },
                deadline_ns: 900,
                jitter_ns: 5,
                budget_ns: 25,
                max_leases: 12,
                tail_per_lease_ns: 1,
                stop_reserve_ns: 12,
                code_generation: ONE,
                counter_generation: ONE,
                frequency_hz: HZ,
                model: Model::Serial,
                nodes: [Node {
                    owner: Owner {
                        task: TaskId::new(id as u32).unwrap(),
                        task_generation: Generation::new(1).unwrap(),
                        cpu: cpu0,
                        owner_epoch: ONE,
                    },
                    predecessors: 0,
                    priority: (N - i) as u8,
                    budget_ns: 25,
                    supply: 0..900,
                }],
            },
            wcet_ns: Nz::new(20),
            stop_lead_ns: 0,
            blocking_ns: Some(2),
            releases: core::num::NonZeroU16::new(2).unwrap(),
        }
    });
    let cost = Demand {
        cost_ns: ONE,
        period_ns: Nz::new(1000).unwrap(),
        jitter_ns: 0,
    };
    (
        top,
        cpu0,
        cpu1,
        Profile {
            tasks,
            irq: cost,
            maintenance: cost,
            dispatch_ns: ONE,
            stop_latency_ns: Nz::new(5).unwrap(),
            supply: Supply::Direct,
            epochs: Epochs {
                mapping: ONE,
                supply: ONE,
                authority: ONE,
                configuration: ONE,
                platform: ONE,
                counter: ONE,
            },
        },
    )
}

fn make_target(issuer: &SigningKey, cpu: CpuRef) -> production::Target {
    production::Target {
        authority_key: issuer.verifying_key().to_bytes(),
        build: [1; 32],
        platform: [2; 32],
        workload: [3; 32],
        cpu,
        epochs: Epochs {
            mapping: ONE,
            supply: ONE,
            authority: ONE,
            configuration: ONE,
            platform: ONE,
            counter: ONE,
        },
        frequency_hz: HZ,
        evidence_generation: Nz::new(7).unwrap(),
    }
}

fn make_evidence<const N: usize>(top: &CpuTopology<3>, cpu: CpuRef) -> production::Evidence<N> {
    let demand = Demand {
        cost_ns: ONE,
        period_ns: Nz::new(1000).unwrap(),
        jitter_ns: 0,
    };
    production::Evidence {
        build: [1; 32],
        platform: [2; 32],
        workload: [3; 32],
        generation: Nz::new(7).unwrap(),
        valid_until: at(VALID_UNTIL),
        hardware: production::Hardware {
            digest: [11; 32],
            topology_epoch: top.epoch(),
            frequency_hz: HZ,
        },
        wcet: production::Wcet {
            digest: [12; 32],
            ns: core::array::from_fn(|_| Nz::new(20).unwrap()),
            blocking_ns: [2; N],
        },
        stop: production::Stop {
            digest: [13; 32],
            latency_ns: Nz::new(5).unwrap(),
            lead_ns: [0; N],
            dispatch_ns: ONE,
        },
        irq: production::Irq {
            digest: [14; 32],
            irq: demand,
            maintenance: demand,
        },
        migration: production::Migration {
            digest: [15; 32],
            policy: production::MigrationPolicy::Fixed,
            cpu,
        },
    }
}

fn issue<const N: usize>(
    issuer: &SigningKey,
    top: &CpuTopology<3>,
    target: &production::Target,
    profile: &Profile<N>,
    evidence: &production::Evidence<N>,
) -> production::Certificate {
    let bounds = profile.analyze().expect("valid fixture profile");
    let mut certificate = production::Certificate { signature: [0; 64] };
    let digest = certificate
        .digest(target, top.epoch(), profile, &bounds, evidence)
        .expect("nonzero fixture evidence");
    certificate.signature = issuer.sign(&digest).to_bytes();
    certificate
}

struct Valid<const N: usize> {
    top: CpuTopology<3>,
    cpu1: CpuRef,
    profile: Profile<N>,
    target: production::Target,
    evidence: production::Evidence<N>,
    certificate: production::Certificate,
    issuer: SigningKey,
}

impl<const N: usize> Valid<N> {
    fn new() -> Self {
        let (top, cpu0, cpu1, profile) = setup::<N>();
        let issuer = SigningKey::from_bytes(&SEED);
        let target = make_target(&issuer, cpu0);
        let evidence = make_evidence::<N>(&top, cpu0);
        let certificate = issue(&issuer, &top, &target, &profile, &evidence);
        Self {
            top,
            cpu1,
            profile,
            target,
            evidence,
            certificate,
            issuer,
        }
    }

    /// Re-sign mutated, non-zero evidence with the synthetic authority so a
    /// negative case fails on the production gate rather than on a stale
    /// signature.
    fn resign(&mut self) {
        self.certificate = issue(
            &self.issuer,
            &self.top,
            &self.target,
            &self.profile,
            &self.evidence,
        );
    }
}

fn admit<const N: usize, const S: usize>(
    v: &Valid<N>,
    now: Instant,
) -> Result<Schedule<N, S>, Fault> {
    production::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        now,
        v.target,
        &v.evidence,
        &v.certificate,
    )
}

fn refused<const N: usize>(v: &Valid<N>, now: Instant) -> Fault {
    match admit::<N, 4>(v, now) {
        Ok(_) => panic!("production admission unexpectedly succeeded"),
        Err(fault) => fault,
    }
}

fn interval(cpu: CpuRef, start: u64, end: u64, counter: u64, used: u64) -> Interval {
    let sample = |ticks| ExecutionSample {
        cpu,
        counter_generation: ONE,
        ticks,
    };
    Interval {
        start: at(start),
        end: at(end),
        execution: Some(
            ExecutionTime::measure(sample(counter), sample(counter + used), HZ).unwrap(),
        ),
    }
}

fn measured(d: Dispatch, start: u64, end: u64) -> Interval {
    interval(d.run().ticket().cpu(), start, end, start, end - start)
}

fn live(v: &Valid<2>) -> native::Live<2> {
    native::Live {
        target: v.target,
        supply: Supply::Direct,
        roots: core::array::from_fn(|i| native::Root {
            owner: v.profile.tasks[i].contract.nodes[0].owner,
            grant: v.profile.tasks[i].contract.grant,
            code_generation: ONE,
        }),
    }
}

#[test]
fn native_admission_binds_sealed_roots_and_the_direct_reservation_atomically() {
    let v = Valid::<2>::new();
    let mut registry = GrantRegistry::new(ONE);
    let mut open = |current: Option<native::Live<2>>| {
        native::Domain::<2, 4>::open(
            v.profile.clone(),
            &v.top,
            &mut registry,
            at(0),
            current.as_ref(),
            Some((&v.evidence, &v.certificate)),
        )
    };
    assert_eq!(open(None).err(), Some(Fault::Unqualified));
    for i in 0..5 {
        let mut current = live(&v);
        match i {
            0 => current.supply = Supply::Throttled,
            1 => current.roots[1].owner.owner_epoch = Nz::new(2).unwrap(),
            2 => current.roots[1].grant.grant.generation += 1,
            3 => current.roots[1].code_generation = Nz::new(2).unwrap(),
            _ => current.roots.swap(0, 1),
        }
        assert!(open(Some(current)).is_err(), "case {i}");
    }
    let current = live(&v);
    let mut domain = open(Some(current)).unwrap();
    assert_eq!(open(Some(current)).err(), Some(Fault::Occupied));
    let Action::Enter(d) = domain.dispatch(&v.top, &current, at(100)).unwrap() else {
        panic!("no dispatch");
    };
    domain
        .settle(
            &v.top,
            d,
            measured(d, 100, 101),
            Exit::Published(42),
            |execution| {
                assert_eq!(execution.owner(), current.roots[0].owner);
                Ok(())
            },
            || (at(101), current),
        )
        .unwrap();
    assert_eq!(domain.receipts().next().unwrap().output, 42);
    let mut stale = current;
    stale.target.evidence_generation = ONE;
    assert_eq!(
        domain.dispatch(&v.top, &stale, at(102)),
        Err(Fault::Changed)
    );
    assert_eq!(
        domain.dispatch(&v.top, &current, at(103)),
        Err(Fault::Changed)
    );
}

#[test]
fn native_seal_rechecks_the_issuer_after_payment() {
    let v = Valid::<2>::new();
    let mut current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    let mut domain = native::Domain::<2, 4>::open(
        v.profile.clone(),
        &v.top,
        &mut registry,
        at(0),
        Some(&current),
        Some((&v.evidence, &v.certificate)),
    )
    .unwrap();
    let Action::Enter(d) = domain.dispatch(&v.top, &current, at(100)).unwrap() else {
        panic!("no dispatch");
    };
    current.target.authority_key[0] ^= 1;
    assert_eq!(
        domain.settle(
            &v.top,
            d,
            measured(d, 100, 101),
            Exit::Published(7),
            |_| Ok(()),
            || (at(101), current)
        ),
        Err(Fault::Changed)
    );
    assert_eq!(domain.pending(), None);
    assert_eq!(domain.receipts().count(), 0);
    assert_eq!(
        domain.dispatch(&v.top, &live(&v), at(102)),
        Err(Fault::Changed)
    );
}

#[test]
fn native_late_stop_can_only_settle_the_original_prepaid_dispatch() {
    let v = Valid::<2>::new();
    let mut current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    let mut domain = native::Domain::<2, 4>::open(
        v.profile.clone(),
        &v.top,
        &mut registry,
        at(0),
        Some(&current),
        Some((&v.evidence, &v.certificate)),
    )
    .unwrap();
    let Action::Enter(d) = domain.dispatch(&v.top, &current, at(100)).unwrap() else {
        panic!("no dispatch");
    };
    current.roots[0].owner.owner_epoch = Nz::new(2).unwrap();
    let result = domain.settle(
        &v.top,
        d,
        measured(d, 100, 101),
        Exit::Published(7),
        |_| Err(cyxia_kernel_core::v0302::scheduling::Error::Unproven),
        || panic!("must not publish without the exact stop"),
    );
    assert_eq!(result, Err(Fault::Stop));
    assert_eq!(domain.pending(), Some(d));
    assert_eq!(
        domain.settle(
            &v.top,
            d,
            measured(d, 100, 101),
            Exit::Published(7),
            |_| Ok(()),
            || (at(102), current)
        ),
        Err(Fault::Stop)
    );
    assert_eq!(domain.pending(), None);
    assert_eq!(domain.receipts().count(), 0);
    assert_eq!(
        domain.settle(
            &v.top,
            d,
            measured(d, 100, 101),
            Exit::Published(7),
            |_| panic!(),
            || panic!()
        ),
        Err(Fault::Stale)
    );
}

fn legacy_certificate<const N: usize>(v: &Valid<N>) -> strict::Certificate {
    let target = strict::Target {
        authority_key: v.target.authority_key,
        build: v.target.build,
        platform: v.target.platform,
        workload: v.target.workload,
    };
    let bounds = v.profile.analyze().unwrap();
    let mut certificate = strict::Certificate {
        timing: [4; 32],
        analysis: [5; 32],
        signature: [0; 64],
    };
    let digest = certificate
        .digest(&target, v.top.epoch(), &v.profile, &bounds)
        .unwrap();
    certificate.signature = v.issuer.sign(&digest).to_bytes();
    certificate
}

#[test]
fn complete_protected_production_bundle_admits_as_production_only() {
    let v = Valid::<2>::new();
    let mut schedule = admit::<2, 4>(&v, at(0)).unwrap();
    assert_eq!(schedule.mode(), Some(Mode::Production));
    assert_eq!(schedule.response_ns(), &[58, 107]);

    // The same verified bundle also enters through the explicit approval path.
    let approval = production::verify(
        &v.profile,
        &v.top,
        at(0),
        v.target,
        &v.evidence,
        &v.certificate,
    )
    .unwrap();
    let direct = Schedule::<2, 4>::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Production,
        |_, _| Some(Approval::Production(approval)),
    )
    .unwrap();
    assert_eq!(direct.mode(), Some(Mode::Production));

    // Production admission still drives the strict runtime: one release,
    // measured settlement and publication, with the mode retained.
    let epochs = v.profile.epochs;
    let Action::Enter(dispatch) = schedule.dispatch(&v.top, epochs, at(100)).unwrap() else {
        panic!("expected a release")
    };
    assert_eq!(dispatch.index(), 0);
    schedule
        .settle(
            &v.top,
            dispatch,
            measured(dispatch, 100, 101),
            Exit::Published(42),
            |_| Ok(()),
            || (at(101), epochs),
        )
        .unwrap();
    assert_eq!(schedule.receipts().count(), 1);
    assert_eq!(schedule.receipts().next().unwrap().output, 42);
    assert_eq!(schedule.mode(), Some(Mode::Production));

    // A production schedule is not silently usable as a legacy strict one.
    assert_ne!(direct.mode(), Some(Mode::Strict));
}

#[test]
fn missing_evidence_or_trusted_identity_fails_closed() {
    for case in 0..12 {
        let mut v = Valid::<2>::new();
        match case {
            0 => v.evidence.hardware.digest = [0; 32],
            1 => v.evidence.wcet.digest = [0; 32],
            2 => v.evidence.stop.digest = [0; 32],
            3 => v.evidence.irq.digest = [0; 32],
            4 => v.evidence.migration.digest = [0; 32],
            5 => v.target.authority_key = [0; 32],
            6 => v.target.build = [0; 32],
            7 => v.target.platform = [0; 32],
            8 => v.target.workload = [0; 32],
            9 => v.evidence.build = [0; 32],
            10 => v.evidence.platform = [0; 32],
            _ => v.evidence.workload = [0; 32],
        }
        assert_eq!(
            refused(&v, at(0)),
            Fault::Unqualified,
            "admission case {case}"
        );
        let bounds = v.profile.analyze().unwrap();
        assert!(
            v.certificate
                .digest(&v.target, v.top.epoch(), &v.profile, &bounds, &v.evidence)
                .is_err(),
            "digest case {case}"
        );
    }

    // An unsigned certificate cannot claim any evidence class.
    let mut unsigned = Valid::<2>::new();
    unsigned.certificate.signature = [0; 64];
    assert_eq!(refused(&unsigned, at(0)), Fault::Unqualified);
    assert_eq!(
        production::verify(
            &unsigned.profile,
            &unsigned.top,
            at(0),
            unsigned.target,
            &unsigned.evidence,
            &unsigned.certificate
        )
        .err(),
        Some(Fault::Unqualified)
    );
}

#[test]
fn stale_generation_build_platform_workload_or_topology_fails_closed() {
    for case in 0..9 {
        let mut v = Valid::<2>::new();
        match case {
            0 => v.target.evidence_generation = Nz::new(8).unwrap(),
            1 => v.evidence.generation = Nz::new(8).unwrap(),
            2 => v.target.build = [9; 32],
            3 => v.target.platform = [9; 32],
            4 => v.target.workload = [9; 32],
            5 => v.evidence.build = [9; 32],
            6 => v.evidence.platform = [9; 32],
            7 => v.evidence.workload = [9; 32],
            _ => v.evidence.hardware.topology_epoch = Nz::new(v.top.epoch().get() - 1).unwrap(),
        }
        // The signature is valid for the mutated bundle; only the live-facts
        // equality checks reject it.
        v.resign();
        assert_eq!(refused(&v, at(0)), Fault::Changed, "case {case}");
    }

    // Advancing the actual topology epoch invalidates a certificate that was
    // issued against the previous epoch, without changing any task field.
    let mut advanced = Valid::<2>::new();
    advanced.top.discover(2, 0).unwrap();
    assert_eq!(refused(&advanced, at(0)), Fault::Changed);
}

#[test]
fn production_requires_current_owner_epochs_and_measured_frequency() {
    // Even an authentic certificate can describe a retired execution domain.
    for which in 0..7 {
        let mut v = Valid::<2>::new();
        let next = Nz::new(2).unwrap();
        match which {
            0 => v.profile.epochs.mapping = next,
            1 => v.profile.epochs.supply = next,
            2 => v.profile.epochs.platform = next,
            3 => {
                v.profile.epochs.counter = next;
                for task in &mut v.profile.tasks {
                    task.contract.counter_generation = next;
                }
            }
            4 => {
                v.profile.epochs.configuration = next;
                for task in &mut v.profile.tasks {
                    task.contract.grant.config_epoch = next;
                }
            }
            5 => {
                v.profile.epochs.authority = next;
                for task in &mut v.profile.tasks {
                    task.contract.grant.authority_epoch = next;
                }
            }
            _ => {
                v.evidence.hardware.frequency_hz = next;
                for task in &mut v.profile.tasks {
                    task.contract.frequency_hz = next;
                }
            }
        }
        v.resign();
        assert_eq!(refused(&v, at(0)), Fault::Changed, "case {which}");
    }
}

#[test]
fn evidence_must_cover_the_exact_strict_contract_claims() {
    for case in 0..10 {
        let mut v = Valid::<2>::new();
        match case {
            0 => v.evidence.hardware.frequency_hz = ONE,
            1 => v.evidence.wcet.ns[0] = Nz::new(19).unwrap(),
            2 => v.evidence.wcet.blocking_ns[1] = 3,
            3 => v.evidence.stop.lead_ns[1] = 1,
            4 => v.evidence.stop.latency_ns = Nz::new(6).unwrap(),
            5 => v.evidence.stop.dispatch_ns = Nz::new(2).unwrap(),
            6 => v.evidence.irq.irq.cost_ns = Nz::new(2).unwrap(),
            7 => v.evidence.irq.maintenance.cost_ns = Nz::new(2).unwrap(),
            8 => v.evidence.migration.policy = production::MigrationPolicy::Dynamic,
            _ => v.evidence.migration.cpu = v.cpu1,
        }
        // Re-sign so the failure must come from the claim binding, not merely
        // from a signature over the original evidence.
        v.resign();
        assert_eq!(refused(&v, at(0)), Fault::Unqualified, "claim case {case}");
    }
}

#[test]
fn evidence_expiry_is_inclusive_and_other_timebases_fail_closed() {
    let v = Valid::<2>::new();
    // Exactly at the cutoff is accepted; one nanosecond later is stale.
    assert!(admit::<2, 4>(&v, at(VALID_UNTIL)).is_ok());
    assert_eq!(refused(&v, at(VALID_UNTIL + 1)), Fault::Stale);

    let mut other_timebase = Valid::<2>::new();
    other_timebase.evidence.valid_until = Instant {
        timebase: Nz::new(2).unwrap(),
        time: TimeNs(VALID_UNTIL),
    };
    other_timebase.resign();
    assert_eq!(refused(&other_timebase, at(0)), Fault::Clock);
}

#[test]
fn wrong_task_set_cross_cpu_and_overflow_fail_closed() {
    // A different requested task set cannot reuse a certificate issued for
    // the original set, even when every evidence claim still matches.
    let v = Valid::<2>::new();
    let mut wrong_anchor = v.profile.clone();
    wrong_anchor.tasks[1].contract.cadence.anchor_ns += 1;
    let result: Result<Schedule<2, 4>, Fault> = production::admit(
        wrong_anchor,
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        v.target,
        &v.evidence,
        &v.certificate,
    );
    assert_eq!(result.err(), Some(Fault::Unqualified));

    let mut wrong_wcet = v.profile.clone();
    wrong_wcet.tasks[0].wcet_ns = Nz::new(19);
    let result: Result<Schedule<2, 4>, Fault> = production::admit(
        wrong_wcet,
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        v.target,
        &v.evidence,
        &v.certificate,
    );
    assert_eq!(result.err(), Some(Fault::Unqualified));

    // Tasks on CPU0 cannot be authorized by a target pinned to CPU1.
    let mut cross_cpu = Valid::<2>::new();
    cross_cpu.target.cpu = cross_cpu.cpu1;
    cross_cpu.evidence.migration.cpu = cross_cpu.cpu1;
    cross_cpu.resign();
    assert_eq!(refused(&cross_cpu, at(0)), Fault::Unqualified);

    // A set split across CPUs is rejected by the strict task contract itself.
    let mut mixed = Valid::<2>::new();
    mixed.profile.tasks[1].contract.nodes[0].owner.cpu = mixed.cpu1;
    let result: Result<Schedule<2, 4>, Fault> = production::admit(
        mixed.profile.clone(),
        &mixed.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        mixed.target,
        &mixed.evidence,
        &mixed.certificate,
    );
    assert_eq!(result.err(), Some(Fault::Contract));

    // The binding follows the actual CPU, so a correctly qualified CPU1 set
    // is accepted rather than hard-coding CPU0.
    let mut on_cpu1 = Valid::<2>::new();
    for task in &mut on_cpu1.profile.tasks {
        task.contract.nodes[0].owner.cpu = on_cpu1.cpu1;
    }
    on_cpu1.target.cpu = on_cpu1.cpu1;
    on_cpu1.evidence.migration.cpu = on_cpu1.cpu1;
    on_cpu1.resign();
    let accepted = admit::<2, 4>(&on_cpu1, at(0)).unwrap();
    assert_eq!(accepted.mode(), Some(Mode::Production));

    // Response-time or accounting arithmetic overflow is never accepted.
    for case in 0..2 {
        let mut overflow = Valid::<2>::new();
        if case == 0 {
            overflow.profile.maintenance.jitter_ns = u64::MAX;
        } else {
            overflow.profile.irq.jitter_ns = u64::MAX;
        }
        assert_eq!(
            refused(&overflow, at(0)),
            Fault::Overflow,
            "overflow case {case}"
        );
    }
}

#[test]
fn trial_and_legacy_hardware_approvals_cannot_enter_production_mode() {
    let v = Valid::<2>::new();
    let live = v.profile.epochs;

    // A trial approval is not accepted by the production mode.
    let result: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Production,
        |_, _| Some(Approval::Trial(live)),
    );
    assert_eq!(result.err(), Some(Fault::Unqualified));

    // A production approval cannot downgrade into Trial or legacy Strict.
    let production_approval = production::verify(
        &v.profile,
        &v.top,
        at(0),
        v.target,
        &v.evidence,
        &v.certificate,
    )
    .unwrap();
    let result: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Trial,
        |_, _| Some(Approval::Production(production_approval)),
    );
    assert_eq!(result.err(), Some(Fault::Unqualified));

    let production_approval = production::verify(
        &v.profile,
        &v.top,
        at(0),
        v.target,
        &v.evidence,
        &v.certificate,
    )
    .unwrap();
    let result: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Strict,
        |_, _| Some(Approval::Production(production_approval)),
    );
    assert_eq!(result.err(), Some(Fault::Unqualified));

    // A legitimate legacy hardware/trial certificate is accepted only by the
    // legacy Strict gate, never by Mode::Production.
    let legacy = legacy_certificate(&v);
    let legacy_target = strict::Target {
        authority_key: v.target.authority_key,
        build: v.target.build,
        platform: v.target.platform,
        workload: v.target.workload,
    };
    let legacy_ok: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Strict,
        |_, _| {
            Some(Approval::Hardware {
                live,
                target: legacy_target,
                certificate: &legacy,
            })
        },
    );
    assert_eq!(legacy_ok.map(|s| s.mode()), Ok(Some(Mode::Strict)));

    let legacy_rejected: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Production,
        |_, _| {
            Some(Approval::Hardware {
                live,
                target: legacy_target,
                certificate: &legacy,
            })
        },
    );
    assert_eq!(legacy_rejected.err(), Some(Fault::Unqualified));

    // Copying the legacy signature bytes into a production certificate does
    // not cross the domain separation: even for the same key, profile and
    // build/platform/workload, the production digest is different.
    let forged = production::Certificate {
        signature: legacy.signature,
    };
    assert!(matches!(
        production::verify(&v.profile, &v.top, at(0), v.target, &v.evidence, &forged),
        Err(Fault::Unqualified)
    ));

    // Conversely, a production signature cannot open the legacy gate.
    let mixed = strict::Certificate {
        timing: legacy.timing,
        analysis: legacy.analysis,
        signature: v.certificate.signature,
    };
    let mixed_rejected: Result<Schedule<2, 4>, Fault> = Schedule::admit(
        v.profile.clone(),
        &v.top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Strict,
        |_, _| {
            Some(Approval::Hardware {
                live,
                target: legacy_target,
                certificate: &mixed,
            })
        },
    );
    assert_eq!(mixed_rejected.err(), Some(Fault::Unqualified));
}
