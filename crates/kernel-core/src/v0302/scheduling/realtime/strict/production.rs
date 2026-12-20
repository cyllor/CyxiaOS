//! Production `RT_STRICT` admission gate for `SERIAL_V1`.
//!
//! This gate is deliberately separate from the synthetic trial/selftest path
//! in `certificate.rs`. Only a complete production evidence bundle that is
//! bound to the actual live build, platform, workload, CPU generation and
//! evidence generation, and signed in the production hash domain, can produce
//! the opaque approval consumed by `Schedule::admit(..., Mode::Production)`.
//! A trial approval, a legacy hardware/trial certificate, a missing evidence
//! class, an expired bundle or a stale generation never verify here.
//!
//! The AArch64 direct-supply adapter calls [`admit`] with separate owner and
//! issuer inputs. This gate issues no evidence. The reference board has no
//! RT-P3 qualification, and a soft catalog never supplies strict authority.

use super::certificate::update_profile;
use super::{Demand, Epochs, Fault, Mode, Profile, Schedule};
use crate::v0302::{
    budget::GrantRegistry,
    time::Instant,
    topology::{CpuRef, CpuState, CpuTopology},
};
use core::num::NonZeroU64;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const DIGEST_LABEL: &[u8] = b"CyxiaOS/R1.2/SERIAL_V1/RT_STRICT/PRODUCTION/v2\0";

/// Trusted live production facts retrieved by the protected platform owner at
/// admission. Never take the authority key, measured identities, CPU binding
/// or evidence generation from the submitted evidence or certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub authority_key: [u8; 32],
    pub build: [u8; 32],
    pub platform: [u8; 32],
    pub workload: [u8; 32],
    /// The one CPU (identity and generation) the strict set is placed on.
    pub cpu: CpuRef,
    /// Independently sampled under the live owner gate. These are already
    /// signed via the profile and must not be copied from the request.
    pub epochs: Epochs,
    pub frequency_hz: NonZeroU64,
    /// Current production evidence generation. A bundle issued for any other
    /// generation is stale and cannot be replayed.
    pub evidence_generation: NonZeroU64,
}

/// Qualification evidence for the actual, measured hardware and its accepted
/// topology. The frequency is the PMU conversion clock used by the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hardware {
    pub digest: [u8; 32],
    pub topology_epoch: NonZeroU64,
    pub frequency_hz: NonZeroU64,
}

/// Per-task worst-case execution cost and blocking bounds from the
/// qualification run. Every entry must cover the submitted contract exactly;
/// an aggregate digest or a WCET for a different task set is insufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wcet<const N: usize> {
    pub digest: [u8; 32],
    /// Includes attributable kernel work and all accounting rounding.
    pub ns: [NonZeroU64; N],
    /// Proven blocking bound for each task. A missing bound cannot be zero.
    pub blocking_ns: [u64; N],
}

/// Stop, dispatch and accounting overhead evidence for the qualified set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop<const N: usize> {
    pub digest: [u8; 32],
    /// Measured wall-clock latency from a budget alarm to a confirmed stop.
    pub latency_ns: NonZeroU64,
    /// Per-task lead programmed inside Q.
    pub lead_ns: [u64; N],
    /// Release, switch, accounting, publication and post-stop work per lease.
    pub dispatch_ns: NonZeroU64,
}

/// Upper arrival curves for IRQ/IPI and background maintenance that were
/// qualified for this task set. An unmodelled source cannot be represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Irq {
    pub digest: [u8; 32],
    pub irq: Demand,
    pub maintenance: Demand,
}

/// The only migration policy that can be admitted with `SERIAL_V1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationPolicy {
    /// The whole finite-horizon task set stays on one fixed CPU generation.
    Fixed,
    /// Dynamic migration is outside the SERIAL_V1 production model.
    Dynamic,
}

/// Evidence that the qualified set is confined to one fixed CPU and has no
/// online replacement or migration for its complete finite horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    pub digest: [u8; 32],
    pub policy: MigrationPolicy,
    pub cpu: CpuRef,
}

/// The complete production qualification bundle. Every identity, generation,
/// validity cutoff and per-task claim is covered by the production signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence<const N: usize> {
    /// Identities measured by the qualification run. They must equal the live
    /// `Target` identities, never act as their own trust root.
    pub build: [u8; 32],
    pub platform: [u8; 32],
    pub workload: [u8; 32],
    /// Evidence-bundle generation this bundle was issued for. Must equal
    /// `Target::evidence_generation`.
    pub generation: NonZeroU64,
    /// Inclusive admission cutoff in its own timebase. Admission after this
    /// instant fails closed with `Fault::Stale`.
    pub valid_until: Instant,
    pub hardware: Hardware,
    pub wcet: Wcet<N>,
    pub stop: Stop<N>,
    pub irq: Irq,
    pub migration: Migration,
}

/// Production-domain signature. A legacy `certificate::Certificate` is a
/// different type and cannot be passed here; copying its signature bytes also
/// fails because the two digests have different domains and contents.
pub struct Certificate {
    pub signature: [u8; 64],
}

impl Certificate {
    /// Digest of the complete production admission input. Fixed-width LE
    /// fields only. Missing (`[0; 32]`) evidence or trusted identities are
    /// rejected before they can be signed or accepted.
    pub fn digest<const N: usize>(
        &self,
        target: &Target,
        topology_epoch: NonZeroU64,
        profile: &Profile<N>,
        bounds: &[u64; N],
        evidence: &Evidence<N>,
    ) -> Result<[u8; 32], Fault> {
        let mut hash = Sha256::new();
        hash.update(DIGEST_LABEL);
        for id in [
            target.authority_key,
            target.build,
            target.platform,
            target.workload,
            evidence.build,
            evidence.platform,
            evidence.workload,
            evidence.hardware.digest,
            evidence.wcet.digest,
            evidence.stop.digest,
            evidence.irq.digest,
            evidence.migration.digest,
        ] {
            if id == [0; 32] {
                return Err(Fault::Unqualified);
            }
            hash.update(id);
        }
        let mut append = |n: u64| hash.update(n.to_le_bytes());
        append(target.cpu.id());
        append(target.cpu.generation().get());
        append(target.evidence_generation.get());
        append(evidence.generation.get());
        append(evidence.valid_until.timebase.get());
        append(evidence.valid_until.time.0);
        append(evidence.hardware.topology_epoch.get());
        append(evidence.hardware.frequency_hz.get());
        for i in 0..N {
            append(evidence.wcet.ns[i].get());
            append(evidence.wcet.blocking_ns[i]);
            append(evidence.stop.lead_ns[i]);
        }
        append(evidence.stop.latency_ns.get());
        append(evidence.stop.dispatch_ns.get());
        for demand in [evidence.irq.irq, evidence.irq.maintenance] {
            append(demand.cost_ns.get());
            append(demand.period_ns.get());
            append(demand.jitter_ns);
        }
        append(match evidence.migration.policy {
            MigrationPolicy::Fixed => 1,
            MigrationPolicy::Dynamic => 2,
        });
        append(evidence.migration.cpu.id());
        append(evidence.migration.cpu.generation().get());
        update_profile(&mut hash, topology_epoch, profile, bounds)?;
        Ok(hash.finalize().into())
    }
}

/// Opaque production authorization. Only [`verify`] constructs this value, so
/// the `Mode::Production` arm of `Schedule::admit` can only receive it after
/// the complete production gate has run. The scheduler re-runs the same gate
/// against the exact submitted profile, response bounds, topology and time.
pub struct Approval<'a, const N: usize> {
    target: Target,
    evidence: &'a Evidence<N>,
    certificate: &'a Certificate,
}

impl<'a, const N: usize> Approval<'a, N> {
    pub(super) fn verify<const C: usize>(
        &self,
        topology: &CpuTopology<C>,
        profile: &Profile<N>,
        bounds: &[u64; N],
        now: Instant,
    ) -> Result<Epochs, Fault> {
        verify_bound(
            topology,
            now,
            &self.target,
            self.evidence,
            self.certificate,
            profile,
            bounds,
        )?;
        Ok(self.target.epochs)
    }
}

fn verify_bound<const N: usize, const C: usize>(
    topology: &CpuTopology<C>,
    now: Instant,
    target: &Target,
    evidence: &Evidence<N>,
    certificate: &Certificate,
    profile: &Profile<N>,
    bounds: &[u64; N],
) -> Result<(), Fault> {
    // Absence is never a wildcard. The signature covers every one of these
    // identities and evidence classes; a zero value is rejected outright.
    if target.authority_key == [0; 32]
        || target.build == [0; 32]
        || target.platform == [0; 32]
        || target.workload == [0; 32]
        || evidence.build == [0; 32]
        || evidence.platform == [0; 32]
        || evidence.workload == [0; 32]
        || evidence.hardware.digest == [0; 32]
        || evidence.wcet.digest == [0; 32]
        || evidence.stop.digest == [0; 32]
        || evidence.irq.digest == [0; 32]
        || evidence.migration.digest == [0; 32]
    {
        return Err(Fault::Unqualified);
    }
    // Measured identities and evidence generation must match the live facts
    // read by the protected owner. A different build, platform, workload or
    // generation is stale, not a new qualification.
    if evidence.build != target.build
        || evidence.platform != target.platform
        || evidence.workload != target.workload
        || evidence.generation != target.evidence_generation
    {
        return Err(Fault::Changed);
    }
    // Evidence expires inclusively in its own timebase.
    if now.timebase != evidence.valid_until.timebase {
        return Err(Fault::Clock);
    }
    if now.time.0 > evidence.valid_until.time.0 {
        return Err(Fault::Stale);
    }
    // Production SERIAL_V1 is fixed to exactly one online CPU generation.
    if evidence.migration.policy != MigrationPolicy::Fixed
        || evidence.migration.cpu != target.cpu
        || topology
            .cpu(target.cpu)
            .is_none_or(|cpu| cpu.state != CpuState::Online)
        || profile
            .tasks
            .iter()
            .any(|task| task.contract.nodes[0].owner.cpu != target.cpu)
    {
        return Err(Fault::Unqualified);
    }
    let first = &profile.tasks[0].contract;
    // The hardware qualification must have observed the current topology
    // epoch and the exact PMU clock used by the contract.
    if evidence.hardware.topology_epoch != topology.epoch() {
        return Err(Fault::Changed);
    }
    if evidence.hardware.frequency_hz != first.frequency_hz {
        return Err(Fault::Unqualified);
    }
    // A previously valid signature can outlive a mapping, supply domain,
    // platform clock or authorization. Compare the independently sampled
    // facts before publishing the staged grants, even for a valid signer.
    if target.epochs != profile.epochs || target.frequency_hz != first.frequency_hz {
        return Err(Fault::Changed);
    }
    // Every per-task claim must cover the submitted strict contract exactly.
    for (i, spec) in profile.tasks.iter().enumerate() {
        if spec.wcet_ns != Some(evidence.wcet.ns[i])
            || spec.blocking_ns != Some(evidence.wcet.blocking_ns[i])
            || spec.stop_lead_ns != evidence.stop.lead_ns[i]
        {
            return Err(Fault::Unqualified);
        }
    }
    if evidence.stop.latency_ns != profile.stop_latency_ns
        || evidence.stop.dispatch_ns != profile.dispatch_ns
        || evidence.irq.irq != profile.irq
        || evidence.irq.maintenance != profile.maintenance
    {
        return Err(Fault::Unqualified);
    }
    let digest = certificate.digest(target, topology.epoch(), profile, bounds, evidence)?;
    VerifyingKey::from_bytes(&target.authority_key)
        .and_then(|key| key.verify_strict(&digest, &Signature::from_bytes(&certificate.signature)))
        .map_err(|_| Fault::Unqualified)
}

/// Verify a complete production evidence bundle against the actual live facts.
/// The returned approval is still re-verified by `Schedule::admit`.
pub fn verify<'a, const N: usize, const C: usize>(
    profile: &Profile<N>,
    topology: &CpuTopology<C>,
    now: Instant,
    target: Target,
    evidence: &'a Evidence<N>,
    certificate: &'a Certificate,
) -> Result<Approval<'a, N>, Fault> {
    let bounds = profile.analyze()?;
    verify_bound(
        topology,
        now,
        &target,
        evidence,
        certificate,
        profile,
        &bounds,
    )?;
    Ok(Approval {
        target,
        evidence,
        certificate,
    })
}

/// The protected production entry point. It requires the complete production
/// bundle and admits the strict task set with `Mode::Production` only; it
/// cannot fall back to Trial or the legacy `Mode::Strict` hardware path.
///
/// Callers must serialize this with topology changes, hold the protected
/// owner gate and supply evidence issued by the real qualification authority.
pub fn admit<'a, const N: usize, const S: usize, const C: usize>(
    profile: Profile<N>,
    topology: &CpuTopology<C>,
    registry: &mut GrantRegistry<N>,
    now: Instant,
    target: Target,
    evidence: &'a Evidence<N>,
    certificate: &'a Certificate,
) -> Result<Schedule<N, S>, Fault> {
    let approval = verify(&profile, topology, now, target, evidence, certificate)?;
    Schedule::admit(
        profile,
        topology,
        registry,
        now,
        Mode::Production,
        |_, _| Some(super::Approval::Production(approval)),
    )
}
