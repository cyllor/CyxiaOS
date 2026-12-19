//! Qualification of a specific SERIAL_V1 configuration. This is an internal
//! verifier, not a new public key service, wire ABI or source of authority.
use super::{Fault, Profile};
use core::num::NonZeroU64;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Append the exact strict task contract, response bounds and every admission
/// epoch to a domain-separated digest. The legacy hardware/trial certificate
/// and the production evidence gate use distinct labels around this shared
/// encoding; changing the encoding changes both domains together.
pub(super) fn update_profile<const N: usize>(
    hash: &mut Sha256,
    topology_epoch: NonZeroU64,
    profile: &Profile<N>,
    bounds: &[u64; N],
) -> Result<(), Fault> {
    let mut append = |n: u64| hash.update(n.to_le_bytes());
    let e = profile.epochs;
    for epoch in [
        topology_epoch,
        e.mapping,
        e.supply,
        e.authority,
        e.configuration,
        e.platform,
        e.counter,
    ] {
        append(epoch.get());
    }
    for demand in [profile.irq, profile.maintenance] {
        append(demand.cost_ns.get());
        append(demand.period_ns.get());
        append(demand.jitter_ns);
    }
    append(profile.dispatch_ns.get());
    append(profile.stop_latency_ns.get());
    append(N as u64);
    for (task, &bound) in profile.tasks.iter().zip(bounds) {
        let c = &task.contract;
        let g = c.grant;
        let n = &c.nodes[0];
        let owner = n.owner;
        for value in [
            g.boot_epoch.get(),
            g.grant.id,
            g.grant.generation,
            g.config_epoch.get(),
            g.authority_epoch.get(),
            c.cadence.timebase.get(),
            c.cadence.anchor_ns,
            c.cadence.period_ns.get(),
            c.deadline_ns,
            c.jitter_ns,
            c.budget_ns,
            u64::from(c.max_leases),
            c.tail_per_lease_ns,
            c.stop_reserve_ns,
            c.code_generation.get(),
            c.counter_generation.get(),
            c.frequency_hz.get(),
            u64::from(owner.task.get()),
            owner.task_generation.get(),
            owner.owner_epoch.get(),
            owner.cpu.id(),
            owner.cpu.generation().get(),
            u64::from(n.priority),
            task.wcet_ns.ok_or(Fault::Contract)?.get(),
            task.stop_lead_ns,
            task.blocking_ns.ok_or(Fault::Contract)?,
            u64::from(task.releases.get()),
            bound,
        ] {
            append(value);
        }
    }
    Ok(())
}

/// Retrieved independently by the protected platform owner at admission.
/// Never take the trust key, measured image or machine identity from the
/// submitted certificate. A policy change advances the authority epoch.
#[derive(Clone, Copy)]
pub struct Target {
    pub authority_key: [u8; 32],
    pub build: [u8; 32],
    pub platform: [u8; 32],
    pub workload: [u8; 32],
}

/// The qualification authority attests to the actual timing evidence and
/// matching analysis. Neither the trial nor the kernel issues certificates.
pub struct Certificate {
    pub timing: [u8; 32],
    pub analysis: [u8; 32],
    pub signature: [u8; 64],
}

impl Certificate {
    /// Called after validation. Fixed-width LE fields only. Model, node
    /// count, supply, empty predecessor set and binding of node budget to Q
    /// are invariants of this validated profile, not configurable inputs.
    pub fn digest<const N: usize>(
        &self,
        target: &Target,
        topology_epoch: NonZeroU64,
        profile: &Profile<N>,
        bounds: &[u64; N],
    ) -> Result<[u8; 32], Fault> {
        let mut hash = Sha256::new();
        hash.update(b"CyxiaOS/R1.2/SERIAL_V1/RT_STRICT/v1\0");
        for id in [
            target.authority_key,
            target.build,
            target.platform,
            target.workload,
            self.timing,
            self.analysis,
        ] {
            if id == [0; 32] {
                return Err(Fault::Unqualified);
            }
            hash.update(id);
        }
        update_profile(&mut hash, topology_epoch, profile, bounds)?;
        Ok(hash.finalize().into())
    }

    pub(super) fn verify<const N: usize>(
        &self,
        target: &Target,
        epoch: NonZeroU64,
        profile: &Profile<N>,
        bounds: &[u64; N],
    ) -> Result<(), Fault> {
        let digest = self.digest(target, epoch, profile, bounds)?;
        VerifyingKey::from_bytes(&target.authority_key)
            .and_then(|key| key.verify_strict(&digest, &Signature::from_bytes(&self.signature)))
            .map_err(|_| Fault::Unqualified)
    }
}
