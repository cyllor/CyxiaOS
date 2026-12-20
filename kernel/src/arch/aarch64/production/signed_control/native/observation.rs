//! One target per protected snapshot view. Selection requires an exact
//! deterministic rule AND a matching independently staged service grant.
//! A caller-supplied object, wildcard rule or supervisor role cannot retarget it.
use super::{ActionV2, D01Observation, Error, Identity, Target, signed_d01};
#[cfg(cyxia_business_task_services)]
use super::{now_ns, signed_business, signed_d02};
#[cfg(cyxia_business_task_services)]
use cyxia_kernel_core::control_plane::d02_policy_origin::{Origin, Target as TokenTarget};
use cyxia_kernel_core::control_plane::snapshot_store_v3::DomainObservation;

pub(super) fn select(
    boot: u64,
    rule: Option<(u16, u64)>,
    service: Option<Identity>,
) -> Result<Target, Error> {
    let primary = signed_d01::default_target(boot);
    if boot == 0 {
        return Err(Error::Denied);
    }
    let Some((domain, id)) = rule else {
        return Ok(primary);
    };
    if (domain, id) == (primary.domain, primary.object.id) {
        return Ok(primary);
    }
    let group = service
        .filter(|g| g.valid() && g.generation == boot && g.id == id && g.id != primary.object.id)
        .ok_or(Error::Denied)?;
    match domain {
        signed_d01::DOMAIN => Ok(signed_d01::target(boot, group)),
        #[cfg(cyxia_business_task_services)]
        signed_d02::DOMAIN => Ok(Target {
            domain,
            object: group,
            owner: primary.owner,
        }),
        _ => Err(Error::Denied),
    }
}

#[derive(Clone, Copy)]
pub(super) enum Observation {
    Weight(D01Observation),
    #[cfg(cyxia_business_task_services)]
    Tokens {
        domain: DomainObservation,
        origin: Origin,
        sampled_ns: u64,
        staged: bool,
    },
}

impl Observation {
    pub(super) fn capture(
        boot: u64,
        target: Target,
        previous: Option<&Self>,
    ) -> Result<Self, Error> {
        match target.domain {
            signed_d01::DOMAIN => {
                let prior = previous.and_then(|old| match old {
                    Self::Weight(old) => Some(old),
                    #[cfg(cyxia_business_task_services)]
                    Self::Tokens { .. } => None,
                });
                signed_d01::observe(boot, target, prior).map(Self::Weight)
            }
            #[cfg(cyxia_business_task_services)]
            signed_d02::DOMAIN => {
                signed_business::with_d02(boot, target.object, |owner, scheduler| {
                    let sampled_ns = now_ns();
                    let threads = live_group(boot, target, scheduler, sampled_ns, true)?;
                    let origin = Origin::capture(
                        owner,
                        TokenTarget::new(boot, target.owner.generation, target.object),
                        sampled_ns,
                    )?;
                    let state = origin.observation();
                    // F11 D02. An instantaneous count cannot prove a creation
                    // rate or the blocked fraction over an entire interval.
                    let domain = DomainObservation {
                        target,
                        fields: [None, Some(threads as u64), None, Some(state.queued as u64)],
                    };
                    Ok(Self::Tokens {
                        domain,
                        origin,
                        sampled_ns,
                        staged: signed_business::is_staged_epoch(boot),
                    })
                })
            }
            _ => Err(Error::Denied),
        }
    }

    pub(super) fn recheck(&self, boot: u64, target: Target) -> Result<(), Error> {
        if self.domain().target != target {
            return Err(Error::Stale);
        }
        match self {
            Self::Weight(o) => signed_d01::recheck(boot, target, o),
            #[cfg(cyxia_business_task_services)]
            Self::Tokens {
                domain,
                origin,
                sampled_ns,
                staged,
            } => {
                signed_business::with_d02(boot, target.object, |owner, scheduler| {
                    let now = now_ns();
                    let threads = live_group(boot, target, scheduler, now, true)?;
                    if domain.fields[1] != Some(threads as u64)
                        || origin.target()
                            != TokenTarget::new(boot, target.owner.generation, target.object)
                    {
                        return Err(Error::Stale);
                    }
                    let window = origin.observation();
                    if *staged && now / window.window_ns != window.window_index {
                        // Register may run in the next paid Decision window.
                        // Only an independently re-sampled unused owner qualifies.
                        origin.confirm_unstarted(owner, *sampled_ns, now)
                    } else {
                        origin.revalidate(owner, now)
                    }
                })
            }
        }
    }

    pub(super) fn check_scope(&self, boot: u64, target: Target) -> Result<(), Error> {
        match self {
            Self::Weight(_) => signed_d01::check_scope(boot, target),
            #[cfg(cyxia_business_task_services)]
            Self::Tokens { .. } => self.recheck(boot, target),
        }
    }

    pub(super) fn domain(&self) -> &DomainObservation {
        match self {
            Self::Weight(o) => &o.domain,
            #[cfg(cyxia_business_task_services)]
            Self::Tokens { domain, .. } => domain,
        }
    }

    pub(super) fn current(&self) -> ActionV2 {
        match self {
            Self::Weight(o) => ActionV2::GroupWeight(o.current_weight),
            #[cfg(cyxia_business_task_services)]
            Self::Tokens { origin, .. } => origin.current(),
        }
    }

    pub(super) fn sampled_ns(&self) -> u64 {
        match self {
            Self::Weight(o) => o.sampled_ns,
            #[cfg(cyxia_business_task_services)]
            Self::Tokens { sampled_ns, .. } => *sampled_ns,
        }
    }

    pub(super) fn generations(&self) -> (u64, u64) {
        match self {
            Self::Weight(o) => (o.ledger_generation, o.core_generation),
            // Both signed registries are fixed for this boot.
            #[cfg(cyxia_business_task_services)]
            Self::Tokens { origin, .. } => (origin.target().boot, origin.target().boot),
        }
    }
}

/// New sampling and policy installation require a real surviving group on
/// its admitted owner. Receipt reconciliation deliberately does not.
#[cfg(cyxia_business_task_services)]
pub(super) fn live_group(
    boot: u64,
    target: Target,
    scheduler: &cyxia_prototype::domains::tasks::Scheduler,
    now: u64,
    staged: bool,
) -> Result<usize, Error> {
    if target.domain != signed_d02::DOMAIN
        || target.owner
            != (Identity {
                id: 1,
                generation: boot,
            })
        || target.object.generation != boot
        || !(signed_business::is_live_epoch(boot)
            || staged && signed_business::is_staged_epoch(boot))
        || now < scheduler.last_now_ns()
    {
        return Err(Error::Stale);
    }
    let layout = signed_business::signed_layout(boot, true);
    if layout.generation != boot
        || layout.business_mask
            & layout.healthy_mask
            & !scheduler.quarantine_mask()
            & (1 << signed_business::GROUP_CPU)
            == 0
    {
        return Err(Error::NotReady);
    }
    let group = cyxia_prototype::domains::ObjectKey {
        id: target.object.id,
        generation: boot,
    };
    let observed = scheduler
        .group_observation(group, now)
        .map_err(|_| Error::Stale)?;
    if observed.threads == 0 {
        return Err(Error::Stale);
    }
    Ok(observed.threads)
}
