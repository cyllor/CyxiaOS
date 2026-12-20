//! Read-only D02 policy origination: generation-bound candidate inputs and
//! the bounded `SpawnTokens` candidate set derived from ActionSchema v2.
//!
//! This module is the kernel-core seam between the live D02 task-group owner
//! and the signed candidate registry. It does not register a snapshot target,
//! install a rule profile, decide, publish or APPLY a policy, and it never
//! turns an observation into a creation credit. `Owner::accept` remains the
//! sole APPLY authority. The signed control path uses a captured origin to
//! validate the desired target and derive the group-specific candidates.
//!
//! Candidate values are never supplied by a caller or model: every candidate
//! is a `SpawnTokens` tier returned by the versioned `ActionSchema` v2 for
//! domain 2. The candidate set is bound to the exact boot, executor and task
//! group generations that produced the observation. Old generations, groups
//! with an unresolved UNKNOWN creation effect, and a group whose accepted
//! policy effect still awaits terminal custody are rejected instead of
//! guessed.

use super::{
    Error, Identity,
    action_schema_v2::ActionV2,
    d02_owner_v0199::{GroupKey, GroupObservation, Owner},
};

/// ActionSchema v2 / SnapshotReply v3 domain for D02 task-group creation tokens.
pub const DOMAIN: u16 = 2;

/// Storage ceiling for the local D02 `SpawnTokens` tier inventory. The
/// versioned ActionSchema currently exposes four tiers; growth beyond this
/// bound fails closed instead of truncating a candidate set.
pub const MAX_CANDIDATES: usize = 4;

/// Exact D02 task-group target bound to the live owner incarnation. The
/// domain is fixed to [`DOMAIN`] by construction, and `group.generation` must
/// still be the registered task-group generation for this boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    /// Boot epoch of the D02 owner and the signed task group.
    pub boot: u64,
    /// Executor generation bound at D02 owner boot (`Owner::executor`).
    pub executor: u64,
    /// Signed task-group identity including its generation.
    pub group: Identity,
}

impl Target {
    pub const fn new(boot: u64, executor: u64, group: Identity) -> Self {
        Self {
            boot,
            executor,
            group,
        }
    }

    /// ActionSchema v2 / SnapshotReply v3 domain fixed for every D02 target.
    pub const fn domain(self) -> u16 {
        DOMAIN
    }

    /// The generation-bound read key used against `Owner::observe_group`.
    pub const fn key(self) -> GroupKey {
        GroupKey {
            boot: self.boot,
            executor: self.executor,
            group: self.group,
        }
    }

    pub const fn valid(self) -> bool {
        self.boot != 0 && self.executor != 0 && self.group.valid()
    }
}

/// One generation-bound D02 policy origin: the exact live observation and the
/// schema tiers still admitted by health, capacity and change constraints.
/// This is a read-only description, never an authorization or an APPLY plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    target: Target,
    observation: GroupObservation,
    candidates: [ActionV2; MAX_CANDIDATES],
    len: usize,
}

impl Origin {
    /// Capture the live D02 group state and derive the admitted candidates.
    ///
    /// Fail-closed errors:
    ///
    /// * `NotReady` — the owner is unbound or the exact group has an
    ///   unresolved `State::Unknown` creation effect, so `healthy == false`.
    ///   No candidate is guessed for uncertain custody.
    /// * `Busy` — an accepted policy effect still awaits terminal custody;
    ///   `Owner::legal` refuses every admission change until it is reported
    ///   and retired.
    /// * `Stale` — boot/executor/group generation does not match the live
    ///   owner or the exact registered task group (old generation or unknown
    ///   group).
    /// * `Denied` — invalid target, the live limit is not a registered
    ///   `SpawnTokens` tier, or the local schema yields an unknown D02 action
    ///   family.
    /// * `Clock` — `now` is zero or precedes the owner's last accepted instant.
    /// * `Exhausted` — the local D02 schema inventory exceeds
    ///   [`MAX_CANDIDATES`]; a partial candidate set is never silently built.
    ///
    /// Candidate constraints, applied to the schema inventory:
    ///
    /// * **health** — an origin is never issued while `healthy == false`;
    /// * **capacity** — a tier is kept only if its limit covers the tokens
    ///   already consumed in the current window (`limit >= used`, so the
    ///   candidate never leaves the live window over-subscribed), or it merely
    ///   preserves the live limit for a same-value renewal;
    /// * **stability** — while `change_blocked` is true, only the live limit
    ///   is kept because `Owner::legal` refuses every other change.
    ///
    /// Thread, pending and receipt capacities remain owner-managed admission
    /// gates; a token candidate never reserves or creates a thread.
    pub fn capture(owner: &Owner, target: Target, now: u64) -> Result<Self, Error> {
        if !target.valid() {
            return Err(Error::Denied);
        }
        let observation = owner.observe_group(target.key(), now)?;
        if !observation.healthy {
            return Err(Error::NotReady);
        }
        if observation.policy_pending {
            return Err(Error::Busy);
        }
        let tiers = ActionV2::values(DOMAIN)?;
        if tiers.len() > MAX_CANDIDATES {
            return Err(Error::Exhausted);
        }
        let current = ActionV2::SpawnTokens(observation.limit);
        if !tiers.contains(&current) {
            return Err(Error::Denied);
        }
        let mut candidates = [ActionV2::SpawnTokens(0); MAX_CANDIDATES];
        let mut len = 0;
        for &value in tiers {
            // D02 has exactly one registered action family. Any other family
            // means this origin model and the schema disagree: fail closed.
            let ActionV2::SpawnTokens(limit) = value else {
                return Err(Error::Denied);
            };
            let preserves = value == current;
            if !preserves && (observation.change_blocked || limit < observation.used) {
                continue;
            }
            candidates[len] = value;
            len += 1;
        }
        Ok(Self {
            target,
            observation,
            candidates,
            len,
        })
    }

    pub const fn domain(&self) -> u16 {
        DOMAIN
    }

    pub const fn target(&self) -> Target {
        self.target
    }

    pub const fn observation(&self) -> GroupObservation {
        self.observation
    }

    /// The current live `SpawnTokens` action for the observed limit tier.
    pub const fn current(&self) -> ActionV2 {
        ActionV2::SpawnTokens(self.observation.limit)
    }

    /// Raw tokens already consumed in the observed window, for binding into
    /// candidate raw fields. `None` is never returned: an unknown observation
    /// is rejected at capture rather than mapped to a zero.
    pub const fn used(&self) -> Option<u64> {
        Some(self.observation.used as u64)
    }

    /// Health flag for binding into candidate raw fields. Capture already
    /// requires `healthy == true`; the observable flag is still the real one.
    pub const fn healthy(&self) -> Option<bool> {
        Some(self.observation.healthy)
    }

    /// Schema-ordered candidate tiers surviving health, capacity and change
    /// constraints. Order is the `ActionV2::values(DOMAIN)` tier order.
    pub fn candidates(&self) -> &[ActionV2] {
        &self.candidates[..self.len]
    }

    /// Whether `value` is an admitted candidate. Unknown domains/families and
    /// invalid `SpawnTokens` tiers are never admitted.
    pub fn permits(&self, value: ActionV2) -> bool {
        self.candidates().contains(&value)
    }

    /// Resolve of the first stopped controller read requires a full new
    /// CPU0 grant. Re-sample the same boot owner in that grant, before it
    /// has ever accepted a creation or policy. No running owner's token
    /// observation can use this proof, even after all receipts are ACKed.
    /// The original signed sample and deadline remain unchanged.
    pub fn confirm_unstarted(&self, owner: &Owner, sampled_ns: u64, now: u64) -> Result<(), Error> {
        let age = now.checked_sub(sampled_ns).ok_or(Error::Clock)?;
        if sampled_ns == 0 || age >= cyxia_control_model::native_v0199::MAX_AGE_NS {
            return Err(Error::Expired);
        }
        if !owner.unused_since_bind() {
            return Err(Error::Stale);
        }
        let old = self.observation;
        let current = Self::capture(owner, self.target, now)?;
        let fresh = current.observation;
        if old.window_index != sampled_ns / old.window_ns
            || old.window_remaining_ns != old.window_ns - sampled_ns % old.window_ns
            || old.window_index.checked_add(1) != Some(fresh.window_index)
            || old
                != (GroupObservation {
                    window_index: old.window_index,
                    window_remaining_ns: old.window_remaining_ns,
                    ..fresh
                })
            || self.candidates() != current.candidates()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Re-read the live owner and reject an origin whose generation, live
    /// limit, policy version, window usage, health or change state moved.
    /// Callers must revalidate at the decision/publish point; an old
    /// generation or an unknown effect is never a candidate.
    pub fn revalidate(&self, owner: &Owner, now: u64) -> Result<(), Error> {
        let fresh = owner.observe_group(self.target.key(), now)?;
        let old = self.observation;
        if fresh.key != old.key
            || fresh.limit != old.limit
            || fresh.default_limit != old.default_limit
            || fresh.used != old.used
            || fresh.window_index != old.window_index
            || fresh.window_ns != old.window_ns
            || fresh.queued != old.queued
            || fresh.live != old.live
            || fresh.policy_version != old.policy_version
            || fresh.policy_until_ns != old.policy_until_ns
            || fresh.healthy != old.healthy
            || fresh.policy_pending != old.policy_pending
            || fresh.change_blocked != old.change_blocked
        {
            return Err(Error::Stale);
        }
        if !fresh.healthy {
            return Err(Error::NotReady);
        }
        Ok(())
    }
}
