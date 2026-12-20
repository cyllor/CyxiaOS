//! Scheduling observations and weight effects for a boot-bound signed group.

use super::{role_loader::now_ns, signed_business};
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_work_v1::ApplyWorkV1,
    cpu0_v0199::BUSINESS_THREAD_ID_BASE,
    snapshot_store_v3::{DomainObservation, Target},
};
use cyxia_prototype::domains::{
    Error as SchedulerError, ObjectKey, PolicyStamp,
    tasks::{GroupSchedulingObservation, Scheduler},
};

#[derive(Clone, Copy)]
pub(super) struct D01Observation {
    pub domain: DomainObservation,
    pub current_weight: u16,
    pub sampled_ns: u64,
    pub ledger_generation: u64,
    pub core_generation: u64,
    /// Raw v1 owner observation retained with the protected published sample.
    /// It is not encoded in the old u16 CPU-occupancy wire field.
    pub scheduling: GroupSchedulingObservation,
    pub capacity_cpu_mask: u64,
}

impl D01Observation {
    pub(super) fn with_previous(mut self, previous: Option<&Self>) -> Self {
        let previous = previous.filter(|previous| {
            previous.domain.target == self.domain.target
                && previous.ledger_generation == self.ledger_generation
                && previous.core_generation == self.core_generation
                && previous.capacity_cpu_mask == self.capacity_cpu_mask
        });
        self.domain.fields = self.scheduling.legacy_d01_fields(
            previous.map(|previous| &previous.scheduling),
            self.capacity_cpu_mask.count_ones(),
        );
        self
    }
}

pub(super) const DOMAIN: u16 = 1;

/// The binding comes from protected boot selection, never an EL0 action.
pub(super) const fn target(epoch: u64, object: Identity) -> Target {
    Target {
        domain: DOMAIN,
        object,
        owner: Identity {
            id: 1,
            generation: epoch,
        },
    }
}

pub(super) const fn default_target(epoch: u64) -> Target {
    target(
        epoch,
        Identity {
            id: BUSINESS_THREAD_ID_BASE,
            generation: epoch,
        },
    )
}

fn inspect<T>(
    epoch: u64,
    scope: Target,
    include_staged: bool,
    access: impl FnOnce(&mut Scheduler, ObjectKey, u64) -> Result<T, Error>,
) -> Result<T, Error> {
    if scope != target(epoch, scope.object)
        || !scope.object.valid()
        || scope.object.generation != epoch
    {
        return Err(Error::Stale);
    }
    let group = ObjectKey {
        id: scope.object.id,
        generation: epoch,
    };
    signed_business::try_scheduler(|scheduler| {
        if !(signed_business::is_live_epoch(epoch)
            || include_staged && signed_business::is_staged_epoch(epoch))
        {
            return Err(Error::Stale);
        }
        // Include the resident slot in capacity only when the signed roster
        // admits it. Observing a slot grants neither a turn nor a dispatch.
        let layout = signed_business::signed_layout(epoch, true);
        let capacity = layout.business_mask & layout.healthy_mask & !scheduler.quarantine_mask();
        if layout.generation != epoch || capacity == 0 {
            return Err(Error::Stale);
        }
        access(scheduler, group, capacity)
    })
    .ok_or(Error::Busy)?
}

fn scheduler_error(error: SchedulerError) -> Error {
    match error {
        SchedulerError::Auth => Error::Denied,
        SchedulerError::Busy | SchedulerError::Again => Error::Busy,
        SchedulerError::NotReady => Error::NotReady,
        SchedulerError::Stale | SchedulerError::NotFound | SchedulerError::Conflict => Error::Stale,
        SchedulerError::Expired => Error::Expired,
        SchedulerError::Capacity | SchedulerError::Budget | SchedulerError::Overflow => {
            Error::Exhausted
        }
        _ => Error::Invalid,
    }
}

pub(super) fn check_scope(epoch: u64, expected: Target) -> Result<(), Error> {
    inspect(epoch, expected, true, |scheduler, object, _| {
        scheduler
            .weight_version(object)
            .map(|_| ())
            .map_err(scheduler_error)
    })
}

// Registration and publication compare only the live group identity,
// generations, eligible pool, membership and weight. Check those under the same gate
// and clock floor as capture, without copying or summarizing telemetry.
pub(super) fn recheck(
    epoch: u64,
    expected: Target,
    observation: &D01Observation,
) -> Result<(), Error> {
    let weight = inspect(epoch, expected, true, |scheduler, object, capacity| {
        if observation.capacity_cpu_mask != capacity {
            return Err(Error::Stale);
        }
        scheduler
            .observed_member_weight(object, now_ns())
            .map_err(scheduler_error)
    })?;
    if observation.domain.target != expected
        || observation.scheduling.group.group.id != expected.object.id
        || observation.scheduling.group.group.generation != epoch
        || observation.ledger_generation != epoch
        || observation.core_generation != epoch
        || observation.current_weight != weight
    {
        return Err(Error::Stale);
    }
    Ok(())
}

pub(super) fn observe(
    epoch: u64,
    expected: Target,
    previous: Option<&D01Observation>,
) -> Result<D01Observation, Error> {
    let (captured, capacity_cpu_mask) =
        inspect(epoch, expected, true, |scheduler, object, capacity| {
            let snapshot = scheduler
                .group_scheduling_snapshot(object, now_ns())
                .map_err(scheduler_error)?;
            Ok((snapshot, capacity))
        })?;
    // Exact percentile selection is bounded by the v1 sample capacity and is
    // performed after try_scheduler released its short owner/IRQ gate.
    let scheduling = captured.summarize();
    let group = scheduling.group;
    if group.threads == 0 {
        return Err(Error::Stale);
    }
    Ok(D01Observation {
        domain: DomainObservation {
            target: expected,
            fields: [None; 4],
        },
        current_weight: group.current_weight,
        sampled_ns: group.sampled_ns,
        // The generation is fixed for the boot. Retirement or quarantine
        // can still shrink the eligible pool between two observations.
        ledger_generation: epoch,
        core_generation: epoch,
        scheduling,
        capacity_cpu_mask,
    }
    .with_previous(previous))
}

fn weight(owner: Target, work: ApplyWorkV1<'_>) -> Result<u16, Error> {
    if !work.key.valid() || work.plan_version == 0 || work.domain != owner.domain {
        return Err(Error::Invalid);
    }
    if work.target != owner.object || work.executor_generation != owner.owner.generation {
        return Err(Error::Stale);
    }
    match ActionV2::decode(work.domain, 1, work.payload)? {
        ActionV2::GroupWeight(weight) => Ok(weight),
        _ => Err(Error::Invalid),
    }
}

pub(super) fn apply(
    expected: Target,
    work: ApplyWorkV1<'_>,
    prior_target_version: u64,
    sampled_ns: u64,
    valid_until_ns: u64,
    published_ns: u64,
    apply_deadline_ns: u64,
) -> Result<(), Error> {
    let weight = weight(expected, work)?;
    inspect(
        work.key.boot_epoch,
        expected,
        false,
        |scheduler, target, _| {
            if scheduler.weight_version(target).map_err(scheduler_error)? != prior_target_version {
                return Err(Error::Stale);
            }
            // Sample under the shared writer lock to preserve monotonic order.
            let now = now_ns();
            if now > apply_deadline_ns {
                return Err(Error::Expired);
            }
            let stamp = PolicyStamp::new(work.plan_version, sampled_ns, published_ns)
                .map_err(scheduler_error)?;
            if stamp.installed_until_ns != valid_until_ns {
                return Err(Error::Denied);
            }
            scheduler
                .install_published_weight(target, weight, stamp, published_ns, now)
                .map_err(scheduler_error)
        },
    )
}

pub(super) fn verify_applied(
    expected: Target,
    work: ApplyWorkV1<'_>,
    _now_ns: u64,
) -> Result<u64, Error> {
    let weight = weight(expected, work)?;
    inspect(
        work.key.boot_epoch,
        expected,
        false,
        |scheduler, target, _| {
            scheduler
                .verify_weight_effect(target, work.plan_version, weight, now_ns())
                .map_err(scheduler_error)
        },
    )
}
