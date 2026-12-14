//! Fixed-priority response-time analysis, R1.2 §7.2. Times are nanoseconds.
//! One fixed CPU, independent periodic SERIAL_V1 tasks, no suspension,
//! dynamic migration, nested servers, locks or device completion endpoints.
use super::{Epochs, Fault};
use crate::v0302::scheduling::realtime::{Contract, Model};
use core::num::{NonZeroU16, NonZeroU64 as Nz};

const MAX_ITERATIONS: usize = 256;

/// An upper arrival curve for either IRQ/IPI or background maintenance.
/// An unmodelled source cannot be represented by a zero cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Demand {
    pub cost_ns: Nz,
    pub period_ns: Nz,
    pub jitter_ns: u64,
}

impl Demand {
    fn demand(self, window: u64) -> Result<u64, Fault> {
        amount(window, self.jitter_ns, self.period_ns, self.cost_ns.get())
    }
}

fn amount(window: u64, jitter: u64, period: Nz, cost: u64) -> Result<u64, Fault> {
    window
        .checked_add(jitter)
        .and_then(|t| t.div_ceil(period.get()).checked_mul(cost))
        .ok_or(Fault::Overflow)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supply {
    Direct,
    Throttled,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Periodic {
    pub contract: Contract<1>,
    /// Includes attributable kernel work and all accounting rounding.
    pub wcet_ns: Option<Nz>,
    /// Program a budget stop this far before Q, within the original credit.
    /// The platform must bound post-alarm CPU by this lead plus one tail.
    pub stop_lead_ns: u64,
    /// None means unknown. Some(0) requires a proven absence of blocking.
    pub blocking_ns: Option<u64>,
    /// Finite commitment. Every result retains a slot until the set retires.
    pub releases: NonZeroU16,
}

#[derive(Clone, Debug)]
pub struct Profile<const N: usize> {
    /// Strictly descending priority. Bit zero is the most urgent task.
    pub tasks: [Periodic; N],
    pub irq: Demand,
    pub maintenance: Demand,
    /// Release, switch, accounting, publication and post-stop work per lease.
    pub dispatch_ns: Nz,
    /// Wall limit for stopping after an alarm, distinct from charged CPU tail.
    pub stop_latency_ns: Nz,
    pub supply: Supply,
    pub epochs: Epochs,
}

impl<const N: usize> Profile<N> {
    fn validate(&self) -> Result<[u64; N], Fault> {
        if !(1..=64).contains(&N) || self.supply != Supply::Direct {
            return Err(Fault::Unsupported);
        }
        let first = &self.tasks[0].contract;
        let mut costs = [0; N];
        for (i, spec) in self.tasks.iter().enumerate() {
            let c = &spec.contract;
            let n = &c.nodes[0];
            if c.model != Model::Serial
                || n.supply != (0..c.deadline_ns)
                || n.budget_ns != c.budget_ns
                || n.owner.cpu != first.nodes[0].owner.cpu
                || c.cadence.timebase != first.cadence.timebase
                || c.counter_generation != self.epochs.counter
                || c.frequency_hz != first.frequency_hz
                || c.code_generation != first.code_generation
                || c.grant.boot_epoch != first.grant.boot_epoch
                || c.grant.authority_epoch != self.epochs.authority
                || c.grant.config_epoch != self.epochs.configuration
                || spec
                    .wcet_ns
                    .and_then(|v| v.get().checked_add(spec.stop_lead_ns))
                    .and_then(|v| v.checked_add(self.dispatch_ns.get()))
                    .is_none_or(|v| v > c.budget_ns)
                || spec.blocking_ns.is_none()
                || self.tasks[..i].iter().any(|p| {
                    let other = &p.contract.nodes[0];
                    other.priority <= n.priority
                        || other.owner.task == n.owner.task
                        || p.contract.grant.grant.id == c.grant.grant.id
                })
            {
                return Err(Fault::Contract);
            }
            c.analyze().map_err(|_| Fault::Contract)?;
            let period = c.cadence.period_ns.get();
            let last = period
                .checked_mul(u64::from(spec.releases.get() - 1))
                .and_then(|offset| c.cadence.anchor_ns.checked_add(offset))
                .and_then(|a| a.checked_add(c.deadline_ns))
                .ok_or(Fault::Overflow)?;
            last.checked_add(self.stop_latency_ns.get())
                .ok_or(Fault::Overflow)?;
            // A release on this CPU forces a new selection, even for a
            // lower priority arrival. A busy job may see all other releases.
            let mut leases = 1u64;
            for (j, other) in self.tasks.iter().enumerate() {
                if j != i {
                    let arrivals = c
                        .deadline_ns
                        .div_ceil(other.contract.cadence.period_ns.get());
                    leases += arrivals.min(u64::from(other.releases.get()));
                }
            }
            if leases > u64::from(c.max_leases) {
                return Err(Fault::Capacity);
            }
            costs[i] = self
                .dispatch_ns
                .get()
                .checked_mul(u64::from(c.max_leases))
                .and_then(|d| d.checked_add(c.budget_ns))
                .and_then(|d| d.checked_add(c.stop_reserve_ns))
                .ok_or(Fault::Overflow)?;
        }
        Ok(costs)
    }

    /// Conditional bounds from nominal release, not a hardware qualification.
    /// Stop if the integer recurrence has not converged within the work limit.
    pub fn analyze(&self) -> Result<[u64; N], Fault> {
        let costs = self.validate()?;
        let mut bounds = [0; N];
        for (i, spec) in self.tasks.iter().enumerate() {
            let c = &spec.contract;
            let base = costs[i]
                .checked_add(spec.blocking_ns.ok_or(Fault::Contract)?)
                .ok_or(Fault::Overflow)?;
            let mut w = base;
            for _ in 0..MAX_ITERATIONS {
                if w > c.deadline_ns - c.jitter_ns {
                    return Err(Fault::Unschedulable);
                }
                let irq = self.irq.demand(w)?;
                let maintenance = self.maintenance.demand(w)?;
                let mut next = base
                    .checked_add(irq)
                    .and_then(|n| n.checked_add(maintenance))
                    .ok_or(Fault::Overflow)?;
                for (hp, &cost) in self.tasks[..i].iter().zip(&costs) {
                    let h = &hp.contract;
                    let interference = amount(w, h.jitter_ns, h.cadence.period_ns, cost)?;
                    next = next.checked_add(interference).ok_or(Fault::Overflow)?;
                }
                if w == next {
                    bounds[i] = w + c.jitter_ns;
                    break;
                }
                w = next;
            }
            if bounds[i] == 0 {
                return Err(Fault::NoConvergence);
            }
        }
        Ok(bounds)
    }
}
