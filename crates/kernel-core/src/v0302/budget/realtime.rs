//! F12 job grants. The registry namespace is shared with ordinary grants.
//! A lease reserves CPU, unlike a legacy Turn with a wall-clock expiry.
use super::{Account, Cadence, Error, GrantKey, GrantRegistry, Interval, Limit};
use crate::v0302::{time::ExecutionSample, topology::CpuRef};
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobKey {
    pub grant: GrantKey,
    pub sequence: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    job: JobKey,
    serial: u16,
    node: usize,
    cpu: CpuRef,
    reserved_ns: u64,
}

impl Ticket {
    pub fn job(self) -> JobKey {
        self.job
    }
    pub fn serial(self) -> u16 {
        self.serial
    }
    pub fn node(self) -> usize {
        self.node
    }
    pub fn cpu(self) -> CpuRef {
        self.cpu
    }
    pub fn reserved_ns(self) -> u64 {
        self.reserved_ns
    }
}

/// F02 owns this object exclusively under its dispatch gate. The only writable
/// balances are here. Per-node charges constrain spending, never add credit.
pub(in crate::v0302) struct JobGrant<const N: usize> {
    key: GrantKey,
    job: Option<JobKey>,
    normal: Account,
    leases: [Option<Ticket>; N],
    spent: [u64; N],
    // Same CPU may run multiple nodes. Preserve this across job releases.
    counters: [Option<ExecutionSample>; N],
    issued: u16,
    maximum: u16,
    tail_ns: u128,
}

impl<const N: usize> JobGrant<N> {
    pub fn register<const R: usize>(
        registry: &mut GrantRegistry<R>,
        key: GrantKey,
        limit: Limit,
        maximum: u16,
    ) -> Result<Self, Error> {
        if !key.grant.valid() || limit.parallel == 0 || limit.parallel > N || limit.cpu_ns == 0 {
            return Err(Error::Invalid);
        }
        *registry.vacant(key)? = Some(key);
        Ok(Self {
            key,
            job: None,
            normal: Account::new(limit),
            leases: [None; N],
            spent: [0; N],
            counters: [None; N],
            issued: 0,
            maximum,
            tail_ns: 0,
        })
    }

    pub fn begin(&mut self, sequence: NonZeroU64) -> Result<JobKey, Error> {
        if self.normal.permits_in_use != 0 || self.job.is_some_and(|old| sequence <= old.sequence) {
            return Err(Error::Busy);
        }
        let job = JobKey {
            grant: self.key,
            sequence,
        };
        self.job = Some(job);
        self.normal = Account::new(self.normal.limit);
        self.spent.fill(0);
        self.issued = 0;
        self.tail_ns = 0;
        Ok(job)
    }

    pub fn job(&self) -> Option<JobKey> {
        self.job
    }
    pub fn balance(&self) -> Account {
        self.normal
    }
    pub fn spent(&self, i: usize) -> u64 {
        self.spent[i]
    }
    pub fn tail_ns(&self) -> u128 {
        self.tail_ns
    }
    pub fn exhausted(&self) -> bool {
        self.issued == self.maximum
    }

    /// An unused or preempted lease still consumed one issuance. Replies
    /// may arrive out of order, so a ticket serial alone is insufficient.
    pub fn remaining_leases(&self) -> usize {
        usize::from(self.maximum - self.issued)
    }

    pub fn reserve(
        &mut self,
        node: usize,
        cpu: CpuRef,
        cap: u64,
        requested: u64,
    ) -> Result<Ticket, Error> {
        let job = self.job.ok_or(Error::Invalid)?;
        if self.leases[node].is_some()
            || self.leases.iter().flatten().any(|x| x.cpu.id() == cpu.id())
        {
            return Err(Error::Busy);
        }
        let reserved_ns = requested
            .min(cap - self.spent[node])
            .min(self.normal.available_ns());
        if self.exhausted()
            || reserved_ns == 0
            || self.normal.permits_in_use >= self.normal.limit.parallel
        {
            return Err(Error::Capacity);
        }
        self.issued += 1;
        let lease = Ticket {
            job,
            node,
            cpu,
            serial: self.issued,
            reserved_ns,
        };
        self.normal.held_ns += reserved_ns;
        self.normal.permits_in_use += 1;
        self.leases[node] = Some(lease);
        Ok(lease)
    }

    pub fn holds(&self, ticket: Ticket) -> bool {
        self.leases.get(ticket.node) == Some(&Some(ticket))
    }

    /// Measure before committing a stop. Use the same rounded CPU conversion
    /// as ordinary turns. Wall time outside this execution is never a debit.
    pub fn measure(
        &self,
        ticket: Ticket,
        interval: Interval,
        cadence: Cadence,
        generation: NonZeroU64,
        hz: NonZeroU64,
        entered_ns: u64,
    ) -> Result<(u64, ExecutionSample), Error> {
        let execution = interval.execution.ok_or(Error::Unknown)?;
        if !self.holds(ticket)
            || execution.cpu() != ticket.cpu
            || execution.counter_generation() != generation
            || execution.frequency_hz() != hz
            || self.counters.iter().flatten().any(|prior| {
                prior.cpu == ticket.cpu && execution.start_sample().ticks < prior.ticks
            })
        {
            return Err(Error::Unknown);
        }
        let (segment, _) = interval.segment(cadence, execution.start_sample())?;
        // An entered worker needs positive measurement. Only a proven unused
        // ticket can be released without a debit in this profile.
        if segment.cpu_ns == 0
            || segment.start_ns < entered_ns
            || !segment.measured_from(segment.start_ns)
        {
            return Err(Error::Clock);
        }
        Ok((segment.cpu_ns, execution.end_sample()))
    }

    /// Only called after exact unused/stop proof, in the same exclusive gate.
    /// At most u16::MAX intervals of u64 nanoseconds fit in the u128 total.
    pub fn retire(&mut self, ticket: Ticket, measurement: Option<(u64, ExecutionSample)>) -> u64 {
        assert!(self.holds(ticket));
        let actual_ns = if let Some((actual, end)) = measurement {
            self.counters[ticket.node] = Some(end);
            actual
        } else {
            0
        };
        let normal = ticket.reserved_ns.min(actual_ns);
        let tail = actual_ns - normal;
        self.normal.held_ns -= ticket.reserved_ns;
        self.normal.permits_in_use -= 1;
        self.normal.consumed_ns += normal;
        self.spent[ticket.node] += normal;
        self.tail_ns += u128::from(tail);
        self.leases[ticket.node] = None;
        tail
    }
}

impl<const N: usize> GrantRegistry<N> {
    /// Only an empty, cold-boot registry can stage the complete supply domain.
    /// Drop the unpublished registry on any failure. Never copy a live ledger.
    pub(in crate::v0302) fn stage_initial_set(&self) -> Result<Self, Error> {
        if self.admitted.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        Ok(Self::new(self.boot_epoch))
    }
}
