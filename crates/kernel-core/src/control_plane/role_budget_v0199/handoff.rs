//! The worker settles its role after physical accounting. The exclusive
//! ledger owner retains the full prepayment until it merges that receipt.
//! Physical worker supply and native ownership are checked separately.

use super::{
    CONTROL_CPU, Class, Cpu0BudgetLedger, Error, MeasuredSegment, Settlement, Turn, WINDOW_NS,
};
use crate::control_plane::role_manifest_v0199::{
    CONTROL_MASK, ControlCpuMembership, REQUIRED_ONLINE_MASK,
};

// Each worker can own only one outstanding role. Store no unused copies for
// other manifest rows, and never use a physical CPU id as an array index.
const WORKERS: usize = (REQUIRED_ONLINE_MASK & !CONTROL_MASK).count_ones() as usize;

#[derive(Clone, Copy)]
struct Pending {
    turn: Turn,
    worker: usize,
}

#[derive(Clone, Copy)]
pub(super) struct RemoteRoles {
    pending: [Option<Pending>; WORKERS],
    lifetime: [u64; 6],
}

impl RemoteRoles {
    pub(super) const fn new() -> Self {
        Self {
            pending: [None; WORKERS],
            lifetime: [0; 6],
        }
    }

    pub(super) fn blocks(&self, index: usize, now: u64) -> bool {
        // Elapsed time is never stop evidence. Preserve custody even after
        // window rotation and keep EL1 recovery/coordination available.
        self.pending
            .iter()
            .flatten()
            .any(|p| p.turn.role_index == Some(index) || now >= p.turn.deadline_ns)
    }
}

/// A worker-local settlement. The authenticated physical debit belongs to
/// the scheduler, so only the nested role sample enters the shared ledger.
/// The native owner supplies a verified stop and a paid physical interval.
/// Consuming this value cannot release any other reservation.
///
/// ```compile_fail,E0599
/// use cyxia_kernel_core::control_plane::role_budget_v0199::WorkerReceipt;
/// fn duplicate(receipt: WorkerReceipt) { let _ = receipt.clone(); }
/// ```
#[must_use]
#[derive(Debug)]
pub struct WorkerReceipt {
    grant: Turn,
    worker: usize,
    end_ns: u64,
    settlement: Settlement,
}

impl WorkerReceipt {
    /// The outer tuple is (wall start, wall end, PMU debit) on this worker.
    /// Invalid observations cannot stand in for a withdrawn offer. An actual
    /// overrun still produces a receipt for the full measured debit.
    pub fn finish(
        grant: Turn,
        worker: usize,
        measured: MeasuredSegment,
        physical: (u64, u64, u64),
    ) -> Result<Self, Error> {
        if worker == CONTROL_CPU
            || !ControlCpuMembership::REQUIRED_ONLINE.admits_cpu(grant.worker_mask, worker)
            || grant.role_index.is_none()
            || grant.actor.is_none()
        {
            return Err(Error::Denied);
        }
        let (begin, end, actual) = physical;
        if measured.start_ns < grant.issued_ns
            || measured.cpu_ns == 0
            || !measured.measured_from(measured.start_ns)
            || begin > measured.start_ns
            || measured.end_ns > end
            || measured.cpu_ns > actual
            || actual > end.saturating_sub(begin)
        {
            return Err(Error::Clock);
        }
        // A positive PMU sample and a valid bracket imply end_ns > 0.
        let settlement = Settlement {
            actual_ns: measured.cpu_ns,
            overrun: measured.cpu_ns > grant.reserved_ns || measured.end_ns > grant.deadline_ns,
            crossed_window: (measured.end_ns - 1) / WINDOW_NS != grant.window,
        };
        Ok(Self {
            grant,
            worker,
            end_ns: measured.end_ns,
            settlement,
        })
    }

    pub fn end_ns(&self) -> u64 {
        self.end_ns
    }

    pub fn settlement(&self) -> Settlement {
        self.settlement
    }
}

impl Cpu0BudgetLedger {
    pub fn remote_pending(&self, index: usize) -> bool {
        self.remote
            .pending
            .iter()
            .flatten()
            .any(|p| p.turn.role_index == Some(index))
    }

    /// This is the remote subset of lifetime_total. Exclude it when
    /// reconciling the continuous CPU0 PMU cursor against the ledger.
    pub fn remote_lifetime_ns(&self) -> u64 {
        // The only writer checks the larger, aggregate lifetime first.
        self.remote.lifetime.iter().sum()
    }

    /// Remote subset of one class for the native CPU0 evidence stream.
    pub fn remote_lifetime_spent(&self, class: Class) -> u64 {
        self.remote.lifetime[class.index()]
    }

    /// Before publishing the offer, move this exact authorized turn from
    /// exclusive CPU0 execution to a per-role reservation. On failure the
    /// caller still owns the original local turn.
    pub fn detach_role(&mut self, cpu: usize, turn: Turn, worker: usize) -> Result<(), Error> {
        if cpu != CONTROL_CPU
            || worker == CONTROL_CPU
            || !ControlCpuMembership::REQUIRED_ONLINE.admits_cpu(turn.worker_mask, worker)
        {
            return Err(Error::Denied);
        }
        if self.active != Some(turn) {
            return Err(Error::Stale);
        }
        let index = turn.role_index.ok_or(Error::Denied)?;
        if !self.continuous || self.ordinary_closed || turn.actor.is_none() {
            return Err(Error::Denied);
        }
        if self
            .remote
            .pending
            .iter()
            .flatten()
            .any(|p| p.turn.role_index == Some(index) || p.worker == worker)
        {
            return Err(Error::Busy);
        }
        let slot = self
            .remote
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Busy)?;
        // Admission already proved the role, class, domain and aggregate
        // headroom. No other charge could run under this active turn.
        self.replace_remote_charge(turn, index, 0, turn.reserved_ns)?;
        self.remote.pending[slot] = Some(Pending { turn, worker });
        self.active = None;
        self.active_start_ns = 0;
        Ok(())
    }

    fn pending_slot(&self, turn: Turn, worker: usize) -> Result<usize, Error> {
        let (slot, pending) = self
            .remote
            .pending
            .iter()
            .enumerate()
            .find_map(|(slot, p)| p.as_ref().filter(|p| p.turn == turn).map(|p| (slot, p)))
            .ok_or(Error::Stale)?;
        if pending.worker != worker {
            return Err(Error::Denied);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        Ok(slot)
    }

    /// CPU0 must have atomically withdrawn the exact unclaimed offer from
    /// the exchange. Elapsed time alone can never authorize this operation.
    pub fn withdraw_remote_role(
        &mut self,
        cpu: usize,
        turn: Turn,
        worker: usize,
    ) -> Result<Settlement, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        let slot = self.pending_slot(turn, worker)?;
        let index = turn.role_index.ok_or(Error::Denied)?;
        if self.window == Some(turn.window) {
            self.replace_remote_charge(turn, index, turn.reserved_ns, 0)?;
        }
        self.remote.pending[slot] = None;
        Ok(Settlement {
            actual_ns: 0,
            overrun: false,
            crossed_window: false,
        })
    }

    /// Merge once under exclusive ledger custody on an eligible CPU.
    /// The native caller ensures live CPU registration and advances the
    /// continuous CPU0 cursor through the observed stop before the merge.
    pub fn merge_remote_role(
        &mut self,
        cpu: usize,
        turn: Turn,
        worker: usize,
        receipt: WorkerReceipt,
    ) -> Result<Settlement, Error> {
        if !ControlCpuMembership::REQUIRED_ONLINE.permits(cpu) || receipt.worker != worker {
            return Err(Error::Denied);
        }
        if receipt.grant != turn {
            return Err(Error::Stale);
        }
        let slot = self.pending_slot(turn, worker)?;
        let index = turn.role_index.ok_or(Error::Denied)?;
        if receipt.end_ns > self.last_ns {
            return Err(Error::Clock);
        }
        let Settlement {
            actual_ns: actual,
            crossed_window: crossed,
            mut overrun,
        } = receipt.settlement;
        let ending = (receipt.end_ns - 1) / WINDOW_NS;
        let idx = turn.class.index();
        self.lifetime_total()?
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let lifetime = self.lifetime_spent[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let remote = self.remote.lifetime[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        // The prepayment was recorded in the issuing window only. Late
        // collection of an on-time stop must not debit a fresh window.
        // Without an aligned worker PMU sample, conservatively bound a
        // crossing as in scalar settle, with no second lifetime debit.
        let mut upper = self.max_window_upper_ns;
        if self.window != Some(turn.window) {
            // For a past ending window or unobserved intervening windows
            // their earlier peak may not include the original prepayment.
            let extra = if crossed && (self.window != Some(ending) || ending > turn.window + 1) {
                actual
            } else {
                actual.saturating_sub(turn.reserved_ns)
            };
            upper = upper.checked_add(extra).ok_or(Error::Exhausted)?;
        }
        if self.window == Some(ending) {
            let held = if crossed { 0 } else { turn.reserved_ns };
            self.replace_remote_charge(turn, index, held, actual)?;
            if turn.class == Class::Decision {
                overrun |=
                    self.decision_spent[usize::from(turn.domain - 1)] > self.decision_limit_ns();
            }
        }
        self.max_window_upper_ns = self.max_window_upper_ns.max(upper);
        self.lifetime_spent[idx] = lifetime;
        self.remote.lifetime[idx] = remote;
        self.remote.pending[slot] = None;
        self.ordinary_closed |= overrun || crossed;
        Ok(Settlement {
            actual_ns: actual,
            overrun,
            crossed_window: crossed,
        })
    }

    /// Replace a held amount in one aligned window, with all arithmetic
    /// checked before committing any counter. Role Coordination never
    /// consumes the EL1 kernel_coordination_spent bucket.
    fn replace_remote_charge(
        &mut self,
        turn: Turn,
        index: usize,
        held: u64,
        debit: u64,
    ) -> Result<(), Error> {
        let replace = |n: u64| {
            n.checked_sub(held)
                .and_then(|n| n.checked_add(debit))
                .ok_or(Error::Exhausted)
        };
        let total = replace(self.total_spent()?)?;
        let class = replace(self.spent(turn.class))?;
        let role = replace(self.role_spent[index])?;
        if turn.class == Class::Decision {
            let domain = &mut self.decision_spent[usize::from(turn.domain - 1)];
            *domain = replace(*domain)?;
        }
        self.spent[turn.class.index()] = class;
        self.role_spent[index] = role;
        self.max_window_upper_ns = self.max_window_upper_ns.max(total);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
