//! Local field-20 diagnostic, sampled under the existing signed scheduler gate.
//! The profile ceiling is an observation denominator only. It supplies no
//! admission credit and does not publish into v1.3's presence-less common[4].
use cyxia_kernel_core::v0302::time_quality_v040::TimeRead;
use cyxia_prototype::domains::{
    Error,
    tasks::{BusinessCapacityLedger, CpuLayout, Scheduler},
};

// One atomic latest sample. Only 0..=1000 is a measured permille value.
pub(super) const UNSEEN: u16 = u16::MAX;
pub(super) const MISSING_CLOCK: u16 = UNSEEN - 1;
pub(super) const MISSING_LAYOUT: u16 = UNSEEN - 2;
pub(super) const MISSING_CAPACITY: u16 = UNSEEN - 3;

pub(super) struct CapacityObservation {
    interval: Option<(TimeRead, BusinessCapacityLedger)>,
    // Clock outages invalidate the interval, never a known roster conflict.
    conflicted_through: u64,
}

impl CapacityObservation {
    pub(super) const fn new() -> Self {
        Self {
            interval: None,
            conflicted_through: 0,
        }
    }

    pub(super) fn sample(
        &mut self,
        scheduler: &Scheduler,
        read: Option<TimeRead>,
        layout: impl FnOnce() -> Option<CpuLayout>,
    ) -> u16 {
        // Never bridge a gap. With today's uncalibrated generic timer this
        // branch returns before scanning any CPUs or scheduler entries.
        let Some(now) =
            read.filter(|r| r.bounds_interval_with(r) && r.time_ns() >= scheduler.last_now_ns())
        else {
            self.interval = None;
            return MISSING_CLOCK;
        };
        if self
            .interval
            .as_ref()
            .is_some_and(|(previous, _)| !previous.bounds_interval_with(&now))
        {
            self.interval = None;
            return MISSING_CLOCK;
        }
        let Some(layout) = layout().filter(|l| l.generation > self.conflicted_through) else {
            self.interval = None;
            return MISSING_LAYOUT;
        };
        let profile = scheduler.profile();
        let (previous, ledger) = self.interval.get_or_insert_with(|| {
            (
                now,
                BusinessCapacityLedger::new(profile.window_ns(), profile.business_budget_ns()),
            )
        });
        *previous = now;
        let mut eligible =
            layout.business_mask & layout.healthy_mask & !scheduler.quarantine_mask();
        match ledger.observe(now.time_ns(), layout.generation, eligible) {
            Ok(()) => {}
            Err(Error::Conflict) => {
                self.conflicted_through = layout.generation;
                self.interval = None;
                return MISSING_LAYOUT;
            }
            Err(Error::Overflow) => return MISSING_CAPACITY,
            Err(_) => return MISSING_LAYOUT,
        }
        if ledger.gap().is_some() {
            return MISSING_CAPACITY;
        }
        // At most the signed record set and each CPU's fixed home slots.
        let mut committed = 0u64;
        while eligible != 0 {
            let cpu = eligible.trailing_zeros() as usize;
            eligible &= eligible - 1;
            let Some(total) = committed.checked_add(scheduler.committed_ns(cpu)) else {
                return MISSING_CAPACITY;
            };
            committed = total;
        }
        ledger
            .commitment_ratio(committed)
            .value()
            .unwrap_or(MISSING_CAPACITY)
    }
}
