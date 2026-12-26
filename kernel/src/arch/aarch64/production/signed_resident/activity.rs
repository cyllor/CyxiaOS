//! CPU0 writes one latest observation per signed role window. Read only
//! with the guest stopped. The control ledger remains the sole debit path.
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_kernel_core::control_plane::{
    cost_observation_v040::{CpuActivitySampler, CpuCounters, MeasurementStatus, Quality},
    energy_policy_v040::OptionalProgress,
};
use cyxia_kernel_core::v0302::time_quality_v040::{ClockReader, clock_v3_domain};

/// Word zero is 0 for an interrupted/unseen write, 1 for a gap or baseline,
/// and 2 for a reconciled interval. The final four words identify CNTVCT
/// (zero for CNTPCT), estimated CPU activity, unknown clock error, and
/// unmeasurable energy.
#[used]
#[unsafe(export_name = "V040_SIGNED_CPU_ACTIVITY")]
pub(super) static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&REPORT);

#[derive(Default)]
pub(super) struct Feedback {
    clock: Option<ClockReader>,
    meter: CpuActivitySampler,
    policy: OptionalProgress,
    attempts: u64,
    missing: u64,
}

impl Feedback {
    /// The latest timer read is distinct from the PMU bracket's inclusive
    /// accounting ceiling. Both came from this same counter and frequency.
    /// At most the rounding quantum can extend past the subsequent read.
    fn accept_counter(&mut self, now_ns: u64, counters: CpuCounters) -> Option<CpuCounters> {
        let read = clock_v3_domain(counters.frequency_hz)?
            .read_ns(now_ns)
            .in_signed_boot(counters.boot_epoch, counters.virtual_counter)?;
        if counters.wall_ns.saturating_sub(now_ns)
            > 1_000_000_000u64.div_ceil(counters.frequency_hz)
        {
            return None;
        }
        let old = self
            .clock
            .as_ref()
            .map(|reader| reader.domain().generation());
        ClockReader::observe_signed(&mut self.clock, read).ok()?;
        if old.is_some_and(|epoch| epoch != read.generation()) {
            self.meter = CpuActivitySampler::default();
            self.policy = OptionalProgress::default();
            self.attempts = 0;
            self.missing = 0;
        }
        Some(counters)
    }

    pub(super) fn update(
        &mut self,
        window: u64,
        now_ns: u64,
        counters: Option<CpuCounters>,
        foreground: bool,
        recovery: bool,
    ) -> bool {
        let qualified = counters.and_then(|point| self.accept_counter(now_ns, point));
        let active = self.meter.observe(qualified);
        let limited = self
            .policy
            .limit_reentry(window, active.as_ref(), foreground, recovery);
        self.attempts = self.attempts.saturating_add(1);
        self.missing = self.missing.saturating_add(u64::from(active.is_none()));
        // Invalidate the old row before publishing any part of its successor.
        REPORT[0].swap(0, Ordering::AcqRel);
        REPORT[1].store(self.attempts, Ordering::Relaxed);
        REPORT[2].store(self.missing, Ordering::Relaxed);
        REPORT[3].store(u64::from(limited), Ordering::Relaxed);
        let Some(sample) = active else {
            // The remaining payload has no value when the interval is absent.
            REPORT[0].store(1, Ordering::Release);
            return limited;
        };
        let fields = [
            sample.boot_epoch,
            sample.frequency_hz,
            sample.window.start_ns,
            sample.window.end_ns,
            sample.covered_cpu_ns(),
            sample.direct_cpu_ns,
            sample.shared_service_cpu_ns,
            sample.unattributed_cpu_ns,
            u64::from(sample.virtual_counter),
            u64::from(sample.quality() == Quality::Estimated),
            u64::from(sample.clock_quality() == Quality::Unknown),
            u64::from(sample.energy_status() == MeasurementStatus::NotMeasurable),
        ];
        for (cell, value) in REPORT[4..].iter().zip(fields) {
            cell.store(value, Ordering::Relaxed);
        }
        REPORT[0].store(2, Ordering::Release);
        limited
    }
}
