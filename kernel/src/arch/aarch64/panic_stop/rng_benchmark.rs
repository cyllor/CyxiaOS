//! Single-CPU, preallocated diagnostic. No serial I/O during timed samples.
use super::Board;
use core::{
    arch::asm,
    fmt::{self, Write},
};
#[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
use cyxia_driver_virtio::rng::BatchedRng as Driver;
#[cfg(feature = "v0302-cdcf-port-rng-selftest")]
use cyxia_driver_virtio::rng::PortRng as Driver;
use cyxia_driver_virtio::{Error, Platform};

const SAMPLES: usize = 64;
const BYTES: usize = 256;

#[unsafe(no_mangle)]
#[used]
static CYXIA_CDCF_BENCH_V1: [u8; 32] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/cdcf-benchmark.sha256"));

struct Line {
    bytes: [u8; 96],
    len: usize,
}
impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn emit(args: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut row = Line {
        bytes: [0; 96],
        len: 0,
    };
    row.write_fmt(args).map_err(|_| Error::Response)?;
    crate::machine::try_log(&row.bytes[..row.len]).map_err(|_| Error::Device)
}

struct CycleCounter {
    control: u64,
    filter: u64,
}
impl CycleCounter {
    fn reserve() -> Option<Self> {
        // This diagnostic is the sole owner on its PE and never resets a
        // counter. Leave an active or interrupt-enabled PMU untouched.
        unsafe {
            let dfr: u64;
            asm!("mrs {}, id_aa64dfr0_el1", out(reg) dfr, options(nostack, nomem));
            if matches!((dfr >> 8) & 15, 0 | 15) {
                return None;
            }
            let (control, enabled, irqs, filter): (u64, u64, u64, u64);
            asm!("mrs {0}, pmcr_el0", "mrs {1}, pmcntenset_el0", "mrs {2}, pmintenset_el1",
                 "mrs {3}, pmccfiltr_el0", out(reg) control, out(reg) enabled, out(reg) irqs,
                 out(reg) filter, options(nostack, nomem));
            if control & 1 != 0 || enabled != 0 || irqs != 0 {
                return None;
            }
            asm!("msr pmccfiltr_el0, xzr", "msr pmcr_el0, {0}", "msr pmcntenset_el0, {1}", "isb",
                 in(reg) (control & !14) | 65, in(reg) 1u64 << 31, options(nostack));
            Some(Self { control, filter })
        }
    }
    fn read(&self) -> u64 {
        let ticks: u64;
        unsafe { asm!("isb", "mrs {}, pmccntr_el0", "isb", out(reg) ticks, options(nostack)) };
        ticks
    }
}
impl Drop for CycleCounter {
    fn drop(&mut self) {
        unsafe {
            asm!("msr pmcntenclr_el0, {0}", "msr pmcr_el0, {1}", "msr pmccfiltr_el0, {2}", "isb",
                 in(reg) 1u64 << 31, in(reg) self.control & !6, in(reg) self.filter, options(nostack));
        }
    }
}

pub(super) fn measure(rng: &mut Driver) -> Result<(), Error> {
    core::hint::black_box(&CYXIA_CDCF_BENCH_V1);
    let mut bytes = [0; BYTES];
    let mut rows = [(0u64, 0u64); SAMPLES];
    let before = stats(rng);
    let initial_copies = rng.payload_copy_bytes();
    let pmu = CycleCounter::reserve();
    for row in &mut rows {
        let start = Board.now_ns();
        let before_cycles = pmu.as_ref().map_or(0, CycleCounter::read);
        #[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
        rng.fill(&mut bytes, &Board)?;
        #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
        if rng.read(&mut bytes, Some(start.saturating_add(250_000_000)), &Board)? != BYTES {
            return Err(Error::Response);
        }
        core::hint::black_box(&bytes);
        let cycles = pmu.as_ref().map_or(0, CycleCounter::read);
        *row = (
            Board.now_ns().checked_sub(start).ok_or(Error::Response)?,
            cycles.wrapping_sub(before_cycles),
        );
    }
    let has_cycles = pmu.is_some();
    drop(pmu);
    let after = stats(rng);
    emit(format_args!(
        "CDCF_BENCH count={SAMPLES} bytes={BYTES} pmu={} object={} dma={}\n",
        u8::from(has_cycles),
        size_of::<Driver>(),
        size_of::<cyxia_driver_virtio::queue::BatchMemory>()
    ))?;
    for (i, (ns, cycles)) in rows.into_iter().enumerate() {
        emit(format_args!("CDCF_SAMPLE i={i} ns={ns} cycles={cycles}\n"))?;
    }
    emit(format_args!(
        "CDCF_COPIES bytes={}\n",
        rng.payload_copy_bytes() - initial_copies
    ))?;
    emit(format_args!(
        "CDCF_QUEUE sent={} done={} bells={} errors={} pending={} inflight={}\n",
        after.published - before.published,
        after.completed - before.completed,
        after.doorbells - before.doorbells,
        after.errors - before.errors,
        after.pending,
        after.inflight
    ))
}

fn stats(rng: &Driver) -> cyxia_driver_virtio::queue::NotifyStats {
    #[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
    {
        rng.notify_stats()
    }
    #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
    {
        rng.stats()
    }
}
