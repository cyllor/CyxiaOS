//! Terminal CPU and device stop coordination. Enter only after the vector
//! closes admission and installs the trusted local emergency stack.
use core::arch::asm;

#[cfg(all(
    feature = "v020-panic-stop-selftest",
    feature = "v020-production-diagnostic"
))]
compile_error!("panic-stop self-tests use the isolated resident SMP profile");

#[cfg(feature = "fusion-resident")]
use super::fusion::Gic;
#[cfg(feature = "v020-production")]
use crate::virtio_platform::{DMA_STOP_DEVICES, registered_dma, reset_registered_dma};
#[cfg(feature = "v020-production")]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "v020-production")]
use cyxia_arch_aarch64::{cpu, timer};
#[cfg(all(feature = "v020-production", not(feature = "fusion-resident")))]
use cyxia_driver_gicv2::Gic;
#[cfg(feature = "v020-production")]
use cyxia_driver_gicv2::{CpuTargets, IrqAck};

#[cfg(feature = "v020-production")]
pub(crate) const CPU_CAPACITY: usize = cyxia_contracts::CPU_CAPACITY; // shared slot capacity
#[cfg(feature = "v020-production")]
const SUPPORTED_CPU_MASK: u64 = (1 << CPU_CAPACITY) - 1;
#[cfg(feature = "v020-production")]
const STOP_SGI: u8 = 15;
// Exactly one irreversible terminal stop per boot. This generation never
// reopens, wraps, or survives a fresh firmware entry.
#[cfg(feature = "v020-production")]
const GENERATION: u64 = 1;
#[cfg(feature = "v020-production")]
const WAIT_POLLS: u32 = 1 << 20;
#[cfg(feature = "v020-production")]
const NO_IRQ_TOKEN: u64 = 1023; // GICv2 spurious/no active interrupt.
#[cfg(feature = "v020-production")]
const OBSERVED_CLOSURE: u64 = 0x80; // vectors.S terminal entry marker.

#[cfg(feature = "v020-panic-stop-dma-selftest")]
#[path = "panic_stop/dma_fixture.rs"]
mod dma_fixture;

#[cfg(feature = "v020-production")]
static TARGETS: CpuTargets = CpuTargets::new();
#[cfg(feature = "v020-production")]
static REGISTERED_CPUS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "v0302-cdcf-device-irqs")]
static IRQ_CLOCK_VERIFIED: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "v0302-cdcf-device-irqs")]
pub(crate) fn irq_cpu(slot: usize) -> Option<u64> {
    let row = CYXIA_STOP_EVIDENCE.cpus.get(slot)?;
    (CYXIA_STOP_EVIDENCE.ready.load(Ordering::Acquire) != 0
        && REGISTERED_CPUS.load(Ordering::Acquire) & (1 << slot) != 0
        && IRQ_CLOCK_VERIFIED.load(Ordering::Acquire) & (1 << slot) != 0
        && TARGETS.target(slot).is_some())
    .then(|| row.affinity.load(Ordering::Relaxed))
}

#[cfg(feature = "v0302-cdcf-device-irqs")]
pub(crate) fn route_device_spi(
    gic: &Gic,
    id: u32,
    slot: usize,
    healthy: u64,
    draining: u64,
) -> Result<u8, cyxia_contracts::PlatformError> {
    if cpu::exception_admission_closed() {
        return Err(cyxia_contracts::PlatformError::Again);
    }
    gic.route_eligible_spi(
        id,
        slot,
        &TARGETS,
        healthy & REGISTERED_CPUS.load(Ordering::Acquire),
        draining,
    )
}

#[cfg(feature = "v020-production")]
#[repr(C)]
struct StopCpu {
    affinity: AtomicU64,
    target: AtomicU64,
    ack_token: AtomicU64,
    ack_affinity: AtomicU64,
    ack_ticks: AtomicU64,
    irq_token: AtomicU64,
}

#[cfg(feature = "v020-production")]
impl StopCpu {
    const fn empty() -> Self {
        Self {
            affinity: AtomicU64::new(0),
            target: AtomicU64::new(0),
            ack_token: AtomicU64::new(0),
            ack_affinity: AtomicU64::new(0),
            ack_ticks: AtomicU64::new(0),
            irq_token: AtomicU64::new(0),
        }
    }
}

#[cfg(feature = "v020-production")]
#[repr(C, align(4096))]
struct StopRecord {
    magic: AtomicU64,
    ready: AtomicU64,
    owner_token: AtomicU64,
    expected: AtomicU64,
    confirmed: AtomicU64,
    unknown: AtomicU64,
    result: AtomicU64,
    began: AtomicU64,
    ended: AtomicU64,
    frequency: AtomicU64,
    sent_targets: AtomicU64,
    cpus: [StopCpu; CPU_CAPACITY],
    // The ACK verdict seals independently of this best-effort owner record.
    uart_began: AtomicU64,
    uart_ended: AtomicU64,
    uart_sequence: AtomicU64,
    uart_written: AtomicU64,
    uart_status: AtomicU64,
}

#[cfg(feature = "v020-production")]
#[used]
#[unsafe(no_mangle)]
static CYXIA_STOP_EVIDENCE: StopRecord = StopRecord {
    magic: AtomicU64::new(0),
    ready: AtomicU64::new(0),
    owner_token: AtomicU64::new(0),
    expected: AtomicU64::new(0),
    confirmed: AtomicU64::new(0),
    unknown: AtomicU64::new(0),
    result: AtomicU64::new(0),
    began: AtomicU64::new(0),
    ended: AtomicU64::new(0),
    frequency: AtomicU64::new(0),
    sent_targets: AtomicU64::new(0),
    cpus: [const { StopCpu::empty() }; CPU_CAPACITY],
    uart_began: AtomicU64::new(0),
    uart_ended: AtomicU64::new(0),
    uart_sequence: AtomicU64::new(0),
    uart_written: AtomicU64::new(0),
    uart_status: AtomicU64::new(0),
};

#[cfg(feature = "v020-production")]
const _: () = {
    assert!(core::mem::size_of::<StopRecord>() == 4096);
    assert!(core::mem::offset_of!(StopRecord, cpus) == 88);
    assert!(core::mem::offset_of!(StopRecord, uart_began) == 472);
    assert!(core::mem::offset_of!(StopRecord, uart_status) == 504);
    assert!(core::mem::size_of::<StopCpu>() == 48);
};

#[cfg(feature = "v020-production")]
#[repr(C)]
struct StopDevice {
    mmio_pa: AtomicU64,
    device_id: AtomicU64,
    queues: AtomicU64,
    reset: AtomicU64,
    began: AtomicU64,
    ended: AtomicU64,
    observed_ns: AtomicU64,
    error: AtomicU64,
}

#[cfg(feature = "v020-production")]
impl StopDevice {
    const fn empty() -> Self {
        Self {
            mmio_pa: AtomicU64::new(0),
            device_id: AtomicU64::new(0),
            queues: AtomicU64::new(0),
            reset: AtomicU64::new(0),
            began: AtomicU64::new(0),
            ended: AtomicU64::new(0),
            observed_ns: AtomicU64::new(0),
            error: AtomicU64::new(0),
        }
    }
}

#[cfg(feature = "v020-production")]
#[repr(C, align(4096))]
struct DmaStopRecord {
    magic: AtomicU64,
    owner_token: AtomicU64,
    registered: AtomicU64,
    confirmed: AtomicU64,
    unknown: AtomicU64,
    result: AtomicU64,
    began: AtomicU64,
    ended: AtomicU64,
    devices: [StopDevice; DMA_STOP_DEVICES],
}

// Keep the CPU ACK and UART ABI independent. A sealed DMA stop reports
// physical cessation only. Drivers continue to own their pages and I/O.
#[cfg(feature = "v020-production")]
#[used]
#[unsafe(no_mangle)]
static CYXIA_DMA_STOP_EVIDENCE: DmaStopRecord = DmaStopRecord {
    magic: AtomicU64::new(0),
    owner_token: AtomicU64::new(0),
    registered: AtomicU64::new(0),
    confirmed: AtomicU64::new(0),
    unknown: AtomicU64::new(0),
    result: AtomicU64::new(0),
    began: AtomicU64::new(0),
    ended: AtomicU64::new(0),
    devices: [const { StopDevice::empty() }; DMA_STOP_DEVICES],
};

#[cfg(feature = "v020-production")]
const _: () = {
    assert!(core::mem::size_of::<DmaStopRecord>() == 4096);
    assert!(core::mem::offset_of!(DmaStopRecord, devices) == 64);
    assert!(core::mem::size_of::<StopDevice>() == 64);
};

/// A CPU registers its own hardware target and MPIDR after attaching its
/// banked GIC interface. A failed target registration leaves stop unavailable.
#[cfg(feature = "v020-production")]
pub(crate) fn register_cpu(gic: &Gic, slot: usize, only_cpu: bool) {
    let Some(row) = CYXIA_STOP_EVIDENCE.cpus.get(slot) else {
        return;
    };
    if cpu::registered_slot() != Some(slot) {
        return;
    }
    let target = match gic.discover_local_target() {
        Ok(Some(target)) => {
            if TARGETS.register(slot, target).is_err() || gic.enable(u32::from(STOP_SGI)).is_err() {
                return;
            }
            target
        }
        // A uniprocessor GIC can omit the target registers. With exactly
        // the boot CPU admitted and one implemented interface, this is local
        // stop custody and no remote SGI target is required.
        Ok(None) if only_cpu && slot == 0 => 0,
        _ => return,
    };
    row.affinity.store(cpu::affinity(), Ordering::Relaxed);
    row.target.store(u64::from(target), Ordering::Relaxed);
    #[cfg(feature = "v0302-cdcf-device-irqs")]
    if timer::frequency() != 0 {
        IRQ_CLOCK_VERIFIED.fetch_or(1 << slot, Ordering::Release);
    }
    REGISTERED_CPUS.fetch_or(1 << slot, Ordering::Release);
}

/// CPU0 calls this only after acquiring the ordinary SMP online word. A
/// not-yet-registered system still closes admission and parks locally.
#[cfg(feature = "v020-production")]
pub(crate) fn publish_ready(expected: u64, online: u64) -> bool {
    let stop = &CYXIA_STOP_EVIDENCE;
    if expected & 1 == 0
        || expected & !SUPPORTED_CPU_MASK != 0
        || online != expected
        || cpu::exception_admission_closed()
    {
        return false;
    }
    if REGISTERED_CPUS.load(Ordering::Acquire) != expected
        || (expected != 1 && TARGETS.target_mask(expected as u8).is_none())
    {
        return false;
    }
    stop.expected.store(expected, Ordering::Relaxed);
    stop.magic.store(0x4359_5853_544f_5001, Ordering::Relaxed);
    stop.ready.store(1, Ordering::Release);
    !cpu::exception_admission_closed()
}

#[cfg(feature = "v020-production")]
fn elect(candidate: u64) -> u64 {
    let owner = &CYXIA_STOP_EVIDENCE.owner_token;
    // Bounded weak CAS retries. An exclusive-monitor failure with no owner
    // leaves the caller parked and never replaces a published owner.
    for _ in 0..16 {
        match owner.compare_exchange_weak(0, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return candidate,
            Err(other) if other != 0 => return other,
            Err(_) => core::hint::spin_loop(),
        }
    }
    owner.load(Ordering::Acquire)
}

#[cfg(feature = "v020-production")]
fn await_owner(stop: &StopRecord, began: u64) -> u64 {
    let wait = timer::frequency() / 10;
    for _ in 0..WAIT_POLLS {
        let owner = stop.owner_token.load(Ordering::Acquire);
        if owner != 0 {
            return owner;
        }
        let now = timer::ticks();
        if now < began || now - began >= wait {
            break;
        }
        core::hint::spin_loop();
    }
    0
}

#[cfg(feature = "v020-production")]
fn publish_ack(row: &StopCpu, token: u64, affinity: u64, irq: u64) {
    // The vector has DAIF masked. Stop the local clock source and complete
    // ordered local memory/MMIO before making the terminal ACK observable.
    unsafe {
        cpu::disable_timer();
        asm!("dsb sy", "isb", options(nostack));
    }
    row.ack_affinity.store(affinity, Ordering::Relaxed);
    row.ack_ticks.store(timer::ticks(), Ordering::Relaxed);
    row.irq_token.store(irq, Ordering::Relaxed);
    row.ack_token.store(token, Ordering::Release);
}

#[cfg(feature = "v020-production")]
fn collect(stop: &StopRecord, expected: u64, token: u64, began: u64, until: u64) -> u64 {
    let mut mask = 0;
    for (slot, row) in stop.cpus.iter().enumerate() {
        if expected & (1 << slot) != 0
            && row.ack_token.load(Ordering::Acquire) == token
            && row.ack_affinity.load(Ordering::Relaxed) == row.affinity.load(Ordering::Relaxed)
            && (began..=until).contains(&row.ack_ticks.load(Ordering::Relaxed))
        {
            mask |= 1 << slot;
        }
    }
    mask
}

#[cfg(feature = "v020-production")]
fn coordinate(slot: usize, gic: &Gic, stop: &StopRecord, token: u64, began: u64) {
    let frequency = timer::frequency();
    let expected = stop.expected.load(Ordering::Relaxed);
    let targets = TARGETS.target_mask((expected & !(1 << slot)) as u8);
    stop.began.store(began, Ordering::Relaxed);
    stop.frequency.store(frequency, Ordering::Relaxed);
    // No ordinary service is resumed after this request or on timeout.
    if let Some(mask) = targets
        && gic.send_sgi(STOP_SGI, mask).is_ok()
    {
        stop.sent_targets.store(u64::from(mask), Ordering::Relaxed);
    }
    let mut confirmed = 0;
    let wait_ticks = frequency / 10;
    if wait_ticks != 0
        && let Some(until) = began.checked_add(wait_ticks)
    {
        for _ in 0..WAIT_POLLS {
            let ended = timer::ticks();
            if ended < began || ended > until {
                break;
            }
            confirmed = collect(stop, expected, token, began, until);
            if confirmed == expected || ended == until {
                break;
            }
            core::hint::spin_loop();
        }
    }
    let ended = timer::ticks();
    if ended < began {
        confirmed = 0;
    }
    stop.ended.store(ended, Ordering::Relaxed);
    stop.confirmed.store(confirmed, Ordering::Relaxed);
    stop.unknown.store(expected & !confirmed, Ordering::Relaxed);
    stop.result
        .store(if confirmed == expected { 1 } else { 2 }, Ordering::Release);
    stop_dma(token, confirmed == expected);
    report_stop(slot, stop, token, confirmed, frequency);
}

#[cfg(feature = "v020-production")]
fn stop_dma(token: u64, all_cpus_stopped: bool) {
    let stop = &CYXIA_DMA_STOP_EVIDENCE;
    stop.magic.store(0x4359_5844_4d41_5301, Ordering::Relaxed);
    stop.owner_token.store(token, Ordering::Relaxed);
    stop.began.store(timer::ticks(), Ordering::Relaxed);
    let mut registered = 0;
    let mut confirmed = 0;
    for (slot, device) in registered_dma().into_iter().enumerate() {
        let Some(device) = device else { continue };
        let bit = 1 << slot;
        registered |= bit;
        let row = &stop.devices[slot];
        row.mmio_pa.store(device.mmio_pa, Ordering::Relaxed);
        row.device_id
            .store(u64::from(device.device_id), Ordering::Relaxed);
        row.queues
            .store(u64::from(device.queues), Ordering::Relaxed);
        if !all_cpus_stopped {
            continue;
        }
        row.began.store(timer::ticks(), Ordering::Relaxed);
        // SAFETY: the elected owner reached this point with DAIF masked and
        // observed the release ACK of every CPU. Each ACK followed an ordered
        // terminal departure from all normal submission and queue selection.
        let reset = unsafe { reset_registered_dma(device) };
        row.ended.store(timer::ticks(), Ordering::Relaxed);
        match reset {
            Ok(observed_ns) => {
                row.observed_ns.store(observed_ns, Ordering::Relaxed);
                row.reset.store(1, Ordering::Relaxed);
                confirmed |= bit;
            }
            Err(error) => {
                row.error.store(error as u64 + 1, Ordering::Relaxed);
                row.reset.store(2, Ordering::Relaxed);
            }
        }
    }
    stop.ended.store(timer::ticks(), Ordering::Relaxed);
    stop.registered.store(registered, Ordering::Relaxed);
    stop.confirmed.store(confirmed, Ordering::Relaxed);
    stop.unknown
        .store(registered & !confirmed, Ordering::Relaxed);
    let result = if !all_cpus_stopped {
        3 // CPU acknowledgement unconfirmed. No device is safe to reset.
    } else if confirmed != registered {
        2 // At least one reset lacks ordered readback.
    } else {
        1 // All registered devices have stopped DMA.
    };
    stop.result.store(result, Ordering::Release);
}

#[cfg(feature = "v020-production")]
fn report_stop(slot: usize, stop: &StopRecord, token: u64, confirmed: u64, frequency: u64) {
    use super::console::{EmergencyTx, EmergencyTxStatus, emergency_stop_write};

    fn hex_digit(value: u64) -> u8 {
        let digit = (value & 15) as u8;
        if digit < 10 {
            b'0' + digit
        } else {
            b'a' + (digit - 10)
        }
    }

    let began = timer::ticks();
    let budget = frequency / 100; // 10 ms at the registered physical counter.
    let mut attempt = EmergencyTx {
        status: EmergencyTxStatus::Deadline,
        sequence: 0,
        written: 0,
    };
    if budget != 0
        && let Some(until) = began.checked_add(budget)
    {
        let mut payload = *b"PANIC_STOP g=0 o=0 a=0 u=0\n";
        payload[13] = hex_digit(token >> 8);
        payload[17] = hex_digit(slot as u64);
        payload[21] = hex_digit(confirmed);
        payload[25] = hex_digit(stop.unknown.load(Ordering::Relaxed));
        // A secondary owner cannot race with an unconfirmed CPU0 writer.
        attempt = emergency_stop_write(&payload, began, until, slot == 0 || confirmed & 1 != 0);
    }
    let ended = timer::ticks();
    if ended
        .checked_sub(began)
        .is_none_or(|elapsed| elapsed > budget)
    {
        attempt.status = EmergencyTxStatus::Deadline;
    }
    stop.uart_began.store(began, Ordering::Relaxed);
    stop.uart_ended.store(ended, Ordering::Relaxed);
    stop.uart_sequence
        .store(attempt.sequence, Ordering::Relaxed);
    stop.uart_written.store(attempt.written, Ordering::Relaxed);
    stop.uart_status
        .store(attempt.status as u64, Ordering::Release);
}

/// SAFETY of entry is established by vectors.S: terminal DAIF mask and a
/// fresh trusted emergency SP. No ordinary locks, recovery, or resource
/// release are permitted from this entry, including after complete CPU ACKs.
#[unsafe(no_mangle)]
extern "C" fn exception_quiescent_stop(kind: u64) -> ! {
    #[cfg(feature = "v020-production")]
    {
        let stop = &CYXIA_STOP_EVIDENCE;
        // At this point an uninitialized or damaged CPU identity provides no
        // quiescence evidence. Never infer an ACK from admission closure.
        if stop.ready.load(Ordering::Acquire) != 1 {
            cyxia_stop_park()
        }
        let Some(slot) = cpu::registered_slot() else {
            cyxia_stop_park()
        };
        let Some(row) = stop.cpus.get(slot) else {
            cyxia_stop_park()
        };
        let expected = stop.expected.load(Ordering::Relaxed);
        if expected & (1 << slot) == 0 {
            cyxia_stop_park()
        }
        let affinity = cpu::affinity();
        if affinity != row.affinity.load(Ordering::Relaxed) {
            cyxia_stop_park()
        }
        // SAFETY: acquiring ready above also acquired every registered CPU's
        // GIC object. This is the local banked interface of the actual CPU.
        let Some(gic) = (unsafe { crate::smp::gic_for_terminal_stop(slot) }) else {
            cyxia_stop_park()
        };
        let began = timer::ticks();
        let candidate = (GENERATION << 8) | (slot as u64 + 1);
        let token = if kind & OBSERVED_CLOSURE != 0 {
            await_owner(stop, began)
        } else {
            elect(candidate)
        };
        let owner = token & 0xff;
        if token >> 8 != GENERATION
            || !(1..=CPU_CAPACITY as u64).contains(&owner)
            || expected & (1 << (owner - 1)) == 0
        {
            cyxia_stop_park()
        }
        let irq = if matches!(kind & !OBSERVED_CLOSURE, 5 | 9) {
            // The emergency vector may have taken the stop IPI directly,
            // before ordinary interrupt dispatch had read this IAR.
            let ack = gic.acknowledge();
            gic.end(ack);
            match ack {
                IrqAck::Active { token, .. } => u64::from(token),
                IrqAck::Spurious => NO_IRQ_TOKEN,
            }
        } else {
            NO_IRQ_TOKEN
        };
        publish_ack(row, token, affinity, irq);
        if token == candidate {
            coordinate(slot, gic, stop, token, began);
        }
    }
    #[cfg(not(feature = "v020-production"))]
    let _ = kind;
    cyxia_stop_park()
}

#[inline(never)]
#[unsafe(no_mangle)]
extern "C" fn cyxia_stop_park() -> ! {
    // SAFETY: this path is terminal. Stay masked even if events wake WFE.
    unsafe {
        asm!(
            "msr daifset, #15",
            "2: wfe",
            "b 2b",
            options(nostack, noreturn)
        )
    }
}

#[cfg(feature = "v020-production")]
#[inline(always)]
pub(crate) fn stop(reason: u64) -> ! {
    unsafe extern "C" {
        fn cyxia_terminal_stop(reason: u64) -> !;
    }
    // SAFETY: the stackless trampoline only enters the coordinator after
    // checking the local registration and selecting its emergency stack.
    unsafe { cyxia_terminal_stop(reason) }
}

#[cfg(any(
    feature = "v020-panic-stop-selftest",
    feature = "v0302-resident-stop-selftest"
))]
#[inline(never)]
#[unsafe(export_name = "cyxia_request_quiescent_stop")]
pub(crate) fn exercise(info: &cyxia_contracts::BootInfo) -> ! {
    #[cfg(feature = "v020-panic-stop-dma-selftest")]
    dma_fixture::stage(info).expect("DMA stop fixture startup");
    #[cfg(not(feature = "v020-panic-stop-dma-selftest"))]
    let _ = info;
    // Deliberate software stops use the same bring-up as their resident lane.
    #[cfg(feature = "v020-panic-stop-late-selftest")]
    panic!("requested terminal stop");
    #[cfg(not(feature = "v020-panic-stop-late-selftest"))]
    crate::smp::fatal(0x5100)
}

#[cfg(feature = "v020-panic-stop-late-selftest")]
pub(crate) fn hold_healthy_peer_until_result(slot: usize) {
    if slot != CPU_CAPACITY - 1 {
        return;
    }
    // The healthy last peer explicitly defers its first IRQ enable until
    // the owner has sealed the result, then enters the same GIC path.
    // Never extend an owner's deadline or retain an unbounded test wait.
    let until = timer::ticks().saturating_add(timer::frequency());
    for _ in 0..WAIT_POLLS * 8 {
        if CYXIA_STOP_EVIDENCE.result.load(Ordering::Acquire) != 0 || timer::ticks() >= until {
            return;
        }
        core::hint::spin_loop();
    }
}
