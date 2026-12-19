//! Resident startup diagnostics for the AArch64 default image.
//!
//! Ordinary EL0 admission needs deployment startup authority, a verified
//! durable BootEpoch, and the remaining startup checks. When deployment
//! inputs were pinned at build time, this path authenticates the signed
//! envelope before running read-only SECURE_DEGRADED diagnostics.

#[cfg(not(cyxia_signed_resident))]
use super::bring_up_production;
#[cfg(cyxia_signed_resident)]
use super::signed_resident::Sample;
use super::{
    BootInfo, FAILURES, IRQS, ONLINE, Ordering, STOPPED, TIMER_IRQ, cpu, gic, report_payload, timer,
};
#[cfg(not(cyxia_signed_resident))]
use crate::ExceptionFrame;
use crate::{UART, machine::enqueue_resident_frame};
use cyxia_contracts::{ConsoleOps, PhysAddr, PlatformError, UartResource};
use cyxia_driver_pl011::Pl011;
#[cfg(cyxia_startup_catalog)]
use cyxia_kernel_core::control_plane::role_budget_v0199::Class;
use cyxia_kernel_core::{
    console::OutputQueue,
    control_plane::{
        Error,
        role_budget_v0199::{Cpu0BudgetLedger, Settlement, Turn},
    },
};

#[cfg(cyxia_startup_catalog)]
use super::startup_catalog;

const STATUS: &[u8] = b"status";
const DISCARD_LINE: usize = STATUS.len() + 1;
const STATUS_PENDING: usize = STATUS.len() + 2;
const RX_BYTES_PER_TURN: usize = 16;
const TX_BYTES_PER_TURN: usize = 64;
const CONSOLE_TURN_NS: u64 = 1_000_000;
const DEGRADED_POLL_INTERVAL: u64 = 4;
#[cfg(cyxia_startup_catalog)]
const CATALOG_RECOVERY_NS: u64 =
    cyxia_kernel_core::control_plane::role_budget_v0199::CLASS_LIMITS[Class::Recovery as usize];

struct ResidentBudget {
    ledger: Cpu0BudgetLedger,
    frequency: u64,
    #[cfg(cyxia_signed_resident)]
    native_cursor: Option<Sample>,
}

impl ResidentBudget {
    fn now_ns(&self) -> Result<u64, Error> {
        u64::try_from(u128::from(timer::ticks()) * 1_000_000_000 / u128::from(self.frequency))
            .map_err(|_| Error::Clock)
    }

    fn begin(&mut self) -> Result<u64, Error> {
        #[cfg(cyxia_signed_resident)]
        if let Some(cursor) = self.native_cursor.as_mut() {
            // Read-only containment carries the same cursor and ledger.
            // The ledger still enforces its remaining coordination credit.
            cursor.account_gap(&mut self.ledger)?;
            return Ok(cursor.wall);
        }
        self.now_ns()
    }

    fn diagnostic_turn(&mut self, work: impl FnOnce()) -> Result<Option<Settlement>, Error> {
        let start = self.begin()?;
        let reservation =
            self.ledger
                .reserve_readonly_diagnostic(cpu::slot(), CONSOLE_TURN_NS, start);
        let grant = match reservation {
            Err(Error::Exhausted) => return Ok(None),
            result => result?,
        };
        work();
        self.settle(start, grant).map(Some)
    }

    fn settle(&mut self, start: u64, grant: Turn) -> Result<Settlement, Error> {
        #[cfg(cyxia_signed_resident)]
        if let Some(cursor) = self.native_cursor.as_mut() {
            return cursor.settle(&mut self.ledger, grant);
        }
        let end = self.now_ns()?;
        // The generic counter provides a conservative elapsed-time debit
        // for a foreground turn, with one tick of rounding margin.
        let bound = end
            .checked_sub(start)
            .and_then(|delta| delta.checked_add(1_000_000_000u64.div_ceil(self.frequency)))
            .ok_or(Error::Clock)?;
        self.ledger.settle(cpu::slot(), grant, bound, end)
    }

    #[cfg(cyxia_startup_catalog)]
    fn verify_startup_envelope(&mut self) -> Result<(bool, Settlement), Error> {
        let (started, grant) = loop {
            let now = self.begin()?;
            match self
                .ledger
                .reserve_kernel(cpu::slot(), Class::Recovery, CATALOG_RECOVERY_NS, now)
            {
                Ok(grant) => break (now, grant),
                Err(Error::Exhausted) => timer::idle(),
                Err(error) => return Err(error),
            }
        };
        let verified = startup_catalog::authenticate().is_ok();
        Ok((verified, self.settle(started, grant)?))
    }
}

#[inline(always)]
pub(super) fn timer_period_ticks() -> u64 {
    (timer::frequency() / 1_000).max(1)
}

#[cfg(not(cyxia_signed_resident))]
pub(crate) fn exception(frame: &mut ExceptionFrame, kind: u64, irq: Option<crate::smp::IrqArrival>) {
    super::exception(frame, kind, irq);
}

/// Checkpoints identify bounded work for the signed CPU0 console turn. They
/// do not make an individual MMIO access preemptible or certify its WCET.
#[derive(Clone, Copy)]
#[repr(u64)]
pub(super) enum ConsoleStep {
    Encode = 1,
    TxStatus = 2,
    TxData = 3,
    Receive = 4,
    Status = 5,
    Settle = 6,
}

pub(super) fn drain_console(uart: &mut Pl011, pending: &mut OutputQueue<128>) {
    drain_console_before(uart, pending, &mut |_| true);
}

/// Admit one deferred diagnostic report at an empty frame boundary. The
/// console owner calls this only when `pending.pending() == 0`, so the whole
/// frame is queued behind the prior frame instead of inside its suffix.
pub(super) fn admit_deferred_report(pending: &mut OutputQueue<128>) -> bool {
    let mut payload = [0; 128];
    let Some(len) = super::take_deferred_report(&mut payload) else {
        return false;
    };
    if enqueue_resident_frame(pending, &payload[..len]).is_err() {
        // The bounded transport cannot carry this payload. Keep the loss
        // visible instead of panicking or writing a partial frame.
        super::note_deferred_report_loss();
    }
    true
}

pub(super) fn drain_console_before(
    uart: &mut Pl011,
    pending: &mut OutputQueue<128>,
    permitted: &mut impl FnMut(ConsoleStep) -> bool,
) {
    struct Bounded<'a, F> {
        uart: &'a mut Pl011,
        permitted: &'a mut F,
    }
    impl<F: FnMut(ConsoleStep) -> bool> ConsoleOps for Bounded<'_, F> {
        fn try_write(&mut self, bytes: &[u8]) -> Result<usize, PlatformError> {
            let mut data = false;
            Ok(self.uart.try_write_before(bytes, || {
                let step = if data { ConsoleStep::TxData } else { ConsoleStep::TxStatus };
                data = !data;
                (self.permitted)(step)
            }))
        }
    }
    // OutputQueue advances only by the driver's successful byte count. A
    // denied checkpoint retains the exact suffix, including wrapped queues.
    let mut budget = TX_BYTES_PER_TURN;
    loop {
        let written = pending
            .drain(&mut Bounded { uart, permitted }, budget)
            .expect("bounded PL011 transmit");
        budget -= written;
        if pending.pending() != 0 {
            break;
        }
        // At a frame boundary admit reports deferred behind an in-flight
        // frame. Encoding is checked against the same original turn first;
        // transmitted bytes stay within the unchanged per-turn budget.
        if !super::deferred_reports_pending() || !permitted(ConsoleStep::Encode) {
            break;
        }
        if !admit_deferred_report(pending) || budget == 0 {
            break;
        }
    }
    super::note_console_pending(pending.pending());
}

// CPU0 owns UART RX/TX after startup. The timer IRQ only rearms the timer
// and increments its counter. Foreground consumes at most one command per turn.
pub(super) fn poll_console(
    uart: &mut Pl011,
    pending: &mut OutputQueue<128>,
    command: &mut usize,
    interrupts: u64,
) {
    poll_console_before(uart, pending, command, interrupts, &mut |_| true);
}

pub(super) fn poll_console_before(
    uart: &mut Pl011,
    pending: &mut OutputQueue<128>,
    command: &mut usize,
    interrupts: u64,
    permitted: &mut impl FnMut(ConsoleStep) -> bool,
) {
    poll_console_inner(uart, pending, command, interrupts, permitted);
    // A status response may have just been queued; publish the exact retained
    // frame suffix so the next direct diagnostic defers behind it.
    super::note_console_pending(pending.pending());
}

fn poll_console_inner(
    uart: &mut Pl011,
    pending: &mut OutputQueue<128>,
    command: &mut usize,
    interrupts: u64,
    permitted: &mut impl FnMut(ConsoleStep) -> bool,
) {
    drain_console_before(uart, pending, permitted);
    if pending.pending() != 0 {
        return;
    }
    if *command == STATUS_PENDING {
        queue_status_before(pending, command, interrupts, permitted);
        return;
    }
    for _ in 0..RX_BYTES_PER_TURN {
        if !permitted(ConsoleStep::Receive) {
            return;
        }
        match uart.try_read() {
            Ok(Some(b'\n' | b'\r')) => {
                let matched = *command == STATUS.len();
                *command = if matched { STATUS_PENDING } else { 0 };
                if matched {
                    queue_status_before(pending, command, interrupts, permitted);
                    return;
                }
            }
            Ok(Some(byte)) if STATUS.get(*command) == Some(&byte) => *command += 1,
            Ok(Some(_)) | Err(_) => *command = DISCARD_LINE,
            Ok(None) => return,
        }
    }
}

fn queue_status_before(
    pending: &mut OutputQueue<128>,
    command: &mut usize,
    interrupts: u64,
    permitted: &mut impl FnMut(ConsoleStep) -> bool,
) {
    if !permitted(ConsoleStep::Status) {
        // The complete command remains owed; no new RX is consumed until its
        // response can be encoded under a later original Coordination turn.
        return;
    }
    let online = ONLINE.load(Ordering::Acquire);
    let stopped = STOPPED.load(Ordering::Acquire);
    let unavailable = FAILURES.iter().enumerate().fold(stopped, |mask, (slot, error)| {
        mask | (u64::from(error.load(Ordering::Acquire) != 0) << slot)
    });
    let mut text = [0; 96];
    let payload = report_payload(&mut text, "V020_RESIDENT_STATUS", online, unavailable, interrupts);
    enqueue_resident_frame(pending, payload).expect("resident status frame");
    *command = 0;
}

#[cfg(not(cyxia_signed_resident))]
pub(crate) fn run(info: &BootInfo) -> ! {
    assert_eq!(cpu::slot(), 0);
    bring_up_production(info);
    serve(info, None, Cpu0BudgetLedger::new())
}

#[cfg(not(cyxia_signed_resident))]
fn serve(
    info: &BootInfo,
    _startup_override: Option<&'static [u8]>,
    ledger: Cpu0BudgetLedger,
) -> ! {
    serve_with_queue(
        info,
        _startup_override,
        ledger,
        OutputQueue::new(),
        None,
    )
}

pub(super) fn attach_console(info: &BootInfo) -> Pl011 {
    let resource = UartResource {
        base: PhysAddr(UART.load(Ordering::Relaxed)),
        len: info.uart.expect("boot console").len,
    };
    // SAFETY: boot configured this mapped console. This handle leaves the
    // configuration untouched, and this CPU exclusively owns diagnostic I/O.
    unsafe { Pl011::attach(resource) }.expect("resident console")
}

pub(super) fn serve_with_queue(
    info: &BootInfo,
    _startup_override: Option<&'static [u8]>,
    ledger: Cpu0BudgetLedger,
    mut pending: OutputQueue<128>,
    mut fault: Option<(&'static str, [u64; 3])>,
    #[cfg(cyxia_signed_resident)] native_cursor: Option<Sample>,
) -> ! {
    let mut uart = attach_console(info);
    let frequency = timer::frequency();
    assert_ne!(frequency, 0);
    let mut budget = ResidentBudget {
        ledger,
        frequency,
        #[cfg(cyxia_signed_resident)]
        native_cursor,
    };
    gic()
        .enable(TIMER_IRQ.load(Ordering::Acquire) as u32)
        .expect("CPU0 timer PPI");
    // SAFETY: fixed GIC and exception vectors are installed. The EL1 IRQ
    // handler rearms this timer even if the interrupt arrives before WFI.
    unsafe {
        timer::arm_after(timer_period_ticks());
        timer::enable_irqs();
    }
    #[cfg(not(cyxia_startup_catalog))]
    let (startup_banner, budget_degraded): (&[u8], _) = (
        _startup_override.unwrap_or(
            b"V020_STARTUP state=SECURE_DEGRADED reason=missing_startup_authority command=status\n",
        ),
        budget.ledger.ordinary_closed(),
    );
    #[cfg(cyxia_startup_catalog)]
    let catalog_check = _startup_override
        .is_none()
        .then(|| budget.verify_startup_envelope());
    #[cfg(cyxia_startup_catalog)]
    let (startup_banner, budget_degraded): (&[u8], _) = match (_startup_override, &catalog_check) {
        (Some(banner), _) => (banner, budget.ledger.ordinary_closed()),
        (None, Some(Ok((true, cost)))) if !cost.overrun && !cost.crossed_window => (
            b"V020_STARTUP state=SECURE_DEGRADED reason=catalog_verified_pending command=status\n",
            false,
        ),
        (None, Some(Ok((false, cost)))) if !cost.overrun && !cost.crossed_window => (
            b"V020_STARTUP state=SECURE_DEGRADED reason=catalog_rejected command=status\n",
            false,
        ),
        _ => (
            b"V020_STARTUP state=SECURE_DEGRADED reason=catalog_budget command=status\n",
            true,
        ),
    };
    #[cfg(cyxia_startup_catalog)]
    let mut catalog_cost = catalog_check.and_then(Result::ok).map(|(_, cost)| cost);
    let mut startup = Some(startup_banner);
    let mut command = 0;
    let mut last_interrupt = 0;
    let mut degraded = budget_degraded;
    let mut notice = None;
    let mut accounting_fault = false;
    loop {
        let interrupts = IRQS[0].load(Ordering::Acquire);
        let interval = if degraded { DEGRADED_POLL_INTERVAL } else { 1 };
        if !accounting_fault && interrupts.wrapping_sub(last_interrupt) >= interval {
            last_interrupt = interrupts;
            let result = budget.diagnostic_turn(|| {
                // Reports deferred behind an in-flight frame keep their
                // sequence and wire position before the terminal witness.
                if pending.pending() == 0 && !admit_deferred_report(&mut pending) {
                    if let Some((label, [a, b, c])) = fault.take() {
                        let mut text = [0; 96];
                        let payload = report_payload(&mut text, label, a, b, c);
                        enqueue_resident_frame(&mut pending, payload)
                            .expect("resident fault frame");
                    } else if let Some(payload) = startup.take() {
                        enqueue_resident_frame(&mut pending, payload)
                            .expect("resident startup frame");
                    }
                }
                #[cfg(cyxia_startup_catalog)]
                if pending.pending() == 0
                    && let Some(cost) = catalog_cost.take()
                {
                    let mut text = [0; 96];
                    let flags = u64::from(cost.overrun) | (u64::from(cost.crossed_window) << 1);
                    let payload = report_payload(
                        &mut text,
                        "V020_STARTUP_CATALOG_COST",
                        cost.actual_ns,
                        CATALOG_RECOVERY_NS,
                        flags,
                    );
                    enqueue_resident_frame(&mut pending, payload)
                        .expect("startup catalog budget frame");
                }
                if pending.pending() == 0
                    && let Some(bound) = notice.take()
                {
                    let mut text = [0; 96];
                    let payload = report_payload(
                        &mut text,
                        "V020_RESIDENT_BUDGET_OVERRUN",
                        bound,
                        CONSOLE_TURN_NS,
                        interrupts,
                    );
                    enqueue_resident_frame(&mut pending, payload).expect("budget failure frame");
                }
                poll_console(&mut uart, &mut pending, &mut command, interrupts);
            });
            match result {
                Ok(Some(receipt)) if !degraded && receipt.overrun => {
                    degraded = true;
                    notice = Some(receipt.actual_ns);
                }
                Ok(_) => {}
                Err(_) => accounting_fault = true,
            }
        }
        timer::idle();
    }
}
