//! V0.30.3 app-net slice (candidate, G1-pending): bounded runs of the sealed
//! netconfig EL0 guest in the pinned SEC-N address space.
//!
//! The guest image, stack and 4-page broker mailbox are the parent module's
//! (`load_guest`, `reset_guest_data`, `step`). This module adds only the run
//! loop for SVC 0x46 and byte access to the mailbox. Every run is bounded by
//! an SVC budget and the private timer backstop of each EL0 entry; any trap
//! other than SVC 0x46 ends the run without halting the boot.
//!
//! UNSAFE BOUNDARY: none here beyond the parent's mailbox accessors.
use super::*;

/// The app-net broker's SVC immediate (0x43..0x45 belong to other brokers).
pub(crate) const SVC_APP_NET: u64 = 0x46;
/// Mailbox bytes (4 pages).
pub(crate) const MAILBOX_BYTES: usize = SHARED_PAGES * PAGE;

/// What the dispatcher decided for one SVC.
pub(crate) enum Flow {
    /// Resume the guest with x0 = status.
    Resume(u64),
    /// The guest asked to exit with this code.
    Exit(u64),
}

/// Why a run ended without an EXIT request.
#[derive(Clone, Copy)]
pub(crate) enum Stop {
    /// A trap other than an SVC (fault, undefined instruction).
    Fault = 1,
    /// An SVC with an immediate other than 0x46.
    ForeignSvc = 2,
    /// The SVC budget ran out.
    Budget = 3,
}

/// Re-zero bss, stack and the whole mailbox, then stage `command` at `at`.
pub(crate) fn prepare(layout: &Layout, at: usize, command: &[u8]) {
    reset_guest_data(layout);
    let zero = [0u8; PAGE];
    for page in 0..SHARED_PAGES {
        shared_put((page * PAGE) as u64, &zero);
    }
    assert!(at + command.len() <= MAILBOX_BYTES);
    shared_put(at as u64, command);
}

/// Copy guest-written mailbox bytes into `out` (bounded by the mailbox).
pub(crate) fn read(out: &mut [u8]) {
    let n = out.len().min(MAILBOX_BYTES);
    shared_bytes(0, &mut out[..n]);
}

/// Publish kernel bytes at the mailbox start (bounded by the mailbox).
pub(crate) fn write(bytes: &[u8]) {
    let n = bytes.len().min(MAILBOX_BYTES);
    shared_put(0, &bytes[..n]);
}

/// Run the guest from its entry until EXIT, a stop, or `budget` SVCs.
/// `dispatch` receives (op = x8, args = x0..x4).
pub(crate) fn run(
    layout: &Layout,
    budget: u64,
    dispatch: &mut dyn FnMut(u64, [u64; 5]) -> Flow,
) -> Result<u64, Stop> {
    let root = phys(guest_memory().root as u64);
    let mut ctx = fresh_context(layout);
    let mut result = Err(Stop::Budget);
    for _ in 0..budget {
        step(&mut ctx, root, GUEST_ASID, u64::MAX);
        if ctx.kind == 9 {
            continue; // private PPI preemption; resume.
        }
        if ctx.kind != 8 || ctx.esr >> 26 != 0x15 {
            result = Err(Stop::Fault);
            break;
        }
        if ctx.esr & 0xffff != SVC_APP_NET {
            result = Err(Stop::ForeignSvc);
            break;
        }
        let args = [
            ctx.regs[0],
            ctx.regs[1],
            ctx.regs[2],
            ctx.regs[3],
            ctx.regs[4],
        ];
        match dispatch(ctx.regs[8], args) {
            Flow::Resume(status) => ctx.regs[0] = status,
            Flow::Exit(code) => {
                result = Ok(code);
                break;
            }
        }
    }
    // SAFETY: EL0 has returned; drop every saved user register.
    unsafe { core::ptr::write_volatile(&mut ctx, user::Context::empty()) };
    result
}
