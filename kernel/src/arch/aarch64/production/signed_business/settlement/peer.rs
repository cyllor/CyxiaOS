//! A secondary with no outstanding execution can apply a peer's stopped
//! record under the scheduler's sealed Recovery share. The scheduler gate
//! and executing CPU permit are held across this entire call.
use super::{
    Receipt, Request, apply,
    mailbox::{Applied, Mailbox},
};
use cyxia_prototype::domains::{Error, tasks::Scheduler};

/// The pool's exact reservation is also its wall lease. Hold the full
/// wall envelope from the same finite R share, refunding unused time on
/// settlement. The execution CPU still has its smaller, independent cap.
#[derive(Clone, Copy)]
pub(super) struct Envelope {
    pub(super) cpu_ns: u64,
    pub(super) wall_ns: u64,
}

pub(super) fn recover<'a>(
    scheduler: &mut Scheduler,
    source: usize,
    mailbox: &'a Mailbox<Request, Receipt>,
    quota: Envelope,
    mut qualified: impl FnMut() -> Option<(usize, u64)>,
    mut wall: impl FnMut() -> u64,
    mut cpu_ns: impl FnMut() -> u64,
) -> Result<Option<Applied<'a, Request, Receipt>>, Error> {
    let Some((worker, epoch)) = qualified() else {
        return Ok(None);
    };
    if source == worker || !mailbox.pending() {
        return Ok(None);
    }
    let Some(active) = scheduler.active(source) else {
        return Ok(None);
    };
    if active.core_generation != epoch || usize::from(active.cpu) != source {
        return Ok(None);
    }
    let now = wall();
    let Some(deadline) = now.checked_add(quota.wall_ns) else {
        return Ok(None);
    };
    // Keep PENDING until the physical CPU, generation and independent
    // reserve have all passed admission. No credit is borrowed from CPU0.
    let grant = match scheduler.reserve_recovery(worker, epoch, now, quota.wall_ns) {
        Ok(grant) => grant,
        Err(_) => return Ok(None),
    };
    let started = cpu_ns();
    let current = qualified();
    let before_claim = wall();
    let applied = if current == Some((worker, epoch)) && (now..deadline).contains(&before_claim) {
        let claim = mailbox.claim().ok_or(Error::Stale)?;
        let key = claim.key();
        let request = claim.request();
        if key.generation != epoch
            || key.sequence != active.sequence
            || request.dispatch != active
            || request.domain_stop.is_none()
        {
            // Retain CLAIMED and the original debt on a substituted record.
            return Err(Error::Stale);
        }
        let receipt = apply(scheduler, request);
        Some(claim.applied(receipt))
    } else {
        None
    };
    // Even a denied recheck consumed time. Unknown cost or an overrun
    // retains the reservation and any APPLIED record, never a free retry.
    let actual = cpu_ns().checked_sub(started).ok_or(Error::Range)?;
    let end = wall();
    if actual == 0 || before_claim < now || end < before_claim {
        return Err(Error::Range);
    }
    if actual > quota.cpu_ns {
        return Err(Error::Budget);
    }
    // A stalled recheck can discover an expired lease. No work was
    // admitted, so pay only that attempt inside its original window and
    // leave PENDING intact. A late application cannot use this exception.
    if end > deadline
        && (applied.is_some()
            || end
                > scheduler
                    .recovery_pool()
                    .ok_or(Error::NotReady)?
                    .window_end_ns())
    {
        return Err(Error::Expired);
    }
    scheduler.consume_recovery(grant, worker, epoch, actual)?;
    Ok(applied)
}

/// An idle worker may retire exactly one *already stopped* role. This
/// consumes the same sealed R share as mailbox application. It never buys
/// live role entry, a syscall, or authority over the resident's RPC tables.
pub(super) fn retire(
    scheduler: &mut Scheduler,
    quota: Envelope,
    mut qualified: impl FnMut() -> Option<(usize, u64)>,
    mut wall: impl FnMut() -> u64,
    mut cpu_ns: impl FnMut() -> u64,
    disconnect: impl FnOnce(&mut dyn FnMut() -> bool) -> bool,
) -> Result<(), Error> {
    let Some((worker, epoch)) = qualified() else {
        return Ok(());
    };
    let now = wall();
    let Some(deadline) = now.checked_add(quota.wall_ns) else {
        return Ok(());
    };
    let Ok(grant) = scheduler.reserve_recovery(worker, epoch, now, quota.wall_ns) else {
        return Ok(());
    };
    let started = cpu_ns();
    let current = qualified();
    let before = wall();
    let admitted = current == Some((worker, epoch)) && (now..deadline).contains(&before);
    let latest = if admitted {
        deadline
    } else {
        scheduler
            .recovery_pool()
            .ok_or(Error::NotReady)?
            .window_end_ns()
    };
    let mut settled = false;
    let mut pay = || {
        let Some(actual) = cpu_ns().checked_sub(started) else {
            return false;
        };
        let end = wall();
        settled = actual != 0
            && actual <= quota.cpu_ns
            && before >= now
            && (before..=latest).contains(&end)
            && scheduler
                .consume_recovery(grant, worker, epoch, actual)
                .is_ok();
        settled
    };
    let ok = if admitted {
        disconnect(&mut pay)
    } else {
        pay()
    };
    if !ok || !settled {
        return Err(Error::Budget);
    }
    Ok(())
}
