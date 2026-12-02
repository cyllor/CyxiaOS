//! Native counterpart of `acquire_resolved`. All table addresses and the IRQ
//! mode are inputs to the measured sequence. Each real gate still gets one
//! exclusive attempt and its own ordered physical counter read.

use super::{AcquisitionStop, AtomicBool, BoundChain, Error};
use core::arch::asm;
use cyxia_kernel_core::control_plane::policy_lock_v0199::MAX_LOCKS_PER_IRQ_OFF;

pub(super) struct Gates<'a> {
    table: &'a [&'static AtomicBool],
    first: &'static AtomicBool,
}

pub(super) enum Acquisition {
    Held { last_tick: u64 },
    Refused { stop: AcquisitionStop, after: u64 },
}

// Both the failed-prefix and completed-work paths release [start, walk) in
// reverse. The table contains thin AArch64 references to byte-sized atomics.
// The final release, exact incoming DAIF restore and counter stay in one asm.
macro_rules! release_and_restore {
    () => {
        concat!(
            "cmp {walk}, {start}\n",
            "b.eq 21f\n",
            "20:\n",
            "ldr {gate}, [{walk}, #-8]!\n",
            "stlrb wzr, [{gate}]\n",
            "cmp {walk}, {start}\n",
            "b.ne 20b\n",
            "21:\n",
            ".if {update_mask}\n",
            "msr daif, {restore}\n",
            ".endif\n",
            "isb\n",
            "mrs {after}, cntpct_el0",
        )
    };
}

impl<'a> Gates<'a> {
    pub(super) fn from_chain(chain: &'a BoundChain) -> Result<Self, Error> {
        let table = chain.gates();
        let first = table.first().ok_or(Error::Invalid)?;
        if table.len() > MAX_LOCKS_PER_IRQ_OFF {
            return Err(Error::Invalid);
        }
        Ok(Self { table, first })
    }

    pub(super) fn len(&self) -> usize {
        self.table.len()
    }

    /// CPU0 owns the interval. `restore` must be its incoming DAIF, and
    /// `UPDATE_MASK` must match whether I was clear. On success the caller
    /// owns the entire chain with IRQ masked and must call `release`.
    #[inline(always)]
    pub(super) unsafe fn acquire<const UPDATE_MASK: bool>(
        &self,
        restore: u64,
        limit: u64,
    ) -> (u64, Acquisition) {
        let range = self.table.as_ptr_range();
        let (before, tick, after): (u64, u64, u64);
        let reason: u32;
        let cursor: *const &AtomicBool;
        // SAFETY: from_chain binds a nonempty protected table in canonical
        // order. Cursor advances only after our STXRB succeeds. A failed
        // exclusive load comparison/store never adds that gate to the prefix.
        // LDAXRB / STLRB implement the same Acquire / Release edges as the
        // Rust atomics. The default memory clobber also orders caller memory.
        unsafe {
            asm!(
                "isb",
                "mrs {before}, cntpct_el0",
                "mov {tick}, {before}",
                ".if {update_mask}",
                "msr daifset, #2",
                "isb",
                ".endif",
                "2:",
                "ldaxrb {reason:w}, [{gate}]",
                "cbnz {reason:w}, 4f",
                "stxrb {reason:w}, {one:w}, [{gate}]",
                "cbnz {reason:w}, 4f",
                "isb",
                "mrs {walk}, cntpct_el0",
                "add {cursor}, {cursor}, #8",
                "cmp {walk}, {tick}",
                "mov {tick}, {walk}",
                "b.lo 5f",
                "sub {walk}, {walk}, {before}",
                "cmp {walk}, {limit}",
                "b.hi 6f",
                "cmp {cursor}, {end}",
                "b.eq 9f", // STXRB left reason zero, all gates are held.
                "ldr {gate}, [{cursor}]",
                "b 2b",
                "4:", // Contention. The last successful sample stays in tick.
                "clrex",
                "mov {reason:w}, #1",
                "b 7f",
                "5:",
                "mov {reason:w}, #3", // Clock regression.
                "b 7f",
                "6:",
                "mov {reason:w}, #2", // Cumulative acquisition budget exceeded.
                "7:",
                "mov {walk}, {cursor}",
                release_and_restore!(),
                "9:",
                start = in(reg) range.start,
                cursor = inout(reg) range.start => cursor,
                end = in(reg) range.end,
                gate = inout(reg) self.first.as_ptr() => _,
                one = in(reg) 1u32,
                limit = in(reg) limit,
                update_mask = const UPDATE_MASK as u8,
                restore = in(reg) restore,
                reason = out(reg) reason,
                before = out(reg) before,
                tick = out(reg) tick,
                after = inout(reg) 0u64 => after,
                walk = out(reg) _,
                options(nostack),
            );
        }
        if reason == 0 {
            return (before, Acquisition::Held { last_tick: tick });
        }
        let reason = match reason {
            1 => Error::Busy,
            2 => Error::Exhausted,
            _ => Error::Clock,
        };
        // SAFETY: cursor remains within this table or one past the end,
        // including on a partial refusal. Unwind used a separate walk pointer.
        let held = unsafe { cursor.offset_from_unsigned(range.start) };
        let stop = AcquisitionStop { reason, held, tick };
        (before, Acquisition::Refused { stop, after })
    }

    /// The caller still owns every gate after a successful `acquire`, on
    /// the same CPU and with the same incoming DAIF and masking mode.
    #[inline(always)]
    pub(super) unsafe fn release<const UPDATE_MASK: bool>(&self, restore: u64) -> u64 {
        let range = self.table.as_ptr_range();
        let after;
        // SAFETY: the caller owns the full stable table, so every reverse
        // release corresponds to a successful exclusive acquisition.
        unsafe {
            asm!(
                release_and_restore!(),
                start = in(reg) range.start,
                walk = inout(reg) range.end => _,
                gate = out(reg) _,
                update_mask = const UPDATE_MASK as u8,
                restore = in(reg) restore,
                after = out(reg) after,
                options(nostack),
            );
        }
        after
    }
}
