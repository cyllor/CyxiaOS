//! A bounded pool of AArch64 contexts in one address space. CPU0 is the
//! only mutator, so compare-and-queue is atomic with respect to both tasks.
//! A blocked syscall is not returned to EL0 until its condition is resolved.
use super::*;
pub(super) const TASKS: usize = if cfg!(feature = "fusion-chromium-internet") {
    // Concurrent contexts. A retired worker slot can host a fresh identity.
    63
} else if cfg!(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
)) {
    40
} else {
    24
};
#[derive(Clone, Copy, PartialEq)]
pub(super) enum State {
    Unused,
    Ready,
    #[cfg(feature = "fusion-chromium-internet")]
    JitFetch,
    #[cfg(feature = "fusion-chromium-internet")]
    PairWait(u64),
    Futex(u64, u32, u64),
    Poll(u64, u64, u64, u64),
    Epoll(u64, u64, u64, u64),
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    Stream(u64, u64, u16),
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    Packet(u64, u64, u16),
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    WaitChild(u64, u64),
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    Sleep(u64),
    Dead,
}
pub(super) struct Thread {
    #[cfg(feature = "fusion-chromium-internet")]
    pub(super) pair_retry: pair_retry::Retry,
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    pub(super) ticks: u64,
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    pub(super) ticks_at_start: u64,
    // Zero selects the original, disjoint per-actor bootstrap TID.
    replacement_tid: u32,
    pub(super) saved: user::Context,
    pub(super) state: State,
    pub(super) clear: u64,
    pub(super) blocked: u64,
    pub(super) name: [u8; 16],
}
impl Thread {
    pub(super) const fn empty() -> Self {
        Self {
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            ticks: 0,
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            ticks_at_start: 0,
            replacement_tid: 0,
            saved: user::Context::empty(),
            #[cfg(feature = "fusion-chromium-internet")]
            pair_retry: pair_retry::Retry::new(),
            state: State::Unused,
            clear: 0,
            blocked: 0,
            name: [0; 16],
        }
    }
}
// Separate static banks keep aggregate EL1 stack bounded independently
// of thread capacity. A failed setup cannot reacquire the same bank.
use core::sync::atomic::{AtomicBool, Ordering};
const BANK_COUNT: usize = owner::ACTORS.len();
static USED: [AtomicBool; BANK_COUNT] = [const { AtomicBool::new(false) }; BANK_COUNT];
static mut BANKS: [[Thread; TASKS]; BANK_COUNT] =
    [const { [const { Thread::empty() }; TASKS] }; BANK_COUNT];

#[cfg(feature = "fusion-chromium-internet")]
pub(super) unsafe fn release_all() {
    for (slot, taken) in USED.iter().enumerate() {
        // SAFETY: after launch returns all Data owners have been dropped.
        for thread in unsafe { &mut *core::ptr::addr_of_mut!(BANKS[slot]) } {
            *thread = Thread::empty();
        }
        taken.store(false, Ordering::Release);
    }
}
// SAFETY: CPU0 has removed this role's Data, including its exclusive
// reference to the bank. No other slot can hold that reference.
#[cfg(feature = "fusion-chromium-internet")]
pub(super) unsafe fn release_renderer(slot: usize) {
    assert!(slot >= 4 && USED[slot].load(Ordering::Acquire));
    for thread in unsafe { &mut *core::ptr::addr_of_mut!(BANKS[slot]) } {
        *thread = Thread::empty();
    }
    USED[slot].store(false, Ordering::Release);
}

pub(super) fn acquire(pid: u64) -> Option<&'static mut [Thread; TASKS]> {
    let slot = owner::actor_slot(pid)?;
    if USED[slot].swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: session-exclusive token for a disjoint bank. No other references.
    Some(unsafe { &mut *core::ptr::addr_of_mut!(BANKS[slot]) })
}
impl Process<'_> {
    pub(super) fn id_at(&self, index: usize) -> u64 {
        let replacement = self.p.threads[index].replacement_tid;
        if replacement != 0 {
            return u64::from(replacement);
        }
        // Keep the existing browser/zygote even and odd IDs below 384.
        // The remaining actors each have their own consecutive 64-ID range.
        const _: () = assert!(TASKS <= 63);
        if index < 2 || self.p.owner.pid > owner::CHILD {
            self.p.owner.pid + index as u64
        } else {
            owner::PID + 2 * index as u64 + u64::from(self.p.owner.pid == owner::CHILD)
        }
    }
    pub(super) fn tid(&self) -> u64 {
        self.id_at(self.p.current)
    }
    pub(super) fn clone_thread(&mut self, ctx: &user::Context) -> Result<u64> {
        let r = &ctx.regs;
        // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID.
        // No fork, ownership transfer or secondary address space here.
        if r[0] != 0x3d0f00 || r[1] & 15 != 0 || r[2] & 3 != 0 || r[4] & 3 != 0 {
            return Err(-22);
        }
        let index = self.p.threads.iter().position(|t| t.state == State::Unused);
        // EL0 entry has returned and retire() has finished its clear-TID
        // and wake attempts. This CPU serializes all context changes.
        // Keep the leader slot bound to the PID for the lifetime of the root.
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        let index = index.or_else(|| (1..TASKS).find(|&i| self.p.threads[i].state == State::Dead));
        let index = index.ok_or(-11i64)?;
        self.vm
            .page(self.m, r[1].checked_sub(1).ok_or(-14i64)?, 2)?;
        self.vm.page(self.m, r[3], 1)?;
        self.vm.page(self.m, r[4], 2)?;
        let mut child = Thread::empty();
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        if self.p.threads[index].state == State::Dead || self.p.owner.pid >= 0x1000_0000 {
            // Replacement PIDs and all their workers use the boot-wide
            // allocator. No adjacent TIDs are reserved for a fresh PID.
            child.replacement_tid = crate::user::allocate_tid().ok_or(-11i64)?;
            // The process clock includes retired workers. The new thread's
            // own CPU clock starts at zero.
            child.ticks = self.p.threads[index].ticks;
            child.ticks_at_start = child.ticks;
        }
        let tid = if child.replacement_tid == 0 {
            self.id_at(index)
        } else {
            u64::from(child.replacement_tid)
        };
        self.write(r[2], &(tid as u32).to_le_bytes())?;
        child.state = State::Ready;
        child.blocked = self.p.threads[self.p.current].blocked;
        child.clear = r[4];
        child.name = self.p.threads[self.p.current].name;
        let next = &mut child.saved;
        next.regs = ctx.regs;
        next.regs[0] = 0;
        next.sp = r[1];
        next.tpidr_el0 = r[3];
        next.pc = ctx.pc;
        next.status = ctx.status;
        next.simd = ctx.simd;
        next.fpsr = ctx.fpsr;
        next.fpcr = ctx.fpcr;
        self.p.threads[index] = child;
        report("V5_THREAD", self.tid(), tid, ctx.pc);
        Ok(tid)
    }
    fn wake(&mut self, address: u64, max: u32, mask: u32) -> u64 {
        let mut count = 0;
        for thread in self.p.threads.iter_mut() {
            if count == max {
                break;
            }
            if let State::Futex(a, m, _) = thread.state
                && a == address
                && m & mask != 0
            {
                thread.saved.regs[0] = 0;
                thread.state = State::Ready;
                count += 1;
            }
        }
        count as u64
    }
    pub(super) fn futex(&mut self, r: &[u64; 31]) -> Result<u64> {
        let a = r[0];
        let op = r[1] & !(128 | 256);
        let val = r[2] as u32;
        if r[1] & 256 != 0 && op != 9 {
            return Err(-38);
        }
        if a & 3 != 0 {
            return Err(-22);
        }
        let mut word = [0; 4];
        self.read(a, &mut word)?;
        let mask = if matches!(op, 9 | 10) {
            r[5] as u32
        } else {
            u32::MAX
        };
        if mask == 0 {
            return Err(-22);
        }
        match op {
            1 | 10 => Ok(self.wake(a, val, mask)),
            0 | 9 => {
                if u32::from_le_bytes(word) != val {
                    return Err(-11);
                }
                let end = self.timeout(r[3], op == 9, r[1] & 256 != 0)?;
                if timer::ticks() >= end {
                    return Err(-110);
                }
                self.p.threads[self.p.current].state = State::Futex(a, mask, end);
                Ok(0)
            }
            _ => Err(-38),
        }
    }
    fn poll_ready(&mut self, addr: u64, count: u64) -> Result<u64> {
        if count > 16 {
            return Err(-22);
        }
        let n = count as usize * 8;
        let mut data = [0u8; 16 * 8];
        self.read(addr, &mut data[..n])?;
        let mut ready = 0;
        for slot in data[..n].chunks_exact_mut(8) {
            let fd = i32::from_le_bytes(slot[0..4].try_into().unwrap());
            let mask = u16::from_le_bytes(slot[4..6].try_into().unwrap());
            let events = if fd < 0 {
                0
            } else {
                self.readiness(fd as u64).unwrap_or(0x20)
            };
            let revents = events & (mask | 0x38);
            slot[6..8].copy_from_slice(&revents.to_le_bytes());
            ready += u64::from(revents != 0);
        }
        if ready != 0 {
            self.write(addr, &data[..n])?
        }
        Ok(ready)
    }
    pub(super) fn poll(&mut self, addr: u64, count: u64, mask: u64, end: u64) -> Result<u64> {
        let ready = self.poll_ready(addr, count)?;
        if ready == 0 && timer::ticks() < end {
            let t = &mut self.p.threads[self.p.current];
            t.state = State::Poll(addr, count, t.blocked, end);
            t.blocked = mask;
            report("V5_POLL", self.tid(), count, 0);
        }
        Ok(ready)
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn wait_packet(&mut self, fd: u64, mask: u16) -> Result<()> {
        let handle = self.ipc.wait_endpoint(fd, mask)?;
        self.p.threads[self.p.current].state = State::Packet(fd, handle, mask);
        Ok(())
    }

    pub(super) fn schedule(&mut self, ctx: &mut user::Context) -> bool {
        let start = self.p.current + 1;
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        let start = if self.vm.writer_parked() {
            // Wake the owner before another peer can request a write scope.
            // If it is still asleep, rotate fairly among all other threads.
            (0..TASKS).find(|&i| self.vm.waiting_writer(self.id_at(i))
                && self.p.threads[i].state == State::Ready).unwrap_or(start)
        } else { start };
        for offset in 0..TASKS {
            let i = (start + offset) % TASKS;
            let state = self.p.threads[i].state;
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            if let State::WaitChild(target, arg0) = state {
                if self.wait_target(target) == Ok(None) {
                    continue;
                }
                let retry = if i == self.p.current {
                    &mut *ctx
                } else {
                    &mut self.p.threads[i].saved
                };
                retry.regs[0] = arg0;
                retry.pc -= 4;
                self.p.threads[i].state = State::Ready;
            }
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            let waiting = match state {
                State::Stream(fd, generation, mask) => {
                    let live = self
                        .get(fd)
                        .is_ok_and(|f| f.index == STREAM && f.pos == generation);
                    Some((fd, live, mask, self.readiness(fd)))
                }
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                State::Packet(fd, generation, mask) => {
                    let live = self.ipc.wait_endpoint(fd, mask) == Ok(generation);
                    Some((fd, live, mask, self.ipc.poll(fd)))
                }
                _ => None,
            };
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            if let Some((fd, live, mask, bits)) = waiting {
                if live && bits.is_ok_and(|bits| bits & (mask | 0x38) == 0) {
                    continue;
                }
                let target = if self.p.current == i {
                    &mut *ctx
                } else {
                    &mut self.p.threads[i].saved
                };
                if live {
                    // Retry the interrupted SVC with its original fd and arguments.
                    target.regs[0] = fd;
                    target.pc -= 4;
                } else {
                    target.regs[0] = (-9i64) as u64;
                }
                self.p.threads[i].state = State::Ready;
            }
            #[cfg(feature = "fusion-chromium-internet")]
            if let State::PairWait(end) = state {
                if timer::ticks() < end {
                    continue;
                }
                // Registers were left intact on park. Re-execute SVC, including
                // all output buffer, identity, quota and admission checks.
                let retry = if i == self.p.current {
                    &mut *ctx
                } else {
                    &mut self.p.threads[i].saved
                };
                retry.pc -= 4;
                self.p.threads[i].state = State::Ready;
            }
            #[cfg(feature = "fusion-chromium-internet")]
            if state == State::JitFetch {
                if self.vm.writer_parked() || self.vm.writer().is_some() {
                    continue;
                }
                // Resume at the original PC, without changing registers or
                // granting execute access. Hardware rechecks the current PTE.
                self.p.threads[i].state = State::Ready;
            }
            let res = match state {
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                State::Sleep(end) => Some((Ok(0), end)),
                State::Futex(_, _, end) if timer::ticks() >= end => Some((Err(-110), end)),
                State::Poll(a, n, _, end) => Some((self.poll_ready(a, n), end)),
                State::Epoll(ep, a, n, end) => Some((self.collect(ep, a, n), end)),
                _ => None,
            };
            if let Some((r, end)) = res
                && (r != Ok(0) || timer::ticks() >= end)
            {
                if let State::Poll(_, _, old, _) = state {
                    self.p.threads[i].blocked = old;
                }
                let target = if self.p.current == i {
                    &mut *ctx
                } else {
                    &mut self.p.threads[i].saved
                };
                target.regs[0] = r.unwrap_or_else(|e| e as u64);
                self.p.threads[i].state = State::Ready;
            }
            if self.p.threads[i].state == State::Ready {
                if self.p.current != i {
                    core::mem::swap(ctx, &mut self.p.threads[self.p.current].saved);
                    self.p.current = i;
                    core::mem::swap(ctx, &mut self.p.threads[i].saved);
                }
                return true;
            }
        }
        false
    }
    pub(super) fn retire(&mut self) {
        let t = &mut self.p.threads[self.p.current];
        t.state = State::Dead;
        let clear = t.clear;
        if clear != 0 && self.write(clear, &0u32.to_le_bytes()).is_ok() {
            self.wake(clear, 1, u32::MAX);
        }
    }
}
