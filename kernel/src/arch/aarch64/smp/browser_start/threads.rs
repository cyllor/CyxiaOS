//! A bounded pool of AArch64 contexts in one address space. CPU0 is the
//! only mutator, so compare-and-queue is atomic with respect to both tasks.
//! A blocked syscall is not returned to EL0 until its condition is resolved.
use super::*;
pub(super) const TASKS: usize = if cfg!(feature = "v0303-browser-x11-selftest") {
    40
} else {
    24
};
#[derive(Clone, Copy, PartialEq)]
pub(super) enum State {
    Unused,
    Ready,
    Futex(u64, u32, u64),
    Poll(u64, u64, u64, u64),
    Epoll(u64, u64, u64, u64),
    #[cfg(feature = "v0303-browser-x11-selftest")]
    Stream(u64, u64, u16),
    Dead,
}
pub(super) struct Thread {
    #[cfg(feature = "v0303-browser-x11-selftest")]
    pub(super) ticks: u64,
    pub(super) saved: user::Context,
    pub(super) state: State,
    pub(super) clear: u64,
    pub(super) blocked: u64,
    pub(super) name: [u8; 16],
}
impl Thread {
    pub(super) const fn empty() -> Self {
        Self {
            #[cfg(feature = "v0303-browser-x11-selftest")]
            ticks: 0,
            saved: user::Context::empty(),
            state: State::Unused,
            clear: 0,
            blocked: 0,
            name: [0; 16],
        }
    }
}
// Separate static banks keep aggregate EL1 stack bounded independently
// of thread capacity. A failed setup cannot reacquire the same bank.
pub(super) fn acquire(pid: u64) -> Option<&'static mut [Thread; TASKS]> {
    use core::sync::atomic::{AtomicBool, Ordering};
    static USED: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
    static mut BANKS: [[Thread; TASKS]; 2] = [const { [const { Thread::empty() }; TASKS] }; 2];
    let slot = match pid {
        owner::PID => 0,
        owner::CHILD => 1,
        _ => return None,
    };
    if USED[slot].swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: once-only token for a disjoint bank. No other references.
    Some(unsafe { &mut *core::ptr::addr_of_mut!(BANKS[slot]) })
}
impl Process<'_> {
    fn id_at(&self, index: usize) -> u64 {
        // Both initial PIDs retain a second contiguous slot, all further
        // threads use disjoint even or odd IDs above that range.
        if index < 2 {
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
        let index = self
            .p
            .threads
            .iter()
            .position(|t| t.state == State::Unused)
            .ok_or(-11i64)?;
        self.vm
            .page(self.m, r[1].checked_sub(1).ok_or(-14i64)?, 2)?;
        self.vm.page(self.m, r[3], 1)?;
        self.vm.page(self.m, r[4], 2)?;
        let tid = self.id_at(index);
        self.write(r[2], &(tid as u32).to_le_bytes())?;
        let mut child = Thread::empty();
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
    pub(super) fn schedule(&mut self, ctx: &mut user::Context) -> bool {
        for offset in 1..=TASKS {
            let i = (self.p.current + offset) % TASKS;
            let state = self.p.threads[i].state;
            #[cfg(feature = "v0303-browser-x11-selftest")]
            if let State::Stream(fd, generation, mask) = state {
                let live = self
                    .get(fd)
                    .is_ok_and(|f| f.index == STREAM && f.pos == generation);
                if live
                    && self
                        .readiness(fd)
                        .is_ok_and(|bits| bits & (mask | 0x38) == 0)
                {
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
            let res = match state {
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
