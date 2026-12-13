//! A bounded, level-triggered event loop. No edge/one-shot emulation,
//! nested epolls, or third-party fds. Close removes all watches on that fd.
use super::*;
use cyxia_posix::epoll::{ERR, HUP, IN, OUT};
pub(super) const EPOLL: usize = FILES + 2;
pub(super) const LIMIT: usize = 32;
#[derive(Clone, Copy)]
pub(super) struct Watch {
    owner: u64,
    fd: u64,
    mask: u32,
    token: u64,
}
impl Process<'_> {
    pub(super) fn readiness(&self, fd: u64) -> Result<u16> {
        if self.ipc.exists(fd) {
            return self.ipc.poll(fd);
        }
        let f = self.get(fd)?;
        match f.index {
            EVENT => Ok(u16::from(f.pos > 0) | u16::from(f.pos < u64::MAX - 1) * 4),
            EPOLL => Err(-95),
            #[cfg(feature = "v0303-browser-x11-selftest")]
            STREAM => browser_unix::inspect(|pool| self.stream_poll(pool, fd)),
            _ => Ok(0x145),
        }
    }
    pub(super) fn unwatch(&mut self, fd: u64) {
        for w in &mut self.p.watches {
            if w.is_some_and(|w| w.fd == fd || w.owner == fd) {
                *w = None
            }
        }
    }
    pub(super) fn control(&mut self, ep: u64, op: u64, fd: u64, ptr: u64) -> Result<u64> {
        if self.get(ep)?.index != EPOLL || ep == fd {
            return Err(-22);
        }
        if !self.ipc.exists(fd)
            && self.get(fd)?.index != EVENT
            && !(cfg!(feature = "v0303-browser-x11-selftest") && self.get(fd)?.index == STREAM)
        {
            return Err(-1);
        }
        let entry = self
            .p
            .watches
            .iter()
            .position(|x| x.is_some_and(|w| w.owner == ep && w.fd == fd));
        let idx = match op {
            1 if entry.is_some() => return Err(-17),
            1 => self
                .p
                .watches
                .iter()
                .position(Option::is_none)
                .ok_or(-28i64)?,
            2 => {
                self.p.watches[entry.ok_or(-2i64)?] = None;
                return Ok(0);
            }
            3 => entry.ok_or(-2i64)?,
            _ => return Err(-22),
        };
        // AArch64 pads the first 32-bit member to the 64-bit alignment of data.
        let mut data = [0; 16];
        self.read(ptr, &mut data)?;
        let mask = u32::from_le_bytes(data[..4].try_into().unwrap());
        let token = u64::from_le_bytes(data[8..].try_into().unwrap());
        let allowed = IN | OUT | ERR | HUP;
        #[cfg(feature = "v0303-browser-x11-selftest")]
        let allowed = if self.get(fd).is_ok_and(|f| f.index == STREAM) {
            allowed | cyxia_posix::epoll::RDHUP
        } else {
            allowed
        };
        if mask & !allowed != 0 {
            return Err(-95);
        }
        self.p.watches[idx] = Some(Watch {
            owner: ep,
            fd,
            mask,
            token,
        });
        report("V5_WATCH", ep, fd, mask as u64);
        Ok(0)
    }
    pub(super) fn collect(&mut self, ep: u64, addr: u64, max: u64) -> Result<u64> {
        if max == 0 || max > 0x7fff_ffff / 16 || self.get(ep)?.index != EPOLL {
            return Err(-22);
        }
        let mut data = [0u8; 16 * LIMIT];
        let mut n = 0;
        for w in self.p.watches.iter().flatten().filter(|w| w.owner == ep) {
            let events = u32::from(self.readiness(w.fd)?) & (w.mask | ERR | HUP);
            if events == 0 {
                continue;
            }
            data[n..n + 4].copy_from_slice(&events.to_le_bytes());
            data[n + 8..n + 16].copy_from_slice(&w.token.to_le_bytes());
            n += 16;
            if n as u64 == max * 16 {
                break;
            }
        }
        if n > 0 {
            self.write(addr, &data[..n])?
        }
        Ok((n / 16) as u64)
    }
    pub(super) fn epoll(&mut self, ep: u64, addr: u64, max: u64, ms: i32) -> Result<u64> {
        let ready = self.collect(ep, addr, max)?;
        if ready == 0 && ms != 0 {
            let end = if ms < 0 {
                u64::MAX
            } else {
                timer::ticks().saturating_add((ms as u64 * timer::frequency()).div_ceil(1000))
            };
            self.p.threads[self.p.current].state = State::Epoll(ep, addr, max, end);
        }
        Ok(ready)
    }
    pub(super) fn timeout(&mut self, ptr: u64, absolute: bool, realtime: bool) -> Result<u64> {
        if ptr == 0 {
            return Ok(u64::MAX);
        }
        let mut buf = [0; 16];
        self.read(ptr, &mut buf)?;
        let seconds = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let nsec = u64::from_le_bytes(buf[8..].try_into().unwrap());
        if seconds > i64::MAX as u64 || nsec >= 1_000_000_000 {
            return Err(-22);
        }
        let hz = timer::frequency();
        let t = seconds
            .saturating_mul(hz)
            .saturating_add((nsec * hz).div_ceil(1_000_000_000));
        if !absolute {
            return Ok(timer::ticks().saturating_add(t));
        }
        if !realtime {
            return Ok(t);
        }
        let now = crate::clock::seconds().ok_or(-19i64)?.saturating_mul(hz);
        Ok(timer::ticks().saturating_add(t.saturating_sub(now)))
    }
}
