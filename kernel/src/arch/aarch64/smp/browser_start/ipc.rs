//! Boot-local, named by process fd only. Pipes provide the backing for
//! lifelines and one whole packet per direction on a connected local pair.
//! No binding, external peers, descriptor transfer or remote network.
use super::{
    Result,
    owner::{CHILD, PID},
};
use cyxia_posix::{
    Errno,
    pipe::{CAPACITY, Pipes},
};

const SLOTS: usize = super::process::FDS;
#[derive(Clone, Copy)]
struct End {
    reader: Option<u64>,
    writer: Option<u64>,
    packet: bool,
    cloexec: bool,
    passcred: bool,
}
pub(super) struct Channels {
    #[cfg(feature = "v0303-browser-start-selftest")]
    pub(super) local: cyxia_posix::unix::UnixSockets,
    pipes: Pipes,
    ends: [[Option<End>; SLOTS]; 2],
    selected: usize,
    actor: u32,
    sender: [Option<(u64, [u32; 3])>; cyxia_posix::pipe::PIPES],
    packets: [Option<u64>; 2],
}
static mut LOCAL: Channels = Channels {
    #[cfg(feature = "v0303-browser-start-selftest")]
    local: cyxia_posix::unix::UnixSockets::new(),
    pipes: Pipes::new(),
    ends: [[None; SLOTS]; 2],
    selected: 0,
    actor: PID as u32,
    sender: [None; cyxia_posix::pipe::PIPES],
    packets: [None; 2],
};
fn errno(e: Errno) -> i64 {
    -(e as i64)
}
impl Channels {
    // SAFETY: single acquisition by CPU0. No interrupt code can use LOCAL.
    pub(super) unsafe fn acquire() -> &'static mut Self {
        unsafe { &mut *core::ptr::addr_of_mut!(LOCAL) }
    }
    pub(super) fn select(&mut self, slot: usize) {
        self.selected = slot;
        self.actor = [PID, CHILD][slot] as u32;
    }
    // Only these two explicitly remapped packet ends cross exec. The
    // underlying Pipes retain their generation and per-actor references.
    pub(super) fn transfer(&mut self, sandbox: u64, control: u64) -> Result<()> {
        if self.selected != 0 || self.ends[1].iter().any(Option::is_some) {
            return Err(-13);
        }
        let s = self.end(sandbox)?;
        let mut c = self.end(control)?;
        if !s.packet
            || !c.packet
            || s.reader.is_some()
            || s.writer.is_none()
            || c.reader.is_none()
            || c.writer.is_none()
            || !c.cloexec
            || [s.writer, c.writer] != self.packets
        {
            return Err(-13);
        }
        for h in [s.writer, c.reader, c.writer].into_iter().flatten() {
            if let Err(e) = self.pipes.share(PID as u32, h, CHILD as u32) {
                self.pipes.close_owner(CHILD as u32);
                return Err(errno(e));
            }
        }
        c.cloexec = false;
        self.ends[1][4] = Some(s);
        self.ends[1][3] = Some(c);
        Ok(())
    }
    pub(super) fn exists(&self, n: u64) -> bool {
        self.ends[self.selected]
            .get(n as usize)
            .is_some_and(|x| x.is_some())
    }
    fn end(&self, n: u64) -> Result<End> {
        self.ends[self.selected]
            .get(n as usize)
            .copied()
            .flatten()
            .ok_or(-9)
    }
    pub(super) fn pair(&mut self, a: usize, b: usize, packet: bool, cloexec: bool) -> Result<()> {
        if a == b
            || a >= SLOTS
            || b >= SLOTS
            || self.ends[self.selected][a].is_some()
            || self.ends[self.selected][b].is_some()
        {
            return Err(-9);
        }
        if self.pipes.free() < 1 + usize::from(packet) {
            return Err(-23);
        }
        if packet
            && self.packets.iter().all(Option::is_some)
            && !cfg!(feature = "v0303-browser-x11-selftest")
        {
            return Err(-23);
        }
        let [r, w] = self.pipes.pair(self.actor).map_err(errno)?;
        let mut left = End {
            reader: Some(r),
            writer: None,
            packet,
            cloexec,
            passcred: false,
        };
        let mut right = End {
            reader: None,
            writer: Some(w),
            packet,
            cloexec,
            passcred: false,
        };
        if packet {
            let [r2, w2] = match self.pipes.pair(self.actor) {
                Ok(v) => v,
                Err(e) => {
                    self.pipes.close(self.actor, r).map_err(errno)?;
                    self.pipes.close(self.actor, w).map_err(errno)?;
                    return Err(errno(e));
                }
            };
            left.writer = Some(w2);
            right.reader = Some(r2);
            // Only the original two pairs are candidates for the one
            // authenticated Zygote launch. Later packet pairs stay local.
            if let Some(slot) = self.packets.iter().position(Option::is_none) {
                self.packets[slot] = Some(if slot == 0 { w2 } else { w });
            }
        }
        self.ends[self.selected][a] = Some(left);
        self.ends[self.selected][b] = Some(right);
        Ok(())
    }
    pub(super) fn cloexec(&self, fd: u64) -> Result<u64> {
        Ok(u64::from(self.end(fd)?.cloexec))
    }
    pub(super) fn passcred(&mut self, fd: u64, enabled: bool) -> Result<u64> {
        let mut e = self.end(fd)?;
        if !e.packet {
            return Err(-88);
        }
        e.passcred = enabled;
        self.ends[self.selected][fd as usize] = Some(e);
        Ok(0)
    }
    pub(super) fn sender(&self, fd: u64) -> Result<Option<[u32; 3]>> {
        let e = self.end(fd)?;
        if !e.packet {
            return Err(-88);
        }
        let Some(r) = e.reader else { return Ok(None) };
        Ok(self.sender[((r & 255) >> 1) as usize]
            .filter(|(h, _)| e.passcred && *h == r)
            .map(|v| v.1))
    }
    pub(super) fn shut(&mut self, fd: u64, how: Option<u64>) -> Result<u64> {
        let mut e = self.end(fd)?;
        if how.is_some() && !e.packet {
            return Err(-88);
        }
        let action = how.unwrap_or(2);
        if action > 2 {
            return Err(-22);
        }
        if action != 1
            && let Some(r) = e.reader.take()
        {
            self.pipes.close(self.actor, r).map_err(errno)?
        }
        if action != 0
            && let Some(w) = e.writer.take()
        {
            self.pipes.close(self.actor, w).map_err(errno)?
        }
        self.ends[self.selected][fd as usize] = how.map(|_| e);
        Ok(0)
    }
    pub(super) fn poll(&self, fd: u64) -> Result<u16> {
        let e = self.end(fd)?;
        let mut ready = 0;
        if let Some(r) = e.reader {
            ready |= self.pipes.poll(self.actor, r).map_err(errno)?;
        }
        if let Some(w) = e.writer {
            let mut events = self.pipes.poll(self.actor, w).map_err(errno)?;
            if e.packet && self.pipes.pending(self.actor, w).map_err(errno)? != 0 {
                events &= !0x104;
            }
            ready |= events;
        }
        Ok(ready)
    }
    pub(super) fn read(&mut self, fd: u64, data: &mut [u8; CAPACITY], n: usize) -> Result<usize> {
        let e = self.end(fd)?;
        if e.reader.is_none() && e.packet {
            return Ok(0);
        }
        let r = e.reader.ok_or(-9i64)?;
        if n == 0 {
            return Ok(0);
        }
        // Consume the complete packet even for a short receive buffer.
        let cap = if e.packet { CAPACITY } else { n.min(CAPACITY) };
        let size = self
            .pipes
            .read(self.actor, r, &mut data[..cap])
            .map_err(errno)?;
        self.sender[((r & 255) >> 1) as usize] = None;
        Ok(size.min(n))
    }
    pub(super) fn write(&mut self, fd: u64, data: &[u8]) -> Result<u64> {
        let e = self.end(fd)?;
        let w = e.writer.ok_or(if e.packet { -32i64 } else { -9i64 })?;
        if e.packet {
            if data.len() > CAPACITY {
                return Err(-90);
            }
            if data.is_empty() {
                return Err(-95);
            }
            if self.pipes.pending(self.actor, w).map_err(errno)? != 0 {
                return Err(-11);
            }
        }
        let n = self.pipes.write(self.actor, w, data).map_err(errno)?;
        // Only the two registered processes can own these ends.
        // No user-supplied ancillary data participates in the snapshot.
        if e.packet && n > 0 {
            self.sender[((w & 255) >> 1) as usize] =
                Some((w & !1, [self.actor, super::owner::USER, super::owner::USER]));
        }
        Ok(n as u64)
    }
    pub(super) fn finish(&mut self) {
        for pid in [PID, CHILD] {
            self.pipes.close_owner(pid as u32);
            #[cfg(feature = "v0303-browser-start-selftest")]
            self.local.close_owner(pid as u32);
        }
        self.ends.fill([None; SLOTS]);
        self.sender.fill(None);
        self.packets.fill(None);
    }
}
