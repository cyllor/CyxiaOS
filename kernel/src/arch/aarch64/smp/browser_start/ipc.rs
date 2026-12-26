//! Boot-local, named by process fd only. Pipes provide the backing for
//! lifelines and one whole packet per direction on a connected local pair.
//! No binding, external peers or remote network. Only a validated Wayland
//! Zygote fork may carry a fixed set of descriptor rights.
use super::{
    Result,
    owner::{ACTORS, CHILD, PID},
};
use cyxia_posix::{
    Errno,
    pipe::{CAPACITY, Pipes},
};

const SLOTS: usize = super::process::FDS;
#[derive(Clone, Copy, PartialEq, Eq)]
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
    ends: [[Option<End>; SLOTS]; ACTORS.len()],
    selected: usize,
    actor: u32,
    sender: [Option<(u64, [u32; 3])>; cyxia_posix::pipe::PIPES],
    packets: [Option<u64>; 2],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pending: Option<ForkTransfer>,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fork_args: [u8; 4096],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    directories: Option<(u64, usize)>,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    retired: [bool; ACTORS.len()],
}
static mut LOCAL: Channels = Channels {
    #[cfg(feature = "v0303-browser-start-selftest")]
    local: cyxia_posix::unix::UnixSockets::new(),
    pipes: Pipes::new(),
    ends: [[None; SLOTS]; ACTORS.len()],
    selected: 0,
    actor: PID as u32,
    sender: [None; cyxia_posix::pipe::PIPES],
    packets: [None; 2],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pending: None,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fork_args: [0; 4096],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    directories: None,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    retired: [false; ACTORS.len()],
};
fn errno(e: Errno) -> i64 {
    -(e as i64)
}
impl Channels {
    // SAFETY: exclusive CPU0 acquisition for this session. No interrupt code can use LOCAL.
    pub(super) unsafe fn acquire() -> &'static mut Self {
        unsafe { &mut *core::ptr::addr_of_mut!(LOCAL) }
    }
    pub(super) fn select(&mut self, slot: usize) {
        self.selected = slot;
        self.actor = super::owner::actor_at(slot) as u32;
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
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.selected == 1 && RECEIVED.contains(&n) && self.pending.is_some_and(|t| !t.delivered)
        {
            return true;
        }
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
            && !cfg!(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))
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
        // Retain the oracle write guard until the zygote closes its copy.
        #[cfg(feature = "fusion-chromium-internet")]
        if self.selected == 1
            && fd == RECEIVED[0]
            && how.is_none()
            && self.pending.is_some_and(|t| t.delivered)
        {
            self.pending = None;
            self.fork_args.fill(0);
        }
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
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.selected == 1 && fd == 3 && self.pending.is_some_and(|t| !t.delivered) {
            return Err(-95); // never strip rights via read(2)
        }
        let e = self.end(fd)?;
        if e.reader.is_none() && e.packet {
            return Ok(0);
        }
        let r = e.reader.ok_or(-9i64)?;
        if n == 0 {
            return Ok(0);
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.selected == 0 && self.ends[3][103].is_some_and(|e| e.reader == Some(r)) {
            return Err(-13);
        }
        // Consume the complete packet even for a short receive buffer.
        let cap = if e.packet { CAPACITY } else { n.min(CAPACITY) };
        let size = self
            .pipes
            .read(self.actor, r, &mut data[..cap])
            .map_err(errno)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if size != 0 && self.directories.is_some_and(|(h, _)| h == r) {
            self.directories = None;
        }
        self.sender[((r & 255) >> 1) as usize] = None;
        Ok(size.min(n))
    }
    pub(super) fn write(&mut self, fd: u64, data: &[u8]) -> Result<u64> {
        let e = self.end(fd)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if !super::owner::renderer(self.actor.into())
            && self.pending.is_some_and(|t| t.oracle.writer == e.writer)
        {
            return Err(-13); // PID-oracle messages originate only in the renderer.
        }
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
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.selected == 0 && !e.packet && n > 0 {
            let r = w & !1;
            // Stamp the generation only when the complete live pipe is the
            // one Pickle just written. Any append or consumption revokes it.
            if self.directories.is_some_and(|(h, _)| h == r) {
                self.directories = None;
            }
            if n == data.len()
                && super::owner::roles::network_directories(data)
                && self.pipes.pending(self.actor, w) == Ok(n)
            {
                self.directories = Some((r, n));
            }
        }
        // Only a process holding the exact pipe generation can send.
        // No user-supplied ancillary data participates in the snapshot.
        if e.packet && n > 0 {
            self.sender[((w & 255) >> 1) as usize] =
                Some((w & !1, [self.actor, super::owner::USER, super::owner::USER]));
        }
        Ok(n as u64)
    }
    pub(super) fn finish(&mut self) {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        {
            self.pipes.close_owner(ESCROW);
            self.pending = None;
            self.retired.fill(false);
            self.directories = None;
            self.fork_args.fill(0);
        }
        for pid in (0..ACTORS.len()).map(super::owner::actor_at) {
            self.pipes.close_owner(pid as u32);
            #[cfg(feature = "v0303-browser-start-selftest")]
            self.local.close_owner(pid as u32);
        }
        self.select(0);
        self.ends.fill([None; SLOTS]);
        self.sender.fill(None);
        self.packets.fill(None);
    }
}

// Pending references never appear in a process fd table. This owner cannot be
// selected by the scheduler. An exclusive borrow admits at most one candidate.
#[cfg(feature = "v0303-browser-wayland-selftest")]
const ESCROW: u32 = u32::MAX;

// The live Zygote retains ICU, snapshot, .pak and urandom descriptors
// from preinitialization. A fork preserves its received fd numbers,
// unlike the key+3 remap performed at exec. Keep the two layouts distinct.
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const FORK_MOJO: u64 = 65;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const FORK_FILES: [usize; 2] = [66, 67];
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const RECEIVED: [u64; 5] = [
    64,
    FORK_MOJO,
    103,
    FORK_FILES[0] as u64,
    FORK_FILES[1] as u64,
];

#[cfg(feature = "v0303-browser-wayland-selftest")]
#[derive(Clone, Copy)]
struct ForkTransfer {
    oracle: End,
    args: usize,
    mojo: u64,
    size: usize,
    delivered: bool,
}

#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) struct ForkOffer<'a> {
    channel: &'a mut Channels,
    target: u64,
    packet: &'a [u8],
    grant: ForkTransfer,
    pub(super) files: [u64; 4],
}

#[cfg(feature = "v0303-browser-wayland-selftest")]
impl ForkOffer<'_> {
    pub(super) fn enqueue(mut self, mojo: u64) -> Result<u64> {
        if mojo == 0 {
            return Err(-13);
        }
        self.grant.mojo = mojo;
        let n = self.channel.write(self.target, self.packet)?;
        self.channel.pending = Some(self.grant);
        Ok(n)
    }
}

#[cfg(feature = "v0303-browser-wayland-selftest")]
impl Drop for ForkOffer<'_> {
    fn drop(&mut self) {
        if self.channel.pending.is_none() {
            self.channel.pipes.close_owner(ESCROW);
            self.channel.fork_args.fill(0);
        }
    }
}

#[cfg(feature = "v0303-browser-wayland-selftest")]
impl Channels {
    // The browser sends one SOCK_SEQPACKET to the original, authenticated
    // Zygote peer. Pin the exact PID-oracle pipe generations while the other
    // four descriptions are checked. A partial offer is never delivered.
    pub(super) fn inspect_fork<'a>(
        &'a mut self,
        fd: u64,
        control: &[u8],
        packet: &'a [u8],
    ) -> Result<ForkOffer<'a>> {
        if self.selected != 0
            || self.actor != PID as u32
            || control.len() != 36
            || self.pending.is_some()
            || RECEIVED.iter().any(|&n| self.ends[1][n as usize].is_some())
        {
            return Err(-13);
        }
        let (rights, n) = cyxia_posix::ancillary::parse_control(control).map_err(errno)?;
        if n != 5 {
            return Err(-22);
        }
        let control_end = self.end(fd)?;
        let zygote = self.ends[1][3].ok_or(-13i64)?;
        if !control_end.packet
            || !zygote.packet
            || zygote.writer != self.packets[1]
            || control_end.writer.map(|h| h & !1) != zygote.reader
            || zygote.writer.map(|h| h & !1) != control_end.reader
            || zygote.writer.is_none()
            || zygote.reader.is_none()
        {
            return Err(-13);
        }
        for (i, &right) in rights[..n].iter().enumerate() {
            if !(3..SLOTS as i32).contains(&right)
                || fd == right as u64
                || rights[..i].contains(&right)
                || (i > 0 && self.exists(right as u64))
            {
                return Err(-13);
            }
        }
        let args = super::owner::roles::check_fork_packet(packet, &mut self.fork_args)?;
        let oracle = self.end(rights[0] as u64)?;
        let (Some(r), Some(w)) = (oracle.reader, oracle.writer) else {
            return Err(-13);
        };
        if !oracle.packet
            || oracle.writer == control_end.writer
            || oracle.reader == control_end.reader
            || self.packets.contains(&oracle.writer)
            || oracle.passcred
            || oracle.cloexec
            || !self.ends[0].iter().flatten().any(|peer| {
                peer.packet
                    && peer.passcred
                    && peer.reader == Some(w & !1)
                    && peer.writer == Some(r | 1)
            })
            || self.pipes.pending(self.actor, r).map_err(errno)? != 0
            || self.pipes.pending(self.actor, w).map_err(errno)? != 0
        {
            return Err(-13);
        }
        self.pipes.share(self.actor, r, ESCROW).map_err(errno)?;
        let mut files = [0; 4];
        for (slot, source) in files.iter_mut().zip(&rights[1..5]) {
            *slot = *source as u64;
        }
        // The guard also rolls back the reader if reserving the writer fails.
        let guard = ForkOffer {
            channel: self,
            target: fd,
            packet,
            grant: ForkTransfer {
                oracle,
                args,
                mojo: 0,
                size: packet.len(),
                delivered: false,
            },
            files,
        };
        guard
            .channel
            .pipes
            .share(PID as u32, w, ESCROW)
            .map_err(errno)?;
        Ok(guard)
    }
}

#[cfg(feature = "v0303-browser-wayland-selftest")]
impl Channels {
    pub(super) fn retire_role(&mut self, pid: u64) -> Result<()> {
        if pid == PID || pid != super::owner::actor_at(self.selected) || self.retired[self.selected] {
            return Err(-13);
        }
        self.retired[self.selected] = true;
        self.pipes.close_owner(self.actor);
        self.ends[self.selected].fill(None);
        if pid == CHILD {
            self.pipes.close_owner(ESCROW);
            self.pending = None;
            self.fork_args.fill(0);
        }
        Ok(())
    }
    #[cfg(feature = "fusion-chromium-internet")]
    pub(super) fn renderer_drained(&self, index: usize) -> bool {
        self.selected == 0
            && index >= 4
            && self.retired[index]
            && self.ends[index].iter().all(Option::is_none)
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub(super) fn reopen_renderer(&mut self, index: usize) {
        assert!(self.renderer_drained(index));
        self.retired[index] = false;
    }

    pub(super) fn zygote_retired(&self) -> bool {
        self.retired[1]
    }

    pub(super) fn pipe_inode(&self, fd: u64) -> Result<(u64, bool)> {
        let end = self.end(fd)?;
        let handle = end.reader.or(end.writer).ok_or(-9i64)?;
        self.pipes.flags(self.actor, handle).map_err(errno)?;
        Ok((handle >> 1, end.packet))
    }
    pub(super) fn status_flags(&self, fd: u64) -> Result<u64> {
        let e = self.end(fd)?;
        match (e.reader, e.writer) {
            (Some(_), Some(_)) => Ok(2),
            (Some(h), None) | (None, Some(h)) => self
                .pipes
                .flags(self.actor, h)
                .map(u64::from)
                .map_err(errno),
            _ => Err(-9),
        }
    }

    pub(super) fn nonblocking_pipe(&mut self, a: usize, b: usize, cloexec: bool) -> Result<()> {
        self.pair(a, b, false, cloexec)?;
        let setup = (|| {
            let reader = self.end(a as u64)?.reader.ok_or(-9i64)?;
            let writer = self.end(b as u64)?.writer.ok_or(-9i64)?;
            for h in [reader, writer] {
                self.pipes
                    .set_flags(self.actor, h, cyxia_posix::O_NONBLOCK)
                    .map_err(errno)?;
            }
            Ok(())
        })();
        if setup.is_err() {
            self.shut(a as u64, None)?;
            self.shut(b as u64, None)?;
        }
        setup
    }

    pub(super) fn check_network(&self, plan: &super::owner::ExecPlan<'_>) -> Result<()> {
        let fd = plan.network_pipe.ok_or(-13i64)?;
        let pipe = self.end(fd)?;
        let (r, n) = self.directories.ok_or(-13i64)?;
        if self.selected != 0
            || plan.pid != super::owner::NETWORK
            || plan.role != 3
            || self.ends[3].iter().any(Option::is_some)
            || pipe.packet
            || pipe.reader != Some(r)
            || pipe.writer.is_some()
            || self.status_flags(fd)? != 0
            || self.pipes.pending(self.actor, r).map_err(errno)? != n
            || self.pipes.poll(self.actor, r).map_err(errno)? & 0x11 != 0x11
        {
            return Err(-13);
        }
        Ok(())
    }

    pub(super) fn install_network(&mut self, plan: &super::owner::ExecPlan<'_>) -> Result<()> {
        self.check_network(plan)?;
        let mut pipe = self.end(plan.network_pipe.ok_or(-13i64)?)?;
        self.pipes
            .share(
                self.actor,
                pipe.reader.ok_or(-13i64)?,
                super::owner::NETWORK as u32,
            )
            .map_err(errno)?;
        pipe.cloexec = false;
        self.ends[3][103] = Some(pipe);
        Ok(())
    }

    pub(super) fn abort_network(&mut self) {
        self.pipes.close_owner(super::owner::NETWORK as u32);
        self.ends[3].fill(None);
    }

    // A blocked syscall may be retried only against the same pipe
    // generation and end, even if another thread recycles its fd number.
    pub(super) fn wait_endpoint(&self, fd: u64, mask: u16) -> Result<u64> {
        let end = self.end(fd)?;
        if !end.packet && self.status_flags(fd)? & u64::from(cyxia_posix::O_NONBLOCK) != 0 {
            return Err(-11);
        }
        match mask {
            1 => end.reader.ok_or(-9),
            4 => end.writer.ok_or(-9),
            _ => Err(-22),
        }
    }

    pub(super) fn receive_fork_packet(
        &mut self,
        data: &mut [u8; CAPACITY],
        cap: usize,
    ) -> Result<usize> {
        let mut t = self.pending.ok_or(-13i64)?;
        if self.selected != 1
            || t.delivered
            || cap < t.size
            || RECEIVED.iter().any(|&n| self.ends[1][n as usize].is_some())
            || self.end(3)?.writer != self.packets[1]
        {
            return Err(-13);
        }
        let reader = self.end(3)?.reader.ok_or(-13i64)?;
        if self.pipes.pending(self.actor, reader).map_err(errno)? != t.size {
            return Err(-13);
        }
        let r = t.oracle.reader.ok_or(-13i64)?;
        let w = t.oracle.writer.ok_or(-13i64)?;
        self.pipes.share(ESCROW, r, self.actor).map_err(errno)?;
        if let Err(e) = self.pipes.share(ESCROW, w, self.actor) {
            self.pipes.close(self.actor, r).map_err(errno)?;
            return Err(errno(e));
        }
        self.pending = None;
        let received = self.read(3, data, cap);
        if received.is_err() {
            self.pending = Some(t);
            self.pipes.close(self.actor, r).map_err(errno)?;
            self.pipes.close(self.actor, w).map_err(errno)?;
            return received;
        }
        self.pipes.close_owner(ESCROW);
        self.ends[1][RECEIVED[0] as usize] = Some(t.oracle);
        t.delivered = true;
        self.pending = Some(t);
        received
    }

    pub(super) fn check_renderer(&self, plan: &super::owner::ExecPlan<'_>) -> Result<()> {
        let t = self.pending.ok_or(-13i64)?;
        let [oracle, read, write] = plan.handshake;
        if self.selected != 1
            || !t.delivered
            || !super::owner::renderer(plan.pid)
            || t.mojo != plan.mojo
            || plan.files != RECEIVED[1..]
            || oracle != RECEIVED[0]
            || plan.arguments != &self.fork_args[..t.args]
            || self.end(oracle)? != t.oracle
            || self.end(3)?.writer != self.packets[1]
            || self.end(4)?.writer != self.packets[0]
        {
            return Err(-13);
        }
        let (a, b) = (self.end(read)?, self.end(write)?);
        let r = a.reader.ok_or(-13i64)?;
        if a.packet
            || b.packet
            || self.status_flags(read)? != 0
            || self.status_flags(write)? != 1
            || a.writer.is_some()
            || b.reader.is_some()
            || b.writer != Some(r | 1)
            || self.pipes.pending(self.actor, r).map_err(errno)? != 0
        {
            return Err(-13);
        }
        Ok(())
    }

    pub(super) fn install_renderer(&mut self, plan: &super::owner::ExecPlan<'_>) -> Result<()> {
        self.check_renderer(plan)?;
        let [oracle, read, _] = plan.handshake;
        let index = 4 + super::owner::renderer_slot(plan.pid).ok_or(-13i64)?;
        if self.ends[index].iter().any(Option::is_some) {
            return Err(-13);
        }
        for fd in [4, oracle, read] {
            let end = self.end(fd)?;
            for handle in [end.reader, end.writer].into_iter().flatten() {
                if let Err(e) = self.pipes.share(self.actor, handle, plan.pid as u32) {
                    self.abort_renderer(plan.pid);
                    return Err(errno(e));
                }
            }
            self.ends[index][fd as usize] = Some(end);
        }
        // Chromium closes its inherited Zygote control number on return.
        // Preserve only a shut-down descriptor. No control pipe is shared.
        self.ends[index][3] = Some(End {
            reader: None,
            writer: None,
            cloexec: false,
            packet: true,
            passcred: false,
        });
        Ok(())
    }
    pub(super) fn renderer_has(&self, pid: u64, fd: usize) -> bool {
        let Some(slot) = super::owner::renderer_slot(pid) else {
            return false;
        };
        self.ends[4 + slot].get(fd).is_some_and(Option::is_some)
    }
    pub(super) fn abort_renderer(&mut self, pid: u64) {
        if let Some(slot) = super::owner::renderer_slot(pid) {
            self.pipes.close_owner(pid as u32);
            self.ends[4 + slot].fill(None);
        }
    }
}
