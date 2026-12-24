//! Strong SCM_RIGHTS references, independent of sender descriptor tables.
//! Fixed metadata is bootstrapped. The kernel admits logical message/reference
//! occupancy before staging; this mechanism never runs policy during cleanup.
#[cfg(feature = "browser-wayland-session")]
use crate::open_description::Canvas;
use crate::{Errno, Object, OpenDescriptions, Process, Released, open_description::Handle};
use cyxia_ai_fs::FileSystem;
mod socket;
pub use socket::{DiscardedMessage, Reclaimed, TicketBatch};
pub const MAX_RIGHTS: usize = 8;
pub const MESSAGES: usize = 16;
pub const REFERENCES: usize = 64;
const EMPTY_HANDLE: Handle = Handle::EMPTY;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Free,
    Staged,
    Inflight,
}
#[derive(Clone, Copy)]
pub(crate) struct Slot {
    generation: u64,
    pub(crate) state: State,
    handles: [Handle; MAX_RIGHTS],
    count: usize,
    // Candidate source/permission lineage: the sending process and the access
    // mode of each transferred OFD at staging. The received FD aliases the same
    // OFD, so its access bits can never widen beyond this recorded lineage.
    #[cfg(feature = "fd-ofd-candidate")]
    sender: u32,
    #[cfg(feature = "fd-ofd-candidate")]
    access: [u8; MAX_RIGHTS],
}
impl Slot {
    pub(crate) const EMPTY: Self = Self {
        generation: 0,
        state: State::Free,
        handles: [EMPTY_HANDLE; MAX_RIGHTS],
        count: 0,
        #[cfg(feature = "fd-ofd-candidate")]
        sender: 0,
        #[cfg(feature = "fd-ofd-candidate")]
        access: [0; MAX_RIGHTS],
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub messages: usize,
    pub references: usize,
}
/// Actual receive result. Excess references are released, never installed.
pub struct Received {
    pub fds: [i32; MAX_RIGHTS],
    pub count: usize,
    pub truncated: bool,
    pub released: [Option<Released>; MAX_RIGHTS],
    pub original_count: usize,
    /// Candidate source lineage: the process that staged these rights.
    #[cfg(feature = "fd-ofd-candidate")]
    pub sender: u32,
}

/// Which (if any) socket grant can accompany a foreground memory transfer?
/// The caller determines the direction from a committed launch connection.
#[cfg(feature = "browser-wayland-session")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BrowserRights {
    Memory,
    Broker,
    Introduction,
    /// Broker link memory, thread-local transport, referrer link memory.
    Referral,
}
impl OpenDescriptions {
    pub fn rights_capacity(&self) -> Capacity {
        let t = self.inner.borrow();
        Capacity {
            messages: t
                .rights
                .iter()
                .filter(|s| s.state == State::Free && s.generation < u64::MAX)
                .count(),
            references: REFERENCES - t.rights.iter().map(|s| s.count).sum::<usize>(),
        }
    }
    fn rights_slot(&self, ticket: Ticket) -> Result<Slot, Errno> {
        self.inner
            .borrow()
            .rights
            .get(ticket.slot)
            .copied()
            .filter(|s| s.generation == ticket.generation && s.state != State::Free)
            .ok_or(Errno::Badf)
    }
    pub fn rights_count(&self, ticket: Ticket) -> Result<usize, Errno> {
        Ok(self.rights_slot(ticket)?.count)
    }
    /// Candidate source lineage: the authenticated process that staged the
    /// rights. Observation only; it acquires no reference and never mutates.
    #[cfg(feature = "fd-ofd-candidate")]
    pub fn rights_sender(&self, ticket: Ticket) -> Result<u32, Errno> {
        Ok(self.rights_slot(ticket)?.sender)
    }
    /// Candidate permission lineage: the access mode (low two flags bits) of
    /// each transferred OFD captured at staging. A received FD aliases the same
    /// OFD, so its access mode equals this record and can never be widened by
    /// the transfer. Bounded by MAX_RIGHTS; observation acquires no reference.
    #[cfg(feature = "fd-ofd-candidate")]
    pub fn rights_access_lineage(
        &self,
        ticket: Ticket,
    ) -> Result<([u8; MAX_RIGHTS], usize), Errno> {
        let slot = self.rights_slot(ticket)?;
        Ok((slot.access, slot.count))
    }
    /// Commit cannot allocate: the staged ticket already owns all references.
    pub fn commit_rights(&self, ticket: Ticket) -> Result<(), Errno> {
        let slot = self.rights_slot(ticket)?;
        if slot.state != State::Staged {
            return Err(Errno::Badf);
        }
        let mut t = self.inner.borrow_mut();
        for h in &slot.handles[..slot.count] {
            let entry = &mut t.entries[h.slot()];
            entry.staged -= 1;
            entry.inflight += 1;
        }
        t.rights[ticket.slot].state = State::Inflight;
        Ok(())
    }
    /// Both abort and discard use the same final-release path as close(2).
    pub fn discard_rights(
        &self,
        fs: &mut FileSystem,
        ticket: Ticket,
    ) -> Result<([Option<Released>; MAX_RIGHTS], usize), Errno> {
        let slot = self.rights_slot(ticket)?;
        let kind = if slot.state == State::Staged { 1 } else { 2 };
        let mut releases = [None; MAX_RIGHTS];
        for (out, h) in releases.iter_mut().zip(&slot.handles[..slot.count]) {
            *out = self.release_kind(fs, *h, kind)?;
        }
        let mut t = self.inner.borrow_mut();
        t.rights[ticket.slot].state = State::Free;
        t.rights[ticket.slot].count = 0;
        Ok((releases, slot.count))
    }
}
impl Process<'_> {
    /// The kernel supplies the authenticated graphics channel and the only
    /// display present at receive time. A later receive cannot rebind it.
    #[cfg(feature = "browser-wayland-session")]
    pub fn bind_canvas(&self, fd: i32, channel: u64, display: u64) -> Result<(), Errno> {
        let h = self.description(fd)?;
        let mut table = self.objects.inner.borrow_mut();
        let e = table.entry(h)?;
        if channel == 0
            || channel == display
            || e.owner == self.owner
            || !e
                .value
                .is_some_and(|d| matches!(d.object, Object::Memfd(_)))
        {
            return Err(Errno::Access);
        }
        if matches!(e.canvas, Canvas::None) {
            table.entries[h.slot()].canvas = Canvas::Bound { channel, display };
        }
        Ok(())
    }

    #[cfg(feature = "browser-wayland-session")]
    pub fn canvas_channel(&self, fd: i32, target: u64) -> Result<u64, Errno> {
        let h = self.description(fd)?;
        let table = self.objects.inner.borrow();
        let entry = table.entry(h)?;
        match entry.canvas {
            Canvas::Bound { channel, display }
                if display != 0 && target == display && entry.owner != self.owner =>
            {
                Ok(channel)
            }
            _ => Err(Errno::Access),
        }
    }

    /// CPU0 commits the already checked display authority immediately
    /// after publishing a successful send, before either side can run.
    #[cfg(feature = "browser-wayland-session")]
    pub fn commit_canvas(&self, fd: i32, target: u64) -> Result<(), Errno> {
        self.canvas_channel(fd, target)?;
        let h = self.description(fd)?;
        self.objects.inner.borrow_mut().entries[h.slot()].canvas = Canvas::Delivered;
        Ok(())
    }
    /// Verify live roots on both sides of a browser socketpair. The caller
    /// supplies generation-qualified endpoint handles from UnixSockets
    /// after checking exclusive ownership and launch authorization.
    #[cfg(feature = "browser-wayland-session")]
    pub fn browser_pair_pinned(&self, local: u64, peer: u32, remote: u64) -> bool {
        peer != self.owner && self.pair_pinned(self.owner, local, peer, remote)
    }

    /// The original child remains the backend owner on both ends of a
    /// broker socketpair. Its remote OFD lives in the browser after recvmsg.
    #[cfg(feature = "browser-wayland-session")]
    pub fn broker_pair_pinned(&self, child: u32, local: u64, remote: u64) -> bool {
        self.pair_pinned(child, local, child, remote)
    }

    /// A first introduction can only begin with two private aliases, the
    /// original and the clone that the broker will send to opposite peers.
    #[cfg(feature = "browser-wayland-session")]
    pub fn private_link_memory(&self, fd: i32) -> Result<bool, Errno> {
        let h = self.description(fd)?;
        let table = self.objects.inner.borrow();
        let entry = table.entry(h)?;
        Ok(entry.owner == self.owner
            && entry.references == 2
            && self.fds.iter().filter(|f| **f == Some(h)).count() == 2
            && entry
                .value
                .is_some_and(|d| matches!(d.object, Object::Memfd(_))))
    }

    #[cfg(feature = "browser-wayland-session")]
    fn pair_pinned(&self, owner: u32, local: u64, peer: u32, remote: u64) -> bool {
        if local == remote {
            return false;
        }
        let table = self.objects.inner.borrow();
        self.fds.iter().flatten().any(|&h| {
            table.entry(h).is_ok_and(|entry| {
                entry.owner == owner
                    && entry
                        .value
                        .is_some_and(|v| matches!(v.object,Object::Socket(raw) if raw==local))
            })
        }) && table.entries.iter().any(|entry| {
            entry.owner == peer
                && entry.references > entry.staged + entry.inflight
                && entry
                    .value
                    .is_some_and(|v| matches!(v.object,Object::Socket(raw) if raw==remote))
        })
    }

    /// The foreground browser has no filesystem borrow. Only complete batches
    /// of memfds belonging to the authenticated peer or a directed socket
    /// grant explicitly enabled on its launch connection can cross.
    /// Rejection keeps the entire ticket in flight for the desktop to discard.
    #[cfg(feature = "browser-wayland-session")]
    pub fn receive_browser_rights(
        &mut self,
        ticket: Ticket,
        peer: u32,
        limit: usize,
        cloexec: bool,
        route: BrowserRights,
    ) -> Result<Received, Errno> {
        let slot = self.objects.rights_slot(ticket)?;
        if slot.state != State::Inflight {
            return Err(Errno::Badf);
        }
        let mut introduction = false;
        for (index, &h) in slot.handles[..slot.count].iter().enumerate() {
            let accepted = match self.objects.get(h)?.object {
                Object::Memfd(_) => true,
                Object::Socket(_) if route == BrowserRights::Referral => {
                    introduction = true;
                    matches!((index, slot.count), (1, 3) | (0, 2))
                }
                Object::Socket(_) if route == BrowserRights::Introduction => {
                    introduction = true;
                    index == 0 && slot.count == 2
                }
                Object::Socket(_) => route == BrowserRights::Broker && slot.count == 1,
                _ => false,
            };
            if self.objects.inner.borrow().entry(h)?.owner != peer || !accepted {
                return Err(Errno::Access);
            }
        }
        // The first right is unusable without the matching link-memory OFD.
        // Drop the entire introduction or referral if any right would be truncated.
        if introduction
            && (limit < slot.count
                || (0..self.fd_limit())
                    .filter(|&fd| self.fd_available(fd))
                    .nth(slot.count - 1)
                    .is_none())
        {
            return self.receive_rights_inner(None, ticket, 0, cloexec);
        }
        self.receive_rights_inner(None, ticket, limit, cloexec)
    }

    /// Roll back a failed synchronous send before any source FD can close.
    #[cfg(feature = "browser-wayland-session")]
    pub fn cancel_browser_rights(&self, ticket: Ticket) -> Result<(), Errno> {
        let slot = self.objects.rights_slot(ticket)?;
        if slot.state != State::Staged {
            return Err(Errno::Badf);
        }
        for &h in &slot.handles[..slot.count] {
            let entry = *self.objects.inner.borrow().entry(h)?;
            if !self.fds.contains(&Some(h))
                || (entry.owner != self.owner && !matches!(entry.canvas, Canvas::Bound { .. }))
                || !matches!(
                    self.objects.get(h)?.object,
                    Object::Memfd(_) | Object::Socket(_)
                )
            {
                return Err(Errno::Access);
            }
        }
        for &h in &slot.handles[..slot.count] {
            let released = self.objects.release_with_filesystem(None, h, 1)?;
            debug_assert!(released.is_none());
        }
        let mut table = self.objects.inner.borrow_mut();
        table.rights[ticket.slot].state = State::Free;
        table.rights[ticket.slot].count = 0;
        Ok(())
    }

    #[cfg(feature = "browser-wayland-session")]
    pub fn close_display_memfd(&mut self, fd: i32) -> Result<Option<Released>, Errno> {
        self.memfd(fd)?.ok_or(Errno::Access)?;
        self.close_display_object(fd)
    }

    /// Drop the foreground Unix root. The supervisor closes the actual socket
    /// after the last OFD reference, with the usual detached-ticket sink.
    #[cfg(feature = "browser-wayland-session")]
    pub fn close_display_socket(&mut self, fd: i32) -> Result<Option<Released>, Errno> {
        self.socket(fd)?.ok_or(Errno::Access)?;
        self.close_display_object(fd)
    }

    #[cfg(feature = "browser-wayland-session")]
    fn close_display_object(&mut self, fd: i32) -> Result<Option<Released>, Errno> {
        let released = self
            .objects
            .release_with_filesystem(None, self.description(fd)?, 0)?;
        self.fds[fd as usize] = None;
        self.cloexec[fd as usize] = false;
        Ok(released)
    }

    /// Reopen rather than duplicate: a shared backing but a new read-only
    /// description with independent offset and close-on-exec state.
    #[cfg(feature = "browser-wayland-session")]
    pub fn reopen_browser_memfd(&mut self, fd: i32) -> Result<i32, Errno> {
        if self.backend_owner(fd)? != self.owner {
            return Err(Errno::Access);
        }
        let (handle, _, _) = self.memfd_position(fd, true)?;
        let new = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            crate::Description {
                object: Object::Memfd(handle),
                flags: crate::O_RDONLY,
                offset: 0,
            },
        )?;
        self.fds[new] = Some(slot);
        self.cloexec[new] = true;
        Ok(new as i32)
    }

    /// Transfer only browser-created memory OFDs to an empty, unpublished
    /// launch table. The supervisor validates the role before this call.
    /// Preserve the actual OFD, including position, after the parent closes.
    #[cfg(feature = "browser-wayland-session")]
    pub fn inherit_browser_memfds(
        &mut self,
        source: &Process<'_>,
        files: [Option<i32>; 2],
        origin: u32,
    ) -> Result<(), Errno> {
        if !core::ptr::eq(self.objects, source.objects)
            || self.owner == source.owner
            || self.fds.iter().any(Option::is_some)
        {
            return Err(Errno::Access);
        }
        let mut entries = [None; 2];
        for (i, fd) in files.into_iter().enumerate() {
            let Some(fd) = fd else { continue };
            if i >= self.fd_limit()
                || !self.fd_available(i)
                || source.backend_owner(fd)? != origin
                || source.memfd_position(fd, false)?.2 & 3 != crate::O_RDONLY
            {
                return Err(Errno::Access);
            }
            entries[i] = Some(source.description(fd)?);
        }
        self.objects.retain_many(&entries)?;
        self.fds[..entries.len()].copy_from_slice(&entries);
        Ok(())
    }

    pub fn validate_rights(&self, descriptors: &[i32]) -> Result<(), Errno> {
        if descriptors.is_empty() || descriptors.len() > MAX_RIGHTS {
            return Err(Errno::Inval);
        }
        for fd in descriptors {
            let h = self.description(*fd)?;
            #[cfg(feature = "browser-wayland-session")]
            if matches!(
                self.objects.inner.borrow().entry(h)?.canvas,
                Canvas::Delivered
            ) {
                return Err(Errno::Access);
            }
            let object = self.objects.get(h)?.object;
            if !matches!(
                object,
                Object::File(_)
                    | Object::Socket(_)
                    | Object::InetSocket(_)
                    | Object::ReadOnly(..)
                    | Object::Pipe(_)
                    | Object::Pty(_)
                    | Object::Event { .. }
                    | Object::Memfd(_)
                    | Object::Inotify(_)
            ) {
                return Err(Errno::Nosys);
            }
        }
        Ok(())
    }
    /// Validate the entire list before reserving any reference. Duplicate FDs
    /// intentionally reserve duplicate references and yield distinct received FDs.
    /// PTYs retain the same OFD/backend owner; transfer never reopens an endpoint.
    pub fn stage_rights(&self, descriptors: &[i32]) -> Result<Ticket, Errno> {
        self.validate_rights(descriptors)?;
        let capacity = self.objects.rights_capacity();
        if capacity.messages == 0 || capacity.references < descriptors.len() {
            return Err(Errno::Nobufs);
        }
        let mut handles = [EMPTY_HANDLE; MAX_RIGHTS];
        for (h, fd) in handles.iter_mut().zip(descriptors) {
            *h = self.description(*fd)?;
        }
        // Record permission lineage before any reference is reserved: the access
        // mode of each transferred OFD as the sender holds it right now.
        #[cfg(feature = "fd-ofd-candidate")]
        let mut access = [0u8; MAX_RIGHTS];
        #[cfg(feature = "fd-ofd-candidate")]
        for (i, h) in handles[..descriptors.len()].iter().enumerate() {
            access[i] = (self.objects.get(*h)?.flags & 3) as u8;
        }
        let mut t = self.objects.inner.borrow_mut();
        for h in &handles[..descriptors.len()] {
            let e = t.entry(*h)?;
            let copies = handles[..descriptors.len()]
                .iter()
                .filter(|other| *other == h)
                .count() as u16;
            e.references.checked_add(copies).ok_or(Errno::Overflow)?;
        }
        let index = t
            .rights
            .iter()
            .position(|s| s.state == State::Free && s.generation < u64::MAX)
            .ok_or(Errno::Nobufs)?;
        let generation = t.rights[index].generation + 1;
        for h in &handles[..descriptors.len()] {
            t.entries[h.slot()].references += 1;
            t.entries[h.slot()].staged += 1;
        }
        t.rights[index] = Slot {
            generation,
            state: State::Staged,
            handles,
            count: descriptors.len(),
            #[cfg(feature = "fd-ofd-candidate")]
            sender: self.owner,
            #[cfg(feature = "fd-ofd-candidate")]
            access,
        };
        Ok(Ticket {
            slot: index,
            generation,
        })
    }
    /// User output memory must be validated before this non-interleaved commit.
    /// No allocation is needed; references move directly from flight to FD slots.
    pub fn receive_rights(
        &mut self,
        fs: &mut FileSystem,
        ticket: Ticket,
        limit: usize,
        cloexec: bool,
    ) -> Result<Received, Errno> {
        self.receive_rights_inner(Some(fs), ticket, limit, cloexec)
    }

    /// A native group has no private filesystem. Only pipe and VM-bound
    /// group-page OFDs enter this path. Publish prospective numbers while the in-flight ticket
    /// still owns them so a rejected user copy leaves no live recipient FDs.
    #[cfg(feature = "native-ipc-trial")]
    pub(crate) fn receive_native_rights(
        &mut self,
        ticket: Ticket,
        limit: usize,
        cloexec: bool,
        publish: impl FnOnce(&[i32], bool) -> Result<(), Errno>,
    ) -> Result<Received, Errno> {
        let slot = self.objects.rights_slot(ticket)?;
        if slot.state != State::Inflight {
            return Err(Errno::Badf);
        }
        for h in &slot.handles[..slot.count] {
            if !matches!(
                self.objects.get(*h)?.object,
                Object::Pipe(_) | Object::Memfd(_)
            ) {
                return Err(Errno::Access);
            }
        }
        let mut fds = [-1; MAX_RIGHTS];
        let mut count = 0;
        for fd in 0..self.fd_limit() {
            if count == slot.count.min(limit) {
                break;
            }
            if self.fd_available(fd) {
                fds[count] = fd as i32;
                count += 1;
            }
        }
        publish(&fds[..count], count < slot.count)?;
        self.receive_rights_inner(None, ticket, limit, cloexec)
    }

    fn receive_rights_inner(
        &mut self,
        mut fs: Option<&mut FileSystem>,
        ticket: Ticket,
        limit: usize,
        cloexec: bool,
    ) -> Result<Received, Errno> {
        let slot = self.objects.rights_slot(ticket)?;
        if slot.state != State::Inflight {
            return Err(Errno::Badf);
        }
        let count = slot.count.min(limit).min(
            (0..self.fd_limit())
                .filter(|&fd| self.fd_available(fd))
                .count(),
        );
        // Fail-closed permission lineage: validate the whole installed prefix
        // against the staged access modes before any reference moves. A mismatch
        // (a replaced/widened OFD) leaves every reference and FD slot unchanged.
        #[cfg(feature = "fd-ofd-candidate")]
        for (i, h) in slot.handles[..count].iter().enumerate() {
            if self.objects.get(*h)?.flags & 3 != u32::from(slot.access[i]) {
                return Err(Errno::Badf);
            }
        }
        let mut out = Received {
            fds: [-1; MAX_RIGHTS],
            count,
            truncated: count < slot.count,
            released: [None; MAX_RIGHTS],
            original_count: slot.count,
            #[cfg(feature = "fd-ofd-candidate")]
            sender: slot.sender,
        };
        for (i, h) in slot.handles[..slot.count].iter().enumerate() {
            if i < count {
                let fd = self.free_fd()?;
                self.objects.inner.borrow_mut().entries[h.slot()].inflight -= 1;
                self.fds[fd] = Some(*h);
                self.cloexec[fd] = cloexec;
                out.fds[i] = fd as i32;
            } else {
                out.released[i] = self
                    .objects
                    .release_with_filesystem(fs.as_deref_mut(), *h, 2)?;
            }
        }
        let mut t = self.objects.inner.borrow_mut();
        t.rights[ticket.slot].state = State::Free;
        t.rights[ticket.slot].count = 0;
        Ok(out)
    }
}
/// Parse all AArch64 control headers before the caller commits payload. Only
/// SOL_SOCKET/SCM_RIGHTS is supported. Alignment padding has no semantic content.
pub fn parse_control(bytes: &[u8]) -> Result<([i32; MAX_RIGHTS], usize), Errno> {
    let mut fds = [-1; MAX_RIGHTS];
    let mut count = 0;
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 16 {
            return Err(Errno::Inval);
        }
        let h = &bytes[offset..];
        let len = usize::try_from(u64::from_le_bytes(h[..8].try_into().unwrap()))
            .map_err(|_| Errno::Inval)?;
        if len < 16 || len > h.len() || (len - 16) % 4 != 0 {
            return Err(Errno::Inval);
        }
        if i32::from_le_bytes(h[8..12].try_into().unwrap()) != 1
            || i32::from_le_bytes(h[12..16].try_into().unwrap()) != 1
        {
            return Err(Errno::Nosys);
        }
        let n = (len - 16) / 4;
        if n == 0 || count + n > MAX_RIGHTS {
            return Err(Errno::Inval);
        }
        for raw in h[16..len].chunks_exact(4) {
            let fd = i32::from_le_bytes(raw.try_into().unwrap());
            if fd < 0 {
                return Err(Errno::Badf);
            }
            fds[count] = fd;
            count += 1;
        }
        let aligned = len.checked_add(7).ok_or(Errno::Inval)? & !7;
        if aligned >= h.len() {
            break;
        }
        offset = offset.checked_add(aligned).ok_or(Errno::Inval)?;
    }
    Ok((fds, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Console, O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDWR, epoll,
        unix::{BUFFER_BYTES, UnixSockets},
    };
    struct Sink;
    impl Console for Sink {
        fn write(&mut self, b: &[u8]) -> Result<usize, Errno> {
            Ok(b.len())
        }
    }
    fn discard(objects: &OpenDescriptions, fs: &mut FileSystem, ticket: Ticket) {
        let (released, _) = objects.discard_rights(fs, ticket).unwrap();
        assert!(released.iter().all(Option::is_none));
    }
    fn send(
        objects: &OpenDescriptions,
        p: &Process<'_>,
        s: &mut UnixSockets,
        peer: crate::unix::Handle,
        bytes: &[u8],
        fds: &[i32],
    ) -> Ticket {
        let ticket = p.stage_rights(fds).unwrap();
        assert_eq!(
            s.write_message(1, peer, bytes, Some(ticket)),
            Ok(bytes.len())
        );
        objects.commit_rights(ticket).unwrap();
        ticket
    }
    #[cfg(feature = "browser-wayland-session")]
    #[test]
    fn introductions_require_both_rights_and_a_launch_receiver() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 1);
        let mut receiver = Process::empty(&objects, 2);
        let stream = sender.install_socket(13, O_NONBLOCK).unwrap();
        let memory = sender.install_memfd(23, O_CLOEXEC).unwrap();
        for fds in [&[stream][..], &[memory, stream], &[stream, stream]] {
            let ticket = sender.stage_rights(fds).unwrap();
            objects.commit_rights(ticket).unwrap();
            assert!(
                receiver
                    .receive_browser_rights(ticket, 1, 2, false, BrowserRights::Introduction)
                    .is_err()
            );
            discard(&objects, &mut fs, ticket);
        }
        for limit in [0, 1] {
            let ticket = sender.stage_rights(&[stream, memory]).unwrap();
            objects.commit_rights(ticket).unwrap();
            for (peer, route) in [
                (1, BrowserRights::Memory),
                (1, BrowserRights::Broker),
                (3, BrowserRights::Introduction),
            ] {
                assert!(
                    receiver
                        .receive_browser_rights(ticket, peer, 2, false, route)
                        .is_err()
                );
            }
            let received = receiver
                .receive_browser_rights(ticket, 1, limit, true, BrowserRights::Introduction)
                .unwrap();
            assert!(received.truncated);
            assert_eq!((received.original_count, received.count), (2, 0));
            assert_eq!(objects.snapshot().inflight_references, 0);
            assert_eq!(objects.snapshot().fd_references, 2);
        }
        // Native descriptor capacity must also never expose a single socket.
        while receiver
            .fds
            .iter()
            .take(receiver.fd_limit())
            .filter(|fd| fd.is_none())
            .count()
            > 1
        {
            receiver.install_socket(60, 0).unwrap();
        }
        let ticket = sender.stage_rights(&[stream, memory]).unwrap();
        objects.commit_rights(ticket).unwrap();
        let received = receiver
            .receive_browser_rights(ticket, 1, 2, true, BrowserRights::Introduction)
            .unwrap();
        assert!(received.truncated);
        assert_eq!(received.count, 0);
        assert_eq!(objects.snapshot().inflight_references, 0);
    }
    #[test]
    fn unlinked_file_is_pinned_by_staging_and_flight_then_shared_offset_and_cloexec() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::new(&objects, 1).unwrap();
        let f = sender
            .open(&mut fs, "/held", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
            .unwrap();
        sender.write(&mut fs, &mut Sink, f, b"abcdef").unwrap();
        sender.lseek(&fs, f, 0, 0).unwrap();
        let ticket = sender.stage_rights(&[f, f]).unwrap();
        sender.unlink(&mut fs, "/held").unwrap();
        sender.close_all(&mut fs).unwrap();
        assert_eq!(
            (
                objects.snapshot().fd_references,
                objects.snapshot().staged_references
            ),
            (0, 2)
        );
        objects.commit_rights(ticket).unwrap();
        assert_eq!(
            (
                objects.snapshot().staged_references,
                objects.snapshot().inflight_references
            ),
            (0, 2)
        );
        let mut receiver = Process::empty(&objects, 2);
        let got = receiver.receive_rights(&mut fs, ticket, 8, true).unwrap();
        assert_eq!(got.count, 2);
        assert!(!got.truncated);
        assert_ne!(got.fds[0], got.fds[1]);
        assert_eq!(receiver.close_on_exec(got.fds[0]), Ok(true));
        receiver.set_close_on_exec(got.fds[0], false).unwrap();
        assert_eq!(receiver.close_on_exec(got.fds[1]), Ok(true));
        receiver.set_flags(got.fds[0], O_NONBLOCK).unwrap();
        assert_eq!(receiver.flags(got.fds[0]), receiver.flags(got.fds[1]));
        let mut bytes = [0; 2];
        receiver.read(&mut fs, got.fds[0], &mut bytes).unwrap();
        assert_eq!(&bytes, b"ab");
        receiver.read(&mut fs, got.fds[1], &mut bytes).unwrap();
        assert_eq!(&bytes, b"cd");
        assert_eq!(receiver.fstat(&fs, got.fds[0]).unwrap().links, 0);
        receiver.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
        // Repeated unlink/discard must free inode slots, not only OFD slots.
        for _ in 0..64 {
            let f = sender
                .open(&mut fs, "/held", O_CREAT | O_RDWR, 0o600)
                .unwrap();
            let t = sender.stage_rights(&[f]).unwrap();
            sender.unlink(&mut fs, "/held").unwrap();
            sender.close(&mut fs, f).unwrap();
            discard(&objects, &mut fs, t);
        }
        assert_eq!(objects.snapshot().references, 0);
    }
    #[test]
    fn flight_keeps_weak_watch_until_final_discard_without_any_descriptor() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let event = p.eventfd(7, 0).unwrap();
        let ep = p.epoll_create(0).unwrap();
        p.epoll_ctl(
            ep,
            1,
            event,
            epoll::Event {
                events: epoll::IN,
                data: 19,
            },
        )
        .unwrap();
        let t = p.stage_rights(&[event]).unwrap();
        p.close(&mut fs, event).unwrap();
        objects.commit_rights(t).unwrap();
        assert_eq!(objects.snapshot().watches, 1);
        assert!(matches!(
            p.epoll_sources(ep).unwrap()[0],
            Some(epoll::Source::Local { read: true, .. })
        ));
        discard(&objects, &mut fs, t);
        assert_eq!(objects.snapshot().watches, 0);
        p.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn all_validation_and_capacity_failures_leave_reference_classes_unchanged() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::new(&objects, 1).unwrap();
        let event = p.eventfd(1, 0).unwrap();
        let timer = p.timerfd_create(1, 0).unwrap();
        let ep = p.epoll_create(0).unwrap();
        let dir = p.open(&mut fs, "/", crate::O_DIRECTORY, 0).unwrap();
        let before = objects.snapshot();
        for unsupported in [0, timer, ep, dir] {
            assert_eq!(p.stage_rights(&[event, unsupported]), Err(Errno::Nosys));
            assert_eq!(objects.snapshot(), before);
        }
        assert_eq!(p.stage_rights(&[event, 99]), Err(Errno::Badf));
        assert_eq!(p.stage_rights(&[]), Err(Errno::Inval));
        let tickets = core::array::from_fn::<_, 8, _>(|_| p.stage_rights(&[event; 8]).unwrap());
        assert_eq!(objects.rights_capacity().references, 0);
        let full = objects.snapshot();
        assert_eq!(p.stage_rights(&[event]), Err(Errno::Nobufs));
        assert_eq!(objects.snapshot(), full);
        for t in tickets {
            discard(&objects, &mut fs, t);
            assert_eq!(objects.discard_rights(&mut fs, t), Err(Errno::Badf));
        }
        assert_eq!(objects.snapshot(), before);
    }
    #[test]
    fn receive_installs_only_fit_prefix_and_never_inherits_sender_cloexec() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 1);
        let e = sender.eventfd(6, O_CLOEXEC).unwrap();
        let t = sender.stage_rights(&[e, e, e]).unwrap();
        objects.commit_rights(t).unwrap();
        let mut receiver = Process::empty(&objects, 2);
        for _ in 0..crate::OPEN_MAX - 1 {
            receiver.eventfd(0, 0).unwrap();
        }
        let got = receiver.receive_rights(&mut fs, t, 2, false).unwrap();
        assert_eq!(got.count, 1);
        assert!(got.truncated);
        assert_eq!(receiver.close_on_exec(got.fds[0]), Ok(false));
        let mut bytes = [0; 8];
        receiver.read(&mut fs, got.fds[0], &mut bytes).unwrap();
        assert_eq!(u64::from_le_bytes(bytes), 6);
        assert_eq!(sender.read(&mut fs, e, &mut bytes), Err(Errno::Again));
        let t = sender.stage_rights(&[e, e]).unwrap();
        objects.commit_rights(t).unwrap();
        let got = receiver.receive_rights(&mut fs, t, 8, false).unwrap();
        assert_eq!(got.count, 0);
        assert!(got.truncated);
        receiver.close_all(&mut fs).unwrap();
        sender.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn barriers_short_reads_and_short_writes_deliver_each_ticket_once() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let e = p.eventfd(1, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        sockets.write(1, a, b"abcd").unwrap();
        let t = send(&objects, &p, &mut sockets, a, b"efgh", &[e]);
        sockets.write(1, a, b"ijkl").unwrap();
        let mut out = [0; 32];
        #[cfg(feature = "browser-wayland-session")]
        assert_eq!(sockets.next_rights_range(1, b), Ok(Some(4..8)));
        assert_eq!(
            sockets.read_message(1, b, &mut out[..4]).unwrap(),
            (4, None)
        );
        #[cfg(feature = "browser-wayland-session")]
        assert_eq!(sockets.next_rights_range(1, b), Ok(Some(0..4)));
        assert_eq!(
            sockets.read_message(1, b, &mut out[..1]).unwrap(),
            (1, Some(t))
        );
        #[cfg(feature = "browser-wayland-session")]
        assert_eq!(sockets.next_rights_range(1, b), Ok(None));
        discard(&objects, &mut fs, t);
        assert_eq!(sockets.read_message(1, b, &mut out).unwrap(), (7, None));
        assert_eq!(&out[..7], b"fghijkl");
        sockets.write(1, a, &[0; BUFFER_BYTES - 2]).unwrap();
        let t = p.stage_rights(&[e]).unwrap();
        assert_eq!(sockets.write_message(1, a, b"1234", Some(t)), Ok(2));
        #[cfg(feature = "browser-wayland-session")]
        assert_eq!(
            sockets.next_rights_range(1, b),
            Ok(Some(BUFFER_BYTES - 2..BUFFER_BYTES))
        );
        objects.commit_rights(t).unwrap();
        let mut big = [0; BUFFER_BYTES];
        assert_eq!(
            sockets.read_message(1, b, &mut big).unwrap(),
            (BUFFER_BYTES, Some(t))
        );
        discard(&objects, &mut fs, t);
        assert_eq!(&big[BUFFER_BYTES - 2..], b"12");
        sockets.close(1, a).unwrap();
        sockets.close(1, b).unwrap();
        p.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn zero_and_eagain_write_never_publish_ticket_and_cancel_reclaims_staging() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let e = p.eventfd(1, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        let t = p.stage_rights(&[e]).unwrap();
        assert_eq!(sockets.write_message(1, a, b"", Some(t)), Err(Errno::Inval));
        sockets.write(1, a, &[0; BUFFER_BYTES]).unwrap();
        assert_eq!(
            sockets.write_message(1, a, b"x", Some(t)),
            Err(Errno::Again)
        );
        assert_eq!(objects.snapshot().inflight_references, 0);
        discard(&objects, &mut fs, t);
        assert_eq!(objects.snapshot().staged_references, 0);
        sockets.close(1, a).unwrap();
        sockets.close(1, b).unwrap();
    }
    #[test]
    fn shutdown_sender_close_receiver_close_and_pending_accept_release_exactly_once() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let e = p.eventfd(1, 0).unwrap();
        let mut s = UnixSockets::new();
        let [a, b] = s.socketpair(1).unwrap();
        let t = send(&objects, &p, &mut s, a, b"data", &[e]);
        s.shutdown_with(1, a, 1, &mut |_| panic!("SHUT_WR discarded peer data"))
            .unwrap();
        s.close_with(1, a, &mut |_| panic!("sender close discarded peer data"))
            .unwrap();
        let mut bytes = [0; 8];
        assert_eq!(s.read_message(1, b, &mut bytes).unwrap(), (4, Some(t)));
        discard(&objects, &mut fs, t);
        s.close(1, b).unwrap();
        let [a, b] = s.socketpair(1).unwrap();
        send(&objects, &p, &mut s, a, b"x", &[e, e]);
        let mut disposed = 0;
        s.shutdown_with(1, b, 0, &mut |t| {
            disposed += 1;
            discard(&objects, &mut fs, t);
        })
        .unwrap();
        assert_eq!(disposed, 1);
        s.close(1, a).unwrap();
        s.close(1, b).unwrap();
        let server = s.socket(1).unwrap();
        s.bind(1, server, b"/scm").unwrap();
        s.listen(1, server, 2).unwrap();
        let client = s.socket(1).unwrap();
        s.connect(1, client, b"/scm").unwrap();
        send(&objects, &p, &mut s, client, b"pending", &[e]);
        s.close_with(1, server, &mut |t| {
            disposed += 1;
            discard(&objects, &mut fs, t);
        })
        .unwrap();
        assert_eq!(disposed, 2);
        s.close(1, client).unwrap();
        assert_eq!(objects.snapshot().inflight_references, 0);
    }
    #[test]
    fn discarded_pipe_right_is_real_final_backend_close_after_creator_exit() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 7);
        let mut pipes = crate::pipe::Pipes::new();
        let raw = pipes.pair(7).unwrap();
        let fds = p.install_pipe(raw, 0).unwrap();
        let t = p.stage_rights(&fds).unwrap();
        assert!(p.close_all(&mut fs).unwrap().iter().all(Option::is_none));
        objects.commit_rights(t).unwrap();
        assert_eq!(pipes.free(), crate::pipe::PIPES - 1);
        let (released, n) = objects.discard_rights(&mut fs, t).unwrap();
        assert_eq!(n, 2);
        for r in released.into_iter().flatten() {
            let Released::Pipe { owner, handle } = r else {
                panic!("wrong release")
            };
            pipes.close(owner, handle).unwrap();
        }
        assert_eq!(pipes.free(), crate::pipe::PIPES);
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn memfd_passes_same_description_offset_and_releases_backend_only_once() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let f = p.install_memfd(123, 0).unwrap();
        p.set_memfd_position(f, 71).unwrap();
        let t = p.stage_rights(&[f, f]).unwrap();
        p.close(&mut fs, f).unwrap();
        objects.commit_rights(t).unwrap();
        let mut q = Process::empty(&objects, 2);
        let got = q.receive_rights(&mut fs, t, 8, false).unwrap();
        assert_eq!(
            q.memfd_position(got.fds[0], false).unwrap(),
            (123, 71, O_RDWR)
        );
        q.set_memfd_position(got.fds[1], 99).unwrap();
        assert_eq!(q.memfd_position(got.fds[0], false).unwrap().1, 99);
        assert_eq!(q.close(&mut fs, got.fds[0]).unwrap(), None);
        assert_eq!(
            q.close(&mut fs, got.fds[1]).unwrap(),
            Some(Released::Memfd { handle: 123 })
        );
    }
    #[test]
    fn control_parser_validates_whole_aligned_chain_before_any_staging() {
        let mut wire = [0u8; 48];
        for h in wire.chunks_exact_mut(24) {
            h[..8].copy_from_slice(&20u64.to_le_bytes());
            h[8..12].copy_from_slice(&1i32.to_le_bytes());
            h[12..16].copy_from_slice(&1i32.to_le_bytes());
            h[16..20].copy_from_slice(&4i32.to_le_bytes());
        }
        let (fds, n) = parse_control(&wire).unwrap();
        assert_eq!(n, 2);
        assert_eq!(&fds[..n], &[4, 4]);
        assert_eq!(parse_control(&wire[..20]).unwrap().1, 1);
        wire[24 + 12..24 + 16].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(parse_control(&wire), Err(Errno::Nosys));
        wire[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse_control(&wire), Err(Errno::Inval));
        wire[..8].copy_from_slice(&19u64.to_le_bytes());
        assert_eq!(parse_control(&wire[..24]), Err(Errno::Inval));
        assert_eq!(parse_control(&[0; 15]), Err(Errno::Inval));
    }
    #[test]
    fn bounded_message_pool_and_receiver_close_reclaim_every_committed_ticket() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let e = p.eventfd(1, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        for _ in 0..MESSAGES {
            send(&objects, &p, &mut sockets, a, b"x", &[e]);
        }
        assert_eq!(objects.rights_capacity().messages, 0);
        assert!(sockets.poll(1, a).unwrap().writable); // Bytes have space, metadata does not.
        let full = objects.snapshot();
        assert_eq!(p.stage_rights(&[e]), Err(Errno::Nobufs));
        assert_eq!(objects.snapshot(), full);
        p.close_all(&mut fs).unwrap();
        let mut n = 0;
        sockets
            .close_with(1, b, &mut |t| {
                n += 1;
                discard(&objects, &mut fs, t);
            })
            .unwrap();
        assert_eq!(n, MESSAGES);
        assert_eq!(objects.snapshot().live, 0);
        assert_eq!(objects.snapshot().inflight_messages, 0);
        assert_eq!(
            objects.rights_capacity(),
            Capacity {
                messages: MESSAGES,
                references: REFERENCES
            }
        );
        sockets.close(1, a).unwrap();
    }
    #[test]
    fn stale_tickets_cannot_commit_discard_or_receive_reused_queue_slot() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let e = p.eventfd(1, 0).unwrap();
        let stale = p.stage_rights(&[e]).unwrap();
        discard(&objects, &mut fs, stale);
        let current = p.stage_rights(&[e]).unwrap();
        assert_ne!(stale, current);
        let before = objects.snapshot();
        assert_eq!(objects.commit_rights(stale), Err(Errno::Badf));
        assert!(matches!(
            p.receive_rights(&mut fs, stale, 8, false),
            Err(Errno::Badf)
        ));
        assert_eq!(objects.discard_rights(&mut fs, stale), Err(Errno::Badf));
        assert_eq!(objects.snapshot(), before);
        objects.commit_rights(current).unwrap();
        let committed = objects.snapshot();
        assert_eq!(objects.commit_rights(current), Err(Errno::Badf));
        assert_eq!(objects.snapshot(), committed);
        discard(&objects, &mut fs, current);
        p.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }

    /// Negative control — SCM in-flight revocation race (receive wins): the sender
    /// closes its only FD while the right is in flight; the inflight reference
    /// keeps the OFD alive, the receiver installs it, and a late discard of the
    /// same ticket fails closed without a double release.
    #[test]
    fn inflight_receive_wins_race_and_late_discard_fails_closed() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 1);
        let mut receiver = Process::empty(&objects, 2);
        let e = sender.eventfd(3, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        let t = send(&objects, &sender, &mut sockets, a, b"m", &[e]);
        sender.close(&mut fs, e).unwrap();
        assert_eq!(objects.snapshot().inflight_references, 1);
        assert_eq!(objects.snapshot().live, 1);
        // The authenticated receiver reads the message, detaching the ticket.
        let mut buf = [0; 8];
        let (n, ticket) = sockets.read_message(1, b, &mut buf).unwrap();
        assert_eq!((n, ticket), (1, Some(t)));
        let got = receiver.receive_rights(&mut fs, t, 8, false).unwrap();
        assert_eq!(got.count, 1);
        assert_eq!(objects.discard_rights(&mut fs, t), Err(Errno::Badf));
        assert_eq!(objects.snapshot().inflight_references, 0);
        assert_eq!(objects.snapshot().fd_references, 1);
        let mut bytes = [0; 8];
        receiver.read(&mut fs, got.fds[0], &mut bytes).unwrap();
        assert_eq!(u64::from_le_bytes(bytes), 3);
        receiver.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
        sockets.close(1, a).unwrap();
        sockets.close(1, b).unwrap();
    }

    /// Negative control — SCM in-flight revocation race (discard wins): the
    /// receiver closes without receiving; the queue close reclaims the ticket
    /// exactly once, and a late receive fails closed installing nothing.
    #[test]
    fn inflight_discard_wins_race_and_late_receive_fails_closed() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 1);
        let mut receiver = Process::empty(&objects, 2);
        let e = sender.eventfd(9, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        let t = send(&objects, &sender, &mut sockets, a, b"m", &[e]);
        sender.close(&mut fs, e).unwrap();
        let mut disposed = 0;
        sockets
            .close_with(1, b, &mut |ticket| {
                disposed += 1;
                let (released, n) = objects.discard_rights(&mut fs, ticket).unwrap();
                assert_eq!(n, 1);
                assert!(released.iter().all(Option::is_none));
            })
            .unwrap();
        assert_eq!(disposed, 1);
        assert_eq!(objects.snapshot().live, 0);
        assert_eq!(objects.snapshot().inflight_references, 0);
        assert!(matches!(
            receiver.receive_rights(&mut fs, t, 8, false),
            Err(Errno::Badf)
        ));
        assert_eq!(objects.snapshot().live, 0);
        sockets.close(1, a).unwrap();
        sender.close_all(&mut fs).unwrap();
        receiver.close_all(&mut fs).unwrap();
    }

    /// Negative control — out-of-view object: a process that never received the
    /// message cannot read another owner's receive queue and cannot forge a valid
    /// ticket. The real ticket is obtainable only through the authenticated queue.
    #[test]
    fn out_of_view_process_cannot_read_queue_or_forge_a_ticket() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 1);
        let mut stranger = Process::empty(&objects, 3);
        let e = sender.eventfd(1, 0).unwrap();
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        let t = send(&objects, &sender, &mut sockets, a, b"secret", &[e]);
        let mut out = [0; 16];
        assert_eq!(sockets.read_message(3, b, &mut out), Err(Errno::Badf));
        assert_eq!(sockets.read_message(3, a, &mut out), Err(Errno::Badf));
        // A guessed generation cannot commit, discard or receive.
        let forged = Ticket {
            slot: t.slot,
            generation: t.generation.wrapping_add(1),
        };
        let before = objects.snapshot();
        assert_eq!(objects.commit_rights(forged), Err(Errno::Badf));
        assert_eq!(objects.discard_rights(&mut fs, forged), Err(Errno::Badf));
        assert!(matches!(
            stranger.receive_rights(&mut fs, forged, 8, false),
            Err(Errno::Badf)
        ));
        assert_eq!(objects.snapshot(), before);
        // The authenticated receiver reads the queue and gets the ticket once.
        let mut receiver = Process::empty(&objects, 2);
        let (n, ticket) = sockets.read_message(1, b, &mut out).unwrap();
        assert_eq!((n, ticket), (6, Some(t)));
        let got = receiver.receive_rights(&mut fs, t, 8, false).unwrap();
        assert_eq!(got.count, 1);
        receiver.close_all(&mut fs).unwrap();
        sender.close_all(&mut fs).unwrap();
        stranger.close_all(&mut fs).unwrap();
        sockets.close(1, a).unwrap();
        sockets.close(1, b).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }

    /// Candidate (LA-T08): SCM_RIGHTS records source and permission lineage at
    /// staging and exposes it at receive; the received FD aliases the same OFD, so
    /// its access mode is preserved and never widened (read-only stays read-only).
    #[cfg(feature = "fd-ofd-candidate")]
    #[test]
    fn rights_record_source_and_permission_lineage_without_widening_access() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sender = Process::empty(&objects, 11);
        let mut receiver = Process::empty(&objects, 22);
        let rw = sender
            .open(&mut fs, "/lineage", O_CREAT | O_RDWR, 0o600)
            .unwrap();
        let t = sender.stage_rights(&[rw]).unwrap();
        assert_eq!(objects.rights_sender(t), Ok(11));
        let (access, n) = objects.rights_access_lineage(t).unwrap();
        assert_eq!((n, access[0]), (1, O_RDWR as u8));
        objects.commit_rights(t).unwrap();
        assert_eq!(objects.rights_sender(t), Ok(11));
        let got = receiver.receive_rights(&mut fs, t, 8, false).unwrap();
        assert_eq!(got.sender, 11);
        assert_eq!(got.count, 1);
        assert_eq!(receiver.flags(got.fds[0]).unwrap() & 3, O_RDWR);
        // Capability owner stays the original creator, not the receiver.
        assert_eq!(receiver.backend_owner(got.fds[0]), Ok(11));
        // A read-only right is never widened to writable by the transfer.
        let ro = sender
            .open(&mut fs, "/lineage", crate::O_RDONLY, 0)
            .unwrap();
        let t2 = sender.stage_rights(&[ro]).unwrap();
        assert_eq!(
            objects.rights_access_lineage(t2).unwrap().0[0],
            crate::O_RDONLY as u8
        );
        objects.commit_rights(t2).unwrap();
        let got2 = receiver.receive_rights(&mut fs, t2, 8, false).unwrap();
        assert_eq!(got2.sender, 11);
        assert_eq!(receiver.flags(got2.fds[0]).unwrap() & 3, crate::O_RDONLY);
        assert_eq!(
            receiver.write(&mut fs, &mut Sink, got2.fds[0], b"x"),
            Err(Errno::Badf)
        );
        receiver.close_all(&mut fs).unwrap();
        sender.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
}
