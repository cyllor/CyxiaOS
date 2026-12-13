//! Local stream endpoints for the signed group. Two existing pipe slots
//! supply the duplex storage. The read handle, including its generation, is
//! the endpoint identity. The group serializes all access to one OFD pool,
//! one pipe pool and all member tables, including checked copy-out.
//!
//! Each direction can carry one undecoded rights record, attached to an
//! actual payload byte. Pipes and the signed VM page may be sent. Sockets cross the
//! signed launch whitelist, never SCM_RIGHTS (no cyclic reference graph).
use super::{Descriptors, Pipes};
use crate::ancillary::{Received, Ticket};
use crate::pipe::{CAPACITY, PIPES};
use crate::resource_limits::{Limit, NOFILE};
use crate::{Errno, O_CLOEXEC, O_NONBLOCK, Released};

/// Protected weak identity. Only the FD table and tickets hold OFD refs.
/// The canonical group VM owns the backing, independently of OFD lifetimes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct GroupPage {
    issuer: u32,
    pub(super) epoch: u64,
    ofd: u64,
}

#[derive(Clone, Copy)]
struct Control {
    page: Option<GroupPage>,
    ticket: Ticket,
    before: usize,
    payload: usize,
}

#[derive(Clone, Copy)]
struct Endpoint {
    read: u64,
    write: u64,
    control: Option<Control>,
}

pub(crate) struct Streams {
    slots: [Option<Endpoint>; PIPES],
}

impl Streams {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [None; PIPES],
        }
    }

    fn lookup(&self, read: u64) -> Result<usize, Errno> {
        self.slots
            .iter()
            .position(|slot| slot.is_some_and(|end| end.read == read))
            .ok_or(Errno::Badf)
    }

    fn endpoint(&self, read: u64) -> Result<Endpoint, Errno> {
        self.slots[self.lookup(read)?].ok_or(Errno::Badf)
    }

    /// Resolve the original protected backend identity, independently of the
    /// registering process's possibly closed or reused numeric descriptor.
    pub(super) fn readiness(
        &self,
        pipes: &Pipes,
        owner: u32,
        handle: u64,
    ) -> Result<(u32, u32), Errno> {
        let endpoint = self.endpoint(handle)?;
        let read = u32::from(pipes.poll(owner, endpoint.read)?);
        let write = u32::from(pipes.poll(owner, endpoint.write)?);
        let read_wakes = pipes.wake_mask(owner, endpoint.read)?;
        let write_wakes = pipes.wake_mask(owner, endpoint.write)?;
        Ok((
            read | write | if read & 0x10 != 0 { 0x2001 } else { 0 },
            read_wakes | write_wakes | if read_wakes & 0x10 != 0 { 0x2001 } else { 0 },
        ))
    }

    fn attach(&mut self, read: u64, write: u64) -> Result<(), Errno> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Nospc)?;
        *slot = Some(Endpoint {
            read,
            write,
            control: None,
        });
        Ok(())
    }
}

impl Descriptors<'_> {
    /// Trusted loader only. One page per signed group, in the same FD table
    /// as all stream and pipe names. No untrusted memfd_create entry exists.
    pub fn install_group_page(&mut self, fd: usize, epoch: u64) -> Result<(), Errno> {
        if self.page.is_some() || epoch == 0 || self.process.owner == 0 {
            return Err(Errno::Access);
        }
        if fd >= self.process.fd_limit() || self.process.fds[fd].is_some() {
            return Err(Errno::Badf);
        }
        let first = self.process.install_memfd(epoch, O_CLOEXEC)? as usize;
        self.process.fds.swap(first, fd);
        self.process.cloexec.swap(first, fd);
        let ofd = self.identity(fd as i32)?;
        self.page = Some(GroupPage {
            issuer: self.process.owner,
            epoch,
            ofd,
        });
        Ok(())
    }

    /// Only for the constructor of the authorized receiving role. An
    /// inherited endpoint carrying this exact ticket is necessary. The
    /// child has no access until recvmsg actually installs the description.
    pub fn authorize_page_receiver(&mut self, issuer: u32, epoch: u64) -> Result<bool, Errno> {
        if self.page.is_some() || issuer == self.process.owner || epoch == 0 || issuer == 0 {
            return Err(Errno::Access);
        }
        let mut grant = None;
        for (fd, slot) in self.process.fds.iter().enumerate() {
            if slot.is_none() || !self.is_socket(fd as i32)? {
                continue;
            }
            let (owner, endpoint) = self.endpoint(fd as i32)?;
            if let Some(page) = endpoint.control.and_then(|c| c.page) {
                if owner != issuer
                    || page.issuer != issuer
                    || page.epoch != epoch
                    || grant.is_some_and(|old| old != page)
                {
                    return Err(Errno::Access);
                }
                grant = Some(page);
            }
        }
        self.page = grant;
        Ok(grant.is_some())
    }

    /// Always revalidate the local name, including on dup or integer reuse.
    pub fn shared_page(&self, fd: i32) -> Result<(u32, u64), Errno> {
        let page = self.page.ok_or(Errno::Badf)?;
        if self.identity(fd)? != page.ofd
            || self.process.memfd(fd)? != Some(page.epoch)
            || self.process.backend_owner(fd)? != page.issuer
            || self.flags(fd)? & 3 != crate::O_RDWR
        {
            return Err(Errno::Badf);
        }
        Ok((page.issuer, page.epoch))
    }

    /// Apply the signed role ceiling to every allocation, including dup,
    /// SCM_RIGHTS and subsequent exec. Inherited limits may only shrink.
    pub fn restrict_fds(&mut self, limit: usize) -> Result<(), Errno> {
        let limit = self.process.fd_limit().min(limit);
        if limit < 3 || self.process.fds[limit..].iter().any(Option::is_some) {
            return Err(Errno::Access);
        }
        self.process
            .set_resource_limit(NOFILE, Limit::fixed(limit as u64))
    }

    /// Protected dynamic FILE and local IPC share one bounded integer namespace.
    /// This mask only removes names from allocation. It grants no OFD or
    /// transfer rights. The group serializes refresh, selection and commit.
    pub fn exclude_file_names(&mut self, occupied: u16) -> Result<(), Errno> {
        if self.process.fd_limit() > u16::BITS as usize {
            return Err(Errno::Inval);
        }
        if self.process.fds[..self.process.fd_limit()]
            .iter()
            .enumerate()
            .any(|(fd, slot)| slot.is_some() && occupied & (1 << fd) != 0)
        {
            return Err(Errno::Busy);
        }
        self.process.file_names = occupied;
        Ok(())
    }

    pub fn socketpair(&mut self, pipes: &mut Pipes, flags: u32) -> Result<[i32; 2], Errno> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let owner = self.process.owner;
        if (0..self.process.fd_limit())
            .filter(|&fd| self.process.fd_available(fd))
            .count()
            < 2
        {
            return Err(Errno::Mfile);
        }
        self.process.objects.free_slots::<2>()?;
        if pipes.free() < 2 {
            return Err(Errno::Nospc);
        }
        let [left, to_left] = pipes.pair(owner)?;
        let [right, to_right] = match pipes.pair(owner) {
            Ok(pair) => pair,
            Err(err) => {
                pipes.close(owner, left)?;
                pipes.close(owner, to_left)?;
                return Err(err);
            }
        };
        // The pipe slots and two OFDs are preflighted under the same owner.
        // If an installation fails, every created resource remains local.
        let mut created = [None; 2];
        for (index, (read, write)) in [(left, to_right), (right, to_left)].into_iter().enumerate() {
            let installed = {
                let mut streams = self.process.objects.streams.borrow_mut();
                streams.attach(read, write).and_then(|()| {
                    self.process.install_socket(read, flags).inspect_err(|_| {
                        if let Ok(slot) = streams.lookup(read) {
                            streams.slots[slot] = None;
                        }
                    })
                })
            };
            match installed {
                Ok(fd) => created[index] = Some(fd),
                Err(err) => {
                    for ((read, write), fd) in [(left, to_right), (right, to_left)]
                        .into_iter()
                        .zip(created)
                    {
                        if let Some(fd) = fd {
                            self.close(pipes, fd)?;
                        } else {
                            pipes.close(owner, read)?;
                            pipes.close(owner, write)?;
                        }
                    }
                    return Err(err);
                }
            }
        }
        Ok([created[0].ok_or(Errno::Io)?, created[1].ok_or(Errno::Io)?])
    }

    /// Shared ancillary pool occupancy, excluding blocked I/O operation leases.
    pub fn queued_rights(&self) -> usize {
        crate::ancillary::REFERENCES - self.process.objects.rights_capacity().references
    }

    pub fn is_socket(&self, fd: i32) -> Result<bool, Errno> {
        Ok(self.process.socket(fd)?.is_some())
    }

    fn endpoint(&self, fd: i32) -> Result<(u32, Endpoint), Errno> {
        let handle = self.process.socket(fd)?.ok_or(Errno::Badf)?;
        let owner = self.process.backend_owner(fd)?;
        Ok((
            owner,
            self.process.objects.streams.borrow().endpoint(handle)?,
        ))
    }

    /// A carrying process may forward an endpoint but may never consume
    /// the protected record. A prefix before that record remains readable.
    /// Check before walking the caller's iov, and again at commit.
    pub(super) fn authorize_receive(&self, fd: i32) -> Result<(), Errno> {
        let (_, endpoint) = self.endpoint(fd)?;
        if let Some(control) = endpoint.control {
            if control.before == 0
                && control
                    .page
                    .is_some_and(|p| self.page != Some(p) || self.process.owner == p.issuer)
            {
                return Err(Errno::Access);
            }
        }
        Ok(())
    }

    pub fn poll(&self, pipes: &Pipes, fd: i32) -> Result<u16, Errno> {
        if self.process.is_epoll(fd)? {
            return self.epoll_readable(pipes, fd).map(u16::from);
        }
        if let Some(handle) = self.process.pipe(fd)? {
            return pipes.poll(self.process.backend_owner(fd)?, handle);
        }
        let (owner, endpoint) = self.endpoint(fd)?;
        let read = pipes.poll(owner, endpoint.read)?;
        let write = pipes.poll(owner, endpoint.write)?;
        // An orderly close is readable EOF, including after the last byte.
        Ok(read | write | if read & 0x10 != 0 { 0x2001 } else { 0 })
    }

    pub fn sendmsg(
        &mut self,
        pipes: &mut Pipes,
        fd: i32,
        bytes: &[u8],
        fds: &[i32],
    ) -> Result<usize, Errno> {
        let result = self.sendmsg_inner(pipes, fd, bytes, fds);
        super::epoll::observe(self.process.objects, pipes);
        result
    }

    fn sendmsg_inner(
        &mut self,
        pipes: &mut Pipes,
        fd: i32,
        bytes: &[u8],
        fds: &[i32],
    ) -> Result<usize, Errno> {
        let (owner, endpoint) = self.endpoint(fd)?;
        if fds.is_empty() {
            return pipes.write(owner, endpoint.write, bytes);
        }
        if bytes.is_empty() || bytes.len() > CAPACITY {
            return Err(Errno::Inval);
        }
        let mut page = None;
        for fd in fds {
            if self.process.pipe(*fd)?.is_none() {
                if page.is_some()
                    || self.process.owner != owner
                    || !self
                        .shared_page(*fd)
                        .is_ok_and(|(issuer, _)| issuer == owner)
                {
                    return Err(Errno::Access);
                }
                page = self.page;
            }
        }
        if pipes.poll(owner, endpoint.write)? & 0x8 != 0 {
            return Err(Errno::Pipe);
        }
        let before = pipes.pending(owner, endpoint.write)?;
        let mut streams = self.process.objects.streams.borrow_mut();
        let peer = streams.lookup(endpoint.write & !1)?;
        let incoming = streams.slots[peer].as_mut().ok_or(Errno::Badf)?;
        if incoming.control.is_some() || CAPACITY - before < bytes.len() {
            return Err(Errno::Again);
        }
        let ticket = self.process.stage_rights(fds)?;
        self.process.objects.commit_rights(ticket)?;
        match pipes.write(owner, endpoint.write, bytes) {
            Ok(written) => {
                incoming.control = Some(Control {
                    page,
                    ticket,
                    before,
                    payload: written,
                });
                Ok(written)
            }
            Err(err) => {
                let discarded = self
                    .process
                    .receive_native_rights(ticket, 0, false, |_, _| Ok(()))?;
                finish_discard(pipes, discarded, page)?;
                Err(err)
            }
        }
    }

    /// The callback may only copy the window to the stopped recipient.
    /// Failure does not consume data, install descriptors or retire a ticket.
    pub fn recvmsg(
        &mut self,
        pipes: &mut Pipes,
        fd: i32,
        scratch: &mut [u8],
        limit: usize,
        cloexec: bool,
        publish: impl FnOnce(&[u8], &[i32], bool) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let result = self.recvmsg_inner(pipes, fd, scratch, limit, cloexec, publish);
        super::epoll::observe(self.process.objects, pipes);
        result
    }

    fn recvmsg_inner(
        &mut self,
        pipes: &mut Pipes,
        fd: i32,
        scratch: &mut [u8],
        limit: usize,
        cloexec: bool,
        publish: impl FnOnce(&[u8], &[i32], bool) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let (owner, endpoint) = self.endpoint(fd)?;
        let mut streams = self.process.objects.streams.borrow_mut();
        let slot = streams.lookup(endpoint.read)?;
        let incoming = streams.slots[slot].as_mut().ok_or(Errno::Badf)?;
        let max = match incoming.control {
            Some(c) if c.before != 0 => c.before,
            Some(c) => c.payload,
            None => CAPACITY,
        };
        let window = scratch.len().min(max);
        let n = pipes.peek(owner, endpoint.read, &mut scratch[..window])?;
        match incoming.control {
            Some(c) if c.before == 0 && n != 0 => {
                if c.page
                    .is_some_and(|p| self.page != Some(p) || self.process.owner == p.issuer)
                {
                    return Err(Errno::Access);
                }
                let received = self.process.receive_native_rights(
                    c.ticket,
                    limit,
                    cloexec,
                    |fds, truncated| publish(&scratch[..n], fds, truncated),
                )?;
                incoming.control = None;
                finish_discard(pipes, received, c.page)?;
            }
            _ => {
                publish(&scratch[..n], &[], false)?;
                if let Some(control) = &mut incoming.control {
                    control.before -= n;
                }
            }
        }
        pipes.read(owner, endpoint.read, &mut scratch[..n])
    }

    pub(super) fn close_stream(
        &mut self,
        pipes: &mut Pipes,
        owner: u32,
        handle: u64,
    ) -> Result<(), Errno> {
        let mut streams = self.process.objects.streams.borrow_mut();
        let slot = streams.lookup(handle)?;
        let endpoint = streams.slots[slot].ok_or(Errno::Badf)?;
        if let Some(control) = endpoint.control {
            let discarded =
                self.process
                    .receive_native_rights(control.ticket, 0, false, |_, _| Ok(()))?;
            finish_discard(pipes, discarded, control.page)?;
        }
        pipes.close(owner, endpoint.read)?;
        pipes.close(owner, endpoint.write)?;
        streams.slots[slot] = None;
        Ok(())
    }
}

fn finish_discard(
    pipes: &mut Pipes,
    received: Received,
    page: Option<GroupPage>,
) -> Result<(), Errno> {
    for release in received.released.into_iter().flatten() {
        match release {
            Released::Pipe { owner, handle } => pipes.close(owner, handle)?,
            Released::Memfd { handle } if page.is_some_and(|p| p.epoch == handle) => (),
            _ => return Err(Errno::Io),
        }
    }
    Ok(())
}
