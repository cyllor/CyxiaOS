//! Native epoll delegates subscriptions to the existing OFD owner. A blocked
//! call retains its output contract, absolute deadline and one operation
//! reference to the original OFD. Closing/reusing the FD cannot retarget that
//! operation. It owns no second interest list or descriptor-table entry.

use super::{Descriptors, Pipes, ipc::UserMemory};
use crate::epoll::{Backend, Event, Source};
use crate::open_description::Handle;
use crate::{Errno, ImageAbi, OPEN_MAX, Object, OpenDescriptions, linux_abi};

pub const MAX_EVENTS: usize = 16;
const EVENT_BYTES: usize = linux_abi::epoll_bytes(ImageAbi::Aarch64);
const DATA_OFFSET: usize = linux_abi::epoll_data_offset(ImageAbi::Aarch64);
const _: () = assert!(EVENT_BYTES == 16 && DATA_OFFSET == 8);

/// A single epoll_pwait enrollment. The process owner and OFD generation are
/// checked on every probe and publication; the subscription outlives a reply.
/// The continuation must call `finish` before releasing this non-copyable
/// record, including cancellation and task exit. Dropping is not completion.
#[must_use = "registered epoll operations must be explicitly finished"]
pub struct Epoll<'a> {
    owner: u32,
    objects: &'a OpenDescriptions,
    handle: Option<Handle>,
    address: u64,
    maximum: usize,
    deadline: Option<u64>,
}

impl<'a> Epoll<'a> {
    pub fn capture(
        descriptors: &Descriptors<'a>,
        memory: &impl UserMemory,
        regs: &[u64; 31],
        now: u64,
    ) -> Result<Self, Errno> {
        // This slice does not install a temporary signal mask.
        if regs[8] != 22 || regs[4] != 0 {
            return Err(Errno::Opnotsupp);
        }
        let fd = i32::try_from(regs[0]).map_err(|_| Errno::Badf)?;
        descriptors.process.epoll_identity(fd)?;
        let handle = descriptors.process.description(fd)?;
        if !(1..=MAX_EVENTS.min(OPEN_MAX) as u64).contains(&regs[2]) {
            return Err(Errno::Inval);
        }
        let maximum = regs[2] as usize;
        regs[1]
            .checked_add((maximum * EVENT_BYTES) as u64)
            .ok_or(Errno::Fault)?;
        memory.writable(regs[1], maximum * EVENT_BYTES)?;
        // Linux's argument is a signed 32-bit millisecond timeout. Both zero
        // and sign-extended register encodings of negative values are valid.
        let millis = regs[3] as u32 as i32;
        let deadline = if millis < 0 {
            None
        } else {
            Some(
                now.checked_add(millis as u64 * 1_000_000)
                    .ok_or(Errno::Inval)?,
            )
        };
        // The original OFD table owns this reference and its resource count.
        // Failed preflight has no reference side effect; an accepted wait
        // keeps this one reference through all later copies and scheduling.
        descriptors.process.objects.retain_operation(handle)?;
        Ok(Self {
            owner: descriptors.process.owner,
            objects: descriptors.process.objects,
            handle: Some(handle),
            address: regs[1],
            maximum,
            deadline,
        })
    }

    fn check(&self, descriptors: &Descriptors<'_>) -> Result<usize, Errno> {
        if descriptors.process.owner != self.owner
            || !core::ptr::eq(descriptors.process.objects, self.objects)
        {
            return Err(Errno::Access);
        }
        let handle = self.handle.ok_or(Errno::Badf)?;
        let table = descriptors.process.objects.inner.borrow();
        let entry = table.entry(handle)?;
        if entry.inflight == 0 {
            return Err(Errno::Badf);
        }
        match entry.value.ok_or(Errno::Badf)?.object {
            Object::Epoll(index) => Ok(index),
            _ => Err(Errno::Badf),
        }
    }

    /// Captured identity, not a fresh lookup of the caller's integer FD.
    pub fn identity(&self) -> Option<u64> {
        self.handle.map(Handle::identity)
    }

    /// Release exactly this operation reference. Epoll final release owns
    /// only the original subscription metadata, with no external backend
    /// stop obligation. Failed validation leaves the reference in custody.
    pub fn finish(&mut self, descriptors: &Descriptors<'_>) -> Result<(), Errno> {
        if self.handle.is_none() {
            return Ok(());
        }
        self.check(descriptors)?;
        let handle = self.handle.unwrap();
        let released = descriptors
            .process
            .objects
            .release_operation_without_filesystem(handle)?;
        self.handle = None;
        if released.is_some() {
            return Err(Errno::Io);
        }
        Ok(())
    }

    fn sample(
        &self,
        descriptors: &Descriptors<'_>,
        pipes: &Pipes,
    ) -> Result<(usize, [u32; OPEN_MAX]), Errno> {
        let index = self.check(descriptors)?;
        let readiness = descriptors
            .process
            .sample_epoll(index, None::<fn() -> u64>, |source| {
                source_state(descriptors.process.objects, pipes, source).map(|(ready, _)| ready)
            })?;
        Ok((index, readiness))
    }

    /// Scheduler observation consumes no event and performs no user copy.
    pub fn ready(
        &self,
        descriptors: &Descriptors<'_>,
        pipes: &Pipes,
        now: u64,
    ) -> Result<bool, Errno> {
        let (index, readiness) = self.sample(descriptors, pipes)?;
        Ok(descriptors
            .process
            .epoll_instance_readable(index, &readiness)?
            || self.deadline.is_some_and(|deadline| now >= deadline))
    }

    pub fn publish(
        &self,
        descriptors: &mut Descriptors<'_>,
        pipes: &Pipes,
        memory: &impl UserMemory,
        now: u64,
    ) -> Result<Option<i64>, Errno> {
        let (index, readiness) = self.sample(descriptors, pipes)?;
        if !descriptors
            .process
            .epoll_instance_readable(index, &readiness)?
            && !self.deadline.is_some_and(|deadline| now >= deadline)
        {
            return Ok(None);
        }
        // Revalidate after any parked interval. No ET/ONESHOT consumption is
        // committed until the checked output callback has actually succeeded.
        memory.writable(self.address, self.maximum * EVENT_BYTES)?;
        let mut events = [Event::default(); MAX_EVENTS];
        descriptors
            .process
            .collect_epoll_with(index, &readiness, &mut events[..self.maximum], |events| {
                if events.is_empty() {
                    return Ok(());
                }
                let mut output = [0u8; MAX_EVENTS * EVENT_BYTES];
                for (event, bytes) in events.iter().zip(output.chunks_exact_mut(EVENT_BYTES)) {
                    bytes[..4].copy_from_slice(&event.events.to_le_bytes());
                    bytes[DATA_OFFSET..DATA_OFFSET + 8].copy_from_slice(&event.data.to_le_bytes());
                }
                memory.write(self.address, &output[..events.len() * EVENT_BYTES])
            })
            .map(|count| Some(count as i64))
    }

    pub(super) fn immediate(&self) -> bool {
        self.deadline == Some(0)
    }
}

fn source_state(
    objects: &OpenDescriptions,
    pipes: &Pipes,
    source: Source,
) -> Result<(u32, u32), Errno> {
    match source {
        Source::Pipe { owner, handle } => Ok((
            u32::from(pipes.poll(owner, handle)?),
            pipes.wake_mask(owner, handle)?,
        )),
        Source::Socket { owner, handle } => {
            objects.streams.borrow().readiness(pipes, owner, handle)
        }
        _ => Err(Errno::Opnotsupp),
    }
}

/// The pipe pool supplies both pipe and stream storage. Every weak watch is
/// observed before coalesced notifications are cleared, including watches
/// retained by an inherited epoll after the registering FD was closed.
pub(super) fn observe(objects: &OpenDescriptions, pipes: &mut Pipes) {
    for backend in [Backend::Pipe, Backend::Socket] {
        objects.observe_backend(backend, |source| source_state(objects, pipes, source).ok());
    }
    pipes.clear_wakes();
}

impl Descriptors<'_> {
    fn sample_epoll(&self, pipes: &Pipes, fd: i32) -> Result<[u32; OPEN_MAX], Errno> {
        self.process.epoll_sample(fd, |source| {
            source_state(self.process.objects, pipes, source).map(|(ready, _)| ready)
        })
    }

    pub(super) fn epoll_readable(&self, pipes: &Pipes, fd: i32) -> Result<bool, Errno> {
        let readiness = self.sample_epoll(pipes, fd)?;
        self.process.epoll_readable(fd, &readiness)
    }

    pub(super) fn epoll_ctl_from_user(
        &mut self,
        memory: &impl UserMemory,
        regs: &[u64; 31],
    ) -> Result<i64, Errno> {
        let epfd = i32::try_from(regs[0]).map_err(|_| Errno::Badf)?;
        let op = u32::try_from(regs[1]).map_err(|_| Errno::Inval)?;
        if !(1..=3).contains(&op) {
            return Err(Errno::Inval);
        }
        let fd = i32::try_from(regs[2]).map_err(|_| Errno::Badf)?;
        let mut event = Event::default();
        if op != 2 {
            let mut bytes = [0u8; EVENT_BYTES];
            memory.read(regs[3], &mut bytes)?;
            event.events = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            event.data =
                u64::from_le_bytes(bytes[DATA_OFFSET..DATA_OFFSET + 8].try_into().unwrap());
        }
        self.process.epoll_ctl(epfd, op, fd, event).map(|()| 0)
    }
}
