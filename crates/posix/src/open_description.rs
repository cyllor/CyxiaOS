//! Shared, bounded open descriptions. The supervisor serializes access; this
//! crate stays safe and allocation-free. The versioned object profile owns
//! actual shared metadata capacity independently of each process's FD quota.
use super::{Description, Errno, Object, epoll, limits};
use core::cell::{Cell, RefCell};
use cyxia_ai_fs::FileSystem;

pub const CAPACITY: usize = super::limits::PROFILE.open_descriptions;
pub(crate) const EPOLLS: usize = super::limits::PROFILE.epoll_instances;
// Weak retry identities need enough slot bits for the selected production pool.
// The legacy/version-one 256-slot encoding remains byte-for-byte unchanged.
const SLOT_BITS: u32 = match CAPACITY {
    ..=256 => 8,
    ..=512 => 9,
    _ => 10,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct Handle(core::num::NonZeroU64);
impl Handle {
    // Unused fixed-array positions have generation zero, which no live entry
    // can accept. Nonzero storage leaves Option<Handle> a single u64.
    pub(crate) const EMPTY: Self = Self(core::num::NonZeroU64::MIN);
    pub(crate) const fn new(slot: usize, generation: u64) -> Self {
        assert!(slot < 1 << SLOT_BITS && generation != 0 && generation <= MAX_GENERATION);
        Self(core::num::NonZeroU64::new((generation << SLOT_BITS) | slot as u64).unwrap())
    }
    pub(crate) const fn slot(self) -> usize {
        (self.0.get() & ((1 << SLOT_BITS) - 1)) as usize
    }
    pub(crate) const fn generation(self) -> u64 {
        self.0.get() >> SLOT_BITS
    }
    pub(crate) const fn identity(self) -> u64 {
        self.0.get()
    }
}
const MAX_GENERATION: u64 = u64::MAX >> SLOT_BITS;

/// Final-reference cleanup, including the stable backend capability identity.
/// The resource owner is not the PID making an operation (e.g. TIOCSCTTY).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    Socket { owner: u32, handle: u64 },
    InetSocket { owner: u32, handle: u64 },
    Pipe { owner: u32, handle: u64 },
    Pty { owner: u32, handle: u64 },
    Memfd { handle: u64 },
}

/// Weak socket identities for a single display handoff. Stored on the
/// generation-qualified description so dup cannot mint another grant.
#[cfg(feature = "browser-wayland-session")]
#[derive(Clone, Copy)]
pub(crate) enum Canvas {
    None,
    Bound { channel: u64, display: u64 },
    Delivered,
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    #[cfg(feature = "browser-wayland-session")]
    pub(crate) canvas: Canvas,
    pub(crate) generation: u64,
    pub(crate) references: u16,
    pub(crate) staged: u16,
    pub(crate) inflight: u16,
    pub(crate) owner: u32,
    pub(crate) value: Option<Description>,
    pub(crate) flock: super::flock::Mode,
}
impl Entry {
    const EMPTY: Self = Self {
        #[cfg(feature = "browser-wayland-session")]
        canvas: Canvas::None,
        generation: 0,
        references: 0,
        staged: 0,
        inflight: 0,
        owner: 0,
        value: None,
        flock: super::flock::Mode::Unlocked,
    };
}
pub(crate) struct Table {
    pub(crate) entries: [Entry; CAPACITY],
    // Derived search index. Only create and last release change occupancy.
    // The entry and its generation remain authoritative for every candidate.
    occupied: [u64; CAPACITY.div_ceil(64)],
    pub(crate) rights: [super::ancillary::Slot; super::ancillary::MESSAGES],
    pub epolls: [epoll::Instance; EPOLLS],
    // Each live OFD slot heads its weak watches, including registered FD aliases.
    pub(crate) watch_heads: [Option<core::num::NonZeroU16>; CAPACITY],
    pub(crate) epoll_dirty: u128,
    pub(crate) epoll_invalidation_epoch: u64,
    pub(crate) poll_readiness_epoch: u64,
    pub(crate) timer_deadlines: super::timerfd::Deadlines,
    pub(crate) epoll_topology: core::cell::Cell<Option<epoll::Topology>>,
    // Per-table test observations avoid cross-test/global timing noise.
    #[cfg(test)]
    pub(crate) topology_builds: core::cell::Cell<usize>,
    #[cfg(test)]
    pub(crate) nested_lookups: core::cell::Cell<usize>,
    #[cfg(test)]
    pub(crate) nested_watches_visited: core::cell::Cell<usize>,
    #[cfg(test)]
    pub(crate) backend_slots_visited: core::cell::Cell<usize>,
    #[cfg(test)]
    pub(crate) local_slots_visited: core::cell::Cell<usize>,
    pub(crate) inotifies: [super::inotify::Instance; super::inotify::GLOBAL_INSTANCES],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub capacity: usize,
    pub live: usize,
    pub references: usize,
    pub fd_references: usize,
    pub staged_references: usize,
    pub inflight_references: usize,
    pub staged_messages: usize,
    pub inflight_messages: usize,
    pub retired: usize,
    pub epolls: usize,
    pub watches: usize,
    pub inotify_instances: usize,
    pub inotify_watches: usize,
    pub inotify_events: usize,
}
pub struct OpenDescriptions {
    #[cfg(feature = "native-ipc-trial")]
    pub(crate) streams: RefCell<crate::native_process::Streams>,
    pub(crate) inner: RefCell<Table>,
    limits: Cell<limits::ObjectProfile>,
}
impl Default for OpenDescriptions {
    fn default() -> Self {
        Self::new()
    }
}
impl OpenDescriptions {
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "native-ipc-trial")]
            streams: RefCell::new(crate::native_process::Streams::new()),
            limits: Cell::new(limits::PROFILE),
            inner: RefCell::new(Table {
                entries: [Entry::EMPTY; CAPACITY],
                occupied: [0; CAPACITY.div_ceil(64)],
                rights: [super::ancillary::Slot::EMPTY; super::ancillary::MESSAGES],
                epolls: [epoll::Instance::EMPTY; EPOLLS],
                watch_heads: [None; CAPACITY],
                epoll_dirty: 0,
                epoll_invalidation_epoch: 0,
                poll_readiness_epoch: 0,
                timer_deadlines: super::timerfd::Deadlines::new(),
                epoll_topology: core::cell::Cell::new(None),
                #[cfg(test)]
                topology_builds: core::cell::Cell::new(0),
                #[cfg(test)]
                nested_lookups: core::cell::Cell::new(0),
                #[cfg(test)]
                nested_watches_visited: core::cell::Cell::new(0),
                #[cfg(test)]
                backend_slots_visited: core::cell::Cell::new(0),
                #[cfg(test)]
                local_slots_visited: core::cell::Cell::new(0),
                inotifies: [super::inotify::Instance::EMPTY; super::inotify::GLOBAL_INSTANCES],
            }),
        }
    }
    /// Configure an unused table before any handle can have escaped it.
    pub fn set_boot_limits(&self, profile: limits::ObjectProfile) -> Result<(), Errno> {
        if !profile.is_within_build() {
            return Err(Errno::Inval);
        }
        if self
            .inner
            .borrow()
            .entries
            .iter()
            .any(|e| e.generation != 0)
        {
            return Err(Errno::Busy);
        }
        self.limits.set(profile);
        Ok(())
    }
    pub fn limits(&self) -> limits::ObjectProfile {
        self.limits.get()
    }
    /// Publish a possible change in an external backend, including descriptors
    /// with no epoll watch. Pure backend queries never call this method.
    pub fn publish_poll_change(&self) {
        self.inner.borrow_mut().publish_poll_change();
    }
    pub fn snapshot(&self) -> Snapshot {
        let table = self.inner.borrow();
        Snapshot {
            capacity: self.limits().open_descriptions,
            live: table.entries.iter().filter(|e| e.value.is_some()).count(),
            references: table
                .entries
                .iter()
                .map(|e| usize::from(e.references))
                .sum(),
            fd_references: table
                .entries
                .iter()
                .map(|e| usize::from(e.references - e.staged - e.inflight))
                .sum(),
            staged_references: table.entries.iter().map(|e| usize::from(e.staged)).sum(),
            inflight_references: table.entries.iter().map(|e| usize::from(e.inflight)).sum(),
            staged_messages: table
                .rights
                .iter()
                .filter(|s| s.state == super::ancillary::State::Staged)
                .count(),
            inflight_messages: table
                .rights
                .iter()
                .filter(|s| s.state == super::ancillary::State::Inflight)
                .count(),
            retired: table
                .entries
                .iter()
                .filter(|e| e.value.is_none() && e.generation == MAX_GENERATION)
                .count(),
            epolls: table.epolls.iter().filter(|e| e.used).count(),
            watches: table.epolls.iter().map(|e| e.watch_count()).sum(),
            inotify_instances: table.inotifies.iter().filter(|i| i.used()).count(),
            inotify_watches: table.inotifies.iter().map(|i| i.watch_count()).sum(),
            inotify_events: table.inotifies.iter().map(|i| i.queued_count()).sum(),
        }
    }
    /// CPU0 checks this before acquiring the process grant. Process::new
    /// still preflights and commits all three entries under the same owner.
    pub fn preflight_stdio(&self) -> Result<(), Errno> {
        self.free_slots::<3>().map(|_| ())
    }

    pub(crate) fn free_slots<const N: usize>(&self) -> Result<[Handle; N], Errno> {
        let mut slots = [Handle::EMPTY; N];
        self.free_into(&mut slots)?;
        Ok(slots)
    }
    pub(crate) fn free_into(&self, slots: &mut [Handle]) -> Result<(), Errno> {
        let table = self.inner.borrow();
        let limit = self.limits().open_descriptions;
        if slots.is_empty() {
            return Ok(());
        }
        let mut found = 0;
        for (word, occupied) in table.occupied.iter().take(limit.div_ceil(64)).enumerate() {
            let mut free = !occupied;
            while free != 0 {
                let slot = word * 64 + free.trailing_zeros() as usize;
                if slot >= limit {
                    break;
                }
                free &= free - 1;
                let entry = &table.entries[slot];
                if entry.value.is_none() && entry.generation < MAX_GENERATION {
                    slots[found] = Handle::new(slot, entry.generation + 1);
                    found += 1;
                    if found == slots.len() {
                        return Ok(());
                    }
                }
            }
        }
        Err(Errno::Mfile)
    }
    pub(crate) fn create(
        &self,
        handle: Handle,
        owner: u32,
        value: Description,
    ) -> Result<(), Errno> {
        let mut table = self.inner.borrow_mut();
        if handle.slot() >= self.limits().open_descriptions {
            return Err(Errno::Badf);
        }
        let entry = table.entries.get_mut(handle.slot()).ok_or(Errno::Badf)?;
        if entry.value.is_some()
            || entry.generation.checked_add(1) != Some(handle.generation())
            || handle.generation() > MAX_GENERATION
        {
            return Err(Errno::Badf);
        }
        *entry = Entry {
            #[cfg(feature = "browser-wayland-session")]
            canvas: Canvas::None,
            generation: handle.generation(),
            references: 1,
            staged: 0,
            inflight: 0,
            owner,
            value: Some(value),
            flock: super::flock::Mode::Unlocked,
        };
        table.occupied[handle.slot() / 64] |= 1 << (handle.slot() % 64);
        Ok(())
    }
    pub(crate) fn get(&self, handle: Handle) -> Result<Description, Errno> {
        let table = self.inner.borrow();
        table.entry(handle)?.value.ok_or(Errno::Badf)
    }
    pub(crate) fn owner(&self, handle: Handle) -> Result<u32, Errno> {
        Ok(self.inner.borrow().entry(handle)?.owner)
    }
    pub(crate) fn references(&self, handle: Handle) -> Result<u16, Errno> {
        Ok(self.inner.borrow().entry(handle)?.references)
    }
    pub(crate) fn update(&self, handle: Handle, description: Description) -> Result<(), Errno> {
        let mut table = self.inner.borrow_mut();
        table.entry(handle)?;
        table.entries[handle.slot()].value = Some(description);
        Ok(())
    }
    pub(crate) fn retain(&self, handle: Handle) -> Result<(), Errno> {
        let mut table = self.inner.borrow_mut();
        let references = table
            .entry(handle)?
            .references
            .checked_add(1)
            .ok_or(Errno::Overflow)?;
        table.entries[handle.slot()].references = references;
        Ok(())
    }
    /// A native blocked operation owns an in-flight reference independently
    /// of the integer FD that selected this exact OFD generation.
    #[cfg(feature = "native-owner-trial")]
    pub(crate) fn retain_operation(&self, handle: Handle) -> Result<(), Errno> {
        let mut table = self.inner.borrow_mut();
        let entry = table.entry(handle)?;
        let references = entry.references.checked_add(1).ok_or(Errno::Overflow)?;
        let inflight = entry.inflight.checked_add(1).ok_or(Errno::Overflow)?;
        table.entries[handle.slot()].references = references;
        table.entries[handle.slot()].inflight = inflight;
        Ok(())
    }
    /// Acquire one ordinary FD reference per entry, including duplicate aliases.
    /// The serialized supervisor must not publish the new table before this
    /// succeeds. Validation and all increments share one borrow: a stale handle
    /// or any cumulative alias overflow leaves every old reference unchanged.
    /// Work and scratch space are bounded by OPEN_MAX and CAPACITY respectively.
    pub(crate) fn retain_many(&self, handles: &[Option<Handle>]) -> Result<(), Errno> {
        let mut table = self.inner.borrow_mut();
        let additions = table.retention_additions(handles)?;
        for (entry, count) in table.entries.iter_mut().zip(additions) {
            entry.references += count;
        }
        Ok(())
    }

    /// Read-only counterpart of `retain_many`. A caller may use it before
    /// admitting a process, but commit must call `retain_many` again: validation
    /// neither reserves references nor grants permission to publish a table.
    pub(crate) fn validate_retain_many(&self, handles: &[Option<Handle>]) -> Result<(), Errno> {
        self.inner.borrow().retention_additions(handles).map(|_| ())
    }
    /// Weak watches do not count as references, and are removed only on actual
    /// OFD final release (or explicit DEL / destruction of their epoll instance).
    pub(crate) fn release(
        &self,
        fs: &mut FileSystem,
        handle: Handle,
    ) -> Result<Option<Released>, Errno> {
        self.release_kind(fs, handle, 0)
    }
    pub(crate) fn release_kind(
        &self,
        fs: &mut FileSystem,
        handle: Handle,
        kind: u8,
    ) -> Result<Option<Released>, Errno> {
        self.release_with_filesystem(Some(fs), handle, kind)
    }

    /// Native runtime pipe/IPC teardown does not instantiate a second file
    /// service. A file-backed entry must use its actual filesystem owner.
    #[cfg(feature = "native-owner-trial")]
    pub(crate) fn release_without_filesystem(
        &self,
        handle: Handle,
    ) -> Result<Option<Released>, Errno> {
        self.release_with_filesystem(None, handle, 0)
    }

    #[cfg(feature = "native-owner-trial")]
    pub(crate) fn release_operation_without_filesystem(
        &self,
        handle: Handle,
    ) -> Result<Option<Released>, Errno> {
        self.release_with_filesystem(None, handle, 2)
    }

    pub(crate) fn release_with_filesystem(
        &self,
        mut fs: Option<&mut FileSystem>,
        handle: Handle,
        kind: u8,
    ) -> Result<Option<Released>, Errno> {
        let mut table = self.inner.borrow_mut();
        let entry = *table.entry(handle)?;
        let class_refs = match kind {
            0 => entry.references - entry.staged - entry.inflight,
            1 => entry.staged,
            2 => entry.inflight,
            _ => return Err(Errno::Inval),
        };
        if class_refs == 0 {
            return Err(Errno::Badf);
        }
        if fs.is_none()
            && matches!(
                entry.value.ok_or(Errno::Badf)?.object,
                Object::File(_) | Object::Directory { .. }
            )
        {
            return Err(Errno::Access);
        }
        if entry.references == 1 {
            let description = entry.value.ok_or(Errno::Badf)?;
            match description.object {
                Object::File(inode) => fs
                    .as_mut()
                    .ok_or(Errno::Access)?
                    .notify_close(Some(inode), description.flags & 3 != super::O_RDONLY)?,
                Object::Directory { inode, .. } => fs
                    .as_mut()
                    .ok_or(Errno::Access)?
                    .notify_close(inode, false)?,
                _ => {}
            }
        }
        if entry.references == 1
            && let Object::File(inode)
            | Object::Directory {
                inode: Some(inode), ..
            } = entry.value.ok_or(Errno::Badf)?.object
        {
            fs.as_mut().ok_or(Errno::Access)?.unpin(inode)?;
        }
        if kind == 1 {
            table.entries[handle.slot()].staged -= 1;
        }
        if kind == 2 {
            table.entries[handle.slot()].inflight -= 1;
        }
        if entry.references > 1 {
            table.entries[handle.slot()].references -= 1;
            return Ok(None);
        }
        let description = entry.value.ok_or(Errno::Badf)?;
        if let Object::Epoll(index) = description.object {
            table.clear_epoll(index);
        }
        if let Object::Inotify(index) = description.object {
            table.inotifies[index] = super::inotify::Instance::EMPTY;
        }
        if matches!(description.object, Object::Timer(_)) {
            table.timer_deadlines.remove(handle.slot());
        }
        table.remove_epoll_description(handle);
        table.entries[handle.slot()].value = None;
        if entry.generation < MAX_GENERATION {
            table.occupied[handle.slot() / 64] &= !(1 << (handle.slot() % 64));
        }
        table.entries[handle.slot()].references = 0;
        table.entries[handle.slot()].flock = super::flock::Mode::Unlocked;
        table.propagate_nested(0);
        let owner = entry.owner;
        Ok(match description.object {
            Object::Socket(handle) => Some(Released::Socket { owner, handle }),
            Object::InetSocket(handle) => Some(Released::InetSocket { owner, handle }),
            Object::Pipe(handle) => Some(Released::Pipe { owner, handle }),
            Object::Pty(handle) => Some(Released::Pty { owner, handle }),
            Object::Memfd(handle) => {
                // A /proc/self/fd reopen creates a separate read-only description.
                // One backing remains charged across both OFDs, their dup aliases
                // and in-flight rights. Only the final OFD drops that charge.
                #[cfg(feature = "browser-wayland-session")]
                if table.entries.iter().any(|other| {
                    other.owner == owner
                        && other
                            .value
                            .is_some_and(|d| matches!(d.object, Object::Memfd(h) if h == handle))
                }) {
                    return Ok(None);
                }
                Some(Released::Memfd { handle })
            }
            _ => None,
        })
    }
}
impl Table {
    /// Count exact multiplicities once for fork, exec, mapped spawn and native
    /// inheritance. There is no second reference ledger: this bounded scratch
    /// is discarded after validation or applied under the same table borrow.
    fn retention_additions(&self, handles: &[Option<Handle>]) -> Result<[u16; CAPACITY], Errno> {
        if handles.len() > super::OPEN_MAX {
            return Err(Errno::Inval);
        }
        let mut additions = [0u16; CAPACITY];
        for handle in handles.iter().flatten() {
            let entry = self.entry(*handle)?;
            let count = additions[handle.slot()]
                .checked_add(1)
                .ok_or(Errno::Overflow)?;
            entry.references.checked_add(count).ok_or(Errno::Overflow)?;
            additions[handle.slot()] = count;
        }
        Ok(additions)
    }

    pub(crate) fn publish_poll_change(&mut self) {
        self.poll_readiness_epoch = self.poll_readiness_epoch.saturating_add(1);
    }

    pub(crate) fn entry(&self, handle: Handle) -> Result<&Entry, Errno> {
        self.entries
            .get(handle.slot())
            .filter(|e| {
                e.generation == handle.generation() && e.references != 0 && e.value.is_some()
            })
            .ok_or(Errno::Badf)
    }
}

const _: () = assert!(CAPACITY <= 1 << SLOT_BITS);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Console, O_APPEND, O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDWR, OPEN_MAX, Process,
        spawn::Mapping,
    };
    use cyxia_ai_fs::FileSystem;
    struct Sink;
    #[test]
    fn compact_handle_preserves_every_existing_identity_bit() {
        extern crate std;
        std::println!(
            "OFD_METADATA handle={} option_handle={} entry={} objects={} process={}",
            core::mem::size_of::<Handle>(),
            core::mem::size_of::<Option<Handle>>(),
            core::mem::size_of::<Entry>(),
            core::mem::size_of::<OpenDescriptions>(),
            core::mem::size_of::<Process>()
        );
        assert_eq!(core::mem::size_of::<Handle>(), 8);
        assert_eq!(core::mem::size_of::<Option<Handle>>(), 8);
    }

    #[cfg(all(feature = "cosmic-app-library-v1", feature = "browser-wayland-session"))]
    #[test]
    fn desktop_pool_handles_concurrent_jobs_and_high_slot_reuse() {
        // The original 512 descriptions plus four independent FD tables.
        assert_eq!(OPEN_MAX, 128);
        assert_eq!(CAPACITY, 512 + 4 * OPEN_MAX);
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut owners: [Process<'_>; 8] =
            core::array::from_fn(|i| Process::empty(&objects, i as u32 + 1));
        for owner in &mut owners {
            for fd in 0..OPEN_MAX {
                assert_eq!(owner.eventfd(0, 0), Ok(fd as i32));
            }
            assert_eq!(owner.eventfd(0, 0), Err(Errno::Mfile));
        }
        assert_eq!(objects.snapshot().live, CAPACITY);
        let mut extra = Process::empty(&objects, 9);
        assert_eq!(extra.eventfd(0, 0), Err(Errno::Mfile));
        let last = &mut owners[7];
        let old = last.description(127).unwrap();
        assert_eq!(old.slot(), CAPACITY - 1);
        last.close(&mut fs, 127).unwrap();
        assert_eq!(extra.eventfd(0, 0), Ok(0));
        let new = extra.description(0).unwrap();
        assert_eq!(new.slot(), old.slot());
        assert_ne!(old.identity(), new.identity());
        assert_eq!(objects.owner(old), Err(Errno::Badf));
        for owner in &mut owners {
            owner.close_all(&mut fs).unwrap();
        }
        extra.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
        assert_eq!(objects.snapshot().references, 0);
    }

    #[test]
    fn stdio_preflight_obeys_partial_words_and_final_reference_retirement() {
        let objects = OpenDescriptions::new();
        let limit = CAPACITY.min(67);
        let mut profile = objects.limits();
        profile.open_descriptions = limit;
        objects.set_boot_limits(profile).unwrap();
        let mut fs = FileSystem::new();
        let mut owner = Process::empty(&objects, 1);
        let mut others = Process::empty(&objects, 2);
        // Exercise the tail word even on profiles with short FD tables.
        let mut handles = [Handle::EMPTY; CAPACITY];
        objects.free_into(&mut handles[..limit]).unwrap();
        for &handle in &handles[..limit - 3] {
            objects
                .create(
                    handle,
                    1,
                    Description {
                        object: Object::Null,
                        offset: 0,
                        flags: super::super::O_RDONLY,
                    },
                )
                .unwrap();
        }
        objects.preflight_stdio().unwrap();
        let fd = owner.eventfd(0, 0).unwrap();
        let held = owner.description(fd).unwrap();
        objects.retain(held).unwrap();
        owner.close(&mut fs, fd).unwrap();
        assert_eq!(objects.preflight_stdio(), Err(Errno::Mfile));
        assert_eq!(objects.snapshot().live, limit - 2);
        assert!(matches!(Process::new(&objects, 3), Err(Errno::Mfile)));
        objects.release(&mut fs, held).unwrap();
        objects.preflight_stdio().unwrap();
        assert_eq!(others.eventfd(0, 0), Ok(0));
        assert_ne!(others.description(0).unwrap(), held);
        others.close_all(&mut fs).unwrap();
        for &handle in &handles[..limit - 3] {
            objects.release(&mut fs, handle).unwrap();
        }
        assert_eq!(objects.snapshot().live, 0);
    }

    #[test]
    fn retain_many_checks_late_stale_handles_before_any_reference_changes() {
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        let first = process.description(0).unwrap();
        let mut stale = process.description(2).unwrap();
        stale = Handle::new(stale.slot(), stale.generation() + 1);
        let before = objects.snapshot();
        assert_eq!(
            objects.retain_many(&[Some(first), None, Some(stale)]),
            Err(Errno::Badf)
        );
        assert_eq!(objects.snapshot(), before);
        let mut fs = FileSystem::new();
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn retry_identities_separate_every_actual_slot_and_generation_boundary() {
        let mut seen = [0u64; CAPACITY * 3];
        let mut count = 0;
        for generation in [1, 2, MAX_GENERATION] {
            for slot in 0..CAPACITY {
                let handle = Handle::new(slot, generation);
                let identity = handle.identity();
                assert_eq!(handle.slot(), slot);
                assert_eq!(handle.generation(), generation);
                assert_eq!(identity, (generation << SLOT_BITS) | slot as u64);
                assert!(
                    !seen[..count].contains(&identity),
                    "retry identity aliased slot {slot} generation {generation}"
                );
                seen[count] = identity;
                count += 1;
            }
        }
        assert_eq!(Handle::new(0, 1).identity(), 1 << SLOT_BITS);
    }
    impl Console for Sink {
        fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
            Ok(bytes.len())
        }
    }
    fn mapping(source: i32, target: i32) -> Mapping {
        Mapping { source, target }
    }
    fn local_ready(process: &mut Process<'_>, ep: i32) -> (usize, epoll::Event) {
        let sources = process.epoll_sources(ep).unwrap();
        let ready = core::array::from_fn(|i| match sources[i] {
            Some(epoll::Source::Local { read, write }) => u32::from(read) | (u32::from(write) << 2),
            None => 0,
            _ => panic!("expected local object"),
        });
        let mut out = [epoll::Event::default(); 1];
        (process.epoll_collect(ep, &ready, &mut out).unwrap(), out[0])
    }
    #[test]
    fn inherited_file_shares_offset_flags_and_unlinked_inode_after_creator_exit() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::new(&objects, 10).unwrap();
        let file = parent
            .open(&mut fs, "/shared", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
            .unwrap();
        parent.write(&mut fs, &mut Sink, file, b"abcdef").unwrap();
        parent.lseek(&fs, file, 0, 0).unwrap();
        let mut child = parent
            .spawn_descriptors(&fs, None, &[mapping(file, 5), mapping(file, 6)], 20)
            .unwrap();
        assert_eq!(child.close_on_exec(5), Ok(false));
        child.set_close_on_exec(5, true).unwrap();
        assert_eq!(child.close_on_exec(6), Ok(false));
        child.set_flags(5, O_NONBLOCK | O_APPEND).unwrap();
        // F_GETFL exposes access/status flags, not the one-time O_CREAT request.
        assert_eq!(parent.flags(file), Ok(O_RDWR | O_NONBLOCK | O_APPEND));
        let mut bytes = [0; 2];
        parent.read(&mut fs, file, &mut bytes).unwrap();
        assert_eq!(&bytes, b"ab");
        child.read(&mut fs, 6, &mut bytes).unwrap();
        assert_eq!(&bytes, b"cd");
        parent.unlink(&mut fs, "/shared").unwrap();
        let info = parent.fstat(&fs, file).unwrap();
        parent.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 1);
        assert_eq!(objects.snapshot().references, 2);
        assert_eq!(child.fstat(&fs, 5).unwrap(), info);
        child.read(&mut fs, 5, &mut bytes).unwrap();
        assert_eq!(&bytes, b"ef");
        child.write(&mut fs, &mut Sink, 6, b"XY").unwrap();
        assert_eq!(child.fstat(&fs, 5).unwrap().size, 8);
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
        assert_eq!(objects.snapshot().references, 0);
    }
    #[test]
    fn weak_watch_survives_no_local_fd_and_cleans_only_on_global_final_release() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::new(&objects, 1).unwrap();
        let ep = parent.epoll_create(0).unwrap();
        let event = parent.eventfd(1, 0).unwrap();
        parent
            .epoll_ctl(
                ep,
                1,
                event,
                epoll::Event {
                    events: epoll::IN,
                    data: 123,
                },
            )
            .unwrap();
        let mut child = parent
            .spawn_descriptors(&fs, None, &[mapping(event, 7)], 2)
            .unwrap();
        parent.close(&mut fs, event).unwrap();
        assert_eq!(parent.eventfd(0, 0).unwrap(), event);
        assert_eq!(local_ready(&mut parent, ep).1.data, 123);
        let mut value = [0; 8];
        child.read(&mut fs, 7, &mut value).unwrap();
        assert_eq!(local_ready(&mut parent, ep).0, 0);
        child
            .write(&mut fs, &mut Sink, 7, &2u64.to_le_bytes())
            .unwrap();
        assert_eq!(local_ready(&mut parent, ep).1.data, 123);
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().watches, 0);
        assert_eq!(local_ready(&mut parent, ep).0, 0);
        parent.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn inherited_epoll_oneshot_is_shared_and_survives_creator_exit() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::new(&objects, 1).unwrap();
        let ep = parent.epoll_create(O_CLOEXEC).unwrap();
        let event = parent.eventfd(9, 0).unwrap();
        let registration = epoll::Event {
            events: epoll::IN | epoll::ONESHOT,
            data: 44,
        };
        parent.epoll_ctl(ep, 1, event, registration).unwrap();
        let mut child = parent
            .spawn_descriptors(&fs, None, &[mapping(ep, ep), mapping(event, event)], 2)
            .unwrap();
        assert_eq!(local_ready(&mut child, ep).1.data, 44);
        assert_eq!(local_ready(&mut parent, ep).0, 0);
        parent.epoll_ctl(ep, 3, event, registration).unwrap();
        parent.close_all(&mut fs).unwrap();
        assert_eq!(local_ready(&mut child, ep).1.data, 44);
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().epolls, 0);
        assert_eq!(objects.snapshot().watches, 0);
        assert_eq!(objects.snapshot().references, 0);
    }
    #[test]
    fn failed_maps_and_full_global_pool_do_not_retain_or_create_files() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        // Exhaust the OFD table even when a guest profile runs fewer processes
        // than the number of descriptor tables needed to fill it.
        let mut processes: [Process<'_>; CAPACITY.div_ceil(OPEN_MAX)] =
            core::array::from_fn(|i| Process::new(&objects, i as u32 + 1).unwrap());
        for process in &mut processes {
            for _ in 3..OPEN_MAX {
                if objects.snapshot().live == CAPACITY {
                    break;
                }
                process.eventfd(0, 0).unwrap();
            }
        }
        let before = objects.snapshot();
        assert_eq!(before.live, CAPACITY);
        for _ in 0..20 {
            assert!(matches!(
                processes[0].spawn_descriptors(&fs, None, &[mapping(0, 0), mapping(-2, 1)], 99),
                Err(Errno::Mfile)
            ));
            assert!(matches!(
                processes[0].spawn_descriptors(&fs, None, &[mapping(0, 0), mapping(1, 0)], 99),
                Err(Errno::Inval)
            ));
            assert_eq!(objects.snapshot(), before);
        }
        // Global limit checked before path creation, even if this table has an FD.
        let mut empty = Process::empty(&objects, 99);
        assert_eq!(
            empty.open(&mut fs, "/not-created", O_CREAT | O_RDWR, 0o600),
            Err(Errno::Mfile)
        );
        assert_eq!(empty.stat(&fs, "/not-created"), Err(Errno::Noent));
        for process in &mut processes {
            process.close_all(&mut fs).unwrap();
        }
        assert_eq!(objects.snapshot().references, 0);
    }
    #[test]
    fn final_backend_release_keeps_inherited_pipe_alive_without_owner_share() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut pipes = crate::pipe::Pipes::new();
        let handles = pipes.pair(10).unwrap();
        let mut parent = Process::new(&objects, 10).unwrap();
        let [r, w] = parent.install_pipe(handles, 0).unwrap();
        let mut child = parent
            .spawn_descriptors(&fs, None, &[mapping(w, 8)], 20)
            .unwrap();
        assert_eq!(parent.close(&mut fs, w), Ok(None));
        let owner = child.backend_owner(8).unwrap();
        assert_eq!(owner, 10);
        pipes
            .write(owner, child.pipe(8).unwrap().unwrap(), b"data")
            .unwrap();
        let mut bytes = [0; 4];
        assert_eq!(pipes.read(10, handles[0], &mut bytes), Ok(4));
        assert_eq!(&bytes, b"data");
        assert_eq!(pipes.read(10, handles[0], &mut bytes), Err(Errno::Again));
        match child.close(&mut fs, 8).unwrap().unwrap() {
            Released::Pipe { owner, handle } => pipes.close(owner, handle).unwrap(),
            _ => panic!("wrong release"),
        }
        assert_eq!(pipes.read(10, handles[0], &mut bytes), Ok(0));
        match parent.close(&mut fs, r).unwrap().unwrap() {
            Released::Pipe { owner, handle } => pipes.close(owner, handle).unwrap(),
            _ => panic!("wrong release"),
        }
        parent.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
        assert_eq!(pipes.free(), crate::pipe::PIPES);
    }
    #[test]
    fn stale_handles_and_generation_exhaustion_never_alias_new_objects() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::empty(&objects, 1);
        let fd = p.eventfd(0, 0).unwrap();
        let old = p.description(fd).unwrap();
        p.close(&mut fs, fd).unwrap();
        let fresh = p.eventfd(1, 0).unwrap();
        let new = p.description(fresh).unwrap();
        assert_ne!(old, new);
        assert_eq!(objects.owner(old), Err(Errno::Badf));
        assert_eq!(objects.retain(old), Err(Errno::Badf));
        p.close_all(&mut fs).unwrap();
        objects.inner.borrow_mut().entries[0].generation = MAX_GENERATION;
        let fd = p.eventfd(2, 0).unwrap();
        assert_ne!(p.description(fd).unwrap().slot(), 0);
        assert_eq!(objects.snapshot().retired, 1);
        p.close_all(&mut fs).unwrap();
    }
    #[test]
    fn retry_identity_survives_aliases_but_rejects_closed_or_replaced_fd_without_pinning() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::new(&objects, 10).unwrap();
        let event = parent.eventfd(0, 0).unwrap();
        let identity = parent.description_identity(event).unwrap();
        let alias = parent.dup(event).unwrap();
        let mut child = parent
            .spawn_descriptors(&fs, None, &[mapping(alias, 8)], 20)
            .unwrap();
        let before = objects.snapshot();
        assert_eq!(
            parent.validate_description_identity(alias, identity),
            Ok(())
        );
        assert_eq!(child.validate_description_identity(8, identity), Ok(()));
        assert_eq!(objects.snapshot(), before); // checking does not acquire a strong reference
        parent.close(&mut fs, event).unwrap();
        assert_eq!(
            parent.validate_description_identity(event, identity),
            Err(Errno::Badf)
        );
        let replacement = parent.eventfd(1, 0).unwrap();
        assert_eq!(replacement, event);
        assert_eq!(
            parent.validate_description_identity(replacement, identity),
            Err(Errno::Badf)
        );
        let mut byte = [0; 8];
        // Rebinding the same OFD through dup2 is allowed; unrelated ready data
        // must not be consumed by the stale blocked call before this restoration.
        parent.read(&mut fs, replacement, &mut byte).unwrap();
        assert_eq!(u64::from_le_bytes(byte), 1);
        parent.dup2(&mut fs, alias, event).unwrap();
        assert_eq!(
            parent.validate_description_identity(event, identity),
            Ok(())
        );
        assert_eq!(parent.read(&mut fs, event, &mut byte), Err(Errno::Again));
        parent.close_all(&mut fs).unwrap();
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().references, 0);
    }
    #[test]
    fn retry_identity_distinguishes_backend_handles_and_all_object_kinds() {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut p = Process::new(&objects, 1).unwrap();
        let [pipe, write] = p.install_pipe([256, 257], 0).unwrap();
        let pty = p.install_pty(512, 0).unwrap();
        let socket = p.install_socket(768, 0).unwrap();
        for fd in [pipe, write, pty, socket] {
            let identity = p.description_identity(fd).unwrap();
            let alias = p.dup(fd).unwrap();
            p.close(&mut fs, fd).unwrap();
            let replacement = p.eventfd(1, 0).unwrap();
            if replacement != fd {
                p.dup2(&mut fs, replacement, fd).unwrap();
                p.close(&mut fs, replacement).unwrap();
            }
            assert_eq!(p.is_eventfd(fd), Ok(true));
            assert_eq!(
                p.validate_description_identity(fd, identity),
                Err(Errno::Badf)
            );
            assert_eq!(p.validate_description_identity(alias, identity), Ok(()));
            p.close(&mut fs, fd).unwrap();
            p.close(&mut fs, alias).unwrap();
        }
        let a = p.install_socket(900, 0).unwrap();
        let b = p.install_socket(900, 0).unwrap();
        assert_eq!(p.socket(a), p.socket(b));
        assert_ne!(p.description_identity(a), p.description_identity(b));
        p.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }
    #[test]
    fn socket_capability_identity_is_separate_from_connect_listen_accept_actors() {
        let mut sockets = crate::unix::UnixSockets::new();
        let listener = sockets.socket(10).unwrap();
        sockets.bind(10, listener, b"/listener").unwrap();
        sockets.listen_for(10, listener, 2, 20).unwrap();
        let client = sockets.socket(30).unwrap();
        sockets.connect_for(30, client, b"/listener", 40).unwrap();
        let accepted = sockets.accept_for(10, listener, 50).unwrap();
        assert_eq!(sockets.peer_owner(30, client), Ok(20));
        assert_eq!(sockets.peer_owner(50, accepted), Ok(40));
        assert_eq!(sockets.peer_owner(10, accepted), Err(Errno::Badf));
        sockets.close(10, listener).unwrap();
        sockets.write(50, accepted, b"X").unwrap();
        let mut byte = [0];
        assert_eq!(sockets.read(30, client, &mut byte), Ok(1));
        sockets.close(50, accepted).unwrap();
        sockets.close(30, client).unwrap();
    }
    #[test]
    fn inherited_pty_foreground_uses_caller_pid_without_changing_capability_owner() {
        let mut ptys = crate::pty::Ptys::new();
        let master = ptys.open_master(10, 0).unwrap();
        ptys.lock(10, master, false).unwrap();
        let slave = ptys
            .open_slave(10, ptys.number(10, master).unwrap(), 0)
            .unwrap();
        ptys.controlling_for(10, slave, 20).unwrap();
        assert_eq!(ptys.foreground(10, master), Ok(20));
        assert_eq!(ptys.controlling_for(10, slave, 30), Err(Errno::Perm));
        ptys.release_actor(10); // creator exits, shared OFD is still held
        ptys.write(10, master, &[3]).unwrap();
        assert_eq!(ptys.take_signal(), Some((20, 2)));
        ptys.release_actor(20);
        assert_eq!(ptys.foreground(10, master), Ok(0));
        ptys.close(10, slave).unwrap();
        ptys.close(10, master).unwrap();
    }
}
