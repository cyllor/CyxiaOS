//! Shared Linux syscall policy for admitted ARM64/x86-64 static ELF.
//! Native OS calls remain a separate personality. Unsupported calls fail;
//! successful musl probes do not imply general Linux binary compatibility.
use super::{Errno, FileSystem, GrantLedger, LocalIpc, Output, Runner, UserState, count, fd};
use cyxia_posix::linux_abi::Call;
use cyxia_posix::{OPEN_MAX, Process};
#[path = "linux_credentials.rs"]
mod credentials;
#[cfg(feature = "graphics")]
static mut DRAW: [u32; 16384] = [0; 16384];

pub(super) struct PollSnapshot {
    epoch: u64,
    count: usize,
    // pollfd is eight bytes, but a successful zero result proves revents == 0.
    inputs: [[u8; 6]; OPEN_MAX],
    identities: [u64; OPEN_MAX],
}

impl PollSnapshot {
    pub(super) const fn new() -> Self {
        Self {
            epoch: u64::MAX,
            count: 0,
            inputs: [[0; 6]; OPEN_MAX],
            identities: [0; OPEN_MAX],
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.epoch = u64::MAX;
    }

    fn descriptor(record: &[u8]) -> i32 {
        i32::from_le_bytes(record[..4].try_into().unwrap())
    }

    fn matches(&self, process: &Process<'_>, records: &[u8], epoch: u64) -> bool {
        self.epoch != u64::MAX
            && self.epoch == epoch
            && self.count * 8 == records.len()
            && records.chunks_exact(8).enumerate().all(|(i, record)| {
                record[..6] == self.inputs[i]
                    && record[6..] == [0; 2]
                    && process.poll_snapshot_identity(Self::descriptor(record))
                        == Some(self.identities[i])
            })
    }
}

#[cfg(feature = "graphics")]
fn display_error(error: cyxia_driver_virtio::Error) -> Errno {
    match error {
        cyxia_driver_virtio::Error::Address => Errno::Inval,
        cyxia_driver_virtio::Error::Device => Errno::Nodev,
        cyxia_driver_virtio::Error::Busy => Errno::Again,
        _ => Errno::Io,
    }
}

impl Runner {
    fn descriptor_flags(&self, descriptor: i32) -> Result<u32, Errno> {
        self.process.flags(descriptor)
    }
    fn set_descriptor_flags(&mut self, descriptor: i32, flags: u32) -> Result<(), Errno> {
        self.process.set_flags(descriptor, flags)
    }
    fn asset_mode(path: cyxia_ai_fs::Path) -> u16 {
        if super::PORTED.iter().any(|(_, p, _)| *p == path.as_str()) {
            0o555
        } else {
            0o444
        }
    }
    pub(super) fn readonly_asset(&self, path: cyxia_ai_fs::Path) -> Option<(u64, &'static [u8])> {
        super::ROOT_FILES
            .iter()
            .enumerate()
            .find(|(_, (p, _))| *p == path.as_str())
            .map(|(i, (_, bytes))| (0x10000 + i as u64, *bytes))
    }
    fn path_stat(&self, fs: &FileSystem, path: &str) -> Result<cyxia_posix::FileInfo, Errno> {
        self.resolved_stat(fs, self.process.resolved_path(fs, path)?)
    }
    pub(super) fn resolved_stat(
        &self,
        fs: &FileSystem,
        path: cyxia_ai_fs::Path,
    ) -> Result<cyxia_posix::FileInfo, Errno> {
        if let Some(result) = self.pty_path_stat(path.as_str()) {
            return result;
        }
        // The virtual network state file is a pathname-visible object with no
        // RAMFS inode. This is the single path-stat/access truth for it; the
        // length is a fresh snapshot, while an open freezes its own copy.
        #[cfg(feature = "full-os")]
        if super::netstatus::is_status(path.as_str()) {
            return Ok(super::netstatus::path_info());
        }
        // Separate read-only DHCPv4 DNS observation schema (not CYXIA_NET v1).
        #[cfg(feature = "full-os")]
        if super::netstatus::is_dns(path.as_str()) {
            return Ok(super::netstatus::dns_path_info());
        }
        #[cfg(all(feature = "full-os", feature = "v0303-cosmic-net-config"))]
        if super::netstatus::is_config(path.as_str()) {
            return Ok(super::netstatus::config_path_info());
        }
        if let Some((inode, bytes)) = self.readonly_asset(path) {
            return Ok(cyxia_posix::FileInfo {
                inode,
                size: bytes.len() as u64,
                mode: 0o100000 | u32::from(Self::asset_mode(path)),
                links: 1,

                uid: 0,

                gid: 0,
            });
        }
        match super::unix::inspect(|s| s.pathname_stat(path.as_str().as_bytes())) {
            Ok(info) => Ok(info),
            Err(Errno::Noent) => self.process.stat_resolved(fs, path),
            Err(error) => Err(error),
        }
    }
    fn copy_stat(&mut self, address: u64, info: cyxia_posix::FileInfo) -> Result<u64, Errno> {
        if crate::process_arch::IMAGE_ABI == cyxia_posix::ImageAbi::X86_64 {
            self.copy_to(address, &cyxia_posix::linux_abi::stat_x86_64(info))?;
            return Ok(0);
        }
        let mut bytes = [0u8; 128];
        bytes[..8].copy_from_slice(&1u64.to_le_bytes()); // Single RAM/rootfs device.
        bytes[8..16].copy_from_slice(&info.inode.to_le_bytes());
        bytes[16..20].copy_from_slice(&info.mode.to_le_bytes());
        bytes[20..24].copy_from_slice(&info.links.to_le_bytes());
        bytes[24..28].copy_from_slice(&info.uid.to_le_bytes());
        bytes[28..32].copy_from_slice(&info.gid.to_le_bytes());
        bytes[48..56].copy_from_slice(&info.size.to_le_bytes());
        bytes[56..60].copy_from_slice(&4096u32.to_le_bytes());
        bytes[64..72].copy_from_slice(&info.size.div_ceil(512).to_le_bytes());
        // Files have no wall-clock timestamps until an RTC service exists.
        self.copy_to(address, &bytes)?;
        Ok(0)
    }
    pub(super) fn descriptor_stat(
        &self,
        fs: &FileSystem,
        descriptor: i32,
    ) -> Result<cyxia_posix::FileInfo, Errno> {
        if self.process.memfd(descriptor)?.is_some() {
            self.memfd_info(descriptor)
        } else if let Some(handle) = self.process.pty(descriptor)? {
            super::pty::inspect(|p| p.stat(self.process.backend_owner(descriptor)?, handle))
        } else {
            self.process.fstat(fs, descriptor)
        }
    }
    pub(super) fn poll_result(
        &mut self,
        address: u64,
        count: usize,
        waiting_slot: Option<usize>,
    ) -> Result<usize, Errno> {
        let mut bytes = [0u8; OPEN_MAX * 8];
        if count > self.process.fd_limit() {
            return Err(Errno::Inval);
        }
        let records = &mut bytes[..count * 8];
        self.validate(address, records.len(), true)?;
        self.copy_from(address, records)?;
        let epoch = waiting_slot.map(|_| self.process.poll_readiness_epoch());
        if let (Some(slot), Some(epoch)) = (waiting_slot, epoch)
            && self
                .thread_at(slot)
                .poll_snapshot
                .matches(&self.process, records, epoch)
        {
            return Ok(0);
        }
        let mut ready_count = 0;
        let mut timer_now = None;
        let mut clock = || *timer_now.get_or_insert_with(super::now_ns);
        for record in records.chunks_exact_mut(8) {
            let descriptor = PollSnapshot::descriptor(record);
            let events = u16::from_le_bytes(record[4..6].try_into().map_err(|_| Errno::Inval)?);
            let available = if descriptor < 0 {
                0
            } else {
                match self.process.socket(descriptor) {
                    Ok(Some(raw)) => {
                        let owner = self.process.backend_owner(descriptor)?;
                        super::unix::poll(owner, raw)? as u16
                    }
                    Ok(None) => {
                        let owner = self.process.backend_owner(descriptor)?;
                        if let Some(raw) = self.process.inet_socket(descriptor)? {
                            super::inet::poll(owner, raw)? as u16
                        } else if let Some(raw) = self.process.pipe(descriptor)? {
                            super::pipes::poll(owner, raw)?
                        } else if let Some(raw) = self.process.pty(descriptor)? {
                            super::pty::poll(owner, raw)?
                        } else if self.process.is_timerfd(descriptor)? {
                            u16::from(self.process.timerfd_ready(descriptor, clock())?)
                        } else if self.process.is_epoll(descriptor)? {
                            u16::from(self.epoll_readable(descriptor, &mut clock)?)
                        } else {
                            let (read, write) = self.process.local_readiness(descriptor)?;
                            u16::from(read) | (u16::from(write) << 2)
                        }
                    }
                    Err(Errno::Badf) => 0x20,
                    Err(error) => return Err(error),
                }
            };
            let revents = (available & events) | (available & 0x38);
            record[6..8].copy_from_slice(&revents.to_le_bytes());
            ready_count += usize::from(revents != 0);
        }
        self.copy_to(address, records)?;
        if let (Some(slot), Some(epoch)) = (waiting_slot, epoch) {
            // Sampling a later nested epoll can publish readiness for an FD
            // sampled earlier in the sweep. Never cache that mixed result.
            self.thread_at_mut(slot).poll_snapshot.invalidate();
            if ready_count == 0 && epoch != u64::MAX && epoch == self.process.poll_readiness_epoch()
            {
                let captured = records.chunks_exact(8).enumerate().all(|(i, record)| {
                    let Some(identity) = self
                        .process
                        .poll_snapshot_identity(PollSnapshot::descriptor(record))
                    else {
                        return false;
                    };
                    let snapshot = &mut self.thread_at_mut(slot).poll_snapshot;
                    snapshot.inputs[i].copy_from_slice(&record[..6]);
                    snapshot.identities[i] = identity;
                    true
                });
                if captured {
                    let snapshot = &mut self.thread_at_mut(slot).poll_snapshot;
                    snapshot.count = count;
                    snapshot.epoch = epoch;
                }
            }
        }
        Ok(ready_count)
    }
    fn relative_deadline(&self, address: u64) -> Result<u64, Errno> {
        let mut timespec = [0u8; 16];
        self.copy_from(address, &mut timespec)?;
        let sec = i64::from_le_bytes(timespec[..8].try_into().map_err(|_| Errno::Inval)?);
        let ns = i64::from_le_bytes(timespec[8..].try_into().map_err(|_| Errno::Inval)?);
        if sec < 0 || !(0..1_000_000_000).contains(&ns) {
            return Err(Errno::Inval);
        }
        (sec as u64)
            .checked_mul(1000)
            .and_then(|ms| ms.checked_add((ns as u64).div_ceil(1_000_000)))
            // now() floors the clock. Positive relative waits must not expire
            // almost one millisecond early within the current timer tick.
            .and_then(|ms| ms.checked_add(u64::from(sec != 0 || ns != 0)))
            .and_then(|ms| super::now().checked_add(ms))
            .ok_or(Errno::Overflow)
    }
    pub(super) fn socket_handle(&self, descriptor: i32) -> Result<u64, Errno> {
        self.process.socket(descriptor)?.ok_or(Errno::Inval)
    }
    fn linux_read(
        &mut self,
        fs: &mut FileSystem,
        descriptor: i32,
        bytes: &mut [u8],
    ) -> Result<usize, Errno> {
        let owner = self.process.backend_owner(descriptor)?;
        #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
        if let Some(raw) = self.process.inet_socket(descriptor)? {
            let result = crate::network::read(owner, raw, bytes);
            super::inet::observe();
            return result;
        }
        if self.process.is_timerfd(descriptor)? {
            self.process
                .timerfd_read(descriptor, super::now_ns(), bytes)
        } else if self.process.memfd(descriptor)?.is_some() {
            self.read_memfd(descriptor, bytes)
        } else if let Some(raw) = self.process.socket(descriptor)? {
            super::unix::read(fs, owner, raw, bytes)
        } else if let Some(raw) = self.process.pipe(descriptor)? {
            super::pipes::with(|p| p.read(owner, raw, bytes))
        } else if let Some(raw) = self.process.pty(descriptor)? {
            let identity = self.process.description_identity(descriptor)?;
            let mut timer = match self.thread.pty_read.take() {
                Some((fd, generation, timer)) if fd == descriptor && generation == identity => {
                    timer
                }
                _ => cyxia_posix::pty::ReadTimer::new(),
            };
            let result =
                super::pty::with(|p| p.read_timed(owner, raw, bytes, super::now(), &mut timer));
            if result == Err(Errno::Again) {
                self.thread.pty_read = Some((descriptor, identity, timer));
            }
            result
        } else {
            self.process.read(fs, descriptor, bytes)
        }
    }
    fn linux_write(
        &mut self,
        fs: &mut FileSystem,
        descriptor: i32,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        // The network state snapshot is read-only at every layer. Keep the
        // documented EACCES; the generic file_write_offset check would report
        // EBADF first for this never-writable O_RDONLY description.
        //
        // The config proposal path shares the snapshot object type but accepts
        // one complete canonical line. Its gate is the Runner's kernel launch
        // authority (inside config::write_v1), never uid/file mode.
        #[cfg(all(feature = "full-os", feature = "v0303-cosmic-net-config"))]
        if self.process.snapshot_inode(descriptor)? == Some(super::netstatus::CONFIG_INODE) {
            let result = crate::network::config::write_v1(self.net_config_authority, bytes);
            if result.is_ok() {
                // Mirror only the accepted canonical proposal into the
                // protected RAMFS shadow inode. The ordinary config pathname
                // is virtual and never reaches this record.
                let config = crate::network::config::snapshot_v1().config;
                if crate::network::config::write_boot_record(fs, config).is_err() {
                    crate::log(b"NETCFG_BOOT_RECORD_WRITE_ERROR\n");
                }
                // Start the existing trusted checkpoint; storage progress is
                // driven by the foreground loop. No durability is claimed by
                // this write's successful byte count.
                if super::super::storage::start_checkpoint(fs).is_err() {
                    crate::log(b"NETCFG_PERSIST_UNAVAILABLE\n");
                }
            }
            return result;
        }
        #[cfg(feature = "full-os")]
        if self.process.is_snapshot(descriptor)? {
            return Err(Errno::Access);
        }
        let owner = self.process.backend_owner(descriptor)?;
        #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
        if let Some(raw) = self.process.inet_socket(descriptor)? {
            let result = crate::network::write(owner, raw, bytes);
            super::inet::observe();
            if result == Err(Errno::Pipe) {
                self.queue_signal(13, cyxia_posix::signal::Info::EMPTY, false)?;
            }
            return result;
        }
        if let Some(offset) = self.process.file_write_offset(fs, descriptor)?
            && self.process.file_write_len(offset, bytes.len()) == Err(Errno::Fbig)
        {
            self.queue_signal(25, cyxia_posix::signal::Info::EMPTY, false)?;
            return Err(Errno::Fbig);
        }
        if self.process.memfd(descriptor)?.is_some() {
            self.write_memfd(descriptor, bytes)
        } else if let Some(raw) = self.process.socket(descriptor)? {
            let result = super::unix::with(|s| s.write(owner, super::unix::handle(raw), bytes));
            if result == Err(Errno::Pipe) {
                self.queue_signal(13, cyxia_posix::signal::Info::EMPTY, false)?;
            }
            result
        } else if self.process.pipe(descriptor)?.is_some() {
            self.pipe_write(descriptor, bytes, bytes.len())
        } else if let Some(raw) = self.process.pty(descriptor)? {
            super::pty::with(|p| p.write_at(owner, raw, bytes, super::now()))
        } else {
            self.process.write(fs, &mut Output, descriptor, bytes)
        }
    }
    /// Stage at most the native file capacity before the single RAMFS write.
    /// Keep this frame out of linux_syscall(): only regular file writes pay
    /// the 4 KiB (legacy) or 8 KiB (full-os) stack cost. The caller prevalidates
    /// the entire requested user range, including any suffix beyond capacity.
    /// The existing write path retains append, FSIZE, AI admission and atomic
    /// pre-copy failure behavior; socket and pipe short I/O are unaffected.
    #[inline(never)]
    fn ramfs_write_from_user(
        &mut self,
        fs: &mut FileSystem,
        descriptor: i32,
        address: u64,
        requested: usize,
    ) -> Result<usize, Errno> {
        let mut data = [0u8; cyxia_ai_fs::FILE_BYTES];
        let copied = requested.min(data.len());
        self.copy_from(address, &mut data[..copied])?;
        self.linux_write(fs, descriptor, &data[..copied])
    }
    fn pipe_write(
        &mut self,
        descriptor: i32,
        bytes: &[u8],
        requested: usize,
    ) -> Result<usize, Errno> {
        let raw = self.process.pipe(descriptor)?.ok_or(Errno::Badf)?;
        let owner = self.process.backend_owner(descriptor)?;
        let result = super::pipes::with(|p| p.write_prefix(owner, raw, bytes, requested));
        // write and writev preserve pipe atomicity here. Tee only the accepted
        // prefix, split at the serial transport's payload limit.
        if descriptor == 2 && self.tee_stderr && let Ok(n) = result {
            for chunk in bytes[..n].chunks(96) {
                super::super::log(chunk);
            }
        }
        if result == Err(Errno::Pipe) {
            self.queue_signal(
                13,
                cyxia_posix::signal::Info {
                    sender_pid: self.status.pid,
                    ..cyxia_posix::signal::Info::EMPTY
                },
                false,
            )?;
        }
        result
    }
    fn linux_close(&mut self, fs: &mut FileSystem, descriptor: i32) -> Result<(), Errno> {
        let released = self.process.close(fs, descriptor)?;
        super::objects::release(fs, released)
    }
    fn install_socket(&mut self, fs: &mut FileSystem, raw: u64, flags: u32) -> Result<i32, Errno> {
        match self.process.install_socket(raw, flags) {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = super::unix::close(fs, self.status.pid, raw);
                Err(error)
            }
        }
    }
    fn vector_io(
        &mut self,
        fs: &mut FileSystem,
        descriptor: i32,
        vector_address: u64,
        vector_count: u64,
        writing: bool,
    ) -> Result<u64, Errno> {
        // Validate every vector before the first side effect.
        let vectors = usize::try_from(vector_count)
            .ok()
            .filter(|n| *n <= 16)
            .ok_or(Errno::Inval)?;
        let mut encoded = [0u8; 256];
        self.copy_from(vector_address, &mut encoded[..vectors * 16])?;
        let mut total = 0usize;
        for vector in encoded[..vectors * 16].chunks_exact(16) {
            let address = u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
            let n = count(u64::from_le_bytes(
                vector[8..].try_into().map_err(|_| Errno::Inval)?,
            ))?;
            self.validate(address, n, !writing)?;
            total = total
                .checked_add(n)
                .filter(|n| *n <= isize::MAX as usize)
                .ok_or(Errno::Inval)?;
        }
        let access = if writing {
            cyxia_posix::tty_job_control::Access::Write
        } else {
            cyxia_posix::tty_job_control::Access::Read
        };
        if total != 0
            && let Some(value) = self.pty_access(descriptor, access)?
        {
            return Ok(value);
        }
        let result =
            self.vector_io_validated(fs, descriptor, &encoded[..vectors * 16], total, writing);
        self.socket_wait(descriptor, writing, descriptor as u64, result)
    }

    fn vector_io_validated(
        &mut self,
        fs: &mut FileSystem,
        descriptor: i32,
        encoded: &[u8],
        total: usize,
        writing: bool,
    ) -> Result<usize, Errno> {
        let mut bytes = [0u8; 1024];
        if self.process.pty(descriptor)?.is_some() {
            // One terminal readv is one line-discipline read. VMIN applies to
            // the complete request, not independently to each short iovec.
            let capacity = total.min(bytes.len());
            let mut copied = 0;
            if writing {
                for vector in encoded.chunks_exact(16) {
                    let address =
                        u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
                    let size = count(u64::from_le_bytes(
                        vector[8..].try_into().map_err(|_| Errno::Inval)?,
                    ))?
                    .min(capacity - copied);
                    self.copy_from(address, &mut bytes[copied..copied + size])?;
                    copied += size;
                    if copied == capacity {
                        break;
                    }
                }
                return self.linux_write(fs, descriptor, &bytes[..copied]);
            }
            let n = self.linux_read(fs, descriptor, &mut bytes[..capacity])?;
            for vector in encoded.chunks_exact(16) {
                let address = u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
                let size = count(u64::from_le_bytes(
                    vector[8..].try_into().map_err(|_| Errno::Inval)?,
                ))?
                .min(n - copied);
                self.copy_to(address, &bytes[copied..copied + size])?;
                copied += size;
                if copied == n {
                    break;
                }
            }
            return Ok(n);
        }
        if writing && self.process.pipe(descriptor)?.is_some() {
            // One writev of <= PIPE_BUF must remain atomic across all iovecs.
            let mut pipe_bytes = [0u8; cyxia_posix::pipe::PIPE_BUF];
            let mut copied = 0;
            for vector in encoded.chunks_exact(16) {
                let address = u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
                let n = count(u64::from_le_bytes(
                    vector[8..].try_into().map_err(|_| Errno::Inval)?,
                ))?
                .min(pipe_bytes.len() - copied);
                if n != 0 {
                    self.copy_from(address, &mut pipe_bytes[copied..copied + n])?;
                    copied += n;
                }
                if copied == pipe_bytes.len() {
                    break;
                }
            }
            return self.pipe_write(descriptor, &pipe_bytes[..copied], total);
        }
        // eventfd read_iter scatters one u64; legacy writev invokes a separate
        // exact-eight-byte write for each vector, with normal partial success.
        if self.process.is_eventfd(descriptor)? || self.process.is_timerfd(descriptor)? {
            if total == 0 {
                return Ok(0);
            }
            if writing {
                if self.process.is_timerfd(descriptor)? {
                    return Err(Errno::Inval);
                }
                let mut done = 0;
                for vector in encoded.chunks_exact(16) {
                    let address =
                        u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
                    let n = count(u64::from_le_bytes(
                        vector[8..].try_into().map_err(|_| Errno::Inval)?,
                    ))?;
                    if n == 0 && done > 0 {
                        continue;
                    }
                    let result = if n == 8 {
                        self.copy_from(address, &mut bytes[..8])?;
                        self.linux_write(fs, descriptor, &bytes[..8])
                    } else {
                        Err(Errno::Inval)
                    };
                    match result {
                        Ok(n) => done += n,
                        Err(_) if done > 0 => break,
                        Err(e) => return Err(e),
                    }
                }
                return Ok(done);
            }
            if total < 8 {
                return Err(Errno::Inval);
            }
            let mut position = 0;
            self.linux_read(fs, descriptor, &mut bytes[..8])?;
            for vector in encoded.chunks_exact(16) {
                let address = u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
                let n = count(u64::from_le_bytes(
                    vector[8..].try_into().map_err(|_| Errno::Inval)?,
                ))?
                .min(8 - position);
                if n == 0 {
                    continue;
                }
                self.copy_to(address, &bytes[position..position + n])?;
                position += n;
                if position == 8 {
                    break;
                }
            }
            return Ok(8);
        }
        // Validate even when iovcnt=0; no bytes are consumed here.
        if writing {
            self.linux_write(fs, descriptor, &[])?;
        } else if !self.process.is_inotify(descriptor)? {
            self.linux_read(fs, descriptor, &mut [])?;
        }
        let mut done = 0usize;
        for vector in encoded.chunks_exact(16) {
            let address = u64::from_le_bytes(vector[..8].try_into().map_err(|_| Errno::Inval)?);
            let n = count(u64::from_le_bytes(
                vector[8..].try_into().map_err(|_| Errno::Inval)?,
            ))?;
            if n == 0 {
                continue;
            }
            let chunk = n.min(bytes.len());
            let result = if writing {
                self.copy_from(address, &mut bytes[..chunk])?;
                self.linux_write(fs, descriptor, &bytes[..chunk])
            } else {
                self.linux_read(fs, descriptor, &mut bytes[..chunk])
            };
            match result {
                Ok(written) => {
                    if !writing {
                        self.copy_to(address, &bytes[..written])?;
                    }
                    done += written;
                    if written < n {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(error) => return Err(error),
            }
            if done >= 1024 {
                break;
            }
        }
        Ok(done)
    }
    fn socket_address_capacity(&self, address: u64, length: u64) -> Result<usize, Errno> {
        let mut encoded = [0; 4];
        self.copy_from(length, &mut encoded)?;
        self.validate(length, 4, true)?;
        let capacity = u32::from_le_bytes(encoded) as usize;
        self.validate(address, capacity.min(110), true)?;
        Ok(capacity)
    }
    fn copy_socket_address(
        &mut self,
        address: u64,
        length: u64,
        capacity: usize,
        handle: u64,
        owner: u32,
        peer: bool,
    ) -> Result<(), Errno> {
        let (wire, len) =
            super::unix::inspect(|s| s.socket_name(owner, super::unix::handle(handle), peer))?;
        self.copy_to(address, &wire[..len.min(capacity)])?;
        self.copy_to(length, &(len as u32).to_le_bytes())
    }
    fn socket_address(
        &self,
        fs: &FileSystem,
        address: u64,
        len: u64,
        create: bool,
    ) -> Result<([u8; 108], usize), Errno> {
        let len = count(len)?;
        if !(3..=110).contains(&len) {
            return Err(Errno::Inval);
        }
        let mut bytes = [0u8; 110];
        self.copy_from(address, &mut bytes[..len])?;
        if bytes[..2] != [1, 0] {
            return Err(Errno::Inval);
        }
        let mut name = [0u8; 108];
        if bytes[2] == 0 {
            name[..len - 2].copy_from_slice(&bytes[2..len]);
            return Ok((name, len - 2));
        }
        let end = bytes[2..len]
            .iter()
            .position(|b| *b == 0)
            .map_or(len, |i| i + 2);
        let path = core::str::from_utf8(&bytes[2..end]).map_err(|_| Errno::Inval)?;
        let resolved = self.process.socket_path(fs, path, create)?;
        let path = resolved.as_str().as_bytes();
        name[..path.len()].copy_from_slice(path);
        Ok((name, path.len()))
    }
    pub(super) fn socket_wait(
        &mut self,
        descriptor: i32,
        write: bool,
        original_a: u64,
        result: Result<usize, Errno>,
    ) -> Result<u64, Errno> {
        if result == Err(Errno::Again)
            && self.descriptor_flags(descriptor)? & cyxia_posix::O_NONBLOCK == 0
        {
            let identity = self.process.description_identity(descriptor)?;
            let socket = self.process.socket(descriptor)?;
            self.thread.context.restart_syscall()?;
            self.thread.retry_syscall = true;
            self.thread.retry_descriptor = Some((descriptor, identity));
            let wait = if let Some(raw) = socket {
                super::Wait::Unix {
                    handle: raw,
                    descriptor,
                    write,
                }
            } else if self.process.is_timerfd(descriptor)? {
                super::Wait::TimerRead {
                    descriptor,
                    identity,
                }
            } else {
                super::Wait::Retry(super::now().saturating_add(1))
            };
            self.block(wait);
            return Ok(original_a); // Retry the identical syscall after identity validation.
        }
        self.thread.retry_syscall = false;
        self.thread.retry_descriptor = None;
        result.map(|n| n as u64)
    }
    pub(super) fn linux_syscall(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
    ) -> Result<u64, Errno> {
        let invocation = cyxia_posix::linux_abi::decode(
            crate::process_arch::IMAGE_ABI,
            self.thread.context.syscall_number(),
            self.thread.context.arguments(),
        )?;
        let call = invocation.call;
        if let Some(result) = self.linux_credentials(fs, call, invocation.args) {
            return result;
        }
        #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
        if let Some(result) = self.inet_syscall(call, invocation.args) {
            return result;
        }
        let [a, b, c, d, e, f] = invocation.args;
        let mut bytes = [0u8; 1024];
        match call {
            Call::ArchPrctl => match a {
                0x1002 => {
                    self.thread.context.set_tls(b)?;
                    Ok(0)
                }
                0x1003 => {
                    self.copy_to(b, &self.thread.context.tls().to_le_bytes())?;
                    Ok(0)
                }
                _ => Err(Errno::Inval),
            },
            Call::InotifyInit1 => self.process.inotify_init(fs, a as u32).map(|fd| fd as u64),
            Call::InotifyAddWatch => {
                let mut path = [0u8; 96];
                let n = self.path(b, &mut path)?;
                self.process
                    .inotify_add_watch(
                        fs,
                        fd(a)?,
                        core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?,
                        c as u32,
                    )
                    .map(|wd| wd as u64)
            }
            Call::InotifyRmWatch => self
                .process
                .inotify_rm_watch(fs, fd(a)?, b as i32)
                .map(|()| 0),
            Call::EpollCreate1 => self
                .process
                .epoll_create(u32::try_from(a).map_err(|_| Errno::Inval)?)
                .map(|fd| fd as u64),
            Call::EpollCtl => self.epoll_control(a, b, c, d),
            Call::Flock => self.flock(a, b),
            Call::Fsync | Call::Fdatasync => self.sync_file(fs, a),
            Call::EpollPwait => self.epoll_wait(a, b, c, d, e, f),
            Call::TimerfdCreate => self
                .process
                .timerfd_create(a as i32, u32::try_from(b).map_err(|_| Errno::Inval)?)
                .map(|fd| fd as u64),
            Call::TimerfdSettime => self.timerfd_settime(a, b, c, d),
            Call::TimerfdGettime => self.timerfd_gettime(a, b),
            Call::Getitimer => self.get_itimer(a, b),
            Call::Setitimer => self.set_itimer(a, b, c),
            Call::Sendmsg | Call::Recvmsg => {
                self.socket_message(fs, a, b, c, call == Call::Sendmsg)
            }
            Call::Spawn => self.request_spawn(a),
            Call::Execve => self.request_exec(a, b, c),
            Call::CheckpointStart => super::super::storage::start_checkpoint(fs),
            Call::CheckpointPoll => super::super::storage::checkpoint_complete(a),
            Call::Wait4 => self.request_wait(a, b, c, d),
            Call::Getppid => Ok(self.status.parent_pid as u64),
            Call::Eventfd2 => self
                .process
                .eventfd(a as u32, u32::try_from(b).map_err(|_| Errno::Inval)?)
                .map(|v| v as u64),
            Call::Pipe2 => {
                let flags = u32::try_from(b).map_err(|_| Errno::Inval)?;
                if flags & !(cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC) != 0 {
                    return Err(Errno::Inval);
                }
                self.validate(a, 8, true)?;
                let handles = super::pipes::pair(self.status.pid)?;
                for handle in handles {
                    super::pipes::with(|p| {
                        p.set_flags(self.status.pid, handle, flags & !cyxia_posix::O_CLOEXEC)
                    })?;
                }
                let descriptors = match self.process.install_pipe(handles, flags) {
                    Ok(fds) => fds,
                    Err(error) => {
                        for handle in handles {
                            super::pipes::with(|p| p.close(self.status.pid, handle))?;
                        }
                        return Err(error);
                    }
                };
                bytes[..4].copy_from_slice(&descriptors[0].to_le_bytes());
                bytes[4..8].copy_from_slice(&descriptors[1].to_le_bytes());
                self.copy_to(a, &bytes[..8])?;
                Ok(0)
            }
            Call::Getdents64 => {
                let size = count(c)?.min(bytes.len());
                self.validate(b, size, true)?;
                let n = self
                    .process
                    .getdents(fs, fd(a)?, super::ROOT_FILES, &mut bytes[..size])?;
                self.copy_to(b, &bytes[..n])?;
                Ok(n as u64)
            }
            Call::Getcwd => {
                let capacity = count(b)?.min(bytes.len());
                self.validate(a, capacity, true)?;
                let n = self.process.getcwd(&mut bytes[..capacity])?;
                self.copy_to(a, &bytes[..n])?;
                Ok(n as u64)
            }
            Call::Chdir => {
                let mut path = [0u8; 96];
                let n = self.path(a, &mut path)?;
                self.process.chdir(
                    fs,
                    core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?,
                )?;
                Ok(0)
            }
            Call::Futex => self.futex(a, b, c, d, e, f),
            Call::Fork => self.request_fork(),
            // musl on AArch64 implements fork with clone(SIGCHLD, 0). With
            // no CLONE_* flags the unused TID/TLS arguments are ignored, just
            // as they are by Linux; raw two-argument wrappers need not clear
            // the other syscall registers.
            Call::Clone if a == 17 && b == 0 => self.request_fork(),
            Call::Clone => self.clone_thread(a, b, c, d, e),
            Call::Renameat => self.rename_at(fs, a as i32, b, c as i32, d, 0),
            Call::Renameat2 => self.rename_at(fs, a as i32, b, c as i32, d, e),
            Call::Uname => {
                let mut fields = [0u8; 390];
                for (field, value) in fields.chunks_exact_mut(65).zip([
                    "CyxiaOS",
                    "cyxia",
                    "0.1",
                    crate::process_arch::KERNEL_DESCRIPTION,
                    crate::process_arch::MACHINE,
                    "",
                ]) {
                    field[..value.len()].copy_from_slice(value.as_bytes());
                }
                self.copy_to(a, &fields)?;
                Ok(0)
            }
            Call::Umask => Ok(self.process.umask(a as u16) as u64),
            Call::Getsockname | Call::Getpeername => {
                let handle = self.socket_handle(fd(a)?)?;
                let capacity = self.socket_address_capacity(b, c)?;
                self.copy_socket_address(
                    b,
                    c,
                    capacity,
                    handle,
                    self.process.backend_owner(fd(a)?)?,
                    call == Call::Getpeername,
                )?;
                Ok(0)
            }
            Call::Getsockopt => {
                let handle = self.socket_handle(fd(a)?)?;
                if b != 1 {
                    return Err(Errno::Noprotoopt);
                }
                self.copy_from(e, &mut bytes[..4])?;
                let capacity = u32::from_le_bytes(bytes[..4].try_into().expect("socklen")) as usize;
                self.validate(e, 4, true)?;
                let size = match c {
                    3 => {
                        bytes[..4].copy_from_slice(&1u32.to_le_bytes());
                        4
                    } // SOCK_STREAM
                    4 => {
                        bytes[..4].fill(0);
                        4
                    } // synchronous connect has no pending error
                    7 | 8 => {
                        bytes[..4].copy_from_slice(
                            &(cyxia_posix::unix::BUFFER_BYTES as u32).to_le_bytes(),
                        );
                        4
                    }
                    17 => {
                        let capability_owner = self.process.backend_owner(fd(a)?)?;
                        let peer = super::unix::inspect(|s| {
                            s.peer_credentials(capability_owner, super::unix::handle(handle))
                        })?;
                        bytes[..4].copy_from_slice(&peer.pid.to_le_bytes());
                        bytes[4..8].copy_from_slice(&peer.uid.to_le_bytes());
                        bytes[8..12].copy_from_slice(&peer.gid.to_le_bytes());
                        12
                    }
                    // Optional features such as SO_PEERPIDFD must report an
                    // unsupported option, not an unimplemented syscall.
                    _ => return Err(Errno::Noprotoopt),
                };
                let size = capacity.min(size);
                self.validate(d, size, true)?;
                self.copy_to(d, &bytes[..size])?;
                self.copy_to(e, &(size as u32).to_le_bytes())?;
                Ok(0)
            }
            Call::Shutdown => {
                let handle = self.socket_handle(fd(a)?)?;
                let owner = self.process.backend_owner(fd(a)?)?;
                super::unix::shutdown(fs, owner, handle, b)?;
                Ok(0)
            }
            Call::Setsockopt => {
                self.socket_handle(fd(a)?)?;
                // SO_REUSEADDR has no effect on pathname AF_UNIX sockets.
                if b != 1 || c != 2 {
                    return Err(Errno::Noprotoopt);
                }
                if e != 4 {
                    return Err(Errno::Nosys);
                }
                self.copy_from(d, &mut bytes[..4])?;
                Ok(0)
            }
            Call::Symlinkat => self.symlink_at(fs, a, b as i32, c),
            Call::Readlinkat => self.readlink_at(fs, a as i32, b, c, d),
            Call::Newfstatat => {
                // AT_NO_AUTOMOUNT is a real no-op: this namespace has no
                // automount points. GLib passes it when falling back from statx.
                if d & !(0x100 | 0x800 | 0x1000) != 0 {
                    return Err(Errno::Inval);
                }
                let mut path = [0u8; 96];
                let n = self.path(b, &mut path)?;
                if n == 0 && d & 0x1000 != 0 {
                    if a as i32 != -100 {
                        return self.copy_stat(c, self.descriptor_stat(fs, fd(a)?)?);
                    }
                    return self.copy_stat(c, self.process.stat_empty_at(fs, a as i32)?);
                }
                let path = core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?;
                if let Some(result) = self.descriptor_path_stat(fs, path, d & 0x100 == 0) {
                    return self.copy_stat(c, result?);
                }
                let resolved =
                    self.process
                        .path_at_with_follow(fs, a as i32, path, d & 0x100 == 0)?;
                if let Some(result) =
                    self.descriptor_path_stat(fs, resolved.as_str(), d & 0x100 == 0)
                {
                    return self.copy_stat(c, result?);
                }
                self.copy_stat(c, self.resolved_stat(fs, resolved)?)
            }
            Call::Fstat => self.copy_stat(b, self.descriptor_stat(fs, fd(a)?)?),
            Call::Ftruncate => {
                #[cfg(feature = "full-os")]
                if self.process.is_snapshot(fd(a)?)? {
                    return Err(Errno::Access);
                }
                self.memfd_resize(fd(a)?, b)
            }
            Call::MemfdCreate => self.memfd_create(a, b),
            Call::Sigaltstack => self.signal_stack(a, b),
            Call::RtSigaction => self.signal_action(a, b, c, d),
            Call::RtSigpending => {
                let pending = cyxia_posix::linux_abi::encode_sigpending(
                    &self.thread.signals,
                    &self.threads.shared.pending,
                    b,
                )?;
                self.copy_to(a, &pending)?;
                Ok(0)
            }
            Call::RtSigprocmask => self.signal_mask(a, b, c, d),
            Call::RtSigreturn => match self.signal_return() {
                Ok(value) => Ok(value),
                Err(_) => {
                    self.finish(fs, ledger, ipc, UserState::Fault, 139);
                    Ok(0)
                }
            },
            Call::Kill | Call::Tkill | Call::Tgkill => self.send_signal(call, a, b, c),
            Call::Setsid => {
                self.request_process_identity(super::process_groups::Operation::NewSession)
            }
            Call::Setpgid => {
                // pid_t is signed 32-bit in both admitted Linux ABIs.
                self.request_process_identity(super::process_groups::Operation::Set {
                    pid: a as i32,
                    group: b as i32,
                })
            }
            Call::Getpgid => {
                self.request_process_identity(super::process_groups::Operation::Group(a as i32))
            }
            Call::Getsid => {
                self.request_process_identity(super::process_groups::Operation::Session(a as i32))
            }
            Call::Ppoll | Call::Poll => {
                let count = count(b)?;
                if count > self.process.fd_limit() {
                    return Err(Errno::Inval);
                }
                let until = if call == Call::Poll {
                    if (c as i32) < 0 {
                        u64::MAX
                    } else {
                        super::now()
                            .saturating_add(u64::from(c as u32))
                            .saturating_add(u64::from(c != 0))
                    }
                } else if c == 0 {
                    u64::MAX
                } else {
                    self.relative_deadline(c)?
                };
                let temporary = if call == Call::Ppoll && d != 0 {
                    // This is the kernel ABI size, not libc's larger sigset_t.
                    if e != 8 {
                        return Err(Errno::Inval);
                    }
                    let mut mask = [0; 8];
                    self.copy_from(d, &mut mask)?;
                    Some(u64::from_le_bytes(mask))
                } else {
                    None
                };
                // Preflight every user region before changing the live mask.
                // CPU0 serializes this switch with readiness registration and
                // process-pending transfer, closing the signal/unblock gap.
                self.validate(a, count * 8, false)?;
                self.validate(a, count * 8, true)?;
                if self.thread.poll_saved_mask.is_some() {
                    return Err(Errno::Busy);
                }
                if let Some(mask) = temporary {
                    self.thread.poll_saved_mask = Some(self.thread.signals.mask());
                    self.thread.signals.set_mask(mask);
                }
                let result = (|| {
                    let waiting_slot = (super::now() < until).then_some(0);
                    self.thread.poll_snapshot.invalidate();
                    let ready = self.poll_result(a, count, waiting_slot)?;
                    if ready == 0 && super::now() < until {
                        self.block(super::Wait::Poll {
                            address: a,
                            count,
                            until,
                        });
                    }
                    Ok(ready as u64)
                })();
                if result.is_err() || self.thread.waiting.is_none() {
                    self.thread.restore_poll_mask();
                }
                // A blocked ppoll retains the temporary mask. A signal wake
                // defers restoration to its handler frame; a normal wake uses
                // restore_poll_mask before making the context runnable.
                result
            }
            Call::Nanosleep => self.nanosleep(1, 0, a, b),
            Call::ClockNanosleep => self.nanosleep(a, b, c, d),
            Call::Dup => self.process.dup(fd(a)?).map(|n| n as u64),
            Call::Dup3 | Call::Dup2 => {
                let (old, new) = (fd(a)?, fd(b)?);
                let c = if call == Call::Dup2 { 0 } else { c };
                if old == new && call == Call::Dup2 {
                    self.process.flags(old)?;
                    return Ok(old as u64);
                }
                if old == new || c & !(cyxia_posix::O_CLOEXEC as u64) != 0 {
                    return Err(Errno::Inval);
                }
                self.process.flags(old)?;
                if new as usize >= self.process.fd_limit() {
                    return Err(Errno::Badf);
                }
                if self.process.flags(new).is_ok() {
                    self.linux_close(fs, new)?;
                }
                let (_, released) = self.process.dup2(fs, old, new)?;
                super::objects::release(fs, released)?;
                self.process.set_close_on_exec(new, c != 0)?;
                Ok(new as u64)
            }
            Call::Fcntl => match b {
                0 | 1030 => self
                    .process
                    .dup_from(
                        fd(a)?,
                        i32::try_from(c).map_err(|_| Errno::Inval)?,
                        b == 1030,
                    )
                    .map(|n| n as u64),
                1 => self.process.close_on_exec(fd(a)?).map(u64::from),
                2 if c <= 1 => self.process.set_close_on_exec(fd(a)?, c != 0).map(|_| 0),
                3 => self.descriptor_flags(fd(a)?).map(|flags| {
                    cyxia_posix::linux_abi::encode_open_flags(crate::process_arch::IMAGE_ABI, flags)
                }),
                4 => self
                    .set_descriptor_flags(
                        fd(a)?,
                        cyxia_posix::linux_abi::decode_open_flags(
                            crate::process_arch::IMAGE_ABI,
                            c,
                        )? as u32,
                    )
                    .map(|_| 0),
                1032 if self.process.pipe(fd(a)?)?.is_some() => {
                    Ok(cyxia_posix::pipe::CAPACITY as u64)
                }
                1033 | 1034 => self.memfd_control(fd(a)?, b, c),
                _ => Err(Errno::Inval),
            },
            Call::Socket | Call::Socketpair => {
                let flags = u32::try_from(b).map_err(|_| Errno::Inval)?;
                if a != 1
                    || c != 0
                    || flags & !(1 | cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC) != 0
                    || flags & 1 == 0
                {
                    return Err(Errno::Nosys);
                }
                let flags = flags & !1;
                if call == Call::Socket {
                    let handle = super::unix::admit(1, 0, 0, |s| {
                        s.socket_with_credentials(
                            self.status.pid,
                            self.process.credentials().peer(self.status.pid),
                        )
                    })?;
                    self.install_socket(fs, handle.raw(), flags)
                        .map(|n| n as u64)
                } else {
                    self.validate(d, 8, true)?;
                    let handles = super::unix::admit(2, 1, 0, |s| {
                        s.socketpair_with_credentials(
                            self.status.pid,
                            self.process.credentials().peer(self.status.pid),
                        )
                    })?;
                    let left = match self.install_socket(fs, handles[0].raw(), flags) {
                        Ok(fd) => fd,
                        Err(error) => {
                            let _ = super::unix::close(fs, self.status.pid, handles[1].raw());
                            return Err(error);
                        }
                    };
                    let right = match self.install_socket(fs, handles[1].raw(), flags) {
                        Ok(fd) => fd,
                        Err(error) => {
                            self.linux_close(fs, left)?;
                            return Err(error);
                        }
                    };
                    bytes[..4].copy_from_slice(&left.to_le_bytes());
                    bytes[4..8].copy_from_slice(&right.to_le_bytes());
                    self.copy_to(d, &bytes[..8])?;
                    Ok(0)
                }
            }
            Call::Bind | Call::Connect => {
                let raw = self.socket_handle(fd(a)?)?;
                let owner = self.process.backend_owner(fd(a)?)?;
                let binding = call == Call::Bind;
                let (path, len) = self.socket_address(fs, b, c, binding)?;
                if binding {
                    let umask = self.process.current_umask();
                    let (uid, gid) = if path[0] == 0 {
                        (
                            self.process.credentials().fsuid(),
                            self.process.credentials().fsgid(),
                        )
                    } else {
                        let text = core::str::from_utf8(&path[..len]).map_err(|_| Errno::Inval)?;
                        let resolved = cyxia_ai_fs::Path::resolve(cyxia_ai_fs::Path::ROOT, text)?;
                        let (_, uid, gid) =
                            self.process
                                .creation_owner(fs, resolved, 0o777 & !umask, false)?;
                        (uid, gid)
                    };
                    super::unix::admit(0, 0, 1, |s| {
                        s.bind_owned(
                            owner,
                            super::unix::handle(raw),
                            &path[..len],
                            umask,
                            uid,
                            gid,
                        )
                    })?;
                } else {
                    super::unix::admit(1, 1, 0, |s| {
                        s.connect_with_credentials(
                            owner,
                            super::unix::handle(raw),
                            &path[..len],
                            self.status.pid,
                            self.process.credentials(),
                        )
                    })?;
                }
                Ok(0)
            }
            Call::Listen => {
                let raw = self.socket_handle(fd(a)?)?;
                let owner = self.process.backend_owner(fd(a)?)?;
                // Linux clamps large backlog values; zero still permits a pending connection.
                super::unix::with(|s| {
                    s.listen_with_credentials(
                        owner,
                        super::unix::handle(raw),
                        cyxia_posix::unix::linux_listen_backlog(b),
                        self.process.credentials().peer(self.status.pid),
                    )
                })?;
                Ok(0)
            }
            Call::Accept | Call::Accept4 => {
                let flags = if call == Call::Accept4 {
                    u32::try_from(d).map_err(|_| Errno::Inval)?
                } else {
                    0
                };
                if flags & !(cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC) != 0 {
                    return Err(Errno::Inval);
                }
                let raw = self.socket_handle(fd(a)?)?;
                let owner = self.process.backend_owner(fd(a)?)?;
                let capacity = if b != 0 {
                    self.socket_address_capacity(b, c)?
                } else {
                    0
                };
                match super::unix::with(|s| {
                    s.accept_for(owner, super::unix::handle(raw), self.status.pid)
                }) {
                    Ok(handle) => {
                        if b != 0 {
                            self.copy_socket_address(
                                b,
                                c,
                                capacity,
                                handle.raw(),
                                self.status.pid,
                                true,
                            )?;
                        }
                        self.install_socket(fs, handle.raw(), flags)
                            .map(|n| n as u64)
                    }
                    Err(error) => self.socket_wait(fd(a)?, false, a, Err(error)),
                }
            }
            // Explicit CyxiaOS extensions used by the native X.Org DDX. These
            // numbers are deliberately separate from the Linux syscall ABI.
            #[cfg(feature = "graphics")]
            Call::DisplayInfo => {
                let (width, height) = super::super::graphics::info().map_err(display_error)?;
                let fields = [width, height, width * 4, 1, 65536, 1];
                for (field, chunk) in fields.iter().zip(bytes[..24].chunks_exact_mut(4)) {
                    chunk.copy_from_slice(&field.to_le_bytes());
                }
                self.copy_to(a, &bytes[..24])?;
                Ok(0)
            }
            #[cfg(feature = "graphics")]
            Call::DisplayBlit => {
                let (x, y, width, height) = (count(a)?, count(b)?, count(c)?, count(d)?);
                let n = width
                    .checked_mul(height)
                    .filter(|n| *n > 0 && *n <= 16384)
                    .ok_or(Errno::Inval)?;
                if f != (n * 4) as u64 {
                    return Err(Errno::Inval);
                }
                // CPU0 foreground serializes these calls; IRQs never access
                // DRAW. The display service copies into its own pending buffer
                // before returning; it retains no reference to this buffer.
                let pixels = unsafe { &mut *core::ptr::addr_of_mut!(DRAW) };
                // copy_from validates the whole user range before copying its page
                // fragments. Every bit pattern is valid for the initialized u32 slot.
                let raw = unsafe {
                    core::slice::from_raw_parts_mut(pixels.as_mut_ptr().cast::<u8>(), n * 4)
                };
                self.copy_from(e, raw)?;
                #[cfg(target_endian = "big")]
                for pixel in &mut pixels[..n] {
                    *pixel = u32::from_le(*pixel);
                }
                super::super::graphics::begin_blit(
                    self.status.pid,
                    x,
                    y,
                    width,
                    height,
                    &pixels[..n],
                )
                .map_err(display_error)?;
                self.block(super::Wait::Display);
                Ok(0)
            }
            #[cfg(feature = "graphics")]
            Call::InputRead => {
                let count = count(b)?;
                if count == 0 || count > 32 {
                    return Err(Errno::Inval);
                }
                self.validate(a, count * 8, true)?;
                let mut events = [cyxia_driver_virtio::InputEvent {
                    kind: 0,
                    code: 0,
                    value: 0,
                }; 32];
                let n = super::super::graphics::read_events(&mut events[..count])
                    .map_err(display_error)?;
                for (event, chunk) in events[..n].iter().zip(bytes.chunks_exact_mut(8)) {
                    chunk[..2].copy_from_slice(&event.kind.to_le_bytes());
                    chunk[2..4].copy_from_slice(&event.code.to_le_bytes());
                    chunk[4..8].copy_from_slice(&event.value.to_le_bytes());
                }
                self.copy_to(a, &bytes[..n * 8])?;
                Ok(n as u64)
            }
            #[cfg(feature = "graphics")]
            Call::InputState => {
                self.validate(a, 96, true)?;
                let mut keys = [0u8; 96];
                super::super::graphics::key_state(&mut keys);
                self.copy_to(a, &keys)?;
                Ok(0)
            }
            #[cfg(not(feature = "graphics"))]
            Call::DisplayInfo | Call::DisplayBlit | Call::InputRead | Call::InputState => {
                Err(Errno::Nodev)
            }
            Call::Openat => {
                // openat resolves relative names against a real directory FD.
                let mut path = [0u8; 96];
                let n = self.path(b, &mut path)?;
                let path = core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?;
                let flags = u32::try_from(c).map_err(|_| Errno::Inval)?;
                if let Some(result) = self.descriptor_path_open(fs, path, flags) {
                    return result.map(|fd| fd as u64);
                }
                // ISA flags were decoded at the syscall boundary; unknown
                // internal flags remain rejected by the existing file policy.
                let follow = flags & cyxia_posix::O_NOFOLLOW == 0
                    && flags & (cyxia_posix::O_CREAT | cyxia_posix::O_EXCL)
                        != cyxia_posix::O_CREAT | cyxia_posix::O_EXCL;
                let resolved = self
                    .process
                    .path_at_with_follow(fs, a as i32, path, follow)?;
                // Intercept the virtual file before any RAMFS open/resolve
                // effect: each open stores its own immutable snapshot bytes.
                #[cfg(feature = "full-os")]
                if super::netstatus::is_status(resolved.as_str()) {
                    let snapshot = super::netstatus::snapshot();
                    return self
                        .process
                        .open_snapshot(
                            super::netstatus::STATUS_INODE,
                            &snapshot.bytes[..snapshot.len],
                            flags,
                        )
                        .map(|fd| fd as u64);
                }
                #[cfg(feature = "full-os")]
                if super::netstatus::is_dns(resolved.as_str()) {
                    let snapshot = super::netstatus::dns_snapshot();
                    return self
                        .process
                        .open_snapshot(
                            super::netstatus::DNS_INODE,
                            &snapshot.bytes[..snapshot.len],
                            flags,
                        )
                        .map(|fd| fd as u64);
                }
                // Same per-open immutable bytes, but a write-capable open is
                // allowed; the write hook above enforces the launch authority.
                #[cfg(all(feature = "full-os", feature = "v0303-cosmic-net-config"))]
                if super::netstatus::is_config(resolved.as_str()) {
                    let snapshot = super::netstatus::config_snapshot();
                    return self
                        .process
                        .open_config_snapshot(
                            super::netstatus::CONFIG_INODE,
                            &snapshot.bytes[..snapshot.len],
                            flags,
                        )
                        .map(|fd| fd as u64);
                }
                if self.process.is_global_root() && super::pty::device_path(resolved.as_str()) {
                    return self.pty_open(resolved.as_str(), flags).map(|fd| fd as u64);
                }
                if let Some(result) = self.descriptor_path_open(fs, resolved.as_str(), flags) {
                    return result.map(|fd| fd as u64);
                }
                if let Some((inode, bytes)) = self.readonly_asset(resolved) {
                    return self
                        .process
                        .open_readonly_mode(inode, bytes, flags, Self::asset_mode(resolved))
                        .map(|fd| fd as u64);
                }
                match super::unix::inspect(|s| s.pathname_stat(resolved.as_str().as_bytes())) {
                    Ok(_) => {
                        // A socket's directory entry cannot be opened as a
                        // regular file or replaced by O_CREAT in the RAMFS.
                        if flags & (cyxia_posix::O_CREAT | cyxia_posix::O_EXCL)
                            == cyxia_posix::O_CREAT | cyxia_posix::O_EXCL
                        {
                            return Err(Errno::Exist);
                        }
                        return Err(if flags & cyxia_posix::O_DIRECTORY != 0 {
                            Errno::Notdir
                        } else {
                            Errno::Nxio
                        });
                    }
                    Err(Errno::Noent) => {}
                    Err(error) => return Err(error),
                }
                self.process
                    .open_resolved(fs, resolved, flags, d as u16)
                    .map(|fd| fd as u64)
            }
            Call::Mkdirat | Call::Unlinkat => {
                let mut bytes = [0u8; cyxia_ai_fs::PATH_BYTES];
                let n = self.path(b, &mut bytes)?;
                let path = core::str::from_utf8(&bytes[..n]).map_err(|_| Errno::Inval)?;
                if call == Call::Unlinkat && c != 0 && c != 0x200 {
                    return Err(Errno::Inval);
                }
                if cyxia_posix::devfd::reserved(path) {
                    return Err(Errno::Rofs);
                }
                let directory = call == Call::Mkdirat || c == 0x200;
                if call == Call::Unlinkat
                    && c == 0x200
                    && path.rsplit('/').find(|part| !part.is_empty()) == Some(".")
                {
                    return Err(Errno::Inval);
                }
                // Directory creation/removal acts on a final link itself,
                // including a name ending in '/'; never remove its target.
                let trimmed = path.trim_end_matches('/');
                let lookup = if directory && !trimmed.is_empty() {
                    trimmed
                } else {
                    path
                };
                let resolved = self
                    .process
                    .path_at_with_follow(fs, a as i32, lookup, false)?;
                if cyxia_posix::devfd::reserved(resolved.as_str()) {
                    return Err(Errno::Rofs);
                }
                // mkdir/unlink/rmdir on the virtual path or its directory
                // chain is EROFS (never EEXIST/ENOENT fall-through).
                #[cfg(feature = "full-os")]
                if super::netstatus::is_protected(resolved.as_str()) {
                    return Err(Errno::Rofs);
                }
                if self.readonly_asset(resolved).is_some() {
                    return Err(if call == Call::Mkdirat {
                        Errno::Exist
                    } else {
                        Errno::Rofs
                    });
                }
                if call == Call::Mkdirat {
                    match super::unix::inspect(|s| s.pathname_stat(resolved.as_str().as_bytes())) {
                        Ok(_) => return Err(Errno::Exist),
                        Err(Errno::Noent) => {}
                        Err(error) => return Err(error),
                    }
                    self.process.mkdir_resolved(fs, resolved, c as u16)?;
                } else if c == 0x200 {
                    self.process.rmdir_resolved(fs, resolved)?;
                } else {
                    // Authorize and unlink the exact nofollow RAMFS entry first.
                    // ENOENT here has already checked parent write permission;
                    // only then may the separate socket namespace remove it.
                    match self.process.unlink_resolved(fs, resolved) {
                        Ok(()) => {}
                        Err(Errno::Noent) => {
                            let info = super::unix::inspect(|s| {
                                s.pathname_stat(resolved.as_str().as_bytes())
                            })?;
                            self.process.check_unlink_metadata(fs, resolved, info)?;
                            super::unix::with(|s| s.unlink(resolved.as_str().as_bytes()))?
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(0)
            }
            Call::Close => self.linux_close(fs, fd(a)?).map(|_| 0),
            Call::Lseek => {
                let descriptor = fd(a)?;
                let whence = u32::try_from(c).map_err(|_| Errno::Inval)?;
                if self.process.memfd(descriptor)?.is_some() {
                    self.seek_memfd(descriptor, b as i64, whence)
                } else {
                    self.process.lseek(fs, descriptor, b as i64, whence)
                }
            }
            Call::Read | Call::Recvfrom => {
                if call == Call::Recvfrom {
                    self.socket_handle(fd(a)?)?;
                    if d & !64 != 0 || e != 0 {
                        return Err(Errno::Nosys);
                    }
                }
                let n = count(c)?;
                self.validate(b, n, true)?;
                if n != 0
                    && let Some(value) =
                        self.pty_access(fd(a)?, cyxia_posix::tty_job_control::Access::Read)?
                {
                    return Ok(value);
                }
                let result = self.linux_read(fs, fd(a)?, &mut bytes[..n.min(1024)]);
                if let Ok(n) = result {
                    self.copy_to(b, &bytes[..n])?;
                }
                if call == Call::Recvfrom && d & 64 != 0 {
                    result.map(|n| n as u64)
                } else {
                    self.socket_wait(fd(a)?, false, a, result)
                }
            }
            Call::Pread64 | Call::Pwrite64 => {
                let writing = call == Call::Pwrite64;
                let descriptor = fd(a)?;
                let offset = usize::try_from(d as i64).map_err(|_| Errno::Inval)?;
                let requested = count(c)?;
                self.validate(b, requested, !writing)?;
                #[cfg(feature = "full-os")]
                if writing && self.process.is_snapshot(descriptor)? {
                    return Err(Errno::Access);
                }
                let size = requested.min(bytes.len());
                if writing {
                    self.copy_from(b, &mut bytes[..size])?;
                    self.write_memfd_at(descriptor, offset, &bytes[..size])
                        .map(|n| n as u64)
                } else {
                    let n = self.read_memfd_at(descriptor, offset, &mut bytes[..size])?;
                    self.copy_to(b, &bytes[..n])?;
                    Ok(n as u64)
                }
            }
            Call::Sendto => {
                // Connected AF_UNIX streams: Rust std's send(MSG_NOSIGNAL)
                // reaches sendto with no destination. Do not accept datagram
                // destinations or silently ignore unsupported message flags.
                const DONTWAIT: u64 = 0x40;
                const NOSIGNAL: u64 = 0x4000;
                if d & !(DONTWAIT | NOSIGNAL) != 0 || e != 0 {
                    return Err(Errno::Nosys);
                }
                let descriptor = fd(a)?;
                let handle = self.socket_handle(descriptor)?;
                let owner = self.process.backend_owner(descriptor)?;
                let requested = count(c)?;
                self.validate(b, requested, false)?;
                let copied = requested.min(bytes.len());
                self.copy_from(b, &mut bytes[..copied])?;
                let result = super::unix::with(|s| {
                    s.write(owner, super::unix::handle(handle), &bytes[..copied])
                });
                if result == Err(Errno::Pipe) && d & NOSIGNAL == 0 {
                    self.queue_signal(13, cyxia_posix::signal::Info::EMPTY, false)?;
                }
                if d & DONTWAIT != 0 {
                    result.map(|n| n as u64)
                } else {
                    self.socket_wait(descriptor, true, a, result)
                }
            }
            Call::Write => {
                let n = count(c)?;
                self.validate(b, n, false)?;
                let descriptor = fd(a)?;
                if n != 0
                    && let Some(value) =
                        self.pty_access(descriptor, cyxia_posix::tty_job_control::Access::Write)?
                {
                    return Ok(value);
                }
                if self.process.is_ramfs_file(descriptor)? {
                    let result = self.ramfs_write_from_user(fs, descriptor, b, n);
                    return self.socket_wait(descriptor, true, a, result);
                }
                if self.process.pipe(fd(a)?)?.is_some() {
                    let mut pipe_bytes = [0u8; cyxia_posix::pipe::PIPE_BUF];
                    let copied = n.min(pipe_bytes.len());
                    self.copy_from(b, &mut pipe_bytes[..copied])?;
                    let result = self.pipe_write(fd(a)?, &pipe_bytes[..copied], n);
                    return self.socket_wait(fd(a)?, true, a, result);
                }
                let n = n.min(1024);
                self.copy_from(b, &mut bytes[..n])?;
                let result = self.linux_write(fs, fd(a)?, &bytes[..n]);
                self.socket_wait(fd(a)?, true, a, result)
            }
            Call::Readv | Call::Writev => self.vector_io(fs, fd(a)?, b, c, call == Call::Writev),
            Call::Exit => {
                self.thread_exit(fs, ledger, ipc, (a & 255) as u32);
                Ok(0)
            }
            Call::ExitGroup => {
                self.finish(fs, ledger, ipc, UserState::Exited, (a & 255) as u32);
                Ok(0)
            }
            Call::SetTidAddress => {
                self.thread.clear_tid = a;
                Ok(self.thread.tid as u64)
            }
            Call::Getpid => Ok(self.status.pid as u64),
            Call::Gettid => Ok(self.thread.tid as u64),
            Call::SchedYield => Ok(0), // sched_yield; dispatch loop hands control back to AI.
            Call::Brk => Ok(0),        // No brk arena. musl's real allocator takes its mmap path.
            Call::Mmap => {
                let len = count(b)?;
                if d & 0x20 == 0 {
                    // Non-fixed bootfile snapshots or memfd mappings only.
                    // Immutable bootfiles may be shared read-only or private;
                    // private memfd copies still require complete sealing.
                    // The address remains a hint; each arena chooses its VA.
                    if !matches!(d, 1 | 2) || len == 0 || c > 3 {
                        return Err(Errno::Inval);
                    }
                    let descriptor = fd(e)?;
                    if let Some(bytes) = self.process.readonly_file(descriptor)? {
                        return self.map_readonly_file(bytes, f, len, c as u8, d == 1);
                    }
                    if c == 2 {
                        return Err(Errno::Inval);
                    }
                    if d == 2 {
                        return self.map_private_sealed(descriptor, f, len, c as u8);
                    }
                    return self.map_shared(descriptor, f, len, c as u8);
                }
                if len == 0
                    || c > 3
                    || c == 2
                    || d & !(0x22 | 0x4000 | 0x20000) != 0
                    || d & 0x22 != 0x22
                    || e as i64 != -1
                    || f != 0
                {
                    return Err(Errno::Inval);
                }
                let pages = len.checked_add(4095).ok_or(Errno::Nomem)? / 4096;
                // Linux MAP_STACK (0x20000) is a compatibility hint/no-op.
                // `a` is only a hint without MAP_FIXED; this arena chooses an
                // available VA, as permitted by mmap's non-fixed contract.
                let result = self.heap.allocate_protected(pages, c as u8);
                if result.is_err() {
                    super::super::log(b"MMAP_DENIED requested_pages,free_pages MECHANISM\n");
                    super::super::hex(pages as u64);
                    super::super::hex(self.heap.free() as u64);
                    let usage = self.heap.usage();
                    #[cfg(feature = "fusion-chromium-internet")]
                    {
                        crate::shell::report(
                            "MMAP_DENIED_PID_NEED_FREE",
                            self.status.pid as u64,
                            pages as u64,
                            self.heap.free() as u64,
                        );
                        crate::shell::report(
                            "MMAP_DENIED_USED_ALLOCS_LARGEST",
                            self.heap.used() as u64,
                            usage.allocations as u64,
                            usage.largest_free as u64,
                        );
                        self.heap.report_pool_free();
                    }
                    super::super::log(b"MMAP_USAGE used,peak,allocations,peak_allocations,largest_free MECHANISM\n");
                    for value in [
                        self.heap.used(),
                        usage.peak_pages,
                        usage.allocations,
                        usage.peak_allocations,
                        usage.largest_free,
                    ] {
                        super::super::hex(value as u64);
                    }
                }
                result
            }
            Call::Munmap => {
                let len = count(b)?;
                if len == 0 || !a.is_multiple_of(4096) {
                    return Err(Errno::Inval);
                }
                let pages = len.checked_add(4095).ok_or(Errno::Inval)? / 4096;
                if (super::shared_memory::BASE..super::shared_memory::END).contains(&a) {
                    return self.unmap_shared(a, pages).map(|_| 0);
                }
                // First-stage ABI explicitly supports whole allocations only.
                self.unmap_heap(a, pages).map(|_| 0)
            }
            Call::Mprotect => {
                if c > 7 {
                    return Err(Errno::Inval);
                }
                let len = count(b)?;
                if (super::shared_memory::BASE..super::shared_memory::END).contains(&a) {
                    self.protect_shared(a, len, c as u8)?;
                } else if (cyxia_posix::vm::BASE..cyxia_posix::vm::END).contains(&a) {
                    self.heap.protect(a, len, c as u8)?;
                } else {
                    self.executable.protect(a, len, c)?;
                }
                Ok(0)
            }
            Call::ClockGettime => {
                let ns = match a {
                    0 => super::super::clock::realtime_seconds()? * 1_000_000_000,
                    cyxia_posix::linux_abi::CLOCK_MONOTONIC => super::now_ns(),
                    _ => return Err(Errno::Inval),
                };
                self.copy_to(b, &cyxia_posix::linux_abi::encode_timespec(ns))?;
                Ok(0)
            }
            Call::ClockGetres => {
                let (sec, ns) = match a {
                    0 => {
                        super::super::clock::realtime_seconds()?;
                        (1u64, 0u64)
                    }
                    1 => (0, crate::process_arch::resolution_ns()),
                    _ => return Err(Errno::Inval),
                };
                if b != 0 {
                    bytes[..8].copy_from_slice(&sec.to_le_bytes());
                    bytes[8..16].copy_from_slice(&ns.to_le_bytes());
                    self.copy_to(b, &bytes[..16])?;
                }
                Ok(0)
            }
            Call::Gettimeofday => {
                if a != 0 {
                    let seconds = super::super::clock::realtime_seconds()?;
                    bytes[..8].copy_from_slice(&seconds.to_le_bytes());
                    bytes[8..16].fill(0);
                    self.copy_to(a, &bytes[..16])?;
                }
                if b != 0 {
                    self.copy_to(b, &[0u8; 8])?;
                }
                Ok(0)
            }
            Call::Getrandom => {
                if c & !1 != 0 {
                    return Err(Errno::Inval);
                }
                let len = count(b)?.min(256);
                self.validate(a, len, true)?;
                if len != 0 {
                    // GRND_NONBLOCK uses only completed real device bytes.
                    // GRND_INSECURE remains unsupported: a finite entropy pool
                    // cannot promise unlimited reads without seed waiting.
                    let n = super::super::entropy::read(&mut bytes[..len], c != 0)?;
                    self.copy_to(a, &bytes[..n])?;
                    return Ok(n as u64);
                }
                Ok(len as u64)
            }
            Call::Ioctl => {
                // Private to this test image and the immutable COSMIC dock
                // launcher. The applet can request only the fixed offline image.
                #[cfg(feature = "v0303-desktop-chrome-selftest")]
                if self.browser_button && a == 2 && b == 0x4359 && c == 0
                    && self.process.pipe(2)?.is_some()
                {
                    super::BROWSER_REQUEST.store(true, core::sync::atomic::Ordering::Release);
                    super::super::log(b"CHROMIUM_DOCK_ACTIVATE\n");
                    return Ok(0);
                }
                if b == 0x541b && self.process.is_inotify(fd(a)?)? {
                    self.validate(c, 4, true)?;
                    let pending = self.process.inotify_pending(fd(a)?)?;
                    self.copy_to(c, &(pending as u32).to_le_bytes())?;
                    Ok(0)
                } else if b == 0x5421 && self.process.socket(fd(a)?)?.is_some() {
                    self.copy_from(c, &mut bytes[..4])?;
                    self.process.set_socket_nonblocking(
                        fd(a)?,
                        i32::from_le_bytes(bytes[..4].try_into().map_err(|_| Errno::Inval)?),
                    )?;
                    Ok(0)
                } else if let Some(raw) = self.process.pty(fd(a)?)? {
                    self.pty_ioctl(fd(a)?, raw, self.process.backend_owner(fd(a)?)?, b, c)
                } else if b == 0x541b
                    && let Some(raw) = self.process.pipe(fd(a)?)?
                {
                    self.validate(c, 4, true)?;
                    let owner = self.process.backend_owner(fd(a)?)?;
                    let pending = super::pipes::inspect(|p| p.pending(owner, raw))?;
                    self.copy_to(c, &(pending as u32).to_le_bytes())?;
                    Ok(0)
                } else {
                    Err(Errno::Notty)
                }
            }
            _ => {
                super::super::log(b"LINUX_ABI_UNSUPPORTED MECHANISM\n");
                super::super::hex(self.thread.context.syscall_number());
                Err(Errno::Nosys)
            }
        }
    }
}
