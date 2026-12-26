//! Pre-publication handoff for authenticated Chromium launches. Data is
//! private to CPU0. No borrow of guest memory survives a scheduling point.
use super::{
    Data, FILES, Fd, Media, Process, Result, STREAM, browser_unix, ipc::RECEIVED, owner, report,
    wstream,
};
use cyxia_posix::unix::Handle;

// This marker is internal to the temporary Zygote table. close(2) clears
// it, so reopening the same signed path cannot substitute a new description.
const RECEIVED_SNAPSHOT: u64 = u64::MAX;

fn mojo_slot(pid: u64) -> usize {
    if pid == owner::CHILD || owner::renderer(pid) {
        RECEIVED[1] as usize
    } else {
        5
    }
}

fn snapshot_slot(pid: u64) -> usize {
    if pid == owner::NETWORK {
        104
    } else {
        RECEIVED[2] as usize
    }
}

fn inspect_files(media: &Media, data: &Data, fds: [u64; 4]) -> Result<u64> {
    let [mojo, snapshot, field, salt] = fds;
    let file = data.fd.get(mojo as usize).copied().flatten().ok_or(-9i64)?;
    if data.display[mojo as usize] || file.index != STREAM || file.flags & 3 != 2 {
        return Err(-13);
    }
    let peer = browser_unix::inspect(|pool| {
        pool.peer_credentials(data.owner.pid as u32, Handle::from_raw(file.pos))
            .map_err(|e| -(e as i64))
    })?;
    if peer.pid != owner::PID as u32 || peer.uid != owner::USER || peer.gid != owner::USER {
        return Err(-13);
    }
    if snapshot != 0 {
        let slot = snapshot as usize;
        let f = data.fd.get(slot).copied().flatten().ok_or(-9i64)?;
        if data.owner.pid == owner::CHILD && data.descriptions[slot] != RECEIVED_SNAPSHOT
            || !(super::ELFS..FILES).contains(&f.index)
            || f.flags & 3 != 0
            || data.display[slot]
            || media.name(f.index) != media.snapshot()?.path()
            || media.size(f.index) == 0
        {
            return Err(-13);
        }
    }
    wstream::check_files(data, [field, salt])?;
    Ok(file.pos)
}

// Four real descriptions are pinned before sendmsg returns. They remain
// unreachable by ordinary fd lookup until the Zygote takes the complete cmsg.
pub(super) struct Pending {
    files: [(Option<Fd>, u64); 4],
}

fn release_pending(data: &mut Data) -> Result<()> {
    let pending = data.fork.take().ok_or(-13i64)?;
    for (&dest, (fd, serial)) in RECEIVED[1..].iter().zip(pending.files) {
        let i = dest as usize;
        data.fd[i] = fd;
        data.descriptions[i] = serial;
    }
    Ok(())
}

pub(super) fn cancel_pending(data: &mut Data) -> Result<()> {
    if data.fork.is_some() {
        // Restore the reserved entries only for the normal close pass.
        release_pending(data)?;
    }
    Ok(())
}

fn grant(child: &mut Data, parent: &Data, files: [u64; 4]) -> Result<()> {
    let [mojo, snapshot, field, salt] = files;
    let dest = mojo_slot(child.owner.pid);
    let blob = snapshot_slot(child.owner.pid);
    if child.fd[dest].is_some() || (snapshot != 0 && child.fd[blob].is_some()) {
        return Err(-13);
    }
    let mut fd = parent.fd[mojo as usize].ok_or(-9i64)?;
    fd.flags &= !0x80000;
    let child_pid = child.owner.pid as u32;
    let sender = parent.owner.pid as u32;
    let creator = owner::PID as u32;
    let raw = Handle::from_raw(fd.pos);
    browser_unix::with(|pool| {
        if sender == creator {
            pool.share_pair_for_exec(creator, raw, child_pid)
        } else {
            pool.forward_pair_for_fork(creator, sender, raw, child_pid)
        }
        .map_err(|e| -(e as i64))
    })?;
    if let Err(error) = wstream::import_files(child, parent, [field, salt]) {
        browser_unix::close(child_pid, fd.pos).map_err(|_| -115i64)?;
        return Err(error);
    }
    if (matches!(child.owner.pid, owner::GRAPHICS | owner::NETWORK)
        || owner::renderer(child.owner.pid))
        && let Err(e) = wstream::pin_mojo(child, fd.pos)
    {
        let storage = wstream::abort_files(child);
        let socket = browser_unix::close(child_pid, fd.pos);
        storage.and(socket).map_err(|_| -115i64)?;
        return Err(e);
    }
    child.fd[dest] = Some(fd);
    if snapshot != 0 {
        if child.owner.pid == owner::CHILD {
            child.descriptions[blob] = RECEIVED_SNAPSHOT;
        }
        child.fd[blob] = parent.fd[snapshot as usize].map(|mut f| {
            f.flags &= !0x80000;
            f
        });
    }
    Ok(())
}

fn revoke(child: &mut Data) -> Result<()> {
    let fd = child.fd[mojo_slot(child.owner.pid)]
        .take()
        .filter(|f| f.index == STREAM)
        .ok_or(-115i64)?;
    if child.owner.pid != owner::GRAPHICS {
        let blob = snapshot_slot(child.owner.pid);
        child.fd[blob] = None;
        child.descriptions[blob] = 0;
    }
    let channel = wstream::close_stream(child, fd.pos);
    let storage = wstream::abort_files(child);
    channel.and(storage).map_err(|_| -115i64)
}

impl Process<'_> {
    pub(super) fn wayland_exec_plan<'a>(
        &self,
        message: &'a [u8; 4096],
    ) -> Result<owner::ExecPlan<'a>> {
        let root = self.vm.root();
        let launch = self.p.owner.inspect_launch(root, message)?;
        let mojo = inspect_files(self.m, self.p, launch.files)?;
        let plan = self.p.owner.exec_plan(root, message, mojo)?;
        if plan.role == 2 {
            self.ipc.check_renderer(&plan)?;
        } else if plan.role == 3 {
            self.ipc.check_network(&plan)?;
        }
        Ok(plan)
    }

    pub(super) fn install_wayland_exec(
        &mut self,
        plan: &owner::ExecPlan<'_>,
        child: &mut Data,
    ) -> Result<()> {
        if child.owner.pid != plan.pid
            || child.fd.iter().any(Option::is_some)
            || child.display.contains(&true)
            || inspect_files(self.m, self.p, plan.files)? != plan.mojo
        {
            return Err(-13);
        }
        let urandom = if plan.role == 2 {
            self.ipc.check_renderer(plan)?;
            Some(self.renderer_urandom()?)
        } else {
            if !self.p.owner.can_offer(self.vm.root()) {
                return Err(-13);
            }
            None
        };
        grant(child, self.p, plan.files)?;
        let result = (|| {
            if plan.role == 2 {
                self.ipc.install_renderer(plan)?;
                if let Some((slot, f)) = urandom {
                    child.fd[slot] = Some(f);
                }
            } else if plan.role == 3 {
                self.ipc.install_network(plan)?;
            }
            if plan.role == 2 {
                for (n, fd) in child.fd.iter().enumerate() {
                    if fd.is_some() || self.ipc.renderer_has(plan.pid, n) {
                        child.excluded[n] = false;
                    }
                }
            }
            child.owner.mark_installed(plan)
        })();
        if result.is_err() {
            self.abort_wayland_exec(child)?;
        }
        result
    }

    pub(super) fn abort_wayland_exec(&mut self, child: &mut Data) -> Result<()> {
        if !(matches!(child.owner.pid, owner::NETWORK | owner::GRAPHICS)
            || owner::renderer(child.owner.pid))
            || child.owner.mojo_handle().is_some()
        {
            return Err(-115);
        }
        if owner::renderer(child.owner.pid) {
            self.ipc.abort_renderer(child.owner.pid);
            for entry in &mut child.fd {
                if entry.is_some_and(|f| f.index == super::URANDOM) {
                    *entry = None;
                }
            }
        } else if child.owner.pid == owner::NETWORK {
            self.ipc.abort_network();
        }
        revoke(child)
    }

    pub(super) fn wayland_fork_message(
        &mut self,
        fd: u64,
        iov: u64,
        ctl: u64,
        len: u64,
    ) -> Result<u64> {
        if !self.p.owner.can_offer(self.vm.root()) || len != 36 || ctl == 0 {
            report(
                "V5_FORK_REJECT",
                len,
                u64::from(self.p.owner.can_offer(self.vm.root())),
                ctl,
            );
            return Err(-95);
        }
        let mut control = [0; 36];
        self.read(ctl, &mut control)?;
        let mut vector = [0; 16];
        self.read(iov, &mut vector)?;
        let ptr = u64::from_le_bytes(vector[..8].try_into().unwrap());
        let size = u64::from_le_bytes(vector[8..].try_into().unwrap()) as usize;
        let mut packet = [0; 4096];
        let payload = packet.get_mut(..size).ok_or(-90i64)?;
        self.read(ptr, payload)?;
        #[cfg(feature = "fusion-chromium-internet")]
        self.replenish_renderer()?;
        let offer = self.ipc.inspect_fork(fd, &control, payload)?;
        let mojo = inspect_files(self.m, self.p, offer.files)?;
        let child = self
            .child
            .as_mut()
            .and_then(|(_, slot, _)| slot.as_mut())
            .ok_or(-13i64)?;
        if !child.owner.ready_zygote()
            || child.fork.is_some()
            || RECEIVED.iter().any(|&fd| {
                let i = fd as usize;
                child.fd[i].is_some() || child.display[i] || child.descriptions[i] != 0
            })
        {
            return Err(-13);
        }
        // The zygote's previous descriptor bank is empty only after all
        // imported descriptors have been closed by the previous fork.
        #[cfg(feature = "fusion-chromium-internet")]
        if child.wl.is_some() {
            if child.fd.iter().flatten().any(|f| f.index == wstream::MEMFD) {
                return Err(-13);
            }
            wstream::finish(child)?;
        }
        grant(child, self.p, offer.files)?;
        let n = match offer.enqueue(mojo) {
            Ok(n) => n,
            Err(e) => {
                revoke(child)?;
                return Err(e);
            }
        };
        child.fork = Some(Pending {
            files: core::array::from_fn(|i| {
                let dest = RECEIVED[i + 1] as usize;
                (
                    child.fd[dest].take(),
                    core::mem::take(&mut child.descriptions[dest]),
                )
            }),
        });
        report("V5_FORK_SENT", self.p.owner.pid, fd, n);
        Ok(n)
    }

    pub(super) fn receive_fork(
        &mut self,
        addr: u64,
        mut header: [u8; 56],
        buf: u64,
        size: usize,
    ) -> Result<u64> {
        let ctl = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let cap = u64::from_le_bytes(header[40..48].try_into().unwrap());
        if !self.p.owner.ready_zygote()
            || self.p.fork.is_none()
            || ctl == 0
            || cap < 40
            || RECEIVED.iter().any(|&n| self.p.fd[n as usize].is_some())
        {
            return Err(-13);
        }
        self.writable(ctl, 40)?;
        let regions = [(addr, addr + 56), (buf, buf + size as u64), (ctl, ctl + 40)];
        for (i, &(start, end)) in regions.iter().enumerate() {
            if regions[..i].iter().any(|&(a, b)| start < b && a < end) {
                return Err(-22);
            }
        }
        let mut data = [0; 4096];
        let n = self.ipc.receive_fork_packet(&mut data, size)?;
        release_pending(self.p)?;
        let mut cmsg = [0; 40];
        for (slot, word) in cmsg.chunks_exact_mut(4).zip(
            [36u32, 0, 1, 1]
                .into_iter()
                .chain(RECEIVED.map(|v| v as u32)),
        ) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        header[40..48].copy_from_slice(&40u64.to_le_bytes());
        header[48..52].fill(0);
        self.write(buf, &data[..n])?;
        self.write(ctl, &cmsg)?;
        self.write(addr, &header)?;
        report("V5_FORK_RECEIVED", self.p.owner.pid, 3, n as u64);
        Ok(n as u64)
    }
}
