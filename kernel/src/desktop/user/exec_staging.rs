//! Atomic exec uses a spare pinned Runner: neither page-table roots nor physical
//! slot identity may move. This module changes address-space custody, never PID
//! identity, parent/child receipts, terminal ownership, or native IPC ownership.
use super::*;

impl Supervisor {
    /// Reserve an unpublished replacement for a single Linux process. The old
    /// process lease and live-thread count remain authoritative during staging.
    /// New ELF backing is separately charged by ExecMemory::load. The native
    /// arena in this candidate is never loaded or mapped before commit.
    pub(super) fn stage_exec_runner(
        &mut self,
        origin: usize,
        _fs: &mut FileSystem,
    ) -> Result<usize, Errno> {
        let parent = &self.runners[origin];
        let live_threads = core::iter::once(&parent.thread)
            .chain(parent.threads.parked.iter())
            .filter(|thread| thread.active)
            .count();
        if !parent.linux
            || !parent.status.state.active()
            || live_threads != 1
            || parent.thread.tid != parent.status.pid
            || !parent.thread.active
        {
            return Err(Errno::Opnotsupp);
        }
        let pid = parent.status.pid;
        let owner = parent.lease.ok_or(Errno::Io)?.0;
        // Preserve already-earned child exits before terminal slots are reused.
        self.publish_child_exits();
        #[cfg(target_arch = "x86_64")]
        let limit = crate::address_space::process_slots();
        #[cfg(target_arch = "aarch64")]
        let limit = SLOTS;
        let slot = (0..limit)
            .find(|&slot| {
                self.occupied_runners & (1 << slot) == 0
                    && self.runners[slot].lease.is_none()
                    && self.runners[slot].executable.pages() == 0
                    && self.runners[slot].heap.used() == 0
            })
            .ok_or(Errno::Again)?;
        let runner = &mut self.runners[slot];
        runner.thread.reset();
        runner.threads.reset();
        runner.pending_spawn = None;
        runner.pending_signal = None;
        runner.linux = true;
        runner.identity = None;
        runner.tee_stderr = false;
        // An exec must not inherit a spare slot's previous occupant authority.
        #[cfg(feature = "v0303-cosmic-net-config")]
        {
            runner.net_config_authority = crate::network::config::ConfigAuthority::None;
        }
        runner.process = Process::empty(objects::table(), pid);
        runner.thread.tid = pid;
        runner.status = UserStatus {
            pid,
            ..UserStatus::EMPTY
        };
        runner.heap.bind(slot, owner);
        #[cfg(target_arch = "x86_64")]
        runner.space.bind(slot, pid);
        #[cfg(target_arch = "aarch64")]
        {
            runner.l1.0.fill(0);
            runner.l2.0.fill(0);
            runner.l3.0.fill(0);
            runner.l1.0[0] = (&runner.l2 as *const Table as u64 - super::super::HIGH) | 3;
            for (index, root) in runner.heap.roots().into_iter().enumerate() {
                runner.l2.0[index + (cyxia_posix::vm::BASE / 0x200000) as usize] = root;
            }
            for (index, root) in runner.shared.roots() {
                runner.l2.0[index] = root;
            }
        }
        Ok(slot)
    }

    /// Abort preparation without producing a process exit or touching PID-owned
    /// IPC/terminal objects. Completed releases are consumed immediately.
    pub(super) fn discard_exec_runner(&mut self, slot: usize, fs: &mut FileSystem) {
        assert!(self.occupied_runners & (1 << slot) == 0);
        assert!(self.runners[slot].lease.is_none());
        self.runners[slot].retire_exec_image(fs);
    }

    /// No recoverable operation follows this point. Every new PTE and context
    /// has been validated/published while all user CPUs were stopped. Retire the
    /// old image before its backing becomes reusable, then transfer the one
    /// existing process obligation to the replacement slot, keeping its PID.
    pub(super) fn commit_exec_runner(
        &mut self,
        origin: usize,
        candidate: usize,
        fs: &mut FileSystem,
    ) {
        assert!(origin != candidate);
        assert!(self.occupied_runners & (1 << origin) != 0);
        assert!(self.occupied_runners & (1 << candidate) == 0);
        assert!(self.runners[candidate].lease.is_none());
        assert_eq!(
            self.runners[origin].status.pid,
            self.runners[candidate].status.pid
        );
        let mut status = self.runners[origin].status;
        let identity = self.runners[origin]
            .identity
            .expect("exec process identity");
        assert_eq!(identity.pid(), status.pid);
        let prepared = self.runners[candidate].status;
        let lease = self.runners[origin]
            .lease
            .take()
            .expect("exec process custody");
        let started = self.runners[origin].started;
        let lifetime = self.runners[origin].test_lifetime;
        let tee_stderr = self.runners[origin].tee_stderr;
        self.runners[origin].retire_exec_image(fs);
        let runner = &mut self.runners[candidate];
        runner.lease = Some(lease);
        runner.identity = Some(identity.for_exec());
        status.space_prepare_ns = status
            .space_prepare_ns
            .saturating_add(prepared.space_prepare_ns);
        status.space_rebuilds = status
            .space_rebuilds
            .saturating_add(prepared.space_rebuilds);
        status.space_reuses = status.space_reuses.saturating_add(prepared.space_reuses);
        status.state = UserState::Running;
        status.exit_signal = 0;
        status.code = 0;
        status.thread_count = 1;
        status.free_pages = self.ledger.snapshot().free;
        runner.status = status;
        runner.started = started;
        runner.test_lifetime = lifetime;
        runner.tee_stderr = tee_stderr;
        runner.thread.active = true;
        runner.thread.waiting = None;
        runner.thread.ready_since = now();
        self.occupied_runners = (self.occupied_runners & !(1 << origin)) | (1 << candidate);
        // No thread_started/threads_released: the same single live thread and
        // process continue. Parent receipts and focus are keyed by unchanged PID.
    }
}

impl Runner {
    /// Retire image-only custody after all workers returned. Unlike finish(),
    /// this must not clear child-tid, release an actor, close native IPC, publish
    /// an exit, or alter global live-thread accounting.
    fn retire_exec_image(&mut self, fs: &mut FileSystem) {
        assert!(self.lease.is_none());
        #[cfg(target_arch = "x86_64")]
        self.space.retire();
        #[cfg(target_arch = "aarch64")]
        {
            self.l1.0.fill(0);
            self.l2.0.fill(0);
            self.l3.0.fill(0);
        }
        self.executable.clear();
        self.shared.clear();
        self.heap.clear();
        for fd in 0..cyxia_posix::OPEN_MAX {
            match self.process.close(fs, fd as i32) {
                Ok(released) => objects::release(fs, released).expect("exec OFD backend release"),
                Err(Errno::Badf) => {}
                Err(error) => panic!("exec retains unclosed descriptor {fd}: {error:?}"),
            }
        }
        process_arch::make_writable(self.arena.base_ptr() as u64, CODE_BYTES)
            .expect("retired exec native arena");
        self.arena.clear();
        if self.threads.shared.dispatch.take().is_some() {
            ai::record(AiDomain::CpuThread, |c| c.cancelled());
        }
        self.thread.reset();
        self.threads.reset();
        self.pending_spawn = None;
        self.pending_signal = None;
        self.linux = false;
        self.identity = None;
        self.status = UserStatus::EMPTY;
    }
}
