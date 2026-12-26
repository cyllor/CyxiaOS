//! Production launch/publication/wait bodies over explicit host mechanism facades.
//! Real POSIX status/signal types, thread accounting and kernel AI counters remain
//! in use. This is not native execution, MMU/backing-release validation, or a timing claim.
#![allow(dead_code)]

use cyxia_posix::Errno;
use std::sync::atomic::{AtomicBool, Ordering};

static FAIL_IMAGE_LOAD: AtomicBool = AtomicBool::new(false);
pub fn log(_: &[u8]) {}
pub fn hex(_: u64) {}
mod entropy {
    pub fn fill(bytes: &mut [u8]) -> Result<(), cyxia_posix::Errno> {
        bytes.fill(7);
        Ok(())
    }
}
mod process_arch {
    pub const IMAGE_ABI: cyxia_posix::ImageAbi = cyxia_posix::ImageAbi::X86_64;
    pub fn make_writable(_: u64, _: usize) -> Result<(), cyxia_posix::Errno> { Ok(()) }
}
mod address_space {
    use std::sync::atomic::{AtomicUsize, Ordering};
    pub(super) static TABLE_SLOTS: AtomicUsize = AtomicUsize::new(0);
    pub fn set_process_slots(slots: usize) {
        assert!(slots <= cyxia_posix::usermem::MAX_PROCESSES);
        TABLE_SLOTS.store(slots, Ordering::Release);
    }
    // PROCESS_SLOTS
}
#[cfg(feature = "full-os")]
mod boot {
    use cyxia_posix::Errno;
    const SLOTS: usize = 40;
    mod threads { pub const MAX_THREADS: usize = 16; }
    mod objects {
        pub struct Table;
        pub fn table() -> Table { Table }
        impl Table {
            pub fn set_boot_limits(&self, _: cyxia_posix::limits::ObjectProfile)
                -> Result<(), super::Errno> { Ok(()) }
        }
    }
    mod pipes {
        pub fn set_boot_limit(_: usize) -> Result<(), super::Errno> { Ok(()) }
    }
    mod unix {
        pub fn set_boot_limits(_: usize, _: usize) -> Result<(), super::Errno> { Ok(()) }
    }
    // BOOT_CAPACITY

    #[test]
    fn only_backed_process_slots_supply_thread_contexts() {
        use crate::address_space::TABLE_SLOTS;
        use std::sync::atomic::Ordering;
        let original = TABLE_SLOTS.swap(0, Ordering::Release);
        assert!(!capacity::thread_available());
        for invalid in [0, SLOTS + 1] {
            TABLE_SLOTS.store(invalid, Ordering::Release);
            assert!(matches!(capacity::configure(100), Err(Errno::Inval)));
        }
        for (slots, percent) in [(1, 100), (24, 0), (SLOTS, 100)] {
            TABLE_SLOTS.store(slots, Ordering::Release);
            capacity::configure(percent).unwrap();
            let contexts = slots * threads::MAX_THREADS;
            assert_eq!(capacity::thread_limit(), contexts);
            assert_eq!(capacity::per_process_thread_limit(), threads::MAX_THREADS);
            for _ in 0..contexts {
                assert!(capacity::thread_available());
                capacity::thread_started();
            }
            assert!(!capacity::thread_available());
            capacity::threads_released(1);
            assert!(capacity::thread_available());
            capacity::threads_released(contexts - 1);
        }
        TABLE_SLOTS.store(original, Ordering::Release);
    }
}
mod exec_memory {
    pub const PROFILE: () = ();
    pub struct StackInput<'a> {
        pub random: [u8; 16],
        pub credentials: cyxia_posix::credentials::Credentials,
        pub argv: &'a [&'a [u8]],
        pub envp: &'a [&'a [u8]],
        pub execfn: &'a [u8],
    }
}
mod kernel {
    // AI_SOURCE
    const SLOTS: usize = cyxia_posix::usermem::MAX_PROCESSES;
    mod threads { pub const MAX_THREADS: usize = 3; }
    mod process_lifecycle {
        use super::custody as spawn;
        // LIFECYCLE_REQUESTS
    }
    mod process_groups {
        // GROUP_REQUESTS
    }
    mod objects {
        pub fn release<T>(_: &mut T, released: Option<cyxia_posix::Released>)
            -> Result<(), cyxia_posix::Errno> {
            assert!(released.is_none(), "no external OFD backend in this fixture");
            Ok(())
        }
    }
    mod custody {
        use super::ai::{self, Domain as AiDomain};
        use super::{SLOTS, objects};
        use cyxia_ai_fs::FileSystem;
        use cyxia_posix::{OpenDescriptions, Process, signal::Info};
        use cyxia_posix::process_identity::{
            Identity, JobControl, Membership, WaitTarget, newly_orphaned_group, orphaned_group,
        };
        use crate::{Errno, FAIL_IMAGE_LOAD, Ordering, process_arch};
        use cyxia_ai_runtime::accounting::{Attempt, Counters};
        use cyxia_posix::{UserState, UserStatus, OPEN_MAX, signal, spawn::Mapping};

        const MAPPED_PAGES: u32 = cyxia_posix::usermem::MAPPED_PAGES;
        // THREAD_SLOTS
        const CODE_BYTES: usize = cyxia_posix::usermem::CODE_BYTES;
        const IMAGE: &[u8] = b"host loader boundary";
        const SERVICES: &[u8] = b"host native loader boundary";
        const PORTED: &[(&str, &str, &[u8])] = &[("probe", "/probe", b"host ELF boundary")];
        pub(super) const STRING_BYTES: usize = 4096;
        const RECEIPTS: usize = 10;
        fn now() -> u64 { 123 }

        mod capacity {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static THREAD_LIMIT: AtomicUsize = AtomicUsize::new(0);
            static LIVE_THREADS: AtomicUsize = AtomicUsize::new(0);
            pub(super) fn reset(live: usize) {
                THREAD_LIMIT.store(super::SLOTS * super::super::threads::MAX_THREADS,
                                   Ordering::Relaxed);
                LIVE_THREADS.store(live, Ordering::Relaxed);
            }
            pub(super) fn live_threads() -> usize { LIVE_THREADS.load(Ordering::Relaxed) }
            pub(super) fn set_limit(limit: usize) {
                assert!(live_threads() <= limit);
                THREAD_LIMIT.store(limit, Ordering::Relaxed);
            }
            // CAPACITY_METHODS
        }

        struct PageCount(u32);
        struct ReleaseReceipt(u32);
        impl ReleaseReceipt {
            unsafe fn after_revoke(_: u64, _: u32, pages: PageCount) -> Self { Self(pages.0) }
        }
        struct Snapshot { free: u32 }
        struct GrantLedger { free: u32, starts: usize, fail_start: Option<usize> }
        impl GrantLedger {
            fn snapshot(&self) -> Snapshot { Snapshot { free: self.free } }
            fn release_completed(&mut self, receipt: ReleaseReceipt) -> Result<(), Errno> {
                self.free += receipt.0;
                Ok(())
            }
        }
        #[derive(Default)]
        struct LocalIpc;
        impl LocalIpc {
            fn close_owner(&mut self, _: u32) {}
            fn pair(&mut self, _: u32, _: u32) -> Result<[u32; 2], Errno> { Ok([10, 11]) }
        }
        #[derive(Default)]
        struct Context { result: Option<u64> }
        impl Context {
            fn initialize(_: u64, _: u64, _: bool) -> Result<Self, Errno> { Ok(Self::default()) }
            fn set_argument(&mut self, _: usize, _: u64) {}
            fn set_result(&mut self, result: u64) { self.result = Some(result); }
        }
        #[derive(Clone, Copy)]
        enum Wait { Spawn, Child { target: WaitTarget, status: u64, nonblock: bool, options: u32 } }
        struct Thread {
            tid: u32,
            active: bool,
            waiting: Option<Wait>,
            ready_since: u64,
            context: Context,
            signals: signal::Signals,
        }
        impl Thread {
            fn new(tid: u32) -> Self {
                Self { tid, active: tid != 0, waiting: None, ready_since: 0,
                       context: Context::default(), signals: signal::Signals::new() }
            }
            fn runnable(&self) -> bool { self.active && self.waiting.is_none() }
        }
        struct Pending {
            inner: signal::Signals,
            calls: Vec<(u32, signal::Info)>,
        }
        impl Pending {
            fn cancel_opposite_job_signals(&mut self, number: u32) {
                self.inner.cancel_opposite_job_signals(number);
            }
            fn raise(&mut self, actions: &signal::Actions, number: u32,
                     info: signal::Info, forced: bool) -> Result<(), Errno> {
                self.calls.push((number, info));
                self.inner.raise(actions, number, info, forced)
            }
        }
        #[derive(Clone, Copy)]
        struct IdleWait { has_child: bool }
        struct Shared { job: JobControl, idle_wait: Option<IdleWait>, pending: Pending, actions: signal::Actions, parked_active: u16 }
        struct Threads { parked: [Thread; 2], shared: Shared }
        impl Threads {
            // PARKED_SLOTS
            fn new() -> Self {
                let mut actions = signal::Actions::new();
                actions.set_action_for(17, signal::Action {
                    handler: 0x0100_0000, restorer: 0x0100_0020,
                    flags: signal::SA_RESTORER, mask: 0,
                }, process_arch::IMAGE_ABI).unwrap();
                Self { parked: core::array::from_fn(|_| Thread::new(0)),
                       shared: Shared { job: JobControl::new(), idle_wait: None, actions, parked_active: 0, pending: Pending {
                           inner: signal::Signals::new(), calls: Vec::new() } } }
            }
        }
        struct Table([u64; 512]);
        #[derive(Default)]
        struct Storage;
        impl Storage {
            fn clear(&mut self) {}
            fn base_ptr(&self) -> *const u8 { core::ptr::null() }
            fn roots(&self) -> [u64; 0] { [] }
            fn bind(&mut self, _: usize, _: u32) {}
            fn retire(&mut self) {}
        }
        struct SharedMemory;
        impl SharedMemory {
            fn clear(&mut self) {}
            fn roots(&self) -> [(usize, u64); 0] { [] }
        }
        struct Executable;
        impl Executable {
            fn clear(&mut self) {}
            fn roots(&self) -> [(usize, u64); 0] { [] }
            fn load(&mut self, _: usize, _: u32, _: &executable::Plan,
                    _: crate::exec_memory::StackInput<'_>) -> Result<u64, Errno> {
                if FAIL_IMAGE_LOAD.load(Ordering::SeqCst) { Err(Errno::Nomem) }
                else { Ok(0x2000) }
            }
        }
        mod executable {
            pub struct Plan { pub entry: u64 }
            pub fn parse_for_profile(_: &[u8], _: cyxia_posix::ImageAbi, _: ())
                -> Result<Plan, ()> { Ok(Plan { entry: 0x0100_0000 }) }
        }
        mod pty { pub fn release_actor(_: u32) {} }

        // RECEIPT_TYPES

        struct Runner<'a> {
            objects: &'a OpenDescriptions,
            identity: Option<Identity>,
            status: UserStatus,
            thread: Thread,
            threads: Threads,
            pending_spawn: Option<Request>,
            pending_signal: Option<()>,
            linux: bool,
            tee_stderr: bool,
            process: Process<'a>,
            lease: Option<(u32, u64)>,
            heap: Storage,
            arena: Storage,
            space: Storage,
            executable: Executable,
            shared: SharedMemory,
            l1: Table,
            l2: Table,
            l3: Table,
            write_error: bool,
            written: Vec<(u64, u32)>,
        }
        impl<'a> Runner<'a> {
            fn new(objects: &'a OpenDescriptions, pid: u32, parent: u32) -> Self {
                let identity = match (pid, parent) {
                    (0, _) => None,
                    (_, 0) => Some(Identity::session_leader(pid).unwrap()),
                    _ => Some(Identity::session_leader(parent).unwrap().child(pid).unwrap().for_exec()),
                };
                Self { objects, identity, status: UserStatus { pid, parent_pid: parent,
                           state: if pid == 0 { UserState::Idle } else { UserState::Running },
                           thread_count: u32::from(pid != 0), ..UserStatus::EMPTY },
                       thread: Thread::new(pid), threads: Threads::new(),
                       pending_spawn: None, pending_signal: None, linux: true, tee_stderr: false,
                       process: Process::empty(objects, pid), lease: (pid != 0).then_some((pid, pid as u64)),
                       heap: Storage, arena: Storage, space: Storage,
                       executable: Executable, shared: SharedMemory,
                       l1: Table([0; 512]), l2: Table([0; 512]), l3: Table([0; 512]),
                       write_error: false, written: Vec::new() }
            }
            // ELF/MMU/resource acquisition is the explicit facade. The actual
            // supervisor launch body must publish before reaching this overwrite.
            fn start(&mut self, _: &str, _: &[u8], pid: u32, _: Option<u64>, _: bool,
                     ledger: &mut GrantLedger, attempt: &mut Attempt) -> Result<(), Errno> {
                if !capacity::thread_available() { return Err(Errno::Again); }
                ledger.starts += 1;
                if ledger.fail_start == Some(ledger.starts) { return Err(Errno::Io); }
                let (allowed, model) = cyxia_ai_runtime::user_memory_policy(ledger.free, MAPPED_PAGES)
                    .map_err(|_| Errno::Io)?;
                attempt.decided(allowed, model);
                if !allowed { return Err(Errno::Nomem); }
                *self = Self::new(self.objects, pid, 0);
                ledger.free -= MAPPED_PAGES;
                ai::record(AiDomain::Process, |c| c.grant(u64::from(MAPPED_PAGES)));
                capacity::thread_started();
                Ok(())
            }
            // The executable is a fixture asset, outside the RAM filesystem.
            fn resolved_stat(&self, _: &FileSystem, path: cyxia_ai_fs::Path)
                -> Result<cyxia_posix::FileInfo, Errno> {
                assert_eq!(path.as_str(), PORTED[0].1);
                Ok(cyxia_posix::FileInfo {
                    inode: 1, size: PORTED[0].2.len() as u64, mode: 0o100755, links: 1, uid: 0, gid: 0,
                })
            }
            fn validate(&self, _: u64, _: usize, _: bool) -> Result<(), Errno> { Ok(()) }
            fn copy_to(&mut self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
                if self.write_error { return Err(Errno::Fault); }
                self.written.push((address, u32::from_le_bytes(bytes.try_into().unwrap())));
                Ok(())
            }
            fn clear_all_threads(&mut self) {
                for thread in core::iter::once(&mut self.thread).chain(&mut self.threads.parked) {
                    thread.active = false;
                    thread.waiting = None;
                }
                self.threads.shared.parked_active = 0;
            }
            // RUNNER_METHODS
        }
        struct Supervisor<'a> {
            runners: [Runner<'a>; SLOTS],
            occupied_runners: u64,
            children: Children,
            ledger: GrantLedger,
            ipc: LocalIpc,
            next_pid: u32,
            focus_pid: u32,
        }
        impl Supervisor<'_> {
            // The real request dispatcher must select Spawn. Other operations
            // are outside these cases and must never synthesize success.
            fn fork_process(&mut self, _: usize, _: &super::process_lifecycle::ForkRequest,
                            _: &mut FileSystem) -> Result<u32, Errno> {
                panic!("unexpected fork")
            }
            fn exec_process(&mut self, _: usize, _: &super::process_lifecycle::ExecRequest,
                            _: &mut FileSystem) -> Result<(), Errno> {
                panic!("unexpected exec")
            }
            fn process_identity_operation(&mut self, _: usize, _: super::process_groups::Request)
                -> Result<u64, Errno> {
                panic!("unexpected identity operation")
            }
            // SUPERVISOR_METHODS
        }

        fn counters(domain: AiDomain) -> Counters {
            let mut result = Counters::ZERO;
            ai::record(domain, |value| result = *value);
            result
        }
        fn fixture(objects: &OpenDescriptions, auto_reap: bool) -> Supervisor<'_> {
            for domain in [AiDomain::Process, AiDomain::SpawnReceipt] {
                ai::record(domain, |c| *c = Counters::ZERO);
            }
            FAIL_IMAGE_LOAD.store(false, Ordering::SeqCst);
            crate::address_space::set_process_slots(SLOTS);
            capacity::reset(2);
            let mut s = Supervisor { runners: core::array::from_fn(|_| Runner::new(objects, 0, 0)),
                occupied_runners: 0b11,
                children: Children::new(), ledger: GrantLedger { free: 48, starts: 0, fail_start: None },
                ipc: LocalIpc, next_pid: 3, focus_pid: 1 };
            s.runners[0] = Runner::new(objects, 1, 0);
            s.runners[1] = Runner::new(objects, 2, 1);
            s.children.receipts[0] = Some(Receipt { parent: 1, child: 2, status: None, auto_reap,
                identity: s.runners[1].identity.unwrap(), change: None });
            s.refresh_job_control(false);
            ai::record(AiDomain::Process, |c| { c.grant(8); c.grant(8); });
            ai::record(AiDomain::SpawnReceipt, |c| c.grant(1));
            s
        }
        fn terminate(s: &mut Supervisor, slot: usize, state: UserState, code: u32) {
            let live = capacity::live_threads();
            let released = s.runners[slot].status.thread_count as usize;
            s.runners[slot].finish(&mut FileSystem::new(), &mut s.ledger, &mut s.ipc, state, code);
            s.occupied_runners &= !(1 << slot);
            assert_eq!(capacity::live_threads(), live - released,
                       "finish did not return every published thread credit");
            assert_eq!(s.runners[slot].status.thread_count, 0);
            assert!(!s.runners[slot].thread.active);
            assert!(s.runners[slot].threads.parked.iter().all(|thread| !thread.active));
        }
        fn wait(s: &mut Supervisor, pid: i32, address: u64, nonblock: bool) {
            s.runners[0].request_wait(pid as i64 as u64, address, u64::from(nonblock), 0).unwrap();
            s.collect_children();
        }
        fn request() -> SpawnRequest {
            let mut request = SpawnRequest { tid: 1, flags: 0, path: [0; 96], path_len: 6,
                cwd: [0; 96], cwd_len: None, bytes: [0; STRING_BYTES], args: [[0; 2]; 32],
                argc: 1, env: [[0; 2]; 32], envc: 0,
                mappings: [Mapping { source: -1, target: 0 }; OPEN_MAX], map_count: 0 };
            request.path[..6].copy_from_slice(b"/probe");
            request.bytes[..6].copy_from_slice(b"/probe");
            request.args[0] = [0, 6];
            request
        }
        fn errno(error: Errno) -> u64 { (-(error as i64)) as u64 }
        fn receipt<'a>(s: &'a Supervisor<'_>, pid: u32) -> Option<&'a Receipt> {
            s.children.receipts.iter().flatten().find(|r| r.child == pid)
        }

        #[test]
        fn launch_modes_publish_before_overwrite_and_wait_once() {
            for (mode, native) in [("hello", false), ("idle", true), ("spin", true)] {
                let objects = OpenDescriptions::new();
                let mut s = fixture(&objects, false);
                crate::address_space::set_process_slots(2);
                assert_eq!(s.launch(mode, native), Err(Errno::Again),
                           "launch ignored the effective process-slot limit");
                crate::address_space::set_process_slots(SLOTS);
                capacity::set_limit(2);
                assert_eq!(s.launch(mode, native), Err(Errno::Again));
                assert_eq!((s.next_pid, capacity::live_threads()), (3, 2));
                terminate(&mut s, 1, UserState::Exited, 42);
                let slot = s.launch(mode, native).unwrap();
                assert_eq!(slot, 1);
                assert_eq!(capacity::live_threads(), 2);
                assert_eq!(receipt(&s, 2).unwrap().status, Some(42 << 8),
                           "terminal receipt was overwritten at the shared launch boundary");
                assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
                let pending = &mut s.runners[0].threads.shared;
                assert!(matches!(pending.pending.inner.next(&pending.actions),
                    Some(signal::Delivery::Handler { signal: 17, info, .. }) if info.sender_pid == 2));
                pending.pending.inner.consume(17).unwrap();
                wait(&mut s, 2, 0x1000, false);
                assert_eq!(s.runners[0].thread.context.result, Some(2));
                assert_eq!(s.runners[0].written, vec![(0x1000, 42 << 8)]);
                assert!(receipt(&s, 2).is_none());
                for _ in 0..3 { s.collect_children(); }
                assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
                assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
                assert_eq!(counters(AiDomain::Process).release_units, 8);
                wait(&mut s, 2, 0, false);
                assert_eq!(s.runners[0].thread.context.result, Some(errno(Errno::Child)));
            }
        }

        #[test]
        fn actual_spawn_reuses_runner_without_erasing_prior_waitable_child() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            terminate(&mut s, 1, UserState::Exited, 23);
            s.runners[0].pending_spawn = Some(Request::Spawn(request()));
            s.runners[0].block(Wait::Spawn);
            s.service_spawn(0, &mut FileSystem::new());
            assert_eq!(s.runners[0].thread.context.result, Some(3));
            assert_eq!(s.runners[1].status.pid, 3);
            assert_eq!(receipt(&s, 2).unwrap().status, Some(23 << 8));
            assert_eq!(receipt(&s, 3).unwrap().status, None);
            wait(&mut s, 2, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            let c = counters(AiDomain::SpawnReceipt);
            assert_eq!((c.requests, c.approved, c.committed, c.grant_units, c.release_units),
                       (1, u64::from(!cfg!(feature = "full-os")), 1, 2, 1));
        }

        #[test]
        fn ipc_pair_reuses_terminal_slot_through_the_same_publication_gate() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            terminate(&mut s, 1, UserState::Exited, 7);
            assert_eq!(s.pair(&mut FileSystem::new()), Ok([3, 4]));
            assert_eq!(receipt(&s, 2).unwrap().status, Some(7 << 8));
            wait(&mut s, 2, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
        }

        #[test]
        fn failed_launch_and_pair_rollback_keep_the_previous_receipt() {
            for fail_start in [1, 2] {
                let objects = OpenDescriptions::new();
                let mut s = fixture(&objects, false);
                terminate(&mut s, 1, UserState::Exited, 5);
                s.ledger.fail_start = Some(fail_start);
                assert_eq!(s.pair(&mut FileSystem::new()), Err(Errno::Io));
                assert_eq!(capacity::live_threads(), 1,
                           "failed launch or pair rollback leaked a thread credit");
                assert_eq!(receipt(&s, 2).unwrap().status, Some(5 << 8));
                assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
                wait(&mut s, 2, 0, false);
                assert_eq!(s.runners[0].thread.context.result, Some(2));
                for _ in 0..3 { s.collect_children(); }
                assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
                assert_eq!(s.launch("idle", true), Ok(1), "failed start or pair rollback hid the lowest free slot");
            }
        }

        #[test]
        fn exits_signals_faults_kills_and_timeouts_keep_their_wait_encoding() {
            for (state, code, signal, expected) in [
                (UserState::Exited, 300, 0, 44 << 8),
                (UserState::Exited, 143, 15, 15),
                (UserState::Killed, 137, 0, 9),
                (UserState::Fault, 139, 0, 11),
                (UserState::Timeout, 124, 0, 124 << 8),
            ] {
                let objects = OpenDescriptions::new();
                let mut s = fixture(&objects, false);
                s.runners[1].status.exit_signal = signal;
                terminate(&mut s, 1, state, code);
                s.launch("idle", true).unwrap();
                assert_eq!(receipt(&s, 2).unwrap().status, Some(expected));
                let (_, info) = s.runners[0].threads.shared.pending.calls[0];
                assert_eq!(info.code, if expected & 127 == 0 { 1 } else { 2 });
                assert_eq!(info.address, if expected & 127 == 0 { expected as u64 >> 8 }
                                       else { expected as u64 });
                wait(&mut s, 2, 0x1000, false);
                assert_eq!(s.runners[0].written[0].1, expected);
                assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
            }
        }

        #[test]
        fn parent_death_detaches_live_or_finished_child_before_parent_slot_reuse() {
            for child_finished in [false, true] {
                let objects = OpenDescriptions::new();
                let mut s = fixture(&objects, false);
                if child_finished { terminate(&mut s, 1, UserState::Exited, 42); }
                terminate(&mut s, 0, UserState::Killed, 137);
                assert_eq!(s.launch("idle", true), Ok(0));
                assert_eq!(s.runners[1].status.parent_pid, 0);
                assert!(s.children.receipts.iter().all(Option::is_none));
                if !child_finished { terminate(&mut s, 1, UserState::Exited, 42); }
                for _ in 0..3 { s.collect_children(); }
                assert!(s.runners[0].threads.shared.pending.calls.is_empty());
                assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
            }
        }

        #[test]
        fn automatic_reap_notifies_and_releases_exactly_once() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, true);
            terminate(&mut s, 1, UserState::Exited, 42);
            s.launch("idle", true).unwrap();
            assert!(receipt(&s, 2).is_none());
            assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
            for _ in 0..3 { s.collect_children(); }
            assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
            wait(&mut s, 2, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(errno(Errno::Child)));
        }

        #[test]
        fn spawn_admission_reclaims_auto_receipts_before_evaluating_capacity() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, true);
            let occupied = if cfg!(feature = "full-os") { RECEIPTS } else { 8 };
            for i in 1..occupied {
                s.children.receipts[i] = Some(Receipt { parent: 1, child: 100 + i as u32,
                    status: Some(0), auto_reap: false, change: None,
                    identity: s.runners[0].identity.unwrap().child(100 + i as u32).unwrap() });
                ai::record(AiDomain::SpawnReceipt, |c| c.grant(1));
            }
            terminate(&mut s, 1, UserState::Exited, 42);
            let result = s.spawn_image(0, &request(), &mut FileSystem::new());
            assert_eq!(result, Ok(3), "auto-reaped receipts did not reach admission");
            assert!(receipt(&s, 2).is_none());
            assert!(receipt(&s, 3).is_some());
            assert_eq!(s.admit_child_receipt(&mut Attempt::default()), Err(Errno::Again));
            let c = counters(AiDomain::SpawnReceipt);
            assert_eq!((c.approved, c.denied, c.grant_units, c.release_units),
                       (u64::from(!cfg!(feature = "full-os")), 0, occupied as u64 + 1, 1));
        }

        #[test]
        fn failed_usercopy_preserves_status_for_retry_after_runner_reuse() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            terminate(&mut s, 1, UserState::Exited, 17);
            s.launch("idle", true).unwrap();
            s.runners[0].write_error = true;
            wait(&mut s, 2, 0x1000, false);
            assert_eq!(s.runners[0].thread.context.result, Some(errno(Errno::Fault)));
            assert_eq!(receipt(&s, 2).unwrap().status, Some(17 << 8));
            assert_eq!(counters(AiDomain::SpawnReceipt).released, 0);
            s.runners[0].write_error = false;
            wait(&mut s, 2, 0x2000, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            assert_eq!(s.runners[0].written, vec![(0x2000, 17 << 8)]);
            assert_eq!(counters(AiDomain::SpawnReceipt).released, 1);
        }

        #[test]
        fn nonblocking_and_parked_waiters_never_double_consume_a_receipt() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            wait(&mut s, 2, 0, true);
            assert_eq!(s.runners[0].thread.context.result, Some(0));
            assert_eq!(counters(AiDomain::SpawnReceipt).released, 0);
            terminate(&mut s, 1, UserState::Exited, 11);
            s.launch("idle", true).unwrap();
            s.runners[0].threads.parked[0] = Thread::new(0x1000_0001);
            s.runners[0].threads.shared.parked_active |= 1;
            s.runners[0].status.thread_count += 1;
            capacity::thread_started();
            s.runners[0].threads.parked[0].waiting =
                Some(Wait::Child { target: WaitTarget::decode(2, 1).unwrap(), status: 0,
                                   nonblock: false, options: 0 });
            wait(&mut s, -1, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            assert_eq!(s.runners[0].threads.parked[0].context.result, Some(errno(Errno::Child)));
            assert!(s.runners[0].threads.parked[0].waiting.is_none());
            assert_eq!(counters(AiDomain::SpawnReceipt).released, 1);
            terminate(&mut s, 0, UserState::Exited, 0);
            assert_eq!(capacity::live_threads(), 1);
        }

        #[test]
        fn default_ignored_sigchld_does_not_discard_a_waitable_exit() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            s.runners[0].threads.shared.actions.set_action_for(17,
                signal::Action::DEFAULT,
                process_arch::IMAGE_ABI).unwrap();
            terminate(&mut s, 1, UserState::Exited, 3);
            s.launch("idle", true).unwrap();
            assert_eq!(s.runners[0].threads.shared.pending.inner.pending(), 0);
            wait(&mut s, 2, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
            assert_eq!(counters(AiDomain::SpawnReceipt).released, 1);
        }

        #[test]
        fn failed_image_load_reclaims_only_its_unpublished_child() {
            let objects = OpenDescriptions::new();
            let mut s = fixture(&objects, false);
            terminate(&mut s, 1, UserState::Exited, 19);
            FAIL_IMAGE_LOAD.store(true, Ordering::SeqCst);
            assert_eq!(s.spawn_image(0, &request(), &mut FileSystem::new()), Err(Errno::Nomem));
            assert_eq!(capacity::live_threads(), 1,
                       "failed image load retained its unpublished thread credit");
            assert_eq!(s.runners[1].status.pid, 3);
            assert!(!s.runners[1].status.state.active());
            assert!(receipt(&s, 3).is_none());
            assert_eq!(receipt(&s, 2).unwrap().status, Some(19 << 8));
            assert_eq!(counters(AiDomain::Process).release_units, 16);
            let c = counters(AiDomain::SpawnReceipt);
            assert_eq!((c.approved, c.failed, c.capacity, c.committed, c.grant_units, c.release_units),
                       if cfg!(feature = "full-os") { (0, 0, 1, 0, 1, 0) } else { (1, 1, 0, 0, 1, 0) });
            wait(&mut s, 2, 0, false);
            assert_eq!(s.runners[0].thread.context.result, Some(2));
            assert_eq!(s.runners[0].threads.shared.pending.calls.len(), 1);
            assert_eq!(counters(AiDomain::SpawnReceipt).release_units, 1);
        }
    }
}
