//! Candidate Linux futex domain (LA-T05): wait/wake/requeue/waitv, robust-list
//! exit handling, multicore exit and address-reuse safety. Opt-in only; this
//! module is NOT wired into production dispatch (the ABI bridge lane owns that).
//!
//! # Model and linearization
//!
//! This is a bounded, `no_std`, allocation-free semantics model. Every operation
//! takes `&mut self`, so the whole domain is one critical section: the value
//! compare, the waiter enqueue and every wake linearize together at the method
//! boundary. There is no window between "compare" and "enqueue" in which a
//! concurrent store+wake could slip, which is exactly the lost-wakeup race the
//! Linux atomic compare-and-wait contract forbids (proposal §8.4). The kernel
//! backend supplies the real lock/atomic order and synchronizes the user futex
//! word into [`FutexDomain::write_word`] under that same lock before calling in.
//! No raw user pointer is ever dereferenced here (crate invariant).
//!
//! # Keys and generations
//!
//! * Private futex key = (address-space identity, address). The binding also
//!   carries a monotonic generation. Releasing an address retires the binding;
//!   re-mapping the same numeric address allocates a NEW generation, so a waiter
//!   parked on the old mapping can never be revived by the new one.
//! * Shared futex key = (shared backing object, offset), independent of any
//!   process virtual address, so two processes mapping the same backing at
//!   different addresses share one futex node.
//!
//! Waiters and tickets are generation-tagged too, so a reused waiter slot cannot
//! be confused with a stale ticket (ABA). CPU migration only retags the `cpu`
//! field; it never changes a key, a budget or a waiter owner.
//!
//! # Registered support (proposal §8.4 / §6.2)
//!
//! WAIT/WAKE, WAIT_BITSET/WAKE_BITSET, REQUEUE/CMP_REQUEUE, WAITV, robust-list,
//! clear_child_tid, timeout and signal/cancel interruption are modeled. Priority
//! inheritance (LOCK_PI / UNLOCK_PI / TRYLOCK_PI / LOCK_PI2 / WAIT_REQUEUE_PI /
//! CMP_REQUEUE_PI), FUTEX_FD and FUTEX_WAKE_OP are NOT implemented and report
//! `ENOSYS` through [`op_support`]; this candidate never claims PI success.
//!
//! Bounded rejection is fail-closed: a full wait queue rejects the wait with
//! `EAGAIN` and enqueues nothing; full tables report `ENOMEM`; an unmapped key
//! reports `EFAULT`. Nothing is silently dropped.
//!
//! CANDIDATE / NOT_RUN: no LA-R/LA-T gate is claimed by this module.

use crate::Errno;

// Linux futex operation numbers (include/uapi/linux/futex.h). These belong to
// the Linux syscall namespace only; no native wire/reserved meaning is touched.
pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_FD: u32 = 2;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_CMP_REQUEUE: u32 = 4;
pub const FUTEX_WAKE_OP: u32 = 5;
pub const FUTEX_LOCK_PI: u32 = 6;
pub const FUTEX_UNLOCK_PI: u32 = 7;
pub const FUTEX_TRYLOCK_PI: u32 = 8;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;
pub const FUTEX_WAIT_REQUEUE_PI: u32 = 11;
pub const FUTEX_CMP_REQUEUE_PI: u32 = 12;
pub const FUTEX_LOCK_PI2: u32 = 13;

pub const FUTEX_PRIVATE_FLAG: u32 = 128;
pub const FUTEX_CLOCK_REALTIME: u32 = 256;
pub const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

// Robust/PI futex word layout.
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_WAITERS: u32 = 0x8000_0000;

/// `sizeof(struct robust_list_head)` on a 64-bit ABI; the only accepted length.
pub const ROBUST_LIST_HEAD_LEN: u64 = 24;

// Bounded capacity. A slot retires permanently at GEN_MAX rather than wrapping
// its generation, so a retired identity is never reissued (no ABA).
pub const MAX_NODES: usize = 64;
pub const MAX_WAITERS: usize = 64;
pub const MAX_WAITV: usize = 8;
pub const MAX_THREADS: usize = 16;
pub const MAX_ROBUST: usize = 8;
const GEN_MAX: u64 = u64::MAX >> 8;

/// A futex key. Private keys are address-space scoped; shared keys are backing
/// scoped and never depend on a process virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Private { space: u32, addr: u64 },
    Shared { backing: u64, offset: u64 },
}

/// One entry of a `futex_waitv` array: a key plus the value it must still hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitvEntry {
    pub key: Key,
    pub expected: u32,
}

/// Opaque, generation-tagged waiter ticket. Only the supervisor holds it while
/// the thread is parked; it is revalidated on every completion/retrieval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTicket(u64);

impl WaitTicket {
    fn new(generation: u64, slot: usize) -> Self {
        Self((generation << 8) | slot as u64)
    }
    fn slot(self) -> usize {
        (self.0 & 0xff) as usize
    }
    fn generation(self) -> u64 {
        self.0 >> 8
    }
}

/// Why a parked waiter reached a terminal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeCause {
    /// A normal FUTEX_WAKE / REQUEUE wake.
    Woken,
    /// The robust-list exit walk marked the owner dead and woke one waiter.
    OwnerDied,
    /// The wait deadline expired.
    Timedout,
    /// A caught signal or cancellation interrupted the wait.
    Interrupted,
    /// The address/backing was released; the waiter must not be revived.
    Revoked,
    /// The owning thread exited while parked.
    ThreadExited,
}

/// Terminal outcome retrieved by the supervisor for a parked waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub cause: WakeCause,
    /// For waitv, the index of the futex that woke the waiter; 0 otherwise.
    pub waitv_index: u32,
}

/// Observable result of a thread exit, for evidence and negative controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ExitReport {
    pub robust_processed: usize,
    pub robust_woken: usize,
    pub tid_cleared: bool,
    pub waiters_completed: usize,
}

/// Registered support level for a Linux futex operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// Modeled by this candidate.
    Candidate,
    /// Not implemented; the ABI frontend must return ENOSYS (never fake PI).
    Nosys,
}

/// Register support status per operation (proposal §8.4). PI, FD and WAKE_OP
/// are honestly absent; the candidate does not claim priority inheritance.
pub const fn op_support(op: u32) -> Support {
    match op & FUTEX_CMD_MASK {
        FUTEX_WAIT | FUTEX_WAKE | FUTEX_REQUEUE | FUTEX_CMP_REQUEUE | FUTEX_WAIT_BITSET
        | FUTEX_WAKE_BITSET => Support::Candidate,
        _ => Support::Nosys,
    }
}

#[derive(Clone, Copy)]
struct Node {
    key: Option<Key>,
    generation: u64,
    word: u32,
}

impl Node {
    const EMPTY: Self = Self {
        key: None,
        generation: 0,
        word: 0,
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Link {
    node: usize,
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaiterState {
    Free,
    Parked,
    Completed,
}

#[derive(Clone, Copy)]
struct Waiter {
    generation: u64,
    state: WaiterState,
    tid: u32,
    cpu: u32,
    bitset: u32,
    links: [Link; MAX_WAITV],
    link_count: usize,
    completion: Option<Completion>,
}

impl Waiter {
    const EMPTY: Self = Self {
        generation: 0,
        state: WaiterState::Free,
        tid: 0,
        cpu: 0,
        bitset: 0,
        links: [Link {
            node: 0,
            generation: 0,
        }; MAX_WAITV],
        link_count: 0,
        completion: None,
    };

    fn linked_to(&self, slot: usize, generation: u64) -> bool {
        self.links[..self.link_count]
            .iter()
            .any(|l| l.node == slot && l.generation == generation)
    }
}

/// An exit registration retains the original slot and generation, not just
/// the reusable numeric key. An unresolved registration never binds later.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ExitBinding {
    key: Key,
    link: Option<Link>,
}

#[derive(Clone, Copy)]
struct Thread {
    tid: u32,
    alive: bool,
    cpu: u32,
    robust_registered: bool,
    robust_head: u64,
    robust_len: u64,
    robust: [Option<ExitBinding>; MAX_ROBUST],
    robust_pending: Option<ExitBinding>,
    clear_child_tid: Option<ExitBinding>,
    exiting: bool,
    exit_report: ExitReport,
}

impl Thread {
    const EMPTY: Self = Self {
        tid: 0,
        alive: false,
        cpu: 0,
        robust_registered: false,
        robust_head: 0,
        robust_len: 0,
        robust: [None; MAX_ROBUST],
        robust_pending: None,
        clear_child_tid: None,
        exiting: false,
        exit_report: ExitReport {
            robust_processed: 0,
            robust_woken: 0,
            tid_cleared: false,
            waiters_completed: 0,
        },
    };
}

/// Bounded futex domain. One critical section; the supervisor owns scheduling,
/// the real lock and user-word synchronization. Construct with [`Self::new`].
pub struct FutexDomain {
    nodes: [Node; MAX_NODES],
    waiters: [Waiter; MAX_WAITERS],
    threads: [Thread; MAX_THREADS],
}

impl Default for FutexDomain {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexDomain {
    pub const fn new() -> Self {
        Self {
            nodes: [Node::EMPTY; MAX_NODES],
            waiters: [Waiter::EMPTY; MAX_WAITERS],
            threads: [Thread::EMPTY; MAX_THREADS],
        }
    }

    // ---- node resolution -------------------------------------------------

    fn find_node(&self, key: Key) -> Option<usize> {
        self.nodes.iter().position(|n| n.key == Some(key))
    }

    fn resolve(&self, key: Key) -> Result<usize, Errno> {
        self.find_node(key).ok_or(Errno::Fault)
    }

    fn alloc_node(&mut self, key: Key, word: u32) -> Result<usize, Errno> {
        if self.find_node(key).is_some() {
            // Already mapped: a reuse must release first (fail-closed).
            return Err(Errno::Inval);
        }
        let slot = self
            .nodes
            .iter()
            .position(|n| n.key.is_none() && n.generation < GEN_MAX)
            .ok_or(Errno::Nomem)?;
        self.nodes[slot].generation += 1;
        self.nodes[slot].key = Some(key);
        self.nodes[slot].word = word;
        Ok(slot)
    }

    /// Retire a node and revoke every waiter parked on its current generation.
    /// The generation is bumped on the next allocation, so a reused numeric
    /// address can never match an old waiter's link.
    fn release_node(&mut self, slot: usize) {
        let generation = self.nodes[slot].generation;
        for w in self.waiters.iter_mut() {
            if w.state == WaiterState::Parked && w.linked_to(slot, generation) {
                w.state = WaiterState::Completed;
                w.completion = Some(Completion {
                    cause: WakeCause::Revoked,
                    waitv_index: 0,
                });
            }
        }
        self.nodes[slot].key = None;
        self.nodes[slot].word = 0;
    }

    // ---- mapping / word store -------------------------------------------

    /// Publish a mapped private futex word (address-space scoped).
    pub fn map_private(&mut self, space: u32, addr: u64, word: u32) -> Result<(), Errno> {
        self.alloc_node(Key::Private { space, addr }, word)?;
        Ok(())
    }

    /// Publish a mapped shared futex word (backing scoped, address independent).
    pub fn map_shared(&mut self, backing: u64, offset: u64, word: u32) -> Result<(), Errno> {
        self.alloc_node(Key::Shared { backing, offset }, word)?;
        Ok(())
    }

    /// Release a private address: revoke its waiters and retire the binding.
    pub fn release_address(&mut self, space: u32, addr: u64) -> Result<(), Errno> {
        let slot = self.resolve(Key::Private { space, addr })?;
        self.release_node(slot);
        Ok(())
    }

    /// Release a shared backing range: revoke its waiters and retire the binding.
    pub fn release_backing(&mut self, backing: u64, offset: u64) -> Result<(), Errno> {
        let slot = self.resolve(Key::Shared { backing, offset })?;
        self.release_node(slot);
        Ok(())
    }

    /// Synchronize a userspace store into the modeled word. A futex store does
    /// not itself wake anyone; the waker must issue an explicit wake.
    pub fn write_word(&mut self, key: Key, value: u32) -> Result<(), Errno> {
        let slot = self.resolve(key)?;
        self.nodes[slot].word = value;
        Ok(())
    }

    pub fn read_word(&self, key: Key) -> Result<u32, Errno> {
        let slot = self.resolve(key)?;
        Ok(self.nodes[slot].word)
    }

    /// Current generation of a live binding, for address-reuse evidence.
    pub fn node_generation(&self, key: Key) -> Option<u64> {
        self.find_node(key).map(|slot| self.nodes[slot].generation)
    }

    pub fn live_nodes(&self) -> usize {
        self.nodes.iter().filter(|n| n.key.is_some()).count()
    }

    pub fn parked(&self) -> usize {
        self.waiters
            .iter()
            .filter(|w| w.state == WaiterState::Parked)
            .count()
    }

    pub fn parked_on(&self, key: Key) -> usize {
        match self.find_node(key) {
            Some(slot) => {
                let generation = self.nodes[slot].generation;
                self.waiters
                    .iter()
                    .filter(|w| w.state == WaiterState::Parked && w.linked_to(slot, generation))
                    .count()
            }
            None => 0,
        }
    }

    // ---- threads / multicore --------------------------------------------

    fn find_thread(&self, tid: u32) -> Option<usize> {
        self.threads.iter().position(|t| t.alive && t.tid == tid)
    }

    fn thread(&self, tid: u32) -> Result<usize, Errno> {
        self.find_thread(tid).ok_or(Errno::Srch)
    }

    pub fn register_thread(&mut self, tid: u32, cpu: u32) -> Result<(), Errno> {
        if tid == 0 || self.find_thread(tid).is_some() {
            return Err(Errno::Inval);
        }
        let slot = self
            .threads
            .iter()
            .position(|t| !t.alive)
            .ok_or(Errno::Nomem)?;
        self.threads[slot] = Thread {
            tid,
            alive: true,
            cpu,
            ..Thread::EMPTY
        };
        Ok(())
    }

    /// CPU migration retags only the `cpu` field of the thread and its parked
    /// waiters; keys, budgets and waiter ownership are unchanged (§8.4).
    pub fn migrate_thread(&mut self, tid: u32, cpu: u32) -> Result<(), Errno> {
        let slot = self.thread(tid)?;
        self.threads[slot].cpu = cpu;
        for w in self.waiters.iter_mut() {
            if w.state == WaiterState::Parked && w.tid == tid {
                w.cpu = cpu;
            }
        }
        Ok(())
    }

    pub fn thread_cpu(&self, tid: u32) -> Result<u32, Errno> {
        let slot = self.thread(tid)?;
        Ok(self.threads[slot].cpu)
    }

    // ---- wait / waitv ----------------------------------------------------

    fn alloc_waiter(&mut self, tid: u32, cpu: u32, bitset: u32) -> Result<usize, Errno> {
        if let Some(slot) = self.find_thread(tid) {
            if self.threads[slot].exiting {
                return Err(Errno::Again);
            }
        }
        let slot = self
            .waiters
            .iter()
            .position(|w| w.state == WaiterState::Free && w.generation < GEN_MAX)
            .ok_or(Errno::Again)?;
        self.waiters[slot].generation += 1;
        self.waiters[slot].state = WaiterState::Parked;
        self.waiters[slot].tid = tid;
        self.waiters[slot].cpu = cpu;
        self.waiters[slot].bitset = bitset;
        self.waiters[slot].link_count = 0;
        self.waiters[slot].completion = None;
        Ok(slot)
    }

    fn cpu_of(&self, tid: u32) -> u32 {
        self.find_thread(tid)
            .map(|s| self.threads[s].cpu)
            .unwrap_or(0)
    }

    /// Atomic compare-and-wait with a full bitset. Returns a ticket when parked;
    /// `EAGAIN` when the word no longer equals `expected` (nothing enqueued).
    pub fn wait(&mut self, key: Key, expected: u32, tid: u32) -> Result<WaitTicket, Errno> {
        self.wait_bitset(key, expected, tid, FUTEX_BITSET_MATCH_ANY)
    }

    /// Atomic compare-and-wait with a bitset. The compare and the enqueue are
    /// one linearized step; a full queue rejects fail-closed with `EAGAIN`.
    pub fn wait_bitset(
        &mut self,
        key: Key,
        expected: u32,
        tid: u32,
        bitset: u32,
    ) -> Result<WaitTicket, Errno> {
        if bitset == 0 {
            return Err(Errno::Inval);
        }
        let slot = self.resolve(key)?;
        // Linearization point: compare + enqueue happen together here.
        if self.nodes[slot].word != expected {
            return Err(Errno::Again);
        }
        let generation = self.nodes[slot].generation;
        let cpu = self.cpu_of(tid);
        let w = self.alloc_waiter(tid, cpu, bitset)?;
        self.waiters[w].links[0] = Link {
            node: slot,
            generation,
        };
        self.waiters[w].link_count = 1;
        Ok(WaitTicket::new(self.waiters[w].generation, w))
    }

    /// Wait on several futexes at once. Either every value still matches and the
    /// waiter is enqueued on ALL keys, or nothing is enqueued (`EAGAIN`). A wake
    /// on any one key completes the waiter and reports that key's index.
    pub fn waitv(&mut self, entries: &[WaitvEntry], tid: u32) -> Result<WaitTicket, Errno> {
        if entries.is_empty() || entries.len() > MAX_WAITV {
            return Err(Errno::Inval);
        }
        // Resolve and compare every entry before allocating anything: a mismatch
        // or duplicate must leave no partial enqueue behind.
        let mut resolved = [0usize; MAX_WAITV];
        for (i, entry) in entries.iter().enumerate() {
            let slot = self.resolve(entry.key)?;
            if self.nodes[slot].word != entry.expected {
                return Err(Errno::Again);
            }
            if entries[..i].iter().any(|e| e.key == entry.key) {
                return Err(Errno::Inval);
            }
            resolved[i] = slot;
        }
        let cpu = self.cpu_of(tid);
        let w = self.alloc_waiter(tid, cpu, FUTEX_BITSET_MATCH_ANY)?;
        for (i, &slot) in resolved[..entries.len()].iter().enumerate() {
            self.waiters[w].links[i] = Link {
                node: slot,
                generation: self.nodes[slot].generation,
            };
        }
        self.waiters[w].link_count = entries.len();
        Ok(WaitTicket::new(self.waiters[w].generation, w))
    }

    // ---- wake / requeue --------------------------------------------------

    fn complete(&mut self, w: usize, cause: WakeCause, waitv_index: u32) {
        self.waiters[w].state = WaiterState::Completed;
        self.waiters[w].completion = Some(Completion { cause, waitv_index });
    }

    /// Wake up to `count` waiters on `key`; returns the number woken. Wakes are
    /// not sticky: a wake with no parked waiter returns 0 and stores nothing.
    pub fn wake(&mut self, key: Key, count: u32) -> Result<usize, Errno> {
        self.wake_bitset(key, count, FUTEX_BITSET_MATCH_ANY)
    }

    pub fn wake_bitset(&mut self, key: Key, count: u32, bitset: u32) -> Result<usize, Errno> {
        if bitset == 0 {
            return Err(Errno::Inval);
        }
        let slot = self.resolve(key)?;
        let generation = self.nodes[slot].generation;
        let mut woken = 0usize;
        for w in 0..MAX_WAITERS {
            if woken >= count as usize {
                break;
            }
            let waiter = &self.waiters[w];
            if waiter.state != WaiterState::Parked || waiter.bitset & bitset == 0 {
                continue;
            }
            if let Some(index) = waiter.links[..waiter.link_count]
                .iter()
                .position(|l| l.node == slot && l.generation == generation)
            {
                self.complete(w, WakeCause::Woken, index as u32);
                woken += 1;
            }
        }
        Ok(woken)
    }

    /// Wake up to `wake_count` waiters on `from`, then move up to `requeue_count`
    /// remaining single-key waiters to `to` without waking them. Returns the
    /// number woken. Waitv (multi-key) waiters are woken but never requeued.
    pub fn requeue(
        &mut self,
        from: Key,
        to: Key,
        wake_count: u32,
        requeue_count: u32,
    ) -> Result<usize, Errno> {
        let from_slot = self.resolve(from)?;
        let to_slot = self.resolve(to)?;
        let from_gen = self.nodes[from_slot].generation;
        let to_gen = self.nodes[to_slot].generation;
        let woken = self.wake(from, wake_count)?;
        let mut moved = 0usize;
        for w in 0..MAX_WAITERS {
            if moved >= requeue_count as usize {
                break;
            }
            let waiter = &self.waiters[w];
            if waiter.state == WaiterState::Parked
                && waiter.link_count == 1
                && waiter.linked_to(from_slot, from_gen)
            {
                self.waiters[w].links[0] = Link {
                    node: to_slot,
                    generation: to_gen,
                };
                moved += 1;
            }
        }
        Ok(woken)
    }

    /// CMP_REQUEUE: only requeue when `from` still holds `expected`; otherwise
    /// `EAGAIN` and no waiter is woken or moved (atomic check).
    pub fn cmp_requeue(
        &mut self,
        from: Key,
        to: Key,
        wake_count: u32,
        requeue_count: u32,
        expected: u32,
    ) -> Result<usize, Errno> {
        let from_slot = self.resolve(from)?;
        if self.nodes[from_slot].word != expected {
            return Err(Errno::Again);
        }
        self.requeue(from, to, wake_count, requeue_count)
    }

    // ---- completion retrieval / timeout / cancel -------------------------

    fn validate_ticket(&self, ticket: WaitTicket) -> Result<usize, Errno> {
        let slot = ticket.slot();
        if slot >= MAX_WAITERS
            || self.waiters[slot].state == WaiterState::Free
            || self.waiters[slot].generation != ticket.generation()
        {
            return Err(Errno::Inval);
        }
        Ok(slot)
    }

    /// Retrieve a waiter's terminal outcome and retire its slot. A still-parked
    /// waiter reports `EAGAIN`; a stale/reused ticket reports `EINVAL`.
    pub fn take_completion(&mut self, ticket: WaitTicket) -> Result<Completion, Errno> {
        let slot = self.validate_ticket(ticket)?;
        match self.waiters[slot].state {
            WaiterState::Parked => Err(Errno::Again),
            WaiterState::Completed => {
                let completion = self.waiters[slot].completion.ok_or(Errno::Inval)?;
                self.waiters[slot].state = WaiterState::Free;
                self.waiters[slot].completion = None;
                self.waiters[slot].link_count = 0;
                Ok(completion)
            }
            WaiterState::Free => Err(Errno::Inval),
        }
    }

    /// Expire a parked wait's deadline (ETIMEDOUT at the ABI frontend).
    pub fn timeout(&mut self, ticket: WaitTicket) -> Result<(), Errno> {
        let slot = self.validate_ticket(ticket)?;
        if self.waiters[slot].state != WaiterState::Parked {
            return Err(Errno::Again);
        }
        self.complete(slot, WakeCause::Timedout, 0);
        Ok(())
    }

    /// Interrupt a parked wait for a caught signal or cancellation (EINTR).
    pub fn interrupt(&mut self, ticket: WaitTicket) -> Result<(), Errno> {
        let slot = self.validate_ticket(ticket)?;
        if self.waiters[slot].state != WaiterState::Parked {
            return Err(Errno::Again);
        }
        self.complete(slot, WakeCause::Interrupted, 0);
        Ok(())
    }

    // ---- robust list / clear_child_tid -----------------------------------

    fn registration_thread(&self, tid: u32) -> Result<usize, Errno> {
        let slot = self.thread(tid)?;
        if self.threads[slot].exiting {
            return Err(Errno::Again);
        }
        Ok(slot)
    }

    fn bind_exit(&self, key: Key) -> ExitBinding {
        ExitBinding {
            key,
            link: self.find_node(key).map(|node| Link {
                node,
                generation: self.nodes[node].generation,
            }),
        }
    }

    /// The domain's mapping table is authoritative for this candidate. A
    /// missing link was never resolved at registration; a mismatched link was
    /// retired by release_node. Neither may be resolved again by numeric key.
    fn resolve_exit(&self, binding: ExitBinding) -> Result<usize, Errno> {
        let link = binding.link.ok_or(Errno::Fault)?;
        let node = self.nodes.get(link.node).ok_or(Errno::Fault)?;
        if node.key == Some(binding.key) && node.generation == link.generation {
            Ok(link.node)
        } else {
            Err(Errno::Fault)
        }
    }

    fn wake_exit_one(&mut self, node: usize, cause: WakeCause) -> bool {
        let generation = self.nodes[node].generation;
        for w in 0..MAX_WAITERS {
            let waiter = &self.waiters[w];
            if waiter.state != WaiterState::Parked {
                continue;
            }
            if let Some(index) = waiter.links[..waiter.link_count]
                .iter()
                .position(|link| link.node == node && link.generation == generation)
            {
                self.complete(w, cause, index as u32);
                return true;
            }
        }
        false
    }

    /// Register a thread's robust-list head. Only the exact 64-bit head length
    /// is accepted; the head token is stored, never dereferenced.
    pub fn set_robust_list(&mut self, tid: u32, head: u64, len: u64) -> Result<(), Errno> {
        let slot = self.registration_thread(tid)?;
        if len != ROBUST_LIST_HEAD_LEN {
            return Err(Errno::Inval);
        }
        self.threads[slot].robust_registered = true;
        self.threads[slot].robust_head = head;
        self.threads[slot].robust_len = len;
        Ok(())
    }

    pub fn get_robust_list(&self, tid: u32) -> Result<(u64, u64), Errno> {
        let slot = self.thread(tid)?;
        if !self.threads[slot].robust_registered {
            return Err(Errno::Srch);
        }
        Ok((
            self.threads[slot].robust_head,
            self.threads[slot].robust_len,
        ))
    }

    /// Add an owned futex to the thread's bounded robust list. The backend
    /// supplies the list contents it copied from userspace under the lock.
    pub fn robust_add(&mut self, tid: u32, key: Key) -> Result<(), Errno> {
        let slot = self.registration_thread(tid)?;
        if !self.threads[slot].robust_registered {
            return Err(Errno::Inval);
        }
        let binding = self.bind_exit(key);
        if self.threads[slot].robust.contains(&Some(binding)) {
            return Ok(());
        }
        let entry = self.threads[slot]
            .robust
            .iter_mut()
            .find(|k| k.is_none())
            .ok_or(Errno::Nomem)?;
        *entry = Some(binding);
        Ok(())
    }

    /// Record the lock acquisition in progress (`list_op_pending`), processed
    /// first on exit so a half-acquired robust mutex is not leaked.
    pub fn robust_set_pending(&mut self, tid: u32, key: Key) -> Result<(), Errno> {
        let slot = self.registration_thread(tid)?;
        let binding = self.bind_exit(key);
        self.threads[slot].robust_pending = Some(binding);
        Ok(())
    }

    /// Register `clear_child_tid`: on exit the word is zeroed and one waiter is
    /// woken (the `set_tid_address` exit obligation, proposal §7.4).
    pub fn set_tid_address(&mut self, tid: u32, key: Key) -> Result<(), Errno> {
        let slot = self.registration_thread(tid)?;
        let binding = self.bind_exit(key);
        self.resolve_exit(binding)?;
        self.threads[slot].clear_child_tid = Some(binding);
        Ok(())
    }

    /// Mark the original robust binding dead, preserving WAITERS and returning
    /// the actual WAITV index. A non-owner word is not modified.
    fn robust_exit_one(&mut self, tid: u32, binding: ExitBinding) -> Result<bool, Errno> {
        let node = self.resolve_exit(binding)?;
        let word = self.nodes[node].word;
        if word & FUTEX_TID_MASK != tid {
            return Ok(false);
        }
        self.nodes[node].word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        Ok(self.wake_exit_one(node, WakeCause::OwnerDied))
    }

    fn account_robust(&mut self, slot: usize, result: Result<bool, Errno>) -> Result<(), Errno> {
        let did_wake = result?;
        self.threads[slot].exit_report.robust_processed += 1;
        self.threads[slot].exit_report.robust_woken += usize::from(did_wake);
        Ok(())
    }

    /// Process pending first, then the retained entries. A proven retired or
    /// never-resolved binding is terminal for that binding: report EFAULT once
    /// without touching any replacement, then resume remaining obligations on
    /// retry. The faulting entry cannot be repaired by re-resolving its key.
    /// Successful entries are consumed exactly once, with cumulative counters
    /// retained until successful exit. Other errors retain the original entry.
    /// This model has no hardware UNKNOWN-stop proof; it cannot authorize
    /// retirement of an uncertain external mapping.
    fn exit_robust_list(&mut self, tid: u32, slot: usize) -> Result<(), Errno> {
        if let Some(binding) = self.threads[slot].robust_pending {
            let result = self.robust_exit_one(tid, binding);
            if result.is_ok() || result == Err(Errno::Fault) {
                self.threads[slot].robust_pending = None;
                // list_op_pending may also be in the copied list. It is the
                // same obligation only if key, slot and generation all match.
                for entry in &mut self.threads[slot].robust {
                    if *entry == Some(binding) {
                        *entry = None;
                    }
                }
            }
            self.account_robust(slot, result)?;
        }
        for i in 0..MAX_ROBUST {
            if let Some(binding) = self.threads[slot].robust[i] {
                let result = self.robust_exit_one(tid, binding);
                if result.is_ok() || result == Err(Errno::Fault) {
                    self.threads[slot].robust[i] = None;
                }
                self.account_robust(slot, result)?;
            }
        }
        Ok(())
    }

    /// Full thread exit: robust-list walk, clear_child_tid zero+wake, complete
    /// any waiter this thread still owns, then retire the thread slot. A fault
    /// retains the original thread and all unfinished registrations; the
    /// supervisor may retry on any CPU. No new registration or wait by that
    /// exiting thread is admitted between attempts.
    pub fn thread_exit(&mut self, tid: u32) -> Result<ExitReport, Errno> {
        let slot = self.thread(tid)?;
        self.threads[slot].exiting = true;
        self.exit_robust_list(tid, slot)?;
        let mut report = self.threads[slot].exit_report;

        if let Some(binding) = self.threads[slot].clear_child_tid.take() {
            // Preserve the existing best-effort clear semantics: an already
            // retired binding is not written, and tid_cleared remains false.
            if let Ok(node) = self.resolve_exit(binding) {
                self.nodes[node].word = 0;
                self.wake_exit_one(node, WakeCause::Woken);
                report.tid_cleared = true;
            }
        }

        for w in 0..MAX_WAITERS {
            if self.waiters[w].state == WaiterState::Parked && self.waiters[w].tid == tid {
                self.complete(w, WakeCause::ThreadExited, 0);
                report.waiters_completed += 1;
            }
        }

        self.threads[slot] = Thread::EMPTY;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Key = Key::Private {
        space: 1,
        addr: 0x1000,
    };
    const B: Key = Key::Private {
        space: 1,
        addr: 0x2000,
    };

    fn domain() -> FutexDomain {
        let mut d = FutexDomain::new();
        d.register_thread(10, 0).unwrap();
        d.register_thread(20, 1).unwrap();
        d.register_thread(30, 2).unwrap();
        d
    }

    // ---- basic wait/wake atomicity + linearization -----------------------

    #[test]
    fn wait_parks_on_match_and_wake_completes_exactly_once() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let ticket = d.wait(A, 0, 10).unwrap();
        assert_eq!(d.parked_on(A), 1);
        // Not yet complete: retrieval would block.
        assert_eq!(d.take_completion(ticket), Err(Errno::Again));
        assert_eq!(d.wake(A, 1), Ok(1));
        assert_eq!(
            d.take_completion(ticket),
            Ok(Completion {
                cause: WakeCause::Woken,
                waitv_index: 0
            })
        );
        // A second wake finds nobody; the ticket is now stale.
        assert_eq!(d.wake(A, 1), Ok(0));
        assert_eq!(d.take_completion(ticket), Err(Errno::Inval));
        assert_eq!(d.parked(), 0);
    }

    #[test]
    fn value_mismatch_rejects_without_enqueue() {
        let mut d = domain();
        d.map_private(1, 0x1000, 7).unwrap();
        assert_eq!(d.wait(A, 0, 10), Err(Errno::Again));
        assert_eq!(d.parked(), 0);
    }

    #[test]
    fn wake_before_enqueue_is_not_sticky_and_compare_and_wait_is_atomic() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        // A store+wake that happens entirely BEFORE the wait: the wait must see
        // the new value and reject (EAGAIN), never park on a stale compare.
        d.write_word(A, 1).unwrap();
        assert_eq!(d.wake(A, 1), Ok(0)); // no waiter yet; wake stores nothing
        assert_eq!(d.wait(A, 0, 10), Err(Errno::Again));
        assert_eq!(d.parked(), 0);
        // A wait that parks BEFORE the store+wake is woken exactly once: there is
        // no interleaving window between compare and enqueue (lost-wakeup race).
        d.write_word(A, 0).unwrap();
        let ticket = d.wait(A, 0, 10).unwrap();
        d.write_word(A, 1).unwrap();
        assert_eq!(d.wake(A, 1), Ok(1));
        assert_eq!(d.take_completion(ticket).unwrap().cause, WakeCause::Woken);
    }

    #[test]
    fn wake_count_bounds_and_bitset_filtering() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let t1 = d.wait_bitset(A, 0, 10, 0b01).unwrap();
        let t2 = d.wait_bitset(A, 0, 20, 0b10).unwrap();
        let t3 = d.wait_bitset(A, 0, 30, 0b11).unwrap();
        // Wake only bitset 0b01: t1 and t3 match, capped at 1.
        assert_eq!(d.wake_bitset(A, 1, 0b01), Ok(1));
        assert_eq!(d.take_completion(t1).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.parked_on(A), 2);
        // Wake the rest with MATCH_ANY.
        assert_eq!(d.wake(A, 8), Ok(2));
        assert_eq!(d.take_completion(t2).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.take_completion(t3).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.wait_bitset(A, 0, 10, 0), Err(Errno::Inval));
        assert_eq!(d.wake_bitset(A, 1, 0), Err(Errno::Inval));
    }

    #[test]
    fn unmapped_key_faults_and_invalid_args_reject() {
        let mut d = domain();
        assert_eq!(d.wait(A, 0, 10), Err(Errno::Fault));
        assert_eq!(d.wake(A, 1), Err(Errno::Fault));
        assert_eq!(d.read_word(A), Err(Errno::Fault));
        assert_eq!(d.release_address(1, 0x1000), Err(Errno::Fault));
    }

    // ---- requeue / cmp_requeue -------------------------------------------

    #[test]
    fn requeue_wakes_then_moves_remaining_without_waking() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        let t1 = d.wait(A, 0, 10).unwrap();
        let t2 = d.wait(A, 0, 20).unwrap();
        let t3 = d.wait(A, 0, 30).unwrap();
        // Wake 1, move up to 2 to B.
        assert_eq!(d.requeue(A, B, 1, 2), Ok(1));
        assert_eq!(d.take_completion(t1).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.parked_on(A), 0);
        assert_eq!(d.parked_on(B), 2);
        // The moved waiters are NOT woken by the requeue itself.
        assert_eq!(d.take_completion(t2), Err(Errno::Again));
        assert_eq!(d.wake(B, 2), Ok(2));
        assert_eq!(d.take_completion(t2).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.take_completion(t3).unwrap().cause, WakeCause::Woken);
    }

    #[test]
    fn cmp_requeue_checks_word_atomically() {
        let mut d = domain();
        d.map_private(1, 0x1000, 5).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        let t = d.wait(A, 5, 10).unwrap();
        // Word changed: no wake, no move.
        d.write_word(A, 6).unwrap();
        assert_eq!(d.cmp_requeue(A, B, 1, 1, 5), Err(Errno::Again));
        assert_eq!(d.parked_on(A), 1);
        assert_eq!(d.parked_on(B), 0);
        // Matching word: requeue proceeds.
        assert_eq!(d.cmp_requeue(A, B, 0, 1, 6), Ok(0));
        assert_eq!(d.parked_on(B), 1);
        assert_eq!(d.wake(B, 1), Ok(1));
        assert_eq!(d.take_completion(t).unwrap().cause, WakeCause::Woken);
    }

    // ---- waitv -----------------------------------------------------------

    #[test]
    fn waitv_enqueues_on_all_and_any_wake_reports_index() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        let entries = [
            WaitvEntry {
                key: A,
                expected: 0,
            },
            WaitvEntry {
                key: B,
                expected: 0,
            },
        ];
        let ticket = d.waitv(&entries, 10).unwrap();
        assert_eq!(d.parked_on(A), 1);
        assert_eq!(d.parked_on(B), 1);
        assert_eq!(d.parked(), 1); // one waiter, two links
        // Wake the second key: the whole waiter completes with index 1.
        assert_eq!(d.wake(B, 1), Ok(1));
        assert_eq!(
            d.take_completion(ticket),
            Ok(Completion {
                cause: WakeCause::Woken,
                waitv_index: 1
            })
        );
        assert_eq!(d.parked_on(A), 0);
        assert_eq!(d.parked(), 0);
    }

    #[test]
    fn waitv_mismatch_or_duplicate_leaves_no_partial_enqueue() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 9).unwrap();
        let mismatch = [
            WaitvEntry {
                key: A,
                expected: 0,
            },
            WaitvEntry {
                key: B,
                expected: 0,
            }, // B holds 9
        ];
        assert_eq!(d.waitv(&mismatch, 10), Err(Errno::Again));
        assert_eq!(d.parked(), 0);
        let dup = [
            WaitvEntry {
                key: A,
                expected: 0,
            },
            WaitvEntry {
                key: A,
                expected: 0,
            },
        ];
        assert_eq!(d.waitv(&dup, 10), Err(Errno::Inval));
        assert_eq!(d.parked(), 0);
        assert_eq!(d.waitv(&[], 10), Err(Errno::Inval));
    }

    // ---- address reuse / stale waiter (negative control) -----------------

    #[test]
    fn reused_address_does_not_revive_old_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let gen1 = d.node_generation(A).unwrap();
        let old = d.wait(A, 0, 10).unwrap();
        // Free the address: the old waiter is revoked, not left hanging.
        d.release_address(1, 0x1000).unwrap();
        assert_eq!(
            d.take_completion(old),
            Ok(Completion {
                cause: WakeCause::Revoked,
                waitv_index: 0
            })
        );
        // Reuse the SAME numeric address: a new generation, a new waiter.
        d.map_private(1, 0x1000, 0).unwrap();
        let gen2 = d.node_generation(A).unwrap();
        assert!(gen2 > gen1);
        let fresh = d.wait(A, 0, 20).unwrap();
        // A wake on the reused address wakes ONLY the new waiter.
        assert_eq!(d.wake(A, 8), Ok(1));
        assert_eq!(d.take_completion(fresh).unwrap().cause, WakeCause::Woken);
        // The old ticket is stale and can never be revived or re-completed.
        assert_eq!(d.take_completion(old), Err(Errno::Inval));
        assert_eq!(d.parked(), 0);
    }

    #[test]
    fn stale_waiter_ticket_cannot_wake_or_complete_reused_slot() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let old = d.wait(A, 0, 10).unwrap();
        d.wake(A, 1).unwrap();
        d.take_completion(old).unwrap(); // slot freed
        // Reuse the waiter slot with a new ticket.
        let new = d.wait(A, 0, 20).unwrap();
        assert_ne!(old, new);
        // The old ticket must not retrieve or disturb the new waiter.
        assert_eq!(d.take_completion(old), Err(Errno::Inval));
        assert_eq!(d.timeout(old), Err(Errno::Inval));
        assert_eq!(d.parked_on(A), 1);
        assert_eq!(d.wake(A, 1), Ok(1));
        assert_eq!(d.take_completion(new).unwrap().cause, WakeCause::Woken);
    }

    #[test]
    fn release_revokes_waitv_waiter_on_any_revoked_key() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        let entries = [
            WaitvEntry {
                key: A,
                expected: 0,
            },
            WaitvEntry {
                key: B,
                expected: 0,
            },
        ];
        let ticket = d.waitv(&entries, 10).unwrap();
        d.release_address(1, 0x2000).unwrap();
        assert_eq!(d.take_completion(ticket).unwrap().cause, WakeCause::Revoked);
        assert_eq!(d.parked(), 0);
    }

    // ---- shared futex: cross-process different addresses -----------------

    #[test]
    fn shared_backing_aliases_across_processes_and_addresses() {
        let mut d = domain();
        // Two processes map the same backing at different virtual addresses.
        d.map_shared(77, 0, 0).unwrap();
        let shared = Key::Shared {
            backing: 77,
            offset: 0,
        };
        let t1 = d.wait(shared, 0, 10).unwrap();
        let t2 = d.wait(shared, 0, 20).unwrap();
        assert_eq!(d.parked_on(shared), 2);
        assert_eq!(d.wake(shared, 2), Ok(2));
        assert_eq!(d.take_completion(t1).unwrap().cause, WakeCause::Woken);
        assert_eq!(d.take_completion(t2).unwrap().cause, WakeCause::Woken);
        // A private address with the same numeric value is a different node:
        // independent word and wait queue, never aliased to the shared backing.
        d.map_private(1, 0, 0).unwrap();
        let private = Key::Private { space: 1, addr: 0 };
        d.write_word(shared, 11).unwrap();
        d.write_word(private, 22).unwrap();
        assert_eq!(d.read_word(shared).unwrap(), 11);
        assert_eq!(d.read_word(private).unwrap(), 22);
        d.wait(private, 22, 10).unwrap();
        assert_eq!(d.wake(shared, 1), Ok(0));
        assert_eq!(d.parked_on(private), 1);
    }

    // ---- robust list / thread exit ---------------------------------------

    #[test]
    fn robust_exit_marks_owner_died_and_wakes_one_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap(); // word TID field = owner 10
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, A).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_processed, 1);
        assert_eq!(report.robust_woken, 1);
        assert_eq!(d.read_word(A).unwrap(), FUTEX_OWNER_DIED);
        assert_eq!(
            d.take_completion(waiter).unwrap().cause,
            WakeCause::OwnerDied
        );
        assert_eq!(d.get_robust_list(10), Err(Errno::Srch));
    }

    #[test]
    fn robust_exit_preserves_waiters_bit_and_skips_unowned_words() {
        let mut d = domain();
        // Owner 10 with WAITERS set; a second word owned by another thread.
        d.map_private(1, 0x1000, 10 | FUTEX_WAITERS).unwrap();
        d.map_private(1, 0x2000, 20).unwrap();
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, A).unwrap();
        d.robust_add(10, B).unwrap(); // not owned by 10 -> skipped
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_processed, 2);
        assert_eq!(report.robust_woken, 0);
        assert_eq!(d.read_word(A).unwrap(), FUTEX_WAITERS | FUTEX_OWNER_DIED);
        assert_eq!(d.read_word(B).unwrap(), 20); // untouched
    }

    #[test]
    fn robust_pending_entry_is_processed_first_on_exit() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_set_pending(10, A).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_processed, 1);
        assert_eq!(report.robust_woken, 1);
        assert_eq!(d.read_word(A).unwrap(), FUTEX_OWNER_DIED);
        assert_eq!(
            d.take_completion(waiter).unwrap().cause,
            WakeCause::OwnerDied
        );
    }

    #[test]
    fn robust_list_requires_registration_and_exact_length() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        assert_eq!(d.robust_add(10, A), Err(Errno::Inval));
        assert_eq!(
            d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN + 1),
            Err(Errno::Inval)
        );
        assert_eq!(d.get_robust_list(10), Err(Errno::Srch));
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        assert_eq!(d.get_robust_list(10), Ok((0xabc, ROBUST_LIST_HEAD_LEN)));
        d.robust_add(10, A).unwrap();
    }

    #[test]
    fn missing_robust_handling_leaves_owner_word_and_waiter_parked() {
        // Negative control: a thread that never registered a robust list exits
        // without marking its futex dead; the waiter is NOT woken by exit.
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_processed, 0);
        assert_eq!(report.robust_woken, 0);
        assert_eq!(d.read_word(A).unwrap(), 10); // no OWNER_DIED
        assert_eq!(d.parked_on(A), 1); // waiter still parked (not revived)
        assert_eq!(d.take_completion(waiter), Err(Errno::Again));
    }

    #[test]
    fn clear_child_tid_zeroed_and_wakes_on_exit() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.set_tid_address(10, A).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert!(report.tid_cleared);
        assert_eq!(d.read_word(A).unwrap(), 0);
        assert_eq!(d.take_completion(waiter).unwrap().cause, WakeCause::Woken);
    }

    #[test]
    fn exiting_thread_completes_its_own_parked_waiters() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let own = d.wait(A, 0, 10).unwrap();
        let other = d.wait(A, 0, 20).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.waiters_completed, 1);
        assert_eq!(
            d.take_completion(own).unwrap().cause,
            WakeCause::ThreadExited
        );
        assert_eq!(d.parked_on(A), 1); // other thread's waiter untouched
        assert_eq!(d.wake(A, 1), Ok(1));
        assert_eq!(d.take_completion(other).unwrap().cause, WakeCause::Woken);
    }

    // ---- multicore exit / migration / concurrent exit+requeue ------------

    #[test]
    fn cpu_migration_does_not_change_key_owner_or_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let ticket = d.wait(A, 0, 10).unwrap();
        assert_eq!(d.thread_cpu(10), Ok(0));
        d.migrate_thread(10, 3).unwrap();
        assert_eq!(d.thread_cpu(10), Ok(3));
        // Same key, same owner, same waiter; still woken normally.
        assert_eq!(d.parked_on(A), 1);
        assert_eq!(d.wake(A, 1), Ok(1));
        assert_eq!(d.take_completion(ticket).unwrap().cause, WakeCause::Woken);
    }

    #[test]
    fn concurrent_exit_then_requeue_does_not_double_wake_or_lose_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, A).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        // Core 0: owner exits first (marks dead, wakes the waiter).
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_woken, 1);
        // Core 1: a requeue afterwards must not re-wake or move the completed one.
        assert_eq!(d.requeue(A, B, 1, 1), Ok(0));
        assert_eq!(d.parked_on(B), 0);
        assert_eq!(
            d.take_completion(waiter).unwrap().cause,
            WakeCause::OwnerDied
        );
        assert_eq!(d.take_completion(waiter), Err(Errno::Inval));
    }

    #[test]
    fn concurrent_requeue_then_exit_wakes_on_the_new_key_only() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.map_private(1, 0x2000, 0).unwrap();
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, A).unwrap();
        let waiter = d.wait(A, 10, 20).unwrap();
        // Core 1 requeues the waiter away from A BEFORE the owner exits.
        assert_eq!(d.requeue(A, B, 0, 1), Ok(0));
        assert_eq!(d.parked_on(B), 1);
        // Core 0 exit marks A dead but finds no waiter on A (it moved).
        let report = d.thread_exit(10).unwrap();
        assert_eq!(report.robust_processed, 1);
        assert_eq!(report.robust_woken, 0);
        assert_eq!(d.read_word(A).unwrap(), FUTEX_OWNER_DIED);
        // The moved waiter is intact on B and woken exactly once there.
        assert_eq!(d.take_completion(waiter), Err(Errno::Again));
        assert_eq!(d.wake(B, 1), Ok(1));
        assert_eq!(d.take_completion(waiter).unwrap().cause, WakeCause::Woken);
    }

    // ---- timeout / cancel ------------------------------------------------

    #[test]
    fn timeout_and_interrupt_complete_parked_waiters() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let t1 = d.wait(A, 0, 10).unwrap();
        let t2 = d.wait(A, 0, 20).unwrap();
        d.timeout(t1).unwrap();
        d.interrupt(t2).unwrap();
        assert_eq!(d.take_completion(t1).unwrap().cause, WakeCause::Timedout);
        assert_eq!(d.take_completion(t2).unwrap().cause, WakeCause::Interrupted);
        assert_eq!(d.parked(), 0);
        // Completing an already-completed waiter is rejected, not repeated.
        assert_eq!(d.timeout(t1), Err(Errno::Inval));
    }

    // ---- bounded exhaustion: fail-closed rejection -----------------------

    #[test]
    fn full_wait_queue_rejects_fail_closed_without_disturbing_existing() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        let mut tickets = [None; MAX_WAITERS];
        for slot in tickets.iter_mut() {
            *slot = Some(d.wait(A, 0, 10).unwrap());
        }
        assert_eq!(d.parked(), MAX_WAITERS);
        // The next wait is rejected (EAGAIN) and enqueues nothing.
        assert_eq!(d.wait(A, 0, 20), Err(Errno::Again));
        assert_eq!(d.parked(), MAX_WAITERS);
        // Existing waiters are unaffected and still wake normally.
        assert_eq!(d.wake(A, MAX_WAITERS as u32), Ok(MAX_WAITERS));
        for slot in tickets.iter().flatten() {
            assert_eq!(d.take_completion(*slot).unwrap().cause, WakeCause::Woken);
        }
        assert_eq!(d.parked(), 0);
    }

    #[test]
    fn node_table_exhaustion_reports_nomem_and_retires_at_gen_max() {
        let mut d = FutexDomain::new();
        for i in 0..MAX_NODES {
            d.map_private(1, i as u64, 0).unwrap();
        }
        assert_eq!(d.map_private(1, MAX_NODES as u64, 0), Err(Errno::Nomem));
        // A released slot is reusable with a fresh generation...
        d.release_address(1, 0).unwrap();
        d.map_private(1, 0, 0).unwrap();
        assert_eq!(d.live_nodes(), MAX_NODES);
        // ...until its generation is exhausted, then it retires permanently.
        d.nodes[0].generation = GEN_MAX;
        d.release_address(1, 0).unwrap();
        assert_eq!(d.map_private(1, 0, 0), Err(Errno::Nomem));
    }

    #[test]
    fn robust_list_and_thread_table_exhaustion_reject() {
        let mut d = domain();
        d.set_robust_list(10, 0xabc, ROBUST_LIST_HEAD_LEN).unwrap();
        for i in 0..MAX_ROBUST {
            d.map_private(1, i as u64, 10).unwrap();
            d.robust_add(
                10,
                Key::Private {
                    space: 1,
                    addr: i as u64,
                },
            )
            .unwrap();
        }
        d.map_private(1, MAX_ROBUST as u64, 10).unwrap();
        assert_eq!(
            d.robust_add(
                10,
                Key::Private {
                    space: 1,
                    addr: MAX_ROBUST as u64
                }
            ),
            Err(Errno::Nomem)
        );
        // Thread table is bounded too.
        let mut full = FutexDomain::new();
        for t in 0..MAX_THREADS {
            full.register_thread(t as u32 + 1, 0).unwrap();
        }
        assert_eq!(full.register_thread(999, 0), Err(Errno::Nomem));
    }

    // ---- exit registration identity and retry custody -------------------

    #[test]
    fn exit_clear_tid_cross_slot_equal_generation_does_not_touch_replacement() {
        let mut d = domain();
        d.map_private(1, 0x2000, 0).unwrap();
        d.map_private(1, 0x1000, 10).unwrap();
        d.release_address(1, 0x1000).unwrap();
        d.map_private(1, 0x1000, 10).unwrap();
        let old_gen = d.node_generation(A);
        d.set_tid_address(10, A).unwrap();
        let old_wait = d.wait(A, 10, 20).unwrap();
        d.release_address(1, 0x2000).unwrap();
        d.release_address(1, 0x1000).unwrap();
        d.map_private(1, 0x1000, 77).unwrap();
        assert_eq!(d.node_generation(A), old_gen);
        let fresh = d.wait(A, 77, 20).unwrap();
        assert!(!d.thread_exit(10).unwrap().tid_cleared);
        assert_eq!(d.read_word(A), Ok(77));
        assert_eq!(
            d.take_completion(old_wait).unwrap().cause,
            WakeCause::Revoked
        );
        assert_eq!(d.take_completion(fresh), Err(Errno::Again));
        assert_eq!(d.thread_exit(10), Err(Errno::Srch));
    }

    #[test]
    fn exit_clear_tid_reports_second_waitv_link() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 10).unwrap();
        d.set_tid_address(10, B).unwrap();
        let t = d
            .waitv(
                &[
                    WaitvEntry {
                        key: A,
                        expected: 0,
                    },
                    WaitvEntry {
                        key: B,
                        expected: 10,
                    },
                ],
                20,
            )
            .unwrap();
        assert!(d.thread_exit(10).unwrap().tid_cleared);
        assert_eq!(
            d.take_completion(t),
            Ok(Completion {
                cause: WakeCause::Woken,
                waitv_index: 1,
            })
        );
        assert_eq!(d.read_word(B), Ok(0));
        assert_eq!(d.take_completion(t), Err(Errno::Inval));
    }

    #[test]
    fn exit_robust_reports_second_waitv_link() {
        let mut d = domain();
        d.map_private(1, 0x1000, 0).unwrap();
        d.map_private(1, 0x2000, 10 | FUTEX_WAITERS).unwrap();
        d.set_robust_list(10, 1, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, B).unwrap();
        let t = d
            .waitv(
                &[
                    WaitvEntry {
                        key: A,
                        expected: 0,
                    },
                    WaitvEntry {
                        key: B,
                        expected: 10 | FUTEX_WAITERS,
                    },
                ],
                20,
            )
            .unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!((report.robust_processed, report.robust_woken), (1, 1));
        assert_eq!(
            d.take_completion(t),
            Ok(Completion {
                cause: WakeCause::OwnerDied,
                waitv_index: 1,
            })
        );
        assert_eq!(d.read_word(B), Ok(FUTEX_OWNER_DIED | FUTEX_WAITERS));
    }

    #[test]
    fn exit_robust_shared_reuse_fault_then_original_exit_completes() {
        let mut d = domain();
        let shared = Key::Shared {
            backing: 17,
            offset: 0x1000,
        };
        d.map_shared(17, 0x1000, 10).unwrap();
        d.map_private(1, 0x2000, 10).unwrap();
        d.set_tid_address(10, B).unwrap();
        d.set_robust_list(10, 1, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_add(10, shared).unwrap();
        d.release_backing(17, 0x1000).unwrap();
        d.map_shared(17, 0x1000, 10).unwrap();
        let fresh = d.wait(shared, 10, 20).unwrap();
        assert_eq!(d.thread_exit(10), Err(Errno::Fault));
        assert_eq!(d.read_word(B), Ok(10));
        assert_eq!(d.register_thread(10, 3), Err(Errno::Inval));
        assert!(d.thread_exit(10).unwrap().tid_cleared);
        assert_eq!(d.read_word(shared), Ok(10));
        assert_eq!(d.take_completion(fresh), Err(Errno::Again));
        assert_eq!(d.thread_exit(10), Err(Errno::Srch));
    }

    #[test]
    fn exit_unresolved_pending_never_captures_late_mapping() {
        let mut d = domain();
        d.set_robust_list(10, 1, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_set_pending(10, A).unwrap();
        d.map_private(1, 0x1000, 10).unwrap();
        let fresh = d.wait(A, 10, 20).unwrap();
        assert_eq!(d.thread_exit(10), Err(Errno::Fault));
        assert_eq!(d.robust_set_pending(10, A), Err(Errno::Again));
        assert_eq!(d.robust_add(10, A), Err(Errno::Again));
        assert_eq!(d.set_tid_address(10, A), Err(Errno::Again));
        assert_eq!(
            d.set_robust_list(10, 2, ROBUST_LIST_HEAD_LEN),
            Err(Errno::Again)
        );
        assert_eq!(d.wait(A, 10, 10), Err(Errno::Again));
        assert_eq!(d.thread_exit(10).unwrap().robust_processed, 0);
        assert_eq!(d.read_word(A), Ok(10));
        assert_eq!(d.take_completion(fresh), Err(Errno::Again));
    }

    #[test]
    fn exit_partial_robust_retry_preserves_later_entry_and_cumulative_report() {
        let mut d = domain();
        let c = Key::Private {
            space: 1,
            addr: 0x3000,
        };
        d.map_private(1, 0x1000, 10).unwrap();
        d.map_private(1, 0x2000, 10).unwrap();
        d.map_private(1, 0x3000, 10).unwrap();
        d.set_robust_list(10, 1, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_set_pending(10, A).unwrap();
        d.robust_add(10, B).unwrap();
        d.robust_add(10, A).unwrap(); // same obligation as pending
        d.robust_add(10, c).unwrap();
        let a = d.wait(A, 10, 20).unwrap();
        let later = d.wait(c, 10, 20).unwrap();
        d.release_address(1, 0x2000).unwrap();
        assert_eq!(d.thread_exit(10), Err(Errno::Fault));
        assert_eq!(d.take_completion(a).unwrap().cause, WakeCause::OwnerDied);
        assert_eq!(d.read_word(c), Ok(10));
        assert_eq!(d.take_completion(later), Err(Errno::Again));
        d.release_address(1, 0x1000).unwrap();
        d.map_private(1, 0x1000, 10).unwrap();
        let fresh = d.wait(A, 10, 20).unwrap();
        d.migrate_thread(10, 3).unwrap();
        let report = d.thread_exit(10).unwrap();
        assert_eq!((report.robust_processed, report.robust_woken), (2, 2));
        assert_eq!(d.read_word(A), Ok(10));
        assert_eq!(d.take_completion(fresh), Err(Errno::Again));
        assert_eq!(
            d.take_completion(later).unwrap().cause,
            WakeCause::OwnerDied
        );
        assert_eq!(d.thread_exit(10), Err(Errno::Srch));
    }

    #[test]
    fn exit_invalid_clear_registration_keeps_original_and_clears_without_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.set_tid_address(10, A).unwrap();
        assert_eq!(d.set_tid_address(10, B), Err(Errno::Fault));
        assert!(d.thread_exit(10).unwrap().tid_cleared);
        assert_eq!(d.read_word(A), Ok(0));
        assert_eq!(d.thread_exit(10), Err(Errno::Srch));
    }

    #[test]
    fn exit_stale_bound_pending_fault_preserves_unfinished_clear_and_own_waiter() {
        let mut d = domain();
        d.map_private(1, 0x1000, 10).unwrap();
        d.map_private(1, 0x2000, 10).unwrap();
        d.set_robust_list(10, 1, ROBUST_LIST_HEAD_LEN).unwrap();
        d.robust_set_pending(10, A).unwrap();
        d.set_tid_address(10, B).unwrap();
        d.release_address(1, 0x1000).unwrap();
        d.map_private(1, 0x1000, 10).unwrap();
        let fresh = d.wait(A, 10, 20).unwrap();
        let own = d.wait(B, 10, 10).unwrap();
        assert_eq!(d.thread_exit(10), Err(Errno::Fault));
        assert_eq!(d.read_word(B), Ok(10));
        assert_eq!(d.take_completion(own), Err(Errno::Again));
        assert!(d.thread_exit(10).unwrap().tid_cleared);
        assert_eq!(d.read_word(A), Ok(10));
        assert_eq!(d.take_completion(fresh), Err(Errno::Again));
        assert_eq!(d.take_completion(own).unwrap().cause, WakeCause::Woken);
    }

    // ---- support registration / PI honesty -------------------------------

    #[test]
    fn pi_and_unsupported_ops_report_enosys_not_fake_success() {
        for op in [
            FUTEX_LOCK_PI,
            FUTEX_UNLOCK_PI,
            FUTEX_TRYLOCK_PI,
            FUTEX_LOCK_PI2,
            FUTEX_WAIT_REQUEUE_PI,
            FUTEX_CMP_REQUEUE_PI,
            FUTEX_FD,
            FUTEX_WAKE_OP,
        ] {
            assert_eq!(op_support(op), Support::Nosys);
            assert_eq!(op_support(op | FUTEX_PRIVATE_FLAG), Support::Nosys);
        }
        for op in [
            FUTEX_WAIT,
            FUTEX_WAKE,
            FUTEX_REQUEUE,
            FUTEX_CMP_REQUEUE,
            FUTEX_WAIT_BITSET,
            FUTEX_WAKE_BITSET,
        ] {
            assert_eq!(op_support(op), Support::Candidate);
            assert_eq!(op_support(op | FUTEX_PRIVATE_FLAG), Support::Candidate);
        }
    }

    #[test]
    fn private_flag_and_clock_bit_do_not_change_command_support() {
        assert_eq!(
            op_support(FUTEX_WAIT | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME),
            Support::Candidate
        );
        assert_eq!(FUTEX_CMD_MASK & FUTEX_PRIVATE_FLAG, 0);
        assert_eq!(FUTEX_CMD_MASK & FUTEX_CLOCK_REALTIME, 0);
    }
}
