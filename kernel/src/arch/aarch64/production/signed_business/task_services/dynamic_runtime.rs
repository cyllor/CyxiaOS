//! One signed immutable FILE-backed SDK closure. Original EL0 ld.so performs
//! relocation, symbol resolution and TLS. CPU3 retains all FILE authority;
//! CPU2 owns the stopped Linux context. Pages use the canonical Vm/FrameMeta.
use super::super::file_owner::client_read as file;
use super::dynamic_image::{OwnedPageRead, build_initial_stack};
use super::native_runtime::RuntimeError;
use super::*;
use cyxia_kernel_core::security::{
    dynamic_runtime::{
        ACTIVE_OBJECTS as OBJECTS, VerifiedRuntimeBundle, VerifiedRuntimeObject,
    },
    linux_vm,
};
use cyxia_posix::{
    ImageAbi,
    native_process::runtime_file::{FileKey, ReadLease, RuntimeObject},
    executable::{self, Region, paged},
};
use vm::runtime_image::ImageReservation;

const OUTPUT: usize = 256;
const HEAP_BASE: u64 = if cfg!(feature = "v0303-browser-runtime-trial") {
    320 << 30
} else {
    0x2004_000000
};
#[cfg(not(feature = "v0303-browser-runtime-trial"))]
const HEAP_LIMIT: u64 = HEAP_BASE + 128 * PAGE as u64;
#[cfg(feature = "v0303-browser-runtime-trial")]
const HEAP_LIMIT: u64 =
    HEAP_BASE + cyxia_kernel_core::security::memory::browser_layout::PROCESS_BRK_BYTES;
const MAGIC: u64 = 0x4359_5844_5344_4b31;
#[used]
#[unsafe(export_name = "V0303_DYNAMIC_SDK_REPORT")]
static REPORT: [AtomicU64; 96] = [const { AtomicU64::new(0) }; 96];
#[cfg(feature = "v0303-segmented-runtime-trial")]
#[used]
#[unsafe(export_name = "V0303_BROWSER_RESIDENT_REPORT")]
static RESIDENT: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
#[cfg(feature = "v0303-segmented-runtime-trial")]
const RESIDENT_BYTES: usize = core::mem::size_of_val(&RESIDENT);
#[cfg(not(feature = "v0303-segmented-runtime-trial"))]
const RESIDENT_BYTES: usize = 0;

fn observe(index: usize, value: u64) {
    REPORT[index].store(value, Ordering::Release);
}
fn add(index: usize, value: u64) {
    REPORT[index].fetch_add(value, Ordering::AcqRel);
}
fn bit(index: usize, object: usize) {
    REPORT[index].fetch_or(1 << object, Ordering::AcqRel);
}

static ENTROPY_EPOCH: AtomicU64 = AtomicU64::new(0);
static mut ENTROPY: [u8; 272] = [0; 272];
pub(super) fn stage_entropy(epoch: u64, bytes: &[u8; 272]) -> Result<(), Error> {
    if cpu::slot() != 0 || epoch == 0 || ENTROPY_EPOCH.load(Ordering::Acquire) != 0 {
        return Err(Error::Denied);
    }
    // Separate boot DRBG draw; no address/timestamp/fixed-seed randomness.
    unsafe {
        addr_of_mut!(ENTROPY).write(*bytes);
    }
    ENTROPY_EPOCH.store(epoch, Ordering::Release);
    Ok(())
}

#[derive(Clone, Copy)]
struct Fd {
    object: u8,
    offset: u64,
    cloexec: bool,
    stream: u8,
}
// Snapshot only: the original Descriptors/OpenDescriptions own every name,
// shared offset and reference. FILE execution tokens remain with their native
// owner. 0xff distinguishes streams from verified immutable manifest views.
#[derive(Clone, Copy)]
enum Work {
    Output,
    Open,
    Read {
        object: usize,
        fd: usize,
        offset: u64,
        address: u64,
        bytes: usize,
        cursor: usize,
        advance: bool,
    },
    Map {
        object: usize,
        address: u64,
        length: u64,
        offset: u64,
        write: bool,
        execute: bool,
        anonymous: bool,
        replace: bool,
        request: u64,
        prepared: bool,
        cursor: u64,
    },
    Vm {
        request: u64,
        call: linux_vm::Call,
        brk: Option<u64>,
        reply: Option<usize>,
    },
}
struct Pending {
    actor: Identity,
    context: user::Context,
    work: Work,
}

pub(super) struct State {
    profile: Option<VerifiedRuntimeBundle>,
    stage: u8,
    object: usize,
    tokens: [Option<file::ExecutableToken>; OBJECTS],
    mappings: [Option<file::ExecutionMapping>; OBJECTS],
    plans: [Option<paged::Plan<Region>>; OBJECTS],
    reservations: [Option<ImageReservation>; OBJECTS],
    requests: [u64; OBJECTS],
    metadata: Option<paged::MetadataRead<Region>>,
    page: Option<OwnedPageRead>,
    page_index: usize,
    pending: Option<Pending>,
    files_initialized: bool,
    file_read: Option<ReadLease<'static>>,
    stdout: [u8; OUTPUT],
    stderr: [u8; OUTPUT],
    stdout_bytes: usize,
    stderr_bytes: usize,
    stack: [u8; PAGE],
    entropy: [u8; 272],
    entropy_used: usize,
    brk: u64,
    failed: bool,
    library_placeholder: [bool; OBJECTS],
    library_loaded: [bool; OBJECTS],
    exit_started: Option<u8>,
    exit_fds_closed: bool,
    exit_vm_retired: bool,
    exit_drained: bool,
    first_entry: Option<u64>,
}
impl State {
    const fn empty() -> Self {
        Self {
            profile: None,
            stage: 0,
            object: 0,
            tokens: [const { None }; OBJECTS],
            mappings: [const { None }; OBJECTS],
            plans: [const { None }; OBJECTS],
            reservations: [None; OBJECTS],
            requests: [0; OBJECTS],
            metadata: None,
            page: None,
            page_index: 0,
            pending: None,
            files_initialized: false,
            file_read: None,
            stdout: [0; OUTPUT],
            stderr: [0; OUTPUT],
            stdout_bytes: 0,
            stderr_bytes: 0,
            stack: [0; PAGE],
            entropy: [0; 272],
            entropy_used: 16,
            brk: HEAP_BASE,
            failed: false,
            library_placeholder: [false; OBJECTS],
            library_loaded: [false; OBJECTS],
            exit_started: None,
            exit_fds_closed: false,
            exit_vm_retired: false,
            exit_drained: false,
            first_entry: None,
        }
    }
    fn object(&self, index: usize) -> VerifiedRuntimeObject {
        self.profile.as_ref().unwrap().objects()[index]
    }
    fn count(&self) -> usize {
        self.profile.as_ref().unwrap().objects().len()
    }
    fn fd_limit(&self) -> usize {
        self.profile.as_ref().unwrap().fd_budget() as usize
    }
    // glibc issues an anonymous, fd-less alignment reservation. Only one
    // still-open, not-yet-mapped library may match. Never guess on a tie.
    fn placeholder(&self, size: u64, open_objects: u64) -> Option<usize> {
        let size = size.checked_add(PAGE as u64 - 1)? & !(PAGE as u64 - 1);
        let mut candidates = (2..self.count()).filter(|&i| {
            let window = self.object(i).window();
            !self.library_placeholder[i]
                && !self.library_loaded[i]
                && size == window.end - window.start + 65536
                && open_objects & (1 << i) != 0
        });
        let index = candidates.next()?;
        candidates.next().is_none().then_some(index)
    }
    fn report_balances(&self) {
        observe(
            16,
            (self.tokens.iter().flatten().count() + self.mappings.iter().flatten().count()) as u64,
        );
        observe(18, self.reservations.iter().flatten().count() as u64);
        observe(
            19,
            u64::from(self.pending.is_some() || self.stage != 7 && self.stage != 9),
        );
    }
}
static mut STATE: State = State::empty();
static PREPARED: AtomicBool = AtomicBool::new(false);
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<State>()
    + core::mem::size_of_val(&REPORT)
    + RESIDENT_BYTES
    + 272
    + 2 * core::mem::size_of::<AtomicU64>();
pub(super) fn prepare(
    profile: VerifiedRuntimeBundle,
    space: Space,
) -> Result<&'static mut State, Error> {
    if cpu::slot() != 0
        || PREPARED.swap(true, Ordering::AcqRel)
        || ENTROPY_EPOCH.load(Ordering::Acquire) != space.actor.generation
    {
        return Err(Error::Denied);
    }
    let state = unsafe { &mut *addr_of_mut!(STATE) };
    state.profile = Some(profile);
    state.entropy = unsafe { addr_of!(ENTROPY).read() };
    unsafe {
        addr_of_mut!(ENTROPY).write([0; 272]);
    }
    state.stage = 1;
    observe(0, MAGIC);
    observe(1, 1);
    observe(2, 1);
    observe(6, profile.runtime_generation());
    state.report_balances();
    Ok(state)
}

struct Source<'a> {
    space: Space,
    object: VerifiedRuntimeObject,
    token: &'a file::ExecutableToken,
    received: bool,
}
impl Source<'_> {
    fn check(&self) -> Result<(), paged::ReadError> {
        file::check_execution_object(
            self.space.actor.generation,
            self.space.actor,
            self.space.root(),
            self.space.asid,
            self.token,
            &self.object,
        )
        .map(|_| ())
        .map_err(|_| paged::ReadError::Denied)
    }

    /// One paid regular-file read step. A page-sized destination permits the
    /// existing CPU3 page transport. An unaligned prefix stops at the page
    /// boundary. Short reads keep the ordinary cross-inode pread path.
    fn poll_regular_read(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<Option<usize>, paged::ReadError> {
        if out.is_empty()
            || out.len() > PAGE
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > self.object.object_bytes())
        {
            return Err(paged::ReadError::Denied);
        }
        let count = if out.len() == PAGE {
            let within = (offset % PAGE as u64) as usize;
            if within == 0 {
                PAGE
            } else {
                (PAGE - within).min(paged::READ_BYTES)
            }
        } else {
            out.len().min(paged::READ_BYTES)
        };
        let status = if count == PAGE {
            paged::AsyncPageSource::poll_file_page_at(self, offset, out)?
        } else {
            paged::AsyncSource::poll_read_exact_at(self, offset, &mut out[..count])?
        };
        Ok((status == paged::ReadStatus::Complete).then_some(count))
    }

    fn poll_page(
        &mut self,
        page: &mut OwnedPageRead,
    ) -> Result<Option<executable::Page>, paged::Error> {
        self.received = false;
        let ready = page.poll_step(self)?;
        if ready.is_some() || !self.received {
            return Ok(ready);
        }
        // This turn consumed one real READ reply, leaving the single-producer
        // mailbox EMPTY. Submit at most one successor for this same page now:
        // the bridge's EMPTY branch publishes QUEUED and returns Pending, so
        // this second poll cannot consume another receipt. CPU3 still owns
        // every admission, completion and ACK; a prepared page or pending
        // source never schedules an extra read. All work stays in this D01.
        self.received = false;
        page.poll_step(self)
    }
}
impl paged::AsyncSource for Source<'_> {
    fn identity(&self) -> paged::Identity {
        paged::Identity {
            digest: self.object.object_digest(),
            generation: self.object.runtime_generation(),
            bytes: self.object.object_bytes(),
        }
    }
    fn poll_read_exact_at(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<paged::ReadStatus, paged::ReadError> {
        if offset
            .checked_add(out.len() as u64)
            .is_none_or(|end| end > self.object.object_bytes())
            || out.is_empty()
            || out.len() > 256
        {
            return Err(paged::ReadError::Denied);
        }
        self.check()?;
        match file::poll_read_execution(
            self.space.actor.generation,
            self.space.actor,
            self.space.root(),
            self.space.asid,
            self.token,
            offset,
            out,
        ) {
            Ok(false) => Ok(paged::ReadStatus::Pending),
            Ok(true) => {
                self.received = true;
                add(10, 1);
                bit(8, self.object.index());
                Ok(paged::ReadStatus::Complete)
            }
            Err(error) if file_errno(error) == -11 => Ok(paged::ReadStatus::Pending),
            Err(_) => Err(paged::ReadError::Io),
        }
    }
}
impl paged::AsyncPageSource for Source<'_> {
    fn poll_file_page_at(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<paged::ReadStatus, paged::ReadError> {
        self.check()?;
        match file::poll_read_execution_page(
            self.space.actor.generation,
            self.space.actor,
            self.space.root(),
            self.space.asid,
            self.token,
            offset,
            out,
        ) {
            Ok(false) => Ok(paged::ReadStatus::Pending),
            Ok(true) => {
                self.check()?;
                // Each chunk was independently ACKed before page publication.
                #[cfg(feature = "v0303-browser-image-trial")]
                let chunk = cyxia_kernel_core::security::dynamic_runtime::ACTIVE_READ_BYTES as usize;
                #[cfg(not(feature = "v0303-browser-image-trial"))]
                let chunk = paged::READ_BYTES;
                add(10, out.len().div_ceil(chunk) as u64);
                bit(8, self.object.index());
                Ok(paged::ReadStatus::Complete)
            }
            Err(error) if file_errno(error) == -11 => Ok(paged::ReadStatus::Pending),
            Err(_) => Err(paged::ReadError::Io),
        }
    }
}
fn posix(error: RuntimeError) -> i64 {
    match error {
        RuntimeError::Rejected(n) => n,
        RuntimeError::Retained => -11,
    }
}
fn native(error: Errno) -> i64 {
    posix(error.into())
}
fn fd_errno(error: cyxia_posix::Errno) -> i64 {
    posix(error.into())
}
// The native FILE service uses ControlRpc codes, not Linux errno numbers.
fn file_errno(error: i64) -> i64 {
    match error {
        -1 => -13,
        -2 | -3 => -22,
        -4 => -116,
        -5 => -17,
        -6 | -7 => -110,
        -8 | -14 | -15 => -12,
        -9 | -10 | -13 => -11,
        -11 => -95,
        -12 => -14,
        _ => -5,
    }
}

impl Group {
    pub(super) fn dynamic_on_enter(&mut self, context: &user::Context) {
        if REPORT[3].load(Ordering::Acquire) == 0 {
            self.dynamic.first_entry = Some(context.pc);
        }
    }
    pub(super) fn dynamic_on_stopped(&mut self) {
        // Publish only after a real native entry has returned a captured
        // context. Stack preparation alone is not an execution witness.
        if REPORT[3].load(Ordering::Acquire) == 0
            && let Some(pc) = self.dynamic.first_entry.take()
        {
            observe(3, pc);
        }
    }
    pub(in super::super) fn dynamic_fault_exit(
        &mut self,
        context: &mut user::Context,
        deadline: u64,
    ) -> RunState {
        self.dynamic.failed = true;
        observe(21, u64::from(self.dynamic.stage));
        observe(22, (-14i64) as u64);
        observe(24, context.pc);
        observe(25, context.far);
        observe(26, context.esr);
        // A peer may own an accepted FILE read. Its real stopped context
        // must still run the paid continuation before shared-root retirement.
        if !self.has_child() { self.dynamic.stage = 8; }
        context.regs[0] = 139;
        context.regs[8] = 94;
        context.esr = 0x5600_0000;
        self.runtime_syscall(
            context,
            self.owner.root() | u64::from(self.owner.asid) << 48,
            deadline,
        )
        .unwrap_or(RunState::Blocked)
    }
    fn dynamic_seek(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        let (fd, entry) = self.dynamic_fd(regs[0])?;
        if entry.object == 0xff { return Err(-29); }
        let bytes = self.dynamic.object(entry.object as usize).object_bytes();
        let table = self.runtime_table();
        self.runtime.descriptors_mut(table).ok_or(-9)?
            .seek_runtime_file(fd as i32, regs[1] as i64, regs[2], bytes)
            .map(|value| value as i64).map_err(fd_errno)
    }
    fn dynamic_readlink(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        if regs[0] as i64 != -100 {
            return Err(-9);
        }
        let mut path = [0u8; 256];
        let size = self.dynamic_path(regs[1], &mut path)?;
        if &path[..size] != b"/proc/self/exe" {
            return Err(-2);
        }
        let main = self.dynamic.object(0);
        let name = main.path();
        let count = name.len().min(regs[3] as usize);
        if count == 0 {
            return Err(-22);
        }
        self.runtime_copy_out(regs[2], &name[..count])
            .map_err(posix)?;
        Ok(count as i64)
    }
    fn dynamic_output(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        match regs[8] {
            64 => self.dynamic_write(regs[0], regs[1], regs[2]),
            66 => self.dynamic_writev(regs),
            _ => Err(-22),
        }
    }
    fn dynamic_writev(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        if regs[2] > 8 {
            return Err(-22);
        }
        let mut done = 0;
        for i in 0..regs[2] {
            let part = (|| {
                let mut iov = [0u8; 16];
                self.runtime_copy_in(regs[1].checked_add(i * 16).ok_or(-14)?, &mut iov)
                    .map_err(posix)?;
                let address = u64::from_le_bytes(iov[..8].try_into().unwrap());
                let length =
                    u64::from_le_bytes(iov[8..].try_into().unwrap()).min(OUTPUT as u64 - done);
                self.dynamic_write(regs[0], address, length)
            })();
            match part {
                Ok(count) => done += count as u64,
                // A prior vector has already published this prefix. Report
                // a short write so a retry can never duplicate those bytes.
                Err(_) if done != 0 => break,
                Err(error) => return Err(error),
            }
            if done == OUTPUT as u64 {
                break;
            }
        }
        Ok(done as i64)
    }
    fn dynamic_random(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        if regs[2] & !3 != 0 {
            return Err(-22);
        }
        let available = self.dynamic.entropy.len() - self.dynamic.entropy_used;
        let count = regs[1].min(available as u64) as usize;
        if count == 0 {
            return if regs[1] == 0 { Ok(0) } else { Err(-11) };
        }
        let start = self.dynamic.entropy_used;
        let mut bytes = [0u8; 256];
        bytes[..count].copy_from_slice(&self.dynamic.entropy[start..start + count]);
        self.runtime_copy_out(regs[0], &bytes[..count])
            .map_err(posix)?;
        self.dynamic.entropy[start..start + count].fill(0);
        self.dynamic.entropy_used += count;
        bytes.fill(0);
        Ok(count as i64)
    }
    fn dynamic_prlimit(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        if regs[0] != 0 && regs[0] != self.owner.actor.id {
            return Err(-3);
        }
        if regs[2] != 0 {
            return Err(-1);
        }
        let limit = match regs[1] {
            3 => ROLE_STACK_BYTES as u64,
            7 => self.dynamic.fd_limit() as u64,
            _ => return Err(-22),
        };
        if regs[3] != 0 {
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&limit.to_le_bytes());
            out[8..].copy_from_slice(&limit.to_le_bytes());
            self.runtime_copy_out(regs[3], &out).map_err(posix)?;
        }
        Ok(0)
    }
    pub(super) fn dynamic_thread_exit_complete(&self) -> bool {
        self.dynamic.exit_started.is_some()
    }
    /// Resolve only a previously accepted syscall before its actor's FD/VM
    /// teardown. The saved actor, request and buffers remain in Pending until
    /// the real continuation returns terminal. No EL0 entry or new dispatch
    /// is made by this cleanup executor.
    #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial")))]
    pub(super) fn dynamic_retirement_pending_step(
        &mut self, group: bool, retiring: Identity, deadline: u64,
    ) -> Result<bool, Errno> {
        let Some(pending) = self.dynamic.pending.as_ref() else { return Ok(true); };
        let actor = pending.actor;
        if actor != self.owner.actor && actor != self.child.actor { return Err(Errno::Stale); }
        if !group && actor != retiring { return Ok(true); }
        if now_ns() >= deadline { return Err(Errno::Again); }
        let index = usize::from(actor != self.owner.actor);
        self.runtime_select(index, 0);
        let result = self.dynamic_work(deadline);
        self.runtime_select(0, 0);
        match result {
            Ok(None) | Err(-11) => Ok(false),
            Ok(Some(_)) => {
                if let Some(lease) = self.dynamic.file_read.as_mut() {
                    lease.finish().map_err(|_| Errno::Conflict)?;
                }
                self.dynamic.file_read = None;
                self.dynamic.pending = None;
                Ok(true)
            }
            Err(_) => {
                // A failed FILE/VM callback is not proof of absent effects.
                // Retain the original Pending and in-flight OFD reference;
                // report the inconsistent owner instead of claiming teardown.
                self.dynamic.failed = true;
                Err(Errno::Conflict)
            }
        }
    }

    /// Recovery may finish an already stopped dynamic owner. A still-pending
    /// FILE request retains its original continuation and cannot be discarded
    /// by teardown. Normal exit keeps its original code; forced retirement
    /// reports failure rather than inventing successful application exit.
    #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial")))]
    pub(super) fn dynamic_finalizer_step(&mut self) -> Result<bool, Errno> {
        if self.dynamic.stage == 9 { return Ok(true); }
        if self.dynamic.pending.is_some() { return Err(Errno::Again); }
        let code = match self.dynamic.exit_started {
            Some(code) => code,
            None => { self.dynamic.failed = true; 125 }
        };
        let mut context = user::Context::empty();
        context.regs[0] = u64::from(code);
        self.dynamic_exit_step(&context)
    }
    /// FILE pins outlive real PTE/TLB/frame retirement. Every asynchronous
    /// release remains under the original paid exit continuation.
    pub(super) fn dynamic_exit_step(&mut self, context: &user::Context) -> Result<bool, Errno> {
        if self.dynamic.stage == 9 {
            return Ok(true);
        }
        let code = (context.regs[0] & 255) as u8;
        if let Some(original) = self.dynamic.exit_started {
            if self.dynamic.stage != 8 || original != code {
                return Err(Errno::Conflict);
            }
        } else {
            // The sole root caller has completed thread cleanup. Retain its
            // exit code and closed continuation before any VM/FILE work;
            // the next paid turn resumes without another EL0 entry.
            self.dynamic.stage = 8;
            observe(2, 3);
            observe(14, u64::from(code));
            self.dynamic.exit_started = Some(code);
            return Ok(false);
        }
        if self.dynamic.pending.is_some() {
            return Err(Errno::Again);
        }
        // Each successful transition consumes this continuation's grant.
        // In particular, do not rescan OPEN_MAX on every VM page or FILE
        // retry, or combine a terminal VM batch with the first FILE poll.
        if !self.dynamic.exit_fds_closed {
            self.runtime.descriptors_mut(0).ok_or(Errno::Conflict)?
                .close_runtime_files().map_err(|_| Errno::Conflict)?;
            self.dynamic.exit_fds_closed = true;
            return Ok(false);
        }
        if !self.dynamic.exit_vm_retired {
            self.vm.with_space(self.vm.root_key(), |vm| vm.try_retire_step())?;
            let usage = self.vm.with_space(self.vm.root_key(), |vm| Ok(vm.linux_retirement_usage()))?;
            observe(17, usage.0);
            if usage != (0, 0) {
                return Err(Errno::Conflict);
            }
            self.dynamic.reservations.fill(None);
            self.dynamic.exit_vm_retired = true;
            return Ok(false);
        }
        let space = self.owner;
        if !self.dynamic.exit_drained {
            match file::poll_drain_execution_after_vm_retirement(
                space.actor.generation,
                space.actor,
                space.root(),
                space.asid,
            ) {
                Ok(true) => {
                    self.dynamic.exit_drained = true;
                    return Ok(false);
                }
                Ok(false) => return Ok(false),
                Err(error) if file_errno(error) == -11 => return Ok(false),
                Err(_) => return Err(Errno::Conflict),
            }
        }
        // A failed accepted read may outlive its actor and numeric FD. Keep
        // the original OFD in-flight reference until the actual FILE drain
        // above has returned terminal after VM retirement.
        if let Some(mut lease) = self.dynamic.file_read.take() {
            lease.finish().map_err(|_| Errno::Conflict)?;
            return Ok(false);
        }
        for index in 0..OBJECTS {
            if let Some(mapping) = self.dynamic.mappings[index].as_mut() {
                match file::poll_release_execution_mapping(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    mapping,
                ) {
                    Ok(true) => self.dynamic.mappings[index] = None,
                    Ok(false) => return Ok(false),
                    Err(error) if file_errno(error) == -11 => return Ok(false),
                    Err(_) => return Err(Errno::Conflict),
                }
                self.dynamic_report_balances();
                return Ok(false);
            }
            if let Some(token) = self.dynamic.tokens[index].as_ref() {
                match file::poll_close_execution(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    token,
                ) {
                    Ok(true) => {
                        self.dynamic.tokens[index] = None;
                        self.dynamic.plans[index] = None;
                    }
                    Ok(false) => return Ok(false),
                    Err(error) if file_errno(error) == -11 => return Ok(false),
                    Err(_) => return Err(Errno::Conflict),
                }
                self.dynamic_report_balances();
                return Ok(false);
            }
        }
        self.dynamic.entropy.fill(0);
        self.dynamic.stage = 9;
        self.dynamic_report_balances();
        Ok(true)
    }

    /// Read-only preflight for serial teardown and the final publication
    /// gate. Report the actual internal stage and unmet obligations in the
    /// terminal reason. A report's pending bit alone can also mean boot work.
    pub(super) fn dynamic_retirement_snapshot(&self) -> [u64; 16] {
        let state = &self.dynamic;
        let stage = u64::from(state.stage) << 8;
        let outstanding = u64::from(state.stage != 9)
            | (u64::from(state.pending.is_some()) << 1)
            | (u64::from(state.tokens.iter().any(Option::is_some)) << 2)
            | (u64::from(state.mappings.iter().any(Option::is_some)) << 3)
            | (u64::from(state.reservations.iter().any(Option::is_some)) << 4)
            | (u64::from(state.file_read.is_some()) << 5)
            | (u64::from(self.runtime.descriptors(0).is_some_and(|table| table.runtime_descriptors() != 0)) << 6)
            | (u64::from(state.exit_started.is_none() || !state.exit_fds_closed
                || !state.exit_vm_retired || !state.exit_drained) << 7);
        if outstanding != 0 {
            fatal(0x5344_0000 | stage | outstanding);
        }
        let custody = file::dynamic_custody_report();
        let mut live = 0u64;
        for (bit, index) in [1, 3, 4, 6, 7, 8, 9, 10].into_iter().enumerate() {
            live |= u64::from(custody[index] != 0) << bit;
        }
        if live != 0 {
            fatal(0x5346_0000 | stage | live);
        }
        custody
    }

    pub(super) fn dynamic_finish_retirement(&self) {
        // Validate both owners before either terminal store. Linux checks
        // its own registration, pending call and VM reclamation before
        // publishing state 4. No fallible dynamic check follows that store.
        let custody = self.dynamic_retirement_snapshot();
        self.linux.finish_retirement(self.owner);
        self.dynamic_report_balances();
        observe(16, custody[3] + custody[4]);
        observe(2, if self.dynamic.failed { 255 } else { 4 });
    }
}

impl Group {
    fn dynamic_work(&mut self, deadline: u64) -> Result<Option<i64>, i64> {
        let work = self.dynamic.pending.as_ref().ok_or(-22)?.work;
        let space = self.owner;
        match work {
            Work::Output => {
                let regs = self.dynamic.pending.as_ref().ok_or(-22)?.context.regs;
                // Return terminal errno values to the original caller. Only
                // an uncommitted transient copy retries on a later paid turn.
                match self.dynamic_output(&regs) {
                    Err(-11) => Ok(None),
                    Ok(value) | Err(value) => Ok(Some(value)),
                }
            }
            Work::Open => {
                let regs = self.dynamic.pending.as_ref().ok_or(-22)?.context.regs;
                // Input copies can yield while acquiring the page pin. No FD
                // is installed on failure. Recheck path and live FILE custody
                // before the sole commit, then return the original syscall.
                match self.dynamic_open(&regs) {
                    Err(-11) => Ok(None),
                    Ok(value) | Err(value) => Ok(Some(value)),
                }
            }
            Work::Read {
                object,
                fd,
                offset,
                address,
                bytes,
                cursor,
                advance,
            } => {
                let proof = self.dynamic.object(object);
                let lease = self.dynamic.file_read.as_ref().ok_or(-9)?;
                if lease.key() != (FileKey { generation: proof.runtime_generation(), object: object as u32 })
                    || lease.position() != offset + cursor as u64 { return Err(-5); }
                let mut source = Source {
                    space,
                    object: proof,
                    token: self.dynamic.tokens[object].as_ref().unwrap(),
                    received: false,
                };
                const STEP: usize = if cfg!(feature = "v0303-browser-image-trial") {
                    PAGE
                } else {
                    paged::READ_BYTES
                };
                let mut output = [0u8; STEP];
                let Some(count) = source
                    .poll_regular_read(
                        offset + cursor as u64,
                        &mut output[..(bytes - cursor).min(STEP)],
                    )
                    .map_err(|_| -5)?
                else {
                    return Ok(None);
                };
                match self.runtime_copy_out(
                    address.checked_add(cursor as u64).ok_or(-14)?, &output[..count],
                ).map_err(posix) {
                    Ok(()) => (),
                    Err(-11) => return Ok(None),
                    // Earlier fragments are already visible. Return the
                    // committed prefix rather than reporting a retryable
                    // full failure after changing the shared OFD offset.
                    Err(error) => return Ok(Some(if cursor == 0 { error } else { cursor as i64 })),
                }
                self.dynamic.file_read.as_mut().ok_or(-9)?.commit(count).map_err(fd_errno)?;
                let copied = cursor + count;
                if copied != bytes {
                    if let Work::Read { cursor, .. } =
                        &mut self.dynamic.pending.as_mut().unwrap().work
                    {
                        *cursor = copied;
                    }
                    return Ok(None);
                }
                let _ = (fd, advance); // original input only; never resolve a reused FD
                Ok(Some(bytes as i64))
            }
            Work::Vm {
                request,
                call,
                brk,
                reply,
            } => {
                let result = self
                    .vm
                    .with_space(self.vm.root_key(), |vm| {
                        Ok(vm.linux_vm(space, deadline, request, call))
                    })
                    .map_err(native)?;
                match result {
                    Ok(vm::linux::Outcome::Pending) | Err(linux_vm::Error::Again) => Ok(None),
                    Ok(vm::linux::Outcome::Complete(value)) => {
                        if let Some(new) = brk {
                            self.dynamic.brk = new;
                            Ok(Some(new as i64))
                        } else if let Some(index) = reply {
                            self.dynamic.library_placeholder[index] = true;
                            Ok(Some(self.dynamic.object(index).window().start as i64))
                        } else {
                            Ok(Some(value as i64))
                        }
                    }
                    Ok(vm::linux::Outcome::Refused(error)) | Err(error) => {
                        Ok(Some(if brk.is_some() {
                            self.dynamic.brk as i64
                        } else {
                            error as i64
                        }))
                    }
                }
            }
            Work::Map {
                object,
                address,
                length,
                offset,
                write,
                execute,
                anonymous,
                replace,
                request,
                prepared,
                cursor,
            } => {
                let proof = self.dynamic.object(object);
                file::check_execution_object(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    self.dynamic.tokens[object].as_ref().unwrap(),
                    &proof,
                )
                .map_err(file_errno)?;
                if !prepared {
                    if replace {
                        let image = self.dynamic.reservations[object].as_ref().ok_or(-13)?;
                        let result = self
                            .vm
                            .with_space(self.vm.root_key(), |vm| {
                                Ok(vm.runtime_prepare_replace(
                                    space, deadline, request, image, address, length,
                                ))
                            })
                            .map_err(native)?;
                        match result {
                            Ok(vm::linux::Outcome::Pending) | Err(linux_vm::Error::Again) => {
                                return Ok(None);
                            }
                            Ok(vm::linux::Outcome::Complete(_)) => (),
                            Ok(vm::linux::Outcome::Refused(e)) | Err(e) => return Err(e as i64),
                        }
                    }
                    if let Work::Map { prepared, .. } =
                        &mut self.dynamic.pending.as_mut().unwrap().work
                    {
                        *prepared = true;
                    }
                    return Ok(None);
                }
                if cursor == length {
                    if !anonymous
                        && address == proof.window().start
                        && offset == 0
                        && length == proof.window().end - proof.window().start
                    {
                        self.dynamic.library_loaded[object] = true;
                    }
                    return Ok(Some(address as i64));
                }
                let va = address + cursor;
                if !anonymous && offset + cursor >= proof.object_bytes() {
                    // Wholly beyond EOF stays inaccessible until the original
                    // loader replaces approved RW/BSS pages.
                    if let Work::Map { cursor, .. } =
                        &mut self.dynamic.pending.as_mut().unwrap().work
                    {
                        *cursor += PAGE as u64;
                    }
                    return Ok(None);
                }
                if !anonymous && self.dynamic.page.is_none() {
                    let identity = paged::Identity {
                        digest: proof.object_digest(),
                        generation: proof.runtime_generation(),
                        bytes: proof.object_bytes(),
                    };
                    self.dynamic.page = Some(
                        OwnedPageRead::new_file(
                            identity,
                            va,
                            offset + cursor,
                            executable::Permissions {
                                read: true,
                                write,
                                execute,
                            },
                        )
                        .map_err(|_| -8)?,
                    );
                }
                if !anonymous {
                    let mut source = Source {
                        space,
                        object: proof,
                        token: self.dynamic.tokens[object].as_ref().unwrap(),
                        received: false,
                    };
                    if self
                        .dynamic
                        .page
                        .as_mut()
                        .unwrap()
                        .poll_file_page(&mut source)
                        .map_err(|_| -5)?
                        .is_none()
                    {
                        return Ok(None);
                    }
                }
                file::check_execution_object(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    self.dynamic.tokens[object].as_ref().unwrap(),
                    &proof,
                )
                .map_err(file_errno)?;
                let state = &self.dynamic;
                let done = self
                    .vm
                    .with_space(self.vm.root_key(), |vm| {
                        let image = state.reservations[object].as_ref().unwrap();
                        let plan = state.plans[object].as_ref().unwrap();
                        if anonymous {
                            vm.runtime_install_bss_page(
                                deadline, image, &proof, plan, va, &[0; PAGE],
                            )
                        } else {
                            vm.runtime_install_file_page(
                                deadline,
                                image,
                                &proof,
                                plan,
                                va,
                                offset + cursor,
                                write,
                                execute,
                                state.page.as_ref().unwrap().prepared_bytes().unwrap(),
                            )
                        }
                    })
                    .map_err(native)?;
                if done {
                    self.dynamic.page = None;
                    add(11, 1);
                    bit(9, object);
                    if let Work::Map { cursor, .. } =
                        &mut self.dynamic.pending.as_mut().unwrap().work
                    {
                        *cursor += PAGE as u64;
                    }
                }
                Ok(None)
            }
        }
    }
    fn dynamic_path(&mut self, address: u64, output: &mut [u8; 256]) -> Result<usize, i64> {
        let mut i = 0;
        while i < output.len() {
            let at = address.checked_add(i as u64).ok_or(-14)?;
            let count = 32
                .min(output.len() - i)
                .min(PAGE - (at as usize & (PAGE - 1)));
            self.runtime_copy_in(at, &mut output[i..i + count])
                .map_err(posix)?;
            if let Some(end) = output[i..i + count].iter().position(|byte| *byte == 0) {
                return Ok(i + end);
            }
            i += count;
        }
        Err(-36)
    }
    fn dynamic_report_balances(&self) {
        self.dynamic.report_balances();
        observe(15, self.runtime.descriptors(0)
            .map_or(0, |table| table.runtime_descriptors()) as u64);
    }
    fn dynamic_open_objects(&self) -> u64 {
        let Some(table) = self.runtime.descriptors(0) else { return 0 };
        (0..self.dynamic.fd_limit()).filter_map(|fd| table.runtime_view(fd as i32).ok())
            .fold(0, |mask, view| match view.object {
                RuntimeObject::File(key) if key.generation == self.dynamic.profile.as_ref().unwrap().runtime_generation()
                    && key.object < self.dynamic.count() as u32 => mask | (1 << key.object),
                _ => mask,
            })
    }
    fn dynamic_fd(&self, raw: u64) -> Result<(usize, Fd), i64> {
        let fd = i32::try_from(raw).map_err(|_| -9)?;
        let table = self.runtime_table();
        let view = self.runtime.descriptors(table).ok_or(-9)?
            .runtime_view(fd).map_err(fd_errno)?;
        let (object, stream) = match view.object {
            RuntimeObject::File(key) if key.generation == self.dynamic.profile.as_ref().unwrap().runtime_generation()
                && key.object < self.dynamic.count() as u32 => (key.object as u8, 0xff),
            RuntimeObject::Stream(stream) if stream <= 2 => (0xff, stream),
            _ => return Err(-9),
        };
        Ok((fd as usize, Fd { object, stream, offset: view.offset, cloexec: view.close_on_exec }))
    }
    fn dynamic_fcntl(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        let (fd, _) = self.dynamic_fd(regs[0])?;
        let table = self.runtime_table();
        let limit = self.dynamic.fd_limit();
        let descriptors = self.runtime.descriptors_mut(table).ok_or(-9)?;
        match regs[1] {
            0 | 1030 => descriptors.dup_runtime_file(fd as i32, i32::try_from(regs[2]).map_err(|_| -22)?, regs[1] == 1030, limit)
                .map(i64::from).map_err(fd_errno),
            1 => descriptors.close_on_exec(fd as i32).map(i64::from).map_err(fd_errno),
            2 if regs[2] <= 1 => descriptors.set_close_on_exec(fd as i32, regs[2] != 0).map(|()| 0).map_err(fd_errno),
            3 => descriptors.flags(fd as i32).map(i64::from).map_err(fd_errno),
            _ => Err(-95),
        }
    }
    fn dynamic_open(&mut self, regs: &[u64; 31]) -> Result<i64, i64> {
        if regs[0] as i64 != -100 || regs[2] & !(0x80000 | 0x8000) != 0 {
            return Err(-13);
        }
        let mut path = [0u8; 256];
        let size = self.dynamic_path(regs[1], &mut path)?;
        let object = self
            .dynamic
            .profile
            .as_ref()
            .unwrap()
            .lookup(&path[..size])
            .ok_or(-2)?;
        let index = object.index();
        file::check_execution_object(
            self.owner.actor.generation,
            self.owner.actor,
            self.owner.root(),
            self.owner.asid,
            self.dynamic.tokens[index].as_ref().ok_or(-13)?,
            &object,
        )
        .map_err(file_errno)?;
        let limit = self.dynamic.fd_limit();
        let table = self.runtime_table();
        let fd = self.runtime.descriptors_mut(table).ok_or(-9)?
            .open_runtime_file(FileKey { generation: object.runtime_generation(), object: index as u32 },
                regs[2] & 0x80000 != 0, limit).map_err(fd_errno)?;
        self.dynamic_report_balances();
        Ok(i64::from(fd))
    }
    fn dynamic_stat(&mut self, raw: u64, address: u64) -> Result<i64, i64> {
        let (_, entry) = self.dynamic_fd(raw)?;
        let mut out = [0u8; 128];
        let (inode, size, mode) = if entry.object == 0xff {
            (u64::from(entry.stream) + 1, 0, 0o020600u32)
        } else {
            (
                u64::from(entry.object) + 4,
                self.dynamic.object(entry.object as usize).object_bytes(),
                0o100444u32,
            )
        };
        out[8..16].copy_from_slice(&inode.to_le_bytes());
        out[16..20].copy_from_slice(&mode.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..28].copy_from_slice(&1000u32.to_le_bytes());
        out[28..32].copy_from_slice(&1000u32.to_le_bytes());
        out[48..56].copy_from_slice(&size.to_le_bytes());
        out[56..60].copy_from_slice(&4096u32.to_le_bytes());
        out[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes());
        self.runtime_copy_out(address, &out).map_err(posix)?;
        Ok(0)
    }
    fn dynamic_write(&mut self, fd: u64, address: u64, length: u64) -> Result<i64, i64> {
        let (_, entry) = self.dynamic_fd(fd)?;
        let fd = u64::from(entry.stream);
        if entry.object != 0xff || fd != 1 && fd != 2 {
            return Err(-9);
        }
        let length = usize::try_from(length.min(OUTPUT as u64)).map_err(|_| -22)?;
        if length == 0 {
            return Ok(0);
        }
        let mut bytes = [0u8; OUTPUT];
        self.runtime_copy_in(address, &mut bytes[..length])
            .map_err(posix)?;
        let (output, used, report) = if fd == 1 {
            (&mut self.dynamic.stdout, &mut self.dynamic.stdout_bytes, 32)
        } else {
            (&mut self.dynamic.stderr, &mut self.dynamic.stderr_bytes, 64)
        };
        if *used + length > OUTPUT {
            observe(20, 1);
            return Err(-28);
        }
        // Output is append-only. Republish the partial first word, then
        // release the new length only after every changed word is visible.
        let first_word = *used / 8;
        output[*used..*used + length].copy_from_slice(&bytes[..length]);
        *used += length;
        for index in first_word..used.div_ceil(8) {
            let word = &output[index * 8..index * 8 + 8];
            observe(report + index, u64::from_le_bytes(word.try_into().unwrap()));
        }
        observe(if fd == 1 { 12 } else { 13 }, *used as u64);
        Ok(length as i64)
    }
}

impl Group {
    fn dynamic_file_map(&mut self, regs: &[u64; 31]) -> Result<Work, i64> {
        let flags = regs[3];
        let protection = regs[2];
        if flags & !(2 | 0x10 | 0x20 | 0x800) != 0
            || flags & 3 != 2
            || protection & !7 != 0
            || protection & 6 == 6
            || protection == 0
        {
            return Err(-13);
        }
        let replace = flags & 0x10 != 0;
        let anonymous = flags & 0x20 != 0;
        let object = if anonymous {
            // BSS carries no fd. The entire replacement must remain in the
            // matching signed library and its writable PT_LOAD below.
            (2..self.dynamic.count())
                .find(|&i| self.dynamic.object(i).window().contains(&regs[0]))
                .ok_or(-13)?
        } else {
            self.dynamic_fd(regs[4])?.1.object as usize
        };
        if !(2..self.dynamic.count()).contains(&object) {
            return Err(-13);
        }
        let proof = self.dynamic.object(object);
        let window = proof.window();
        let length = regs[1].checked_add(PAGE as u64 - 1).ok_or(-22)? & !(PAGE as u64 - 1);
        let address = if replace { regs[0] } else { window.start };
        let offset = regs[5];
        if length == 0
            || !address.is_multiple_of(PAGE as u64)
            || !offset.is_multiple_of(PAGE as u64)
            || address < window.start
            || address
                .checked_add(length)
                .is_none_or(|end| end > window.end)
            || anonymous && (!replace || offset != 0 || protection != 3)
            || !replace && (offset != 0 || protection & 2 != 0 || address != window.start)
        {
            return Err(-22);
        }
        let write = protection & 2 != 0;
        let execute = protection & 4 != 0;
        let initial_linear = !self.dynamic.library_loaded[object]
            && !anonymous
            && !write
            && address == window.start
            && offset == 0
            && length == window.end - window.start;
        if replace && !initial_linear {
            // Validate the entire replacement before starting BBM. It can
            // only touch its own original signed PT_LOAD, never another VMA.
            let plan = self.dynamic.plans[object].as_ref().ok_or(-13)?;
            for cursor in (0..length).step_by(PAGE) {
                let va = address + cursor;
                let valid = plan.loads().any(|load| {
                    let start = load.address & !(PAGE as u64 - 1);
                    if va < start || va >= load.address + load.memory_size {
                        return false;
                    }
                    if anonymous {
                        load.permissions.write
                            && !load.permissions.execute
                            && va >= (load.address + load.file_bytes).next_multiple_of(PAGE as u64)
                    } else {
                        (load.file_offset & !(PAGE as u64 - 1)) + va - start == offset + cursor
                            && (!write || load.permissions.write)
                            && (!execute || load.permissions.execute)
                    }
                });
                if !valid {
                    return Err(-13);
                }
            }
        }
        let request = self
            .linux
            .allocate_vm_request_id()
            .map_err(|error| error as i64)?;
        Ok(Work::Map {
            object,
            address,
            length,
            offset,
            write,
            execute,
            anonymous,
            replace,
            request,
            prepared: false,
            cursor: 0,
        })
    }
    fn dynamic_keep(&mut self, context: &mut user::Context, work: Work) -> RunState {
        if self.dynamic.pending.is_some() {
            // The bounded mailbox has not accepted this caller. Leave its
            // stopped context in place and reject without stealing another
            // actor's continuation or manufacturing a blocked success.
            context.regs[0] = (-11i64) as u64;
            return RunState::Runnable;
        }
        self.dynamic.pending = Some(Pending {
            actor: self.runtime_current_actor(),
            context: core::mem::replace(context, user::Context::empty()),
            work,
        });
        self.dynamic_report_balances();
        RunState::Blocked
    }
    fn dynamic_read_call(&mut self, regs: &[u64; 31], pread: bool) -> Result<Option<Work>, i64> {
        let (fd, entry) = self.dynamic_fd(regs[0])?;
        if entry.object == 0xff {
            return if entry.stream == 0 { Ok(None) } else { Err(-9) };
        }
        let object = entry.object as usize;
        let size = self.dynamic.object(object).object_bytes();
        let offset = if pread { regs[3] } else { entry.offset };
        if offset > i64::MAX as u64 {
            return Err(-22);
        }
        // A V4 read can span 1 MiB over many bounded turns. CPU3 still needs
        // a separately retired READ receipt for every transport fragment.
        let limit = if cfg!(feature = "v0303-browser-image-trial") {
            1024 * 1024
        } else {
            65536
        };
        let bytes = regs[2].min(limit).min(size.saturating_sub(offset)) as usize;
        if bytes == 0 {
            return Ok(None);
        }
        if self.dynamic.file_read.is_some() || self.dynamic.pending.is_some() { return Err(-11); }
        let table = self.runtime_table();
        let lease = self.runtime.descriptors(table).ok_or(-9)?
            .lease_runtime_read(fd as i32, pread.then_some(offset)).map_err(fd_errno)?;
        self.dynamic.file_read = Some(lease);
        Ok(Some(Work::Read {
            object,
            fd,
            offset,
            address: regs[1],
            bytes,
            cursor: 0,
            advance: !pread,
        }))
    }
    fn dynamic_brk(&mut self, requested: u64) -> Result<Option<Work>, i64> {
        let old = self.dynamic.brk;
        if requested == 0 || requested < HEAP_BASE || requested > HEAP_LIMIT {
            return Ok(None);
        }
        let from = old.next_multiple_of(PAGE as u64);
        let to = requested.next_multiple_of(PAGE as u64);
        if from == to {
            self.dynamic.brk = requested;
            return Ok(None);
        }
        let call = if to > from {
            linux_vm::Call::Mmap {
                hint: from,
                length: to - from,
                protection: linux_vm::Protection::ReadWrite,
                fixed_noreplace: true,
                backing: linux_vm::Backing::Anonymous,
            }
        } else {
            linux_vm::Call::Munmap {
                address: to,
                length: from - to,
            }
        };
        let request = self
            .linux
            .allocate_vm_request_id()
            .map_err(|error| error as i64)?;
        Ok(Some(Work::Vm {
            request,
            call,
            brk: Some(requested),
            reply: None,
        }))
    }

    #[cfg(feature = "v0303-dynamic-channel-trial")]
    pub(super) fn dynamic_file_names(&self) -> Option<u16> {
        // Every live FILE/stdio FD is now in the original table. No external
        // namespace reservation is necessary; existing native allocation sees
        // and charges these names directly.
        (self.dynamic.stage == 7).then_some(0)
    }

    /// This entry runs only AFTER native runtime authentication has checked
    /// actor, stopped-context custody, root/ASID, epoch and signed template.
    pub(super) fn dynamic_syscall(
        &mut self,
        context: &mut user::Context,
        _captured_root: u64,
        _deadline: u64,
    ) -> Option<RunState> {
        let nr = context.regs[8];
        let regs = context.regs;
        // File names and local channels are disjoint even when a local right
        // is installed during recvmsg. Only the signed channel profile routes
        // these calls to the existing sandbox and descriptor owner.
        #[cfg(feature = "v0303-dynamic-channel-trial")]
        if self.dynamic.stage == 7 && self.runtime_channel_enabled()
            && (matches!(nr,20|21|22|73|199|211|212)
                || nr == 59 && !self.runtime_is_child()
                || matches!(nr,25|57|63|64) && self.runtime_native_name(regs[0]) && self.dynamic_fd(regs[0]).is_err())
        {
            // Socket operations refresh on each paid turn, including a
            // deferred user copy. Other native operations refresh here.
            if matches!(nr,20|21|22|73|199|211|212) || self.runtime_refresh_file_names() {
                return None;
            }
            context.regs[0]=(-13i64) as u64;
            return Some(RunState::Runnable);
        }
        // This bounded FILE continuation is driven by the serialized thread
        // dispatcher. The independently entered parallel-child driver has no
        // FILE resume hook, so it must reject before accepting a lease.
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.runtime_is_child() && matches!(nr, 63 | 67) {
            context.regs[0] = (-95i64) as u64;
            return Some(RunState::Runnable);
        }
        // CLONE_FILES workers share the original names/OFDs. Only the bounded
        // read continuation additionally supported here may enter the FILE
        // mailbox; unrelated VM, open/exec and fork combinations stay rejected.
        #[cfg(feature = "v0303-dynamic-thread-trial")]
        if self.runtime_is_child() && !matches!(nr, 23 | 25 | 57 | 62 | 63 | 67 | 80) {
            if self.runtime_profile().max_threads_per_process() == 2
                && matches!(nr, 93 | 94 | 96 | 98 | 99 | 124 | 129..=132 | 134..=136 | 139 | 172 | 173 | 178)
            {
                return None;
            }
            context.regs[0] = (-95i64) as u64;
            return Some(RunState::Runnable);
        }
        if self.dynamic.stage == 8 || self.dynamic.stage == 9 {
            return if nr == 93 || nr == 94 {
                None
            } else {
                Some(self.dynamic_fail(context, -13))
            };
        }
        if self.dynamic.stage != 7 {
            return Some(self.dynamic_fail(context, -13));
        }
        // Reject a second asynchronous dynamic operation before allocating
        // a VM request, retaining an OFD or performing a user-visible copy.
        // Synchronous descriptor operations and the original native IPC/wait
        // owner remain independently available to the other shared-root actor.
        if self.dynamic.pending.is_some() && matches!(nr, 56 | 63 | 64 | 66 | 67 | 214 | 222) {
            context.regs[0] = (-11i64) as u64;
            return Some(RunState::Runnable);
        }
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        if (nr == 29 || nr == 215)
            && let Some((present, probe)) = self.vm.browser_resident_sample()
        {
            RESIDENT[2].fetch_max(present, Ordering::Relaxed);
            RESIDENT[3].fetch_max(probe, Ordering::Relaxed);
            if nr == 215 && regs[0] == 64 << 30 && regs[1] == 256 << 30 {
                RESIDENT[4].store(probe, Ordering::Relaxed);
            }
            RESIDENT[1].store(1, Ordering::Relaxed);
            RESIDENT[0].store(0x4359_5852_4553_3031, Ordering::Release);
        }
        // Only the active browser trial can address the native VM/JIT endpoint.
        // Carry the actual trapped root through both authentication layers.
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(state) = self.native_owner_call(context, _captured_root, _deadline) {
            return Some(state);
        }
        observe(23, nr);
        for index in 0..6 {
            observe(24 + index, regs[index]);
        }
        let result: Result<i64, i64> = match nr {
            93 | 94 => {
                if !self.has_child() {
                    self.dynamic.stage = 8;
                }
                return None;
            }
            #[cfg(feature = "v0303-dynamic-thread-trial")]
            220 if self.runtime_profile().max_threads_per_process() == 2 => return None,
            56 => match self.dynamic_open(&regs) {
                Err(-11) => return Some(self.dynamic_keep(context, Work::Open)),
                result => result,
            },
            23 => { let mut duplicate = regs; duplicate[1] = 0; duplicate[2] = 0; self.dynamic_fcntl(&duplicate) },
            57 => self.dynamic_fd(regs[0]).and_then(|(fd, _)| {
                let table = self.runtime_table();
                self.runtime.descriptors_mut(table).ok_or(-9)?
                    .close_runtime_file(fd as i32).map_err(fd_errno)?;
                self.dynamic_report_balances();
                Ok(0)
            }),
            63 | 67 => match self.dynamic_read_call(&regs, nr == 67) {
                Ok(Some(work)) => return Some(self.dynamic_keep(context, work)),
                Ok(None) => Ok(0),
                Err(error) => Err(error),
            },
            64 | 66 => match self.dynamic_output(&regs) {
                Err(-11) => return Some(self.dynamic_keep(context, Work::Output)),
                result => result,
            },
            80 => self.dynamic_stat(regs[0], regs[1]),
            79 => {
                let mut path = [0u8; 256];
                match self.dynamic_path(regs[1], &mut path) {
                    Ok(0) if regs[3] == 0x1000 => self.dynamic_stat(regs[0], regs[2]),
                    Ok(_) => Err(-2),
                    Err(error) => Err(error),
                }
            }
            25 => self.dynamic_fcntl(&regs),
            29 => self.dynamic_fd(regs[0]).and(Err(-25)),
            62 => self.dynamic_seek(&regs),
            48 => Err(-2),
            78 => self.dynamic_readlink(&regs),
            174..=177 => Ok(1000),
            214 => match self.dynamic_brk(regs[0]) {
                Ok(Some(work)) => return Some(self.dynamic_keep(context, work)),
                Ok(None) => Ok(self.dynamic.brk as i64),
                Err(error) => Err(error),
            },
            222 if regs[0] == 0
                && regs[2] == 0
                && regs[3] & !0x800 == 0x22
                && regs[5] == 0
                && self.dynamic.placeholder(regs[1], self.dynamic_open_objects()).is_some() =>
            {
                // glibc's 64 KiB alignment first reserves NOACCESS space.
                // The signed image already owns its exact window; add real
                // non-executable alignment slack and return the combined base.
                let index = self.dynamic.placeholder(regs[1], self.dynamic_open_objects()).unwrap();
                let window = self.dynamic.object(index).window();
                match self.linux.allocate_vm_request_id() {
                    Ok(request) => {
                        return Some(self.dynamic_keep(
                            context,
                            Work::Vm {
                                request,
                                call: linux_vm::Call::Mmap {
                                    hint: window.end,
                                    length: 65536,
                                    protection: linux_vm::Protection::None,
                                    fixed_noreplace: true,
                                    #[cfg(feature = "v0303-browser-runtime-trial")]
                                    backing: linux_vm::Backing::RuntimePadding,
                                    #[cfg(not(feature = "v0303-browser-runtime-trial"))]
                                    backing: linux_vm::Backing::Anonymous,
                                },
                                brk: None,
                                reply: Some(index),
                            },
                        ));
                    }
                    Err(error) => Err(error as i64),
                }
            }
            222 if regs[3] & 0x20 == 0 || regs[3] & 0x10 != 0 => match self.dynamic_file_map(&regs)
            {
                Ok(work) => return Some(self.dynamic_keep(context, work)),
                Err(error) => Err(error),
            },
            261 => self.dynamic_prlimit(&regs),
            278 => self.dynamic_random(&regs),
            // Single process SDK slice never executes a static self-exec or
            // derives a child from the bootstrap's unrelated instructions.
            59 | 220 | 221 | 260 => Err(-95),
            // Existing authenticated implementations of anonymous VM,
            // signals, TLS/futex and lifecycle remain the sole owners.
            _ => return None,
        };
        let result = result.unwrap_or_else(|error| error);
        context.regs[0] = result as u64;
        observe(30, result as u64);
        Some(RunState::Runnable)
    }
}

impl Group {
    fn dynamic_fail(&mut self, context: &mut user::Context, error: i64) -> RunState {
        self.dynamic.failed = true;
        observe(21, u64::from(self.dynamic.stage));
        observe(22, error as u64);
        if self.dynamic.pending.as_ref().is_some_and(|pending| pending.actor == self.runtime_current_actor()) {
            *context = self.dynamic.pending.take().unwrap().context;
        }
        // An accepted FILE operation keeps its original OFD lease through the
        // real terminal drain. A peer failure must never take its context.
        self.dynamic.metadata = None;
        self.dynamic.page = None;
        context.regs[0] = 126;
        context.regs[8] = 94;
        context.esr = 0x5600_0000;
        if !self.has_child() { self.dynamic.stage = 8; }
        self.runtime_syscall(
            context,
            self.owner.root() | u64::from(self.owner.asid) << 48,
            now_ns().saturating_add(100_000),
        )
        .unwrap_or(RunState::Blocked)
    }
    pub(super) fn dynamic_pending(&self) -> bool {
        self.dynamic.stage != 7 && self.dynamic.stage != 9 || self.dynamic.pending.is_some()
    }
    /// Wake only when this stored continuation can make local progress. While
    /// FILE owns a queued command, retrying the same poll spends D01 dispatch
    /// and settlement work without changing its outcome. VM, stack preparation
    /// and exit/cancellation cleanup keep their existing independent progress.
    pub(super) fn dynamic_wake_ready(&self) -> bool {
        if !self.dynamic_pending() {
            return false;
        }
        let incomplete_page = self
            .dynamic
            .page
            .as_ref()
            .is_some_and(|page| page.prepared_bytes().is_none());
        let file_wait = match self.dynamic.stage {
            1..=3 => true,
            5 => incomplete_page,
            7 => match self.dynamic.pending.as_ref().map(|pending| pending.work) {
                Some(Work::Read { .. }) => true,
                Some(Work::Map {
                    anonymous: false,
                    prepared: true,
                    ..
                }) => incomplete_page,
                _ => false,
            },
            _ => false,
        };
        if !file_wait {
            return true;
        }
        let space = self.owner;
        // A malformed/stale binding or phase must reach the real continuation
        // to report its error and retain cleanup responsibility, not become a
        // permanent sleep. Readiness never replaces that path's authorization.
        file::execution_continuation_ready(
            space.actor.generation,
            space.actor,
            space.root(),
            space.asid,
        )
        .unwrap_or(true)
    }
    /// Resolve the real retained actor before touching the scheduler. The FILE
    /// transport is still bound to the original shared-root execution token;
    /// this only routes its continuation to the context that accepted read.
    pub(super) fn dynamic_wake_key(&self) -> Option<ObjectKey> {
        if !self.dynamic_wake_ready() { return None; }
        let actor = self.dynamic.pending.as_ref().map_or(self.owner.actor, |pending| pending.actor);
        if actor == self.owner.actor {
            Some(thread(GROUP_CPU, actor.generation))
        } else if self.has_child() && actor == self.child.actor {
            Some(self.child_key())
        } else {
            fatal(BUSINESS_FAULT)
        }
    }
    /// Paid D01 continuation before EL0 entry. Pending keeps the original
    /// stopped context and never exposes incomplete bytes as a Linux result.
    pub(super) fn dynamic_resume(
        &mut self,
        context: &mut user::Context,
        deadline: u64,
    ) -> Option<RunState> {
        if self.dynamic.stage == 8 || self.dynamic.stage == 9 {
            return None;
        }
        if self.dynamic.stage == 7 {
            if self.dynamic.pending.as_ref().is_none_or(|pending| pending.actor != self.runtime_current_actor()) {
                return None;
            }
            return Some(match self.dynamic_work(deadline) {
                Ok(Some(result)) => {
                    if let Some(mut lease) = self.dynamic.file_read.take() {
                        lease.finish().unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    let pending = self.dynamic.pending.take().unwrap();
                    *context = pending.context;
                    context.regs[0] = result as u64;
                    observe(30, result as u64);
                    self.dynamic_report_balances();
                    RunState::Runnable
                }
                Ok(None) | Err(-11) => RunState::Blocked,
                Err(error) => self.dynamic_fail(context, error),
            });
        }
        let result = self.dynamic_boot_step(context, deadline);
        self.dynamic_report_balances();
        match result {
            Ok(true) => None,
            Ok(false) | Err(-11) => Some(RunState::Blocked),
            Err(error) => Some(self.dynamic_fail(context, error)),
        }
    }
    fn dynamic_boot_step(
        &mut self,
        context: &mut user::Context,
        deadline: u64,
    ) -> Result<bool, i64> {
        let space = self.owner;
        let index = self.dynamic.object;
        match self.dynamic.stage {
            1 => {
                if !self.dynamic.files_initialized {
                    let table = self.runtime.descriptors_mut(0).ok_or(-9)?;
                    table.install_runtime_stdio().map_err(fd_errno)?;
                    self.dynamic.files_initialized = true;
                }
                let proof = self.dynamic.object(index);
                if let Some(token) = file::poll_open_execution(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    &proof,
                )
                .map_err(file_errno)?
                {
                    self.dynamic.tokens[index] = Some(token);
                    bit(7, index);
                    bit(8, index);
                    self.dynamic.object += 1;
                    if self.dynamic.object == self.dynamic.count() {
                        self.dynamic.stage = 2;
                        self.dynamic.object = 0;
                    }
                }
            }
            2 => {
                if let Some(mapping) = file::poll_retain_execution_mapping(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    self.dynamic.tokens[index].as_ref().unwrap(),
                )
                .map_err(file_errno)?
                {
                    self.dynamic.mappings[index] = Some(mapping);
                    self.dynamic.object += 1;
                    if self.dynamic.object == self.dynamic.count() {
                        self.dynamic.stage = 3;
                        self.dynamic.object = 0;
                    }
                }
            }
            3 => {
                let object = self.dynamic.object(index);
                let mut source = Source {
                    space,
                    object,
                    token: self.dynamic.tokens[index].as_ref().unwrap(),
                    received: false,
                };
                if self.dynamic.metadata.is_none() {
                    let identity = paged::AsyncSource::identity(&source);
                    let window = object.window();
                    let profile = Region {
                        address: window.start,
                        size: window.end - window.start,
                    };
                    self.dynamic.metadata = Some(match index {
                        0 => paged::MetadataRead::executable(
                            identity,
                            ImageAbi::Aarch64,
                            profile,
                            object.load_bias(),
                        ),
                        1 => paged::MetadataRead::interpreter(
                            identity,
                            ImageAbi::Aarch64,
                            profile,
                            object.load_bias(),
                        ),
                        _ => paged::MetadataRead::library(
                            identity,
                            ImageAbi::Aarch64,
                            profile,
                            object.load_bias(),
                        ),
                    });
                }
                if let Some(plan) = self
                    .dynamic
                    .metadata
                    .as_mut()
                    .unwrap()
                    .poll(&mut source)
                    .map_err(|_| -8)?
                {
                    if index == 0 && plan.interpreter_path() != Some(self.dynamic.object(1).path())
                    {
                        return Err(-13);
                    }
                    if index == 0 {
                        observe(5, plan.entry());
                    }
                    if index == 1 {
                        observe(4, plan.entry());
                    }
                    self.dynamic.plans[index] = Some(plan);
                    self.dynamic.metadata = None;
                    self.dynamic.object += 1;
                    if self.dynamic.object == self.dynamic.count() {
                        self.dynamic.stage = 4;
                        self.dynamic.object = 0;
                    }
                }
            }
            4 => {
                let proof = self.dynamic.object(index);
                file::check_execution_object(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    self.dynamic.tokens[index].as_ref().unwrap(),
                    &proof,
                )
                .map_err(file_errno)?;
                if self.dynamic.requests[index] == 0 {
                    self.dynamic.requests[index] =
                        self.linux.allocate_vm_request_id().map_err(|e| e as i64)?;
                }
                let state = &self.dynamic;
                let reservation = self
                    .vm
                    .with_space(self.vm.root_key(), |vm| {
                        vm.runtime_reserve_image(
                            deadline,
                            state.requests[index],
                            &proof,
                            state.plans[index].as_ref().unwrap(),
                        )
                    })
                    .map_err(native)?;
                self.dynamic.reservations[index] = Some(reservation);
                self.dynamic.object += 1;
                if self.dynamic.object == self.dynamic.count() {
                    self.dynamic.stage = 5;
                    self.dynamic.object = 0;
                    self.dynamic.page_index = 0;
                }
            }
            5 => {
                let proof = self.dynamic.object(index);
                let Some(page) = self.dynamic.plans[index]
                    .as_ref()
                    .unwrap()
                    .pages()
                    .nth(self.dynamic.page_index)
                else {
                    self.dynamic.object += 1;
                    self.dynamic.page_index = 0;
                    if self.dynamic.object == 2 {
                        self.dynamic.stage = 6;
                    }
                    return Ok(false);
                };
                if self.dynamic.page.is_none() {
                    self.dynamic.page = Some(
                        OwnedPageRead::new(
                            self.dynamic.plans[index].as_ref().unwrap(),
                            page.address,
                        )
                        .map_err(|_| -8)?,
                    );
                }
                let mut source = Source {
                    space,
                    object: proof,
                    token: self.dynamic.tokens[index].as_ref().unwrap(),
                    received: false,
                };
                // Delegate only a complete file-backed LOAD page to the
                // existing mmap reader. The plan still selects the bytes,
                // permissions and destination; partial pages and BSS keep
                // their exact fragment and zero-fill behavior.
                let whole = self.dynamic.plans[index]
                    .as_ref()
                    .unwrap()
                    .loads()
                    .any(|load| {
                        let Some(delta) = page.address.checked_sub(load.address) else {
                            return false;
                        };
                        load.file_bytes.saturating_sub(delta) >= PAGE as u64
                            && load
                                .file_offset
                                .checked_add(delta)
                                .is_some_and(|offset| offset.is_multiple_of(PAGE as u64))
                    });
                let ready = if whole {
                    self.dynamic
                        .page
                        .as_mut()
                        .unwrap()
                        .poll_file_page(&mut source)
                } else {
                    source.poll_page(self.dynamic.page.as_mut().unwrap())
                };
                if ready.map_err(|_| -5)?.is_none() {
                    return Ok(false);
                }
                file::check_execution_object(
                    space.actor.generation,
                    space.actor,
                    space.root(),
                    space.asid,
                    self.dynamic.tokens[index].as_ref().unwrap(),
                    &proof,
                )
                .map_err(file_errno)?;
                let state = &self.dynamic;
                let done = self
                    .vm
                    .with_space(self.vm.root_key(), |vm| {
                        vm.runtime_install_page(
                            deadline,
                            state.reservations[index].as_ref().unwrap(),
                            &proof,
                            state.plans[index].as_ref().unwrap(),
                            page.address,
                            state.page.as_ref().unwrap().prepared_bytes().unwrap(),
                        )
                    })
                    .map_err(native)?;
                if done {
                    self.dynamic.page = None;
                    self.dynamic.page_index += 1;
                    add(11, 1);
                    bit(9, index);
                }
            }
            6 => {
                let base = space.layout.stack_top - 2 * PAGE as u64;
                let vdso = space.sigreturn_vdso().map_err(native)?;
                let vdso_base = vdso.address() - cyxia_posix::signal::vdso_image::CODE_OFFSET;
                let state = &mut self.dynamic;
                #[cfg(feature = "v0303-browser-runtime-trial")]
                let executable = state.object(0);
                let entry = build_initial_stack(
                    &mut state.stack,
                    base,
                    state.plans[0].as_ref().unwrap(),
                    state.plans[1].as_ref().unwrap(),
                    state.entropy[..16].try_into().unwrap(),
                    vdso_base,
                    #[cfg(feature = "v0303-browser-runtime-trial")]
                    executable.path(),
                )
                .map_err(|_| -8)?;
                // The initial stack belongs to the sealed fixed root, outside
                // the dynamic VMA pool. Hold its canonical registration while
                // Space::fragment checks the actual writable stack leaf.
                self.vm
                    .with_space(self.vm.root_key(), |vm| {
                        copy_out(space, Some(vm), base, &state.stack)
                    })
                    .map_err(native)?;
                state.stack.fill(0);
                state.entropy[..16].fill(0);
                *context = user::Context::empty();
                context.pc = entry.pc;
                context.sp = entry.sp;
                context.tpidr_el0 = entry.tpidr_el0;
                observe(2, 2);
                state.stage = 7;
                return Ok(true);
            }
            _ => return Err(-22),
        }
        Ok(false)
    }
}
