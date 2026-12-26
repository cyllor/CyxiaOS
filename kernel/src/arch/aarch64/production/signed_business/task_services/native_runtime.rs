//! Native finite process/thread execution for the signed owner trial.
//!
//! One D02 child reservation is shared by a process or a thread. The physical
//! thread slot may be reused only after exact native retirement; each lifetime
//! receives a new boot-local TID. Explicitly confirmed thread history is
//! retired only into the original D02 owner's retained boot-local replay fence.
//! Every actual
//! EL0 entry is driven by the existing D01 scheduler; this is not a second
//! scheduler. Static fork copies private writable backing, never aliases it.
//! The explicit fork-VM candidate also copies inherited private anonymous
//! mappings into an independent tracked root. Shared/file/JIT fork and a full
//! external dynamic RuntimeBundle remain explicitly refused. The separate
//! dynamic-runtime trial installs one signed SDK closure through dynamic_runtime;
//! it reuses this module's authenticated TLS, signal, VM and exit ownership.
use super::*;
use cyxia_kernel_core::security::linux_process::Registration;
#[cfg(feature = "v0303-browser-image-trial")]
use cyxia_kernel_core::security::linux_vm;
use cyxia_kernel_core::security::startup_catalog_v0199::VerifiedNativeOwnerRuntime;
use cyxia_posix::{Errno as PosixError, OpenDescriptions};
use cyxia_posix::native_process::{Descriptors, Mapping, PipeLease};
use cyxia_posix::pipe::Pipes;
use cyxia_posix::signal::{self, Action, Actions, AltStack, Signals};
#[path = "native_runtime/linux_fork.rs"]
mod linux_fork;
#[path = "native_runtime/vfork.rs"]
mod vfork;
#[path = "native_runtime/observation.rs"]
mod observation;
#[path = "native_runtime/signal_restart.rs"]
mod signal_restart;
use signal_restart::InterruptedSyscall;

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
#[path = "native_runtime/fork_retirement.rs"]
mod fork_retirement;

#[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
#[path = "native_runtime/legacy_retirement.rs"]
mod legacy_retirement;

#[cfg(feature = "v0303-group-arena-trial")]
#[path="native_runtime/arena.rs"]
mod arena;
#[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
#[path="native_runtime/ipc.rs"]
pub(in super::super) mod ipc;
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) use arena::{ContextKey, ProcessKey};

#[cfg(feature = "v0303-group-parallel-trial")]
impl Group {
    pub(super) fn runtime_select(&mut self, index: usize, entering: usize) {
        assert!(index < RUNTIME_CONTEXT_SLOTS);
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            let key = self.runtime_checked_context(index).and_then(|record| record.key())
                .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            self.runtime.current_key = Some(key);
        }
        self.runtime.current = index;
        self.runtime.entering = entering;
    }

    pub(super) fn runtime_child_shared(&self) -> bool {
        self.runtime.child.as_ref().is_some_and(|child| child.mode == Mode::Thread)
    }

    fn runtime_child_cpu(&self) -> usize {
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if self.runtime_legacy_fork_registration().is_some() { return GROUP_CPU + 1; }
        if self.runtime_child_shared() { GROUP_CPU + 1 } else { GROUP_CPU }
    }

    pub(super) fn runtime_prepare_child(&mut self, context: &mut user::Context, deadline: u64) -> Option<RunState> {
        let Some(child) = self.runtime.child.as_ref() else { return Some(RunState::Blocked); };
        if !child.released { return Some(RunState::Blocked); }
        #[cfg(feature = "v0303-browser-capacity-trial")]
        if self.runtime.contexts[1].exit_pending { return Some(self.runtime_finish_exit(context, deadline)); }
        let space = self.runtime_current_space();
        if !self.runtime_authenticate(space.root() | u64::from(space.asid) << 48) {
            count(15, 1);
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            {
                parallel::observe_child_auth_failure(self.child.actor, 2, context,
                    space.root() | u64::from(space.asid) << 48);
                return Some(self.runtime_queue_child_exit(125));
            }
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            return Some(RunState::Exited);
        }
        if let Some(state) = self.resume_native_owner(context, deadline) { return Some(state); }
        if let Some(state) = self.runtime_resume_wait(context, deadline) { return Some(state); }
        if let Some(state) = self.runtime_deliver_signal(context) { return Some(state); }
        if self.runtime_child_shared() && (self.linux.pending() || !self.runtime_jit_allows_entry(self.owner,self.child.actor)) {
            return Some(RunState::Runnable);
        }
        None
    }

    pub(super) fn runtime_complete_child(&mut self, context: &mut user::Context,
        event: signed_exec_trap::Return, root: u64, deadline: u64) -> parallel::Turn {
        count(6, 1);
        let code = context.regs[0] as i32;
        if !self.runtime_authenticate(root) {
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            {
                parallel::observe_child_auth_failure(self.child.actor, 3, context, root);
                return parallel::Turn { state: self.runtime_queue_child_exit(125), code: 125, entered: true, continued: false };
            }
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            return parallel::Turn { state: RunState::Exited, code: -1, entered: true, continued: false };
        }
        #[cfg(feature = "v0303-browser-capacity-trial")]
        if self.runtime.terminate_group && self.runtime.contexts[1].exit_pending
            && !matches!(event, signed_exec_trap::Return::FailStop) {
            // The parent publishes only intent. This CPU owns the actually
            // returned context and may now turn it into the retained exit.
            let state = self.runtime_finish_exit(context, deadline);
            return parallel::Turn { state, code: context.regs[0] as i32, entered: true, continued: false };
        }
        let shared = self.runtime_child_shared();
        let state = match event {
            signed_exec_trap::Return::Syscall => {
                if let Some(state) = self.native_owner_call(context, root, deadline) { state }
                else { self.runtime_syscall(context, root, deadline).unwrap_or_else(|| {
                    context.regs[0] = (-38i64) as u64; RunState::Runnable
                }) }
            },
            signed_exec_trap::Return::TerminateTask if self.parallel_fault(context, root) => RunState::Runnable,
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            signed_exec_trap::Return::TerminateTask => self.runtime_queue_child_exit(139),
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            signed_exec_trap::Return::TerminateTask => RunState::Exited,
            signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
            _ => RunState::Runnable,
        };
        parallel::Turn { state, code, entered: true, continued: false }
    }
}

#[used]
#[unsafe(export_name = "V0303_NATIVE_RUNTIME_REPORT")]
static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
#[used]
#[unsafe(export_name = "V0303_NATIVE_RUNTIME_CONTINUATION_REPORT")]
static CONTINUATION_REPORT: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
// Observations only: the last failed/deferred admission is not a completion
// receipt. Fields are magic, request, actor, generation, stage, error domain,
// raw Rust discriminant, custody bits and sample time. Success never clears it.
// Stages: lock=1, submit=2, rejected=3, start=4, reserve=5, complete=6.
// Domains: absent=0, control_plane::Error=1, scheduler Error=2. Discriminant 0
// is a real error in both Rust enums; domain 0 alone means no original error.
const ADMISSION_DIAGNOSTIC_MAGIC:u64=0x43595841444d3131;
#[used]
#[unsafe(export_name = "V0303_NATIVE_RUNTIME_ADMISSION_DIAGNOSTIC")]
static ADMISSION_DIAGNOSTIC:[AtomicU64;9]=[const{AtomicU64::new(0)};9];
fn report(index: usize, value: u64) { REPORT[index].store(value, Ordering::Release); }
fn count(index: usize, value: u64) {
    REPORT[index].fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(value))
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}
fn continuation_count(index:usize){CONTINUATION_REPORT[index].fetch_add(1,Ordering::AcqRel);}

pub(super) const MAX_DESCRIPTORS: usize = 16;
pub(super) const MAX_ARGUMENTS: usize = 64;
const MAX_ENVIRONMENT: usize = cyxia_posix::executable::MAX_ENVIRONMENT;
const MAX_EXEC_STRINGS: usize = MAX_ARGUMENTS + MAX_ENVIRONMENT;
const MAX_ARGUMENT_BYTES: usize = 3072;
// This static profile accepts one authenticated image. Use the accepted
// pathname for AT_EXECFN, never the caller's argv[0] or a second user read.
const SELF_EXEC_PATH: &[u8] = b"/proc/self/exe";
const MAX_COPY: usize = 256;
const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x10000;
const CLONE_SYSVSEM: u64 = 0x40000;
const CLONE_SETTLS: u64 = 0x80000;
const CLONE_PARENT_SETTID: u64 = 0x100000;
const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_CHILD_SETTID: u64 = 0x1000000;
const THREAD_REQUIRED: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
// Legacy clone(220) accepts musl's obsolete CLONE_DETACHED bit for an
// otherwise supported thread. It confers no authority or detach semantics.
// Keep the original flags word in the admission digest across retries.
const THREAD_OPTIONAL: u64 = CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | cyxia_posix::process_identity::CLONE_DETACHED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RuntimeError {
    Rejected(i64),
    Retained,
}
impl From<PosixError> for RuntimeError {
    fn from(error: PosixError) -> Self { Self::Rejected(-(error as i32 as i64)) }
}
impl From<Errno> for RuntimeError {
    fn from(error: Errno) -> Self {
        Self::Rejected(match error {
            Errno::Auth=>-13, Errno::Format|Errno::Schema=>-22,
            Errno::Stale=>-116, Errno::Conflict=>-17,
            Errno::Timeout|Errno::Expired=>-110,
            Errno::Capacity|Errno::NoMemory=>-12,
            Errno::Budget|Errno::Busy|Errno::Again=>-11,
            Errno::Unsupported=>-38, Errno::Fault=>-14,
            Errno::NoSpace=>-28, Errno::Io=>-5,
        })
    }
}

// Optional observations, never a completion receipt or a success oracle.
// Writers hold the Group's exclusive metadata ownership. Both sequence words
// bracket an update; a reader must reject unequal or odd sampled markers.
mod wait_diagnostic {
    use super::{Identity, RuntimeError};
    use core::sync::atomic::{AtomicU64, Ordering};
    // Word offsets (all u64, little endian in the native fixture):
    // 0 magic, 1 version, 2 sequence begin, 3 valid bits, 4 last stage,
    // 5 wait serial, 6 terminal actor, 7 generation, 8 signed code, 9 time;
    // 10 wait actor, 11 generation, 12 expected child, 13 child generation,
    // 14 requested pid, 15 original status pointer, 16 options;
    // 17 immediate kind, 18 signed value, 19 status probe stage,
    // 20 probe kind, 21 signed errno, 22 wake result, 23 delivered result;
    // 24 delivered actor, 25 generation, 26 delivered status pointer;
    // 27 copied, 28 copy retry errno, 29 copy Retained, 30 copy permanent errno;
    // 31 sequence end. Counts cover this wait's copyouts, not validation probes.
    // Valid bits: terminal=1, request=2, immediate=4, probe=8, wake=16, delivered=32.
    // Stages: begin=1, immediate=2, probe=3, wake=4, delivered=5, terminal=6.
    // Immediate kinds: value=1, pending=2, Linux errno=3, Retained=4.
    // Probe stages: validation=1, immediate copy=2, wake copy=3.
    // Probe kinds: success=1, retry Linux errno=2, Retained=3, permanent Linux errno=4.
    #[used]
    #[unsafe(export_name = "V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC")]
    static WORDS:[AtomicU64;32]=[const{AtomicU64::new(0)};32];
    pub(super) const METADATA_BYTES:usize=core::mem::size_of_val(&WORDS);
    fn put(index:usize,value:u64){WORDS[index].store(value,Ordering::Relaxed);}
    fn valid(bits:u64){WORDS[3].fetch_or(bits,Ordering::Relaxed);}
    fn update(stage:u64,record:impl FnOnce()){
        let sequence=WORDS[2].load(Ordering::Relaxed).wrapping_add(2)&!1;
        WORDS[2].swap(sequence|1,Ordering::AcqRel);
        WORDS[31].store(sequence|1,Ordering::Release);
        put(0,0x4359585741495431);put(1,1);put(4,stage);
        record();
        WORDS[31].store(sequence,Ordering::Release);
        WORDS[2].store(sequence,Ordering::Release);
    }
    pub(super) fn begin(actor:Identity,child:Identity,regs:&[u64;31]){
        update(1,||{
            put(3,WORDS[3].load(Ordering::Relaxed)&1);
            WORDS[5].fetch_add(1,Ordering::Relaxed);
            put(10,actor.id);put(11,actor.generation);put(12,child.id);put(13,child.generation);
            put(14,regs[0]);put(15,regs[1]);put(16,regs[2]);
            for index in 17..31{put(index,0);}
            valid(2);
        });
    }
    pub(super) fn terminal(actor:Identity,code:i32,when:u64){
        update(6,||{
            put(6,actor.id);put(7,actor.generation);put(8,i64::from(code) as u64);put(9,when);valid(1);
        });
    }
    pub(super) fn immediate(result:&Result<Option<i64>,RuntimeError>){
        let (kind,value)=match result{
            Ok(Some(value))=>(1,*value),Ok(None)=>(2,0),
            Err(RuntimeError::Rejected(errno))=>(3,*errno),Err(RuntimeError::Retained)=>(4,0),
        };
        update(2,||{put(17,kind);put(18,value as u64);valid(4);});
    }
    pub(super) fn probe(stage:u64,result:Result<(),RuntimeError>){
        let (kind,value,count)=match result{
            Ok(())=>(1,0,27),Err(RuntimeError::Rejected(-11))=>(2,-11,28),
            Err(RuntimeError::Retained)=>(3,0,29),Err(RuntimeError::Rejected(errno))=>(4,errno,30),
        };
        update(3,||{
            put(19,stage);put(20,kind);put(21,value as u64);valid(8);
            if stage!=1{WORDS[count].fetch_add(1,Ordering::Relaxed);}
        });
    }
    pub(super) fn wake_result(value:i64){update(4,||{put(22,value as u64);valid(16);});}
    pub(super) fn delivered(actor:Identity,status:u64,value:i64){
        update(5,||{
            put(23,value as u64);put(24,actor.id);put(25,actor.generation);put(26,status);valid(32);
        });
    }
}

pub(super) fn observe_child_terminal(actor:Identity,code:i32,when:u64){
    wait_diagnostic::terminal(actor,code,when);
}

#[derive(Clone, Copy)]
pub(super) struct Descriptor {
    pub source: i32,
    pub destination: u32,
    pub kind: u32,
    pub whole_file: bool,
    pub region_offset: i64,
    pub region_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode { Fork, Vfork, Exec, Thread }

/// A finite native policy installed by the protected loader/constructor. Its
/// identities and template come only from the verified manifest. This is the
/// static trial policy, not a claim to implement the dynamic Chromium template.
#[derive(Clone, Copy, Eq, PartialEq)]
struct StaticSandbox {
    subject: Identity,
    root_asid: u64,
    role: u8,
    template_generation: u64,
    manifest: [u8;32],
    memory_owner: bool,
    may_derive: bool,
}
impl StaticSandbox {
    fn install(profile:VerifiedNativeOwnerRuntime,subject:Identity,root_asid:u64,role:u8,memory_owner:bool,may_derive:bool)->Result<Self,RuntimeError>{
        if !subject.valid() || root_asid==0 || role>4 || profile.template_generation()==0 {
            return Err(RuntimeError::Rejected(-1));
        }
        let template_generation = profile.template_generation();
        #[cfg(feature = "v0303-group-arena-trial")]
        let template_generation = if let Some(group) = profile.group_policy() {
            let policy = group.role(role).ok_or(RuntimeError::Rejected(-1))?;
            if memory_owner && !policy.memory_owner() || may_derive && !policy.may_derive() {
                return Err(RuntimeError::Rejected(-1));
            }
            policy.template_generation()
        } else { template_generation };
        Ok(Self{subject,root_asid,role,template_generation,
            manifest:profile.manifest_digest(),memory_owner,may_derive})
    }
    fn authentic(self,profile:VerifiedNativeOwnerRuntime,actor:Identity,root_asid:u64)->bool{
        let template_generation = profile.template_generation();
        #[cfg(feature = "v0303-group-arena-trial")]
        let template_generation = if let Some(group) = profile.group_policy() {
            let Some(policy) = group.role(self.role) else { return false; };
            if self.memory_owner && !policy.memory_owner() || self.may_derive && !policy.may_derive() {
                return false;
            }
            policy.template_generation()
        } else { template_generation };
        self.subject==actor && self.root_asid==root_asid && self.manifest==profile.manifest_digest()
            && self.template_generation==template_generation && is_live_epoch(actor.generation)
    }
    fn allows(self,nr:u64)->bool{
        match nr {
            25|29|57|59|63|64|93|94|96|98|99|124|129|130|131|132|134|135|136|139|172|173|178|221=>true,
            // Only signed launchers may originate local channels. Renderer
            // may use the streams its constructor explicitly transferred.
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            199=>self.role<=1 && self.may_derive,
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            20|21|22|73|211|212=>self.role<=2,
            220|260=>self.may_derive,
            214|215|216|222|226=>self.memory_owner,
            #[cfg(feature = "v0303-browser-image-trial")]
            linux_vm::MADVISE => self.memory_owner && self.role <= 2,
            _=>false,
        }
    }
}

#[derive(Clone, Copy)]
enum Wait {
    Futex { address: u64, key: FutexKey, bitset: u32, deadline: Option<u64> },
    Pipe,
    #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
    Poll,
    Child { status: u64 },
    #[cfg(feature="v0303-group-arena-trial")]
    ArenaChild {status:u64,parent:ProcessKey,target:Option<ProcessKey>},
}

struct Child {
    mode: Mode,
    role: u8,
    registration: Registration,
    request: u64,
    digest: [u8; 32],
    sandbox: StaticSandbox,
    released: bool,
    reaped: bool,
    // Confirmed prefix lengths for CLONE_PARENT_SETTID and CLONE_CHILD_SETTID.
    // Progress is owned by this construction and dies with its request.
    tid_bytes: [u8; 2],
}

// Unknown with completed_ns == 0 owns the original Started ticket while the
// scheduler has deferred reservation. It is never submitted as a completion.
#[derive(Clone, Copy)]
struct Admission { started: d02::Started, outcome: d02::Outcome, completed_ns: u64 }

#[derive(Clone, Copy)]
enum PipePhase { CopyInput, Waiting, Deliver(usize), Release(i64) }

/// The blocked syscall owns the real OFD reference and a bounded input/output
/// snapshot. A later FD close, integer reuse or user-buffer edit cannot change
/// the admitted backend operation. Read effects await the original copy-out.
struct PipeOperation {
    actor: Identity,
    lease: PipeLease<'static>,
    address: u64,
    requested: usize,
    length: usize,
    bytes: [u8;PAGE],
    write: bool,
    phase: PipePhase,
}

/// A private construction owns its FD references and saved Context before it
/// has a D02/scheduler record. The immutable endpoint request remains the argv
/// owner; this cursor never authorizes an EL0 entry or a replacement request.
#[derive(Clone, Copy)]
struct LaunchPreparation {
    request: u64,
    digest: [u8;32],
    fork: bool,
    page: usize,
    memory_ready: bool,
}
const LAUNCH_COPY_PAGES_PER_TURN: usize = 2;
const EXEC_SNAPSHOT_BYTES_PER_TURN: usize = 64;

#[derive(Clone, Copy)]
enum ExecPhase { Snapshot, Memory, Arguments, Commit, Abort(i64) }

/// Original caller, bounded argv/envp snapshot and cursor remain in protected
/// custody. The existing scheduler resumes these phases without EL0 entry.
struct ExecPreparation {
    actor: Identity,
    root_asid: u64,
    old_session: u64,
    session: u64,
    next_session: u64,
    caller: usize,
    table: usize,
    argv: u64,
    envp: u64,
    environment: bool,
    argument: Option<u64>,
    argument_start: usize,
    strings: [u8;MAX_ARGUMENT_BYTES],
    offsets: [(u16,u16);MAX_EXEC_STRINGS],
    argc: usize,
    envc: usize,
    used: usize,
    page: usize,
    sp: u64,
    tls: u64,
    phase: ExecPhase,
}

// These two counts retain the deployed parent/child behavior in this
// preparatory change. The three-AS integration changes them only together
// with Group records, pooled VM metadata and authenticated runtime roots.
#[cfg(not(feature = "v0303-group-arena-trial"))]
const RUNTIME_PROCESS_SLOTS: usize = 2;
#[cfg(not(feature = "v0303-group-arena-trial"))]
const RUNTIME_CONTEXT_SLOTS: usize = 2;
#[cfg(feature = "v0303-group-arena-trial")]
const RUNTIME_PROCESS_SLOTS: usize = arena::SLOTS;
#[cfg(feature = "v0303-group-arena-trial")]
const RUNTIME_CONTEXT_SLOTS: usize = arena::SLOTS;

/// Shared by contexts that belong to one Linux process. A thread selects its
/// process explicitly; its execution-context index is not an FD-table index.
struct ProcessRuntime {
    #[cfg(feature = "v0303-group-arena-trial")]
    record: arena::ProcessRecord,
    #[cfg(feature = "v0303-group-arena-trial")]
    sandbox: Option<StaticSandbox>,
    #[cfg(feature = "v0303-group-arena-trial")]
    linux: Option<linux_process::Process>,
    #[cfg(feature = "v0303-group-arena-trial")]
    finalizer: Option<owner_context::FinalizerToken>,
    #[cfg(feature = "v0303-group-arena-trial")]
    scheduler_removed: bool,
    #[cfg(feature = "v0303-group-arena-trial")]
    d02_exited: bool,
    descriptors: Option<Descriptors<'static>>,
    session: u64,
    actions: Actions,
    // Preserve the actual fatal disposition separately from the native
    // terminal receipt. An explicit exit(128 + signal) is a normal exit.
    exit_signal: Option<u32>,
}
impl ProcessRuntime {
    const fn empty(session: u64) -> Self {
        Self {
            #[cfg(feature = "v0303-group-arena-trial")]
            record: arena::ProcessRecord::empty(),
            #[cfg(feature = "v0303-group-arena-trial")]
            sandbox: None,
            #[cfg(feature = "v0303-group-arena-trial")]
            linux: None,
            #[cfg(feature = "v0303-group-arena-trial")]
            finalizer: None,
            #[cfg(feature = "v0303-group-arena-trial")]
            scheduler_removed: false,
            #[cfg(feature = "v0303-group-arena-trial")]
            d02_exited: false,
            descriptors: None, session, actions: Actions::new(), exit_signal: None,
        }
    }
}

/// One stopped/entered execution context's continuation state. These records
/// hold neither native authority nor a second address-space/page allocator.
struct ContextRuntime {
    #[cfg(feature = "v0303-group-arena-trial")]
    record: arena::ContextRecord,
    #[cfg(feature = "v0303-group-arena-trial")]
    birth: Option<Child>,
    #[cfg(feature="v0303-group-arena-trial")]
    forced_exit:Option<i32>,
    #[cfg(feature = "v0303-group-arena-trial")]
    saved: Option<user::Context>,
    clear_tid: u64,
    robust_list: u64,
    wait: Option<Wait>,
    pipe_operation: Option<PipeOperation>,
    #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
    ipc_input: Option<ipc::Input>,
    #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
    poll: Option<ipc::Pending<'static>>,
    #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
    wait_sigmask: Option<ipc::SignalMask>,
    wake_result: Option<i64>,
    interrupted_syscall: Option<InterruptedSyscall>,
    retained: bool,
    exit_pending: bool,
    signals: Signals,
    altstack: AltStack,
    signal_stopped: bool,
    signal_resume: bool,
}
impl ContextRuntime {
    const fn empty() -> Self {
        Self {
            #[cfg(feature = "v0303-group-arena-trial")]
            record: arena::ContextRecord::empty(),
            #[cfg(feature = "v0303-group-arena-trial")]
            birth: None,
            #[cfg(feature="v0303-group-arena-trial")]
            forced_exit:None,
            #[cfg(feature = "v0303-group-arena-trial")]
            saved: None,
            clear_tid: 0, robust_list: 0, wait: None, pipe_operation: None,
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            ipc_input: None,
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            poll: None,
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            wait_sigmask: None,
            wake_result: None, interrupted_syscall: None, retained: false, exit_pending: false,
            signals: Signals::new(), altstack: AltStack::DISABLED,
            signal_stopped: false, signal_resume: false,
        }
    }
}

pub(super) struct State {
    #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
    legacy_retirement: legacy_retirement::Drain,
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    fork_retirement: fork_retirement::Drain,
    processes: [ProcessRuntime; RUNTIME_PROCESS_SLOTS],
    contexts: [ContextRuntime; RUNTIME_CONTEXT_SLOTS],
    profile: Option<VerifiedNativeOwnerRuntime>,
    parent_sandbox: Option<StaticSandbox>,
    pipes: Pipes,
    child: Option<Child>,
    child_retired: Option<Identity>,
    initial_child: user::Context,
    current: usize,
    #[cfg(feature = "v0303-group-arena-trial")]
    current_key: Option<ContextKey>,
    #[cfg(feature = "v0303-group-arena-trial")]
    next_actor: u64,
    #[cfg(feature = "v0303-group-arena-trial")]
    constructor: Option<arena::Construction>,
    entering: usize,
    admission: Option<Admission>,
    launch: Option<LaunchPreparation>,
    next_session: u64,
    parent_exited: bool,
    exit_code: u8,
    terminate_group: bool,
    image: Option<PieImage<'static>>,
    prepared_exec: Option<Descriptors<'static>>,
    exec: Option<ExecPreparation>,
    exec_in_progress: Option<usize>,
    #[cfg(feature = "v0303-native-fork-vm-trial")]
    child_failure: Option<i32>,
}
impl State {
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub(super) fn descriptors(&self, index: usize) -> Option<&Descriptors<'static>> {
        self.processes.get(index)?.descriptors.as_ref()
    }
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub(super) fn descriptors_mut(&mut self, index: usize) -> Option<&mut Descriptors<'static>> {
        self.processes.get_mut(index)?.descriptors.as_mut()
    }
    const fn empty() -> Self {
        Self {
            #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
            legacy_retirement: legacy_retirement::Drain::new(),
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            fork_retirement: fork_retirement::Drain::new(),
            #[cfg(not(feature = "v0303-group-arena-trial"))]
            processes: [ProcessRuntime::empty(1), ProcessRuntime::empty(2)],
            #[cfg(feature = "v0303-group-arena-trial")]
            processes: [ProcessRuntime::empty(1), ProcessRuntime::empty(2), ProcessRuntime::empty(3)],
            contexts: [const { ContextRuntime::empty() }; RUNTIME_CONTEXT_SLOTS],
            profile: None,
            parent_sandbox: None,
            pipes: Pipes::new(),
            child: None,
            child_retired: None,
            initial_child: user::Context::empty(),
            current: 0,
            #[cfg(feature = "v0303-group-arena-trial")]
            current_key: None,
            #[cfg(feature = "v0303-group-arena-trial")]
            next_actor: CHILD_ID,
            #[cfg(feature = "v0303-group-arena-trial")]
            constructor: None,
            entering: 0,
            admission: None,
            launch: None,
            next_session: RUNTIME_PROCESS_SLOTS as u64 + 1,
            parent_exited: false,
            exit_code: 0,
            terminate_group: false,
            image: None,
            prepared_exec: None,
            exec: None,
            exec_in_progress: None,
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            child_failure: None,
        }
    }
}

// CPU0 initializes these once. The signed Group's exclusive foreground is
// their only subsequent accessor. IRQ handlers never touch these resources.
static mut STATE: State = State::empty();
static mut OBJECTS: OpenDescriptions = OpenDescriptions::new();
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<State>() + core::mem::size_of::<OpenDescriptions>() + core::mem::size_of_val(&REPORT) + core::mem::size_of_val(&CONTINUATION_REPORT) + core::mem::size_of_val(&ADMISSION_DIAGNOSTIC) + wait_diagnostic::METADATA_BYTES + ARENA_PUBLICATION_BYTES + IPC_REPORT_BYTES;
#[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
const IPC_REPORT_BYTES:usize=ipc::REPORT_BYTES;
#[cfg(not(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial")))]
const IPC_REPORT_BYTES:usize=0;

#[cfg(feature="v0303-group-arena-trial")]
const ARENA_PUBLICATION_BYTES:usize=arena::PUBLICATION_BYTES;
#[cfg(not(feature="v0303-group-arena-trial"))]
const ARENA_PUBLICATION_BYTES:usize=0;
#[cfg(feature="v0303-group-arena-trial")]
pub(super) fn published_actor(actor:Identity)->bool{arena::published_actor(actor)}

pub(super) fn prepare(profile: VerifiedNativeOwnerRuntime, owner: Space,
    #[cfg(feature = "v0303-group-arena-trial")] root_key: vm::AddressSpaceKey,
) -> Result<&'static mut State, Error> {
    if !owner_context::staging() || usize::from(profile.max_processes()) > RUNTIME_PROCESS_SLOTS
        || profile.max_threads_per_process() > 2 || usize::from(profile.max_contexts()) > RUNTIME_CONTEXT_SLOTS
        || profile.max_fds() > MAX_DESCRIPTORS as u16 || profile.max_ipc() > 8
    { return Err(Error::Denied); }
    // SAFETY: bootstrap is the unique writer; the returned reference moves
    // into the one Group and is never duplicated or returned to an IRQ.
    let state = unsafe { &mut *addr_of_mut!(STATE) };
    if state.profile.is_some() { return Err(Error::Denied); }
    let objects = unsafe { &*addr_of!(OBJECTS) };
    #[cfg(not(feature = "v0303-browser-runtime-trial"))]
    let runtime_file_capacity = 0;
    #[cfg(feature = "v0303-browser-runtime-trial")]
    let runtime_file_capacity = cyxia_kernel_core::security::dynamic_runtime::ACTIVE_FDS;
    let object_profile = cyxia_posix::limits::ObjectProfile {
        name: "native-owner-static-trial-v1",
        fds_per_process: usize::from(profile.max_fds()),
        // One Group-owned OFD pool is shared by every process. A third
        // address space does not multiply this existing metadata provision.
        open_descriptions: usize::from(profile.max_fds()) * 2 + runtime_file_capacity,
        ..cyxia_posix::limits::PROFILE
    };
    objects.set_boot_limits(object_profile).map_err(|_| Error::Denied)?;
    state.pipes.set_boot_limit(usize::from(profile.max_ipc())).map_err(|_| Error::Denied)?;
    state.processes[0].descriptors = Some(Descriptors::empty(objects, owner.actor.id as u32));
    state.profile = Some(profile);
    let (memory_owner, may_derive) = (true, true);
    #[cfg(feature = "v0303-group-arena-trial")]
    let (memory_owner, may_derive) = if let Some(group) = profile.group_policy() {
        let role = group.role(profile.initial_role()).ok_or(Error::Denied)?;
        (role.memory_owner(), role.may_derive())
    } else { (memory_owner, may_derive) };
    state.parent_sandbox=Some(StaticSandbox::install(profile,owner.actor,owner.root()|u64::from(owner.asid)<<48,
        profile.role(),memory_owner,may_derive).map_err(|_|Error::Denied)?);
    #[cfg(feature = "v0303-group-arena-trial")]
    if let Some(group) = profile.group_policy() {
        let role = group.role(profile.initial_role()).ok_or(Error::Denied)?;
        state.processes[0].descriptors.as_mut().ok_or(Error::Denied)?
            .restrict_fds(usize::from(role.max_fds())).map_err(|_|Error::Denied)?;
        #[cfg(feature = "v0303-native-ipc-trial")]
        {
            if role.role() != 0 || !role.memory_owner() || u32::try_from(owner.actor.id).is_err() {
                return Err(Error::Denied);
            }
            state.processes[0].descriptors.as_mut().ok_or(Error::Denied)?
                .install_group_page(ipc::PAGE_SLOT as usize, owner.actor.generation)
                .map_err(|_| Error::Denied)?;
        }
        let process = state.processes[0].record.reserve(0, owner.actor, None, role.role())
            .map_err(|_| Error::Denied)?;
        state.processes[0].record.attach_space(process, root_key).map_err(|_| Error::Denied)?;
        let context = state.contexts[0].record.reserve(0, owner.actor, process).map_err(|_| Error::Denied)?;
        state.processes[0].sandbox = Some(StaticSandbox::install(profile, owner.actor,
            owner.root() | u64::from(owner.asid) << 48, role.role(), role.memory_owner(), role.may_derive())
            .map_err(|_| Error::Denied)?);
        // Boot publication remains outside this function. These records are
        // selected only after GROUP_READY and the boot registration open.
        state.processes[0].record.publish(process).map_err(|_| Error::Denied)?;
        state.contexts[0].record.publish(context).map_err(|_| Error::Denied)?;
        state.current_key = Some(context);
        arena::publish_actor(context.slot(),owner.actor);
        arena::initialize_report(owner.actor.generation);
    }
    state.image = Some(PieImage::parse_verified_native_owner(
        LINUX_PACKAGE, profile.package_digest(), profile.execution_model())?);
    report(0, 0x43595852554e5431); report(1, 1); report(2, 1);
    CONTINUATION_REPORT[0].store(0x4359585254434e31,Ordering::Release);
    CONTINUATION_REPORT[1].store(1,Ordering::Release);
    Ok(state)
}

fn clone_context(source: &user::Context) -> user::Context {
    user::Context {
        regs: source.regs, pc: source.pc, status: source.status, sp: source.sp,
        esr: source.esr, far: source.far, kind: source.kind, tpidr_el0: source.tpidr_el0,
        simd: source.simd, fpcr: source.fpcr, fpsr: source.fpsr,
    }
}

impl Group {
    /// Reinstall private data from the exact immutable ELF qualified at boot.
    /// Existing RX/RELRO pages never get a writable alias. The actual old user
    /// root is stopped throughout this operation; a partial copy is retained.
    /// Inspect at most two pages per turn, including immutable image slots.
    fn runtime_exec_memory_step(&mut self, space:Space, preparation:&mut ExecPreparation)->Result<(),RuntimeError>{
        let image=self.runtime.image.ok_or(RuntimeError::Rejected(-1))?;
        let total=(IMAGE_BYTES+ROLE_STACK_BYTES)/PAGE;
        let mut inspected=0;
        let mut page=[0u8;PAGE];
        while preparation.page<total && inspected<LAUNCH_COPY_PAGES_PER_TURN {
            inspected+=1;
            let offset=preparation.page*PAGE;
            let address=if offset<IMAGE_BYTES {space.layout.image+offset as u64}
                else {space.layout.stack_top-ROLE_STACK_BYTES as u64+(offset-IMAGE_BYTES) as u64};
            // An unavailable registration retains the original restoration
            // cursor; only the authorized fragment result classifies a skip.
            if offset<IMAGE_BYTES && !self.runtime_fixed_writable(space,address)?{preparation.page+=1;continue;}
            page.fill(0);
            if offset<IMAGE_BYTES {
                image.restore_native_owner_page(offset,space.layout.image,&mut page)
                    .map_err(|_|RuntimeError::Retained)?;
            }else if offset==IMAGE_BYTES {
                image.initialize_native_tls(&mut page,space.layout.stack_top-ROLE_STACK_BYTES as u64)
                    .map_err(|_|RuntimeError::Retained)?;
            }
            self.runtime_user_write(space,address,&page).map_err(|_|RuntimeError::Retained)?;
            preparation.page+=1;
        }
        if preparation.page==total {preparation.phase=ExecPhase::Arguments;}
        Ok(())
    }

    fn runtime_cstring(&mut self,space:Space,address:u64,out:&mut[u8])->Result<usize,RuntimeError>{
        let mut used=0;
        while used<out.len(){
            let at=address.checked_add(used as u64).ok_or(RuntimeError::Rejected(-14))?;
            let length=(PAGE-(at as usize & (PAGE-1))).min(MAX_COPY).min(out.len()-used);
            self.runtime_user_read(space,at,&mut out[used..used+length])?;
            if let Some(end)=out[used..used+length].iter().position(|b|*b==0){return Ok(used+end);}
            used+=length;
        }
        Err(RuntimeError::Rejected(-7))
    }

    fn runtime_exec(&mut self,context:&mut user::Context)->Result<i64,RuntimeError>{
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime.constructor.is_some(){return Err(RuntimeError::Rejected(-16));}
        let space=self.runtime_current_space();let table=self.runtime_table();let index=self.runtime.current;
        if self.runtime.exec_in_progress.is_some() || self.runtime.prepared_exec.is_some() || self.runtime.launch.is_some()
            || !self.runtime_exec_source_allowed(space) || self.runtime_linux().pending()
            || self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread&&c.released)
            || self.runtime.parent_exited || !is_live_epoch(space.actor.generation) || recovery::audit_degraded()
        {return Err(RuntimeError::Rejected(-16));}
        let mut path=[0u8;32];let length=self.runtime_cstring(space,context.regs[0],&mut path)?;
        if &path[..length]!=SELF_EXEC_PATH {return Err(RuntimeError::Rejected(-2));}
        let session=self.runtime.next_session;
        let next=session.checked_add(1).ok_or(RuntimeError::Rejected(-12))?;
        let tls=self.runtime.image.ok_or(RuntimeError::Rejected(-8))?
            .native_tls_pointer(space.layout.stack_top-ROLE_STACK_BYTES as u64)
            .map_err(|_|RuntimeError::Rejected(-8))?;
        let replacement=self.runtime.processes[table].descriptors.as_ref().unwrap().prepare_exec()?;
        self.runtime.prepared_exec=Some(replacement);
        self.runtime.exec_in_progress=Some(table);
        self.runtime.exec=Some(ExecPreparation {
            actor:self.runtime_current_actor(),root_asid:space.root()|u64::from(space.asid)<<48,
            old_session:self.runtime_session_id(),session,next_session:next,caller:index,table,
            argv:context.regs[1],envp:context.regs[2],environment:false,argument:None,argument_start:0,
            strings:[0;MAX_ARGUMENT_BYTES],offsets:[(0,0);MAX_EXEC_STRINGS],
            argc:0,envc:0,used:0,page:0,sp:0,tls,phase:ExecPhase::Snapshot,
        });
        // This turn only accepts the stopped caller and descriptor candidate.
        // Snapshot, memory, stack arguments and final commit use later credits.
        Err(RuntimeError::Retained)
    }

    fn runtime_exec_snapshot(&mut self,space:Space,preparation:&mut ExecPreparation)->Result<(),RuntimeError>{
        // The caller cannot enter and this static slice admits no other live
        // same-root thread or shared dynamic mapping while both vectors are
        // captured. The original byte budget is shared, not doubled by envp.
        let mut remaining=EXEC_SNAPSHOT_BYTES_PER_TURN;let mut arguments=0;
        while remaining!=0 && arguments<2 {
            let (vector,count,limit,offset)=if preparation.environment {
                (preparation.envp,preparation.envc,MAX_ENVIRONMENT,MAX_ARGUMENTS)
            }else{(preparation.argv,preparation.argc,MAX_ARGUMENTS,0)};
            let start=if let Some(address)=preparation.argument{address}else{
                let address=if vector==0{0}else{
                    let slot=vector.checked_add((count*8) as u64).ok_or(RuntimeError::Rejected(-14))?;
                    self.runtime_read_u64(space,slot)?
                };
                if address==0{
                    if !preparation.environment{preparation.environment=true;continue;}
                    // All input faults and stack-fit errors are decided before
                    // Memory makes the first irreversible old-image change.
                    self.runtime_argument_geometry(space,preparation.argc,preparation.envc,preparation.used,Some(SELF_EXEC_PATH))?;
                    preparation.phase=ExecPhase::Memory;break;
                }
                if count==limit{return Err(RuntimeError::Rejected(-7));}
                preparation.argument=Some(address);preparation.argument_start=preparation.used;address
            };
            let address=start.checked_add((preparation.used-preparation.argument_start) as u64).ok_or(RuntimeError::Rejected(-14))?;
            let length=remaining.min(MAX_ARGUMENT_BYTES-preparation.used).min(PAGE-(address as usize&(PAGE-1)));
            if length==0{return Err(RuntimeError::Rejected(-7));}
            self.runtime_user_read(space,address,&mut preparation.strings[preparation.used..preparation.used+length])?;
            remaining-=length;
            if let Some(end)=preparation.strings[preparation.used..preparation.used+length].iter().position(|b|*b==0){
                let bytes=preparation.used-preparation.argument_start+end;
                preparation.offsets[offset+count]=(preparation.argument_start as u16,bytes as u16);
                preparation.used+=end+1;
                if preparation.environment{preparation.envc+=1;}else{preparation.argc+=1;}
                preparation.argument=None;arguments+=1;
            }else{preparation.used+=length;}
        }
        Ok(())
    }

    fn runtime_resume_exec(&mut self,context:&mut user::Context)->Option<RunState>{
        let pending=self.runtime.exec.as_ref()?;
        if pending.caller!=self.runtime.current{return None;}
        let mut preparation=self.runtime.exec.take().unwrap();
        let space=self.runtime_current_space();
        if preparation.actor!=self.runtime_current_actor() || preparation.old_session!=self.runtime_session_id()
            || preparation.root_asid!=(space.root()|u64::from(space.asid)<<48)
            || !self.runtime_authenticate(preparation.root_asid) || recovery::audit_degraded(){
            self.runtime.exec=Some(preparation);return Some(RunState::Blocked);
        }
        let Some(target) = self.runtime_exec_destination(space) else {
            self.runtime.exec=Some(preparation);return Some(RunState::Blocked);
        };
        match preparation.phase {
            ExecPhase::Snapshot=>{
                self.runtime_linux().observe_native_runtime(0x110,221);
                if let Err(RuntimeError::Rejected(error))=self.runtime_exec_snapshot(space,&mut preparation)
                    && error != -11 {preparation.phase=ExecPhase::Abort(error);}
            },
            ExecPhase::Memory=>{
                self.runtime_linux().observe_native_runtime(0x111,221);
                let _=self.runtime_exec_memory_step(target,&mut preparation);
            },
            ExecPhase::Arguments=>{
                self.runtime_linux().observe_native_runtime(0x112,221);
                let mut arguments=[&[][..];MAX_ARGUMENTS];
                let mut environment=[&[][..];MAX_ENVIRONMENT];
                for (target,(offset,length)) in arguments[..preparation.argc].iter_mut().zip(&preparation.offsets[..preparation.argc]){
                    *target=&preparation.strings[usize::from(*offset)..usize::from(*offset)+usize::from(*length)];
                }
                for (target,(offset,length)) in environment[..preparation.envc].iter_mut()
                    .zip(&preparation.offsets[MAX_ARGUMENTS..MAX_ARGUMENTS+preparation.envc]){
                    *target=&preparation.strings[usize::from(*offset)..usize::from(*offset)+usize::from(*length)];
                }
                let entry=target.layout.image+self.runtime.image.unwrap().entry;
                if let Ok(sp)=self.runtime_environment_stack(target,entry,&arguments[..preparation.argc],&environment[..preparation.envc]){
                    preparation.sp=sp;preparation.phase=ExecPhase::Commit;
                }
            },
            ExecPhase::Commit=>return Some(self.runtime_commit_exec(preparation,context,target)),
            ExecPhase::Abort(error)=>{
                self.runtime_linux().observe_native_runtime(0x114,221);
                if self.runtime.prepared_exec.as_mut().unwrap().close_all(&mut self.runtime.pipes).is_ok(){
                    self.runtime.prepared_exec=None;self.runtime.exec_in_progress=None;
                    context.regs[0]=error as u64;return Some(RunState::Runnable);
                }
            },
        }
        self.runtime.exec=Some(preparation);
        Some(RunState::Blocked)
    }

    fn runtime_commit_exec(&mut self,preparation:ExecPreparation,context:&mut user::Context,target:Space)->RunState{
        self.runtime_linux().observe_native_runtime(0x113,221);
        let Ok(replacement) = self.runtime_prepare_vfork_exec(target) else {
            self.runtime.exec=Some(preparation);return RunState::Blocked;
        };
        // A failed precondition keeps the same stopped caller and candidate.
        // Resetting this caller's endpoint counter is safe before publication:
        // the entry gate stays closed and no other same-root thread is alive.
        if !self.native_owner_reset_session(preparation.actor)
            || self.runtime.processes[preparation.table].descriptors.as_mut().unwrap().close_all(&mut self.runtime.pipes).is_err(){
            self.runtime.exec=Some(preparation);return RunState::Blocked;
        }
        let index=preparation.caller;let table=preparation.table;
        let mut fresh=clone_context(&self.runtime.initial_child);
        fresh.pc=target.layout.image+self.runtime.image.unwrap().entry;
        fresh.sp=preparation.sp;fresh.tpidr_el0=preparation.tls;
        self.runtime.processes[table].descriptors=self.runtime.prepared_exec.take();
        self.runtime.contexts[index].clear_tid=0;self.runtime.contexts[index].robust_list=0;
        self.runtime.contexts[index].wait=None;self.runtime.contexts[index].wake_result=None;
        self.runtime.contexts[index].interrupted_syscall=None;
        self.runtime.processes[table].actions=self.runtime.processes[table].actions.for_exec();
        self.runtime.contexts[index].signals=self.runtime.contexts[index].signals.for_exec();
        self.runtime.contexts[index].altstack=AltStack::DISABLED;
        self.runtime.processes[table].session=preparation.session;self.runtime.next_session=preparation.next_session;
        *context=fresh;self.runtime.exec_in_progress=None;
        if let Some((registration,sandbox)) = replacement {
            self.runtime_commit_vfork_exec(registration,sandbox);
        }
        count(5,1);
        RunState::Runnable
    }

    pub(super) fn runtime_profile(&self) -> VerifiedNativeOwnerRuntime {
        self.runtime.profile.unwrap_or_else(|| fatal(BUSINESS_FAULT))
    }
    pub(super) fn runtime_parent_turn(&mut self) {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            let key=self.runtime.contexts[0].record.key().unwrap_or_else(||fatal(BUSINESS_FAULT));
            self.runtime_select_key(key,0).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
            return;
        }
        self.runtime.current=0;
    }
    pub(super) fn runtime_current_actor(&self) -> Identity {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_selected_context().record.actor(); }
        if self.runtime.current == 0 { self.owner.actor } else { self.child.actor }
    }
    pub(super) fn runtime_current_space(&self) -> Space {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            return self.vm.space(self.runtime_selected_process().record.space()
                .unwrap_or_else(||fatal(BUSINESS_FAULT))).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
        }
        if self.runtime.current == 0 || self.runtime.child.as_ref().is_some_and(|c| matches!(c.mode,Mode::Thread|Mode::Vfork)) {
            self.owner
        } else { self.child }
    }
    pub(super) fn runtime_role(&self) -> u8 {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_selected_process().record.role(); }
        if self.runtime.current == 0 { self.runtime_profile().role() }
        else { self.runtime.child.as_ref().map_or(u8::MAX, |c| c.role) }
    }
    pub(super) fn runtime_is_installed(&self) -> bool {
        if self.runtime.contexts[self.runtime.current].exit_pending || self.runtime.current==0 && self.runtime.parent_exited{return false;}
        if self.runtime.contexts[self.runtime.current].retained || self.runtime.exec_in_progress==Some(self.runtime_table()){return false;}
        let space=self.runtime_current_space();
        self.runtime_authenticate(space.root()|u64::from(space.asid)<<48)
    }
    fn runtime_sandbox(&self)->StaticSandbox{
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_selected_process().sandbox.unwrap_or_else(||fatal(BUSINESS_FAULT)); }
        if self.runtime.current==0{self.runtime.parent_sandbox.unwrap()}
        else{self.runtime.child.as_ref().unwrap().sandbox}
    }
    pub(super) fn runtime_authenticate(&self, captured_root: u64) -> bool {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_arena_authenticate(captured_root); }
        if self.runtime.current == 0 {
            return self.runtime.parent_sandbox.is_some_and(|p|p.authentic(self.runtime_profile(),self.owner.actor,captured_root))
                && self.linux.authenticate_stop(self.owner, captured_root);
        }
        let Some(child) = self.runtime.child.as_ref() else { return false; };
        child.sandbox.authentic(self.runtime_profile(),self.child.actor,captured_root) && child.sandbox.role==child.role
            && child.released && child.registration.authenticate(self.child.actor, captured_root).is_some()
    }
    pub(super) fn runtime_child_staged(&mut self) {
        self.runtime.initial_child = clone_context(&self.child_context);
    }

    #[cfg(feature = "v0303-native-fork-vm-trial")]
    pub(super) fn runtime_queue_child_exit(&mut self, code: i32) -> RunState {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){
            self.runtime.contexts[self.runtime.current].forced_exit.get_or_insert(code);
            self.runtime.contexts[self.runtime.current].exit_pending=true;
            return RunState::Blocked;
        }
        self.runtime.child_failure.get_or_insert(code);
        self.runtime.contexts[1].exit_pending = true;
        RunState::Blocked
    }

    pub(super) fn runtime_vm_call<T>(&mut self, space: Space,
        operation: impl FnOnce(&mut vm::Vm<'_>) -> Result<T, Errno>) -> Result<T, Errno> {
        let key = self.vm.key_for_space(space)?;
        self.vm.with_space(key, operation)
    }

    /// Bind endpoint custody to a real VM incarnation, or to the exact old
    /// fixed-only child whose sealed identity the endpoint already retains.
    pub(super) fn runtime_endpoint_space(&self, space: Space) -> Result<Option<vm::AddressSpaceKey>, RuntimeError> {
        #[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]
        if self.runtime_legacy_fixed_child(space)? { return Ok(None); }
        self.vm.key_for_space(space).map(Some).map_err(RuntimeError::from)
    }

    /// The legacy static child has no generic VM registration. Only this
    /// exact sealed image/stack may use the fixed-memory path; registered
    /// fork and arena spaces always use their canonical pool incarnation.
    #[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]
    fn runtime_legacy_fixed_child(&self, space: Space) -> Result<bool, RuntimeError> {
        let child = self.child;
        if space.actor != child.actor { return Ok(false); }
        let canonical = child.tables.and_then(RootProvenance::fixed).ok_or(RuntimeError::Rejected(-13))?;
        let observed = space.tables.and_then(RootProvenance::fixed).ok_or(RuntimeError::Rejected(-13))?;
        if child.actor == self.owner.actor || child.actor.generation != self.owner.actor.generation
            || child.backing != addr_of_mut!(CHILD_BACKING) || space.backing != child.backing
            || space.root() != child.root() || space.asid != CHILD_ASID || child.asid != CHILD_ASID
            || canonical.epoch() != child.actor.generation || observed.epoch() != canonical.epoch()
            || !canonical.bound_to(child.backing, child.actor, GROUP_CPU, CHILD_ASID)
            || !observed.bound_to(space.backing, space.actor, GROUP_CPU, CHILD_ASID)
            || space.layout.image != child.layout.image || space.layout.stack_top != child.layout.stack_top
            || space.layout.child != child.layout.child || space.layout.anonymous != child.layout.anonymous {
            return Err(RuntimeError::Rejected(-13));
        }
        #[cfg(cyxia_file_owner_package)]
        if space.layout.file_owner != child.layout.file_owner { return Err(RuntimeError::Rejected(-13)); }
        // A peer wake retains the original wait until the fixed owner CPU
        // can inspect it; CPU mismatch is not a bad user address.
        #[cfg(feature = "v0303-group-parallel-trial")]
        let finalizing = parallel::fixed_child_finalizer(child.actor, child.backing, GROUP_CPU, CHILD_ASID);
        #[cfg(not(feature = "v0303-group-parallel-trial"))]
        let finalizing = false;
        if !owner_context::staging() && cpu::registered_slot() != Some(GROUP_CPU) && !finalizing {
            return Err(RuntimeError::Retained);
        }
        // The existing fixed-root check retains its original CPU/epoch,
        // canonical page proofs, readonly aliases and live root-link gates.
        with_static_table_ledger(|ledger| observed.validate_ready(ledger))
            .map_err(|error| match error { SvcError::Busy => RuntimeError::Retained, _ => RuntimeError::Rejected(-13) })?;
        Ok(true)
    }

    fn runtime_space_call<T>(&mut self, space: Space,
        operation: impl FnOnce() -> Result<T, RuntimeError>) -> Result<T, RuntimeError> {
        #[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]
        if self.runtime_legacy_fixed_child(space)? { return operation(); }
        let key = self.vm.key_for_space(space).map_err(RuntimeError::from)?;
        // The pool validates the complete AS incarnation and installs its
        // exact native registration for the duration of this metadata call.
        self.vm.with_space(key, |_| Ok(operation())).map_err(|_|RuntimeError::Retained)?
    }

    fn runtime_fixed_writable(&mut self,space:Space,address:u64)->Result<bool,RuntimeError>{
        self.runtime_space_call(space,||match space.fragment(None,address,PAGE,true){
            Ok(_)=>Ok(true),Err(Errno::Fault)=>Ok(false),
            Err(Errno::Again|Errno::Busy|Errno::Budget)=>Err(RuntimeError::Retained),
            Err(error)=>Err(RuntimeError::from(error)),
        })
    }
    fn runtime_memory_call<T>(&mut self, space: Space,
        operation: impl FnOnce(Option<&vm::Vm<'_>>) -> Result<T, Errno>) -> Result<T, RuntimeError> {
        #[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]
        if self.runtime_legacy_fixed_child(space)? { return operation(None).map_err(RuntimeError::from); }
        self.runtime_vm_call(space, |view| operation(Some(view))).map_err(RuntimeError::from)
    }
    fn runtime_user_read(&mut self, space: Space, address: u64, bytes: &mut [u8]) -> Result<(), RuntimeError> {
        self.runtime_memory_call(space, |view| {
            visit_span(space, view, address, bytes.len() as u64, false, |fragment, start, len| {
                vm::pinned(fragment, |physical| unsafe {
                    copy_window::copy_in(physical, space.actor, space.asid, &mut bytes[start..start+len])
                })
            })
        })
    }
    fn runtime_user_write(&mut self, space: Space, address: u64, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.runtime_memory_call(space, |view| copy_out(space, view, address, bytes))
    }
    pub(super) fn runtime_validate_write(&mut self, space: Space, address: u64, count: usize) -> Result<(), RuntimeError> {
        self.runtime_memory_call(space, |view| visit_span(space, view, address,
            count as u64, true, |_,_,_| Ok(())))
    }

    /// Inspect at most two fixed pages per existing D01 owner turn, including
    /// immutable or unmapped slots. Commit copied-page progress only after
    /// both checked windows close. Even the final batch yields, separating
    /// memory work from sandbox/D02 publication.
    fn runtime_launch_memory_step(&mut self) -> Result<(), RuntimeError> {
        let mut preparation=self.runtime.launch.ok_or(RuntimeError::Retained)?;
        let image=self.runtime.image.ok_or(RuntimeError::Retained)?;
        let total=(IMAGE_BYTES+ROLE_STACK_BYTES)/PAGE;
        let mut inspected=0;
        let mut bytes=[0u8;PAGE];
        while preparation.page<total && inspected<LAUNCH_COPY_PAGES_PER_TURN {
            inspected+=1;
            let offset=preparation.page*PAGE;
            let address=if offset<IMAGE_BYTES {self.child.layout.image+offset as u64}
                else{self.child.layout.stack_top-ROLE_STACK_BYTES as u64+(offset-IMAGE_BYTES) as u64};
            // Immutable RX/RELRO or unmapped image pages were independently
            // installed by CPU0 and are never made writable for fork/exec.
            // Only an authorized fragment classification may skip a page.
            // A registration pause must retain this exact copy cursor.
            let child_space=self.child;
            if offset<IMAGE_BYTES && !self.runtime_fixed_writable(child_space,address)?{
                preparation.page+=1;self.runtime.launch=Some(preparation);continue;
            }
            self.runtime_validate_write(self.child,address,PAGE).map_err(|_|RuntimeError::Retained)?;
            if preparation.fork {
                self.runtime_user_read(self.owner,address,&mut bytes).map_err(|_|RuntimeError::Retained)?;
            }else{
                bytes.fill(0);
                if offset<IMAGE_BYTES {
                    image.restore_native_owner_page(offset,self.child.layout.image,&mut bytes)
                        .map_err(|_|RuntimeError::Retained)?;
                }else if offset==IMAGE_BYTES {
                    image.initialize_native_tls(&mut bytes,self.child.layout.stack_top-ROLE_STACK_BYTES as u64)
                        .map_err(|_|RuntimeError::Retained)?;
                }
            }
            self.runtime_user_write(self.child,address,&bytes).map_err(|_|RuntimeError::Retained)?;
            preparation.page+=1;self.runtime.launch=Some(preparation);
        }
        if preparation.page==total {preparation.memory_ready=true;self.runtime.launch=Some(preparation);}
        Ok(())
    }

    fn runtime_argument_stack(&mut self, space:Space, entry:u64, arguments: &[&[u8]]) -> Result<u64, RuntimeError> {
        self.runtime_build_stack(space,entry,arguments,&[],None)
    }

    fn runtime_argument_geometry(&self,space:Space,argc:usize,envc:usize,used:usize,execfn:Option<&[u8]>)->Result<(u64,u64,usize),RuntimeError>{
        if argc>MAX_ARGUMENTS || envc>MAX_ENVIRONMENT || used>MAX_ARGUMENT_BYTES {
            return Err(RuntimeError::Rejected(-7));
        }
        // Argv and envp still share the original input quota. The fixed
        // pathname and its auxv pair must also fit the existing stack and
        // scratch page. Check both here, before replacing the stopped image.
        let total=if let Some(path)=execfn{
            used.checked_add(path.len()).and_then(|n|n.checked_add(1))
                .filter(|n|*n<=PAGE).ok_or(RuntimeError::Rejected(-7))?
        }else{used};
        let strings=space.layout.stack_top.checked_sub(total as u64).ok_or(RuntimeError::Rejected(-7))?;
        let words=1+argc+1+envc+1+8+if execfn.is_some(){2}else{0};
        let sp=strings.checked_sub((words*8) as u64).ok_or(RuntimeError::Rejected(-7))? & !15;
        let reserved=self.runtime.image.ok_or(RuntimeError::Rejected(-8))?.native_tls_reserved_bytes() as u64;
        let bottom=space.layout.stack_top.checked_sub(ROLE_STACK_BYTES as u64)
            .and_then(|base|base.checked_add(reserved)).ok_or(RuntimeError::Rejected(-7))?;
        if sp<bottom || words*8>PAGE{return Err(RuntimeError::Rejected(-7));}
        Ok((strings,sp,words))
    }

    fn runtime_environment_stack(&mut self, space:Space, entry:u64, arguments: &[&[u8]],environment:&[&[u8]]) -> Result<u64, RuntimeError> {
        self.runtime_build_stack(space,entry,arguments,environment,Some(SELF_EXEC_PATH))
    }

    fn runtime_build_stack(&mut self, space:Space, entry:u64, arguments:&[&[u8]], environment:&[&[u8]],
        execfn:Option<&[u8]>) -> Result<u64, RuntimeError> {
        if arguments.len()>MAX_ARGUMENTS || environment.len()>MAX_ENVIRONMENT {return Err(RuntimeError::Rejected(-7));}
        let mut bytes = [0u8; PAGE];
        let mut used = 0usize;
        let mut offsets = [0usize; MAX_EXEC_STRINGS];
        for (index, argument) in arguments.iter().chain(environment.iter()).enumerate() {
            if argument.contains(&0) { return Err(RuntimeError::Rejected(-22)); }
            let next = used.checked_add(argument.len()+1).ok_or(RuntimeError::Rejected(-7))?;
            if next > MAX_ARGUMENT_BYTES { return Err(RuntimeError::Rejected(-7)); }
            offsets[index] = used;
            bytes[used..used+argument.len()].copy_from_slice(argument);
            used = next;
        }
        let (strings,sp,words)=self.runtime_argument_geometry(space,arguments.len(),environment.len(),used,execfn)?;
        let path_at=strings+used as u64;
        if let Some(path)=execfn{
            bytes[used..used+path.len()].copy_from_slice(path);
            used+=path.len()+1; // NUL supplied by the zero-filled scratch page.
        }
        if used != 0 { self.runtime_user_write(space, strings, &bytes[..used])?; }
        bytes[..words*8].fill(0);
        bytes[..8].copy_from_slice(&(arguments.len() as u64).to_le_bytes());
        for (index, offset) in offsets[..arguments.len()].iter().enumerate() {
            bytes[(index+1)*8..(index+2)*8].copy_from_slice(&(strings + *offset as u64).to_le_bytes());
        }
        for (index,offset) in offsets[arguments.len()..arguments.len()+environment.len()].iter().enumerate(){
            let word=arguments.len()+2+index;
            bytes[word*8..(word+1)*8].copy_from_slice(&(strings+*offset as u64).to_le_bytes());
        }
        let aux = (arguments.len()+environment.len()+3)*8;
        // The preflight reserves a fourth pair (AT_EXECFN) only for exec.
        // Leave the final two zero words as AT_NULL in both layouts.
        let pairs=[(6u64,PAGE as u64),(9,entry),(33,space.layout.image+IMAGE_BYTES as u64),(31,path_at)];
        for (slot,(tag,value)) in bytes[aux..(words-2)*8].chunks_exact_mut(16).zip(pairs){
            slot[..8].copy_from_slice(&tag.to_le_bytes());
            slot[8..].copy_from_slice(&value.to_le_bytes());
        }
        self.runtime_user_write(space, sp, &bytes[..words*8])?;
        Ok(sp)
    }
    fn runtime_stage_arguments(&mut self, arguments:&[&[u8]])->Result<(),RuntimeError>{
        self.child_context.sp=self.runtime_argument_stack(self.child,self.child_context.pc,arguments)?;
        Ok(())
    }

    /// Prepare a restricted child and admit its actual native scheduler record
    /// BLOCKED. The endpoint installs the child's reply before release. All
    /// identities below come from the signed native Group and qualified profile.
    pub(super) fn runtime_launch(&mut self, role: u8, fork: bool, request_id: u64,
        arguments: &[&[u8]], descriptors: &[Descriptor], parent_context: &user::Context,
    ) -> Result<u64, RuntimeError> {
        #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
        if parallel::retirement_requested(self.owner.actor.generation) { return Err(RuntimeError::Retained); }
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_launch(role,fork,request_id,arguments,descriptors,parent_context);}
        if self.runtime.current != 0 || !self.linux.authenticate_stop(self.owner, self.owner.root() | u64::from(self.owner.asid)<<48) {
            return Err(RuntimeError::Rejected(-1));
        }
        let profile = self.runtime_profile();
        if !is_live_epoch(self.owner.actor.generation) || recovery::audit_degraded(){
            // A paused admission still owns its exact copied request and
            // private child. Keep the endpoint continuation until its original
            // construction resumes or owner retirement discharges that debt.
            return Err(if self.runtime.launch.is_some() || self.runtime.child.is_some()
                || self.pending.is_some() || self.runtime.admission.is_some() || self.receipt.is_some()
            {RuntimeError::Retained}else{RuntimeError::Rejected(-1)});
        }
        if request_id == 0 || role > 4 || profile.allowed_child_roles() & (1<<role) == 0
            || profile.max_processes() < 2 || profile.max_contexts() < 2
            || descriptors.len() > usize::from(profile.max_fds())
        { return Err(RuntimeError::Rejected(-1)); }
        let relation = matches!((profile.role(), role), (0,1)|(0,3)|(0,4)|(1,2));
        if !relation || (fork && profile.role() != 1) { return Err(RuntimeError::Rejected(-1)); }
        let mut hash = Sha256::new();
        hash.update(request_id.to_le_bytes()); hash.update([role, u8::from(fork)]);
        for argument in arguments { hash.update((argument.len() as u64).to_le_bytes()); hash.update(argument); }
        let mut maps = [Mapping {source:0,destination:0,description:0}; MAX_DESCRIPTORS];
        let mut count = 0;
        for descriptor in descriptors {
            hash.update(descriptor.source.to_le_bytes()); hash.update(descriptor.destination.to_le_bytes());
            hash.update(descriptor.kind.to_le_bytes()); hash.update(descriptor.region_offset.to_le_bytes());
            hash.update(descriptor.region_bytes.to_le_bytes()); hash.update([u8::from(descriptor.whole_file)]);
            if descriptor.kind > 4 || !descriptor.whole_file || descriptor.region_offset != 0 || descriptor.region_bytes != 0 {
                return Err(RuntimeError::Rejected(-38));
            }
            let identity = self.runtime.processes[0].descriptors.as_ref().unwrap().identity(descriptor.source)?;
            if descriptor.kind == 4 { continue; } // parent write control endpoint stays only in parent
            let destination = if fork || descriptor.kind != 0 { descriptor.source }
                else { i32::try_from(descriptor.destination).map_err(|_| RuntimeError::Rejected(-9))? };
            maps[count] = Mapping {source:descriptor.source,destination,description:identity}; count+=1;
        }
        let digest: [u8;32] = hash.finalize().into();
        if let Some(child) = self.runtime.child.as_ref() {
            if child.request != request_id || child.digest != digest { return Err(RuntimeError::Rejected(-11)); }
            self.linux.observe_native_runtime(0x124,29);
            self.runtime_admit(request_id, digest)?;
            return Ok(self.child.actor.id);
        }
        if self.receipt.is_some() || self.pending.is_some() || self.child.tables.is_none() { return Err(RuntimeError::Rejected(-11)); }
        if let Some(preparation)=self.runtime.launch {
            if preparation.request!=request_id || preparation.digest!=digest || preparation.fork!=fork {
                return Err(RuntimeError::Retained);
            }
        }else{
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            if fork && self.runtime_vm_call(self.owner,|view|Ok(view.linux_retirement_usage().1!=0)).unwrap_or(true){return Err(RuntimeError::Rejected(-38));}
            if self.child.layout.image!=self.owner.layout.image || self.child.layout.stack_top!=self.owner.layout.stack_top {
                return Err(RuntimeError::Rejected(-22));
            }
            let table=self.runtime.processes[0].descriptors.as_ref().unwrap().prepare_child(self.child.actor.id as u32,&maps[..count],fork)?;
            self.runtime.processes[1].descriptors=Some(table);
            self.child_context=if fork{clone_context(parent_context)}else{clone_context(&self.runtime.initial_child)};
            self.child_context.regs[0]=0;
            self.child_context.tpidr_el0=if fork{parent_context.tpidr_el0}else{self.runtime.initial_child.tpidr_el0};
            self.runtime.launch=Some(LaunchPreparation{request:request_id,digest,fork,page:0,memory_ready:false});
            self::count(3,1);
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            if fork {
                // The copied endpoint request now owns this private context
                // and its descriptors. Start snapshot validation on a fresh
                // charged turn instead of using the original EL0 turn's tail.
                return Err(RuntimeError::Retained);
            }
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if fork {
            self.linux.observe_native_runtime(0x120,29);
            match self.vm.fork_start(self.vm.root_key(),self.vm.legacy_child_key().ok_or(RuntimeError::Retained)?,request_id,digest) {
                Ok(true) => (),
                Ok(false) => return Err(RuntimeError::Retained),
                Err(_) if self.vm.legacy_child_key().is_some_and(|destination|self.vm.fork_pending(self.vm.root_key(),destination,request_id,digest)) => return Err(RuntimeError::Retained),
                Err(error) => {
                    self.runtime.processes[1].descriptors.as_mut().unwrap().close_all(&mut self.runtime.pipes)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    self.runtime.processes[1].descriptors = None;
                    self.runtime.launch = None;
                    return Err(RuntimeError::from(error));
                }
            }
        }
        if !self.runtime.launch.unwrap().memory_ready{
            self.linux.observe_native_runtime(0x121,29);
            self.runtime_launch_memory_step()?;
            return Err(RuntimeError::Retained);
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if fork {self.linux.observe_native_runtime(0x122,29);}
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if fork {
            let copied=self.vm.fork_copy_step(self.vm.root_key(),self.vm.legacy_child_key().ok_or(RuntimeError::Retained)?,request_id,digest);
            if !self.runtime_retain_vm_result(request_id,0x122,copied)? {
                return Err(RuntimeError::Retained);
            }
        }
        self.linux.observe_native_runtime(0x123,29);
        if !fork {self.runtime_stage_arguments(arguments).map_err(|_|RuntimeError::Retained)?;}
        let registration = Registration::new(self.linux.qualified_package(), self.child.actor,
            self.child.root() | u64::from(self.child.asid)<<48).map_err(|_| RuntimeError::Retained)?;
        let sandbox=StaticSandbox::install(profile,self.child.actor,self.child.root()|u64::from(self.child.asid)<<48,role,false,false)
            .map_err(|_|RuntimeError::Retained)?;
        self.runtime.child = Some(Child { mode:if fork{Mode::Fork}else{Mode::Exec}, role, registration,
            request:request_id, digest, sandbox, released:false, reaped:false,tid_bytes:[0;2] });
        self.runtime.processes[1].actions=if fork{self.runtime.processes[0].actions.for_fork()}else{Actions::new()};
        self.runtime.contexts[1].signals=if fork{self.runtime.contexts[0].signals.for_fork()}else{Signals::new()};
        self.runtime.contexts[1].altstack=if fork{self.runtime.contexts[0].altstack}else{AltStack::DISABLED};
        self.runtime.launch=None;
        self.linux.observe_native_runtime(0x124,29);
        self.runtime_admit(request_id, digest)?;
        Ok(self.child.actor.id)
    }

    /// Keep the accepted request and its copy cursor on the original error
    /// path. The optional observation preserves the native RPC value before
    /// RuntimeError::Retained erases it; it is not a retry or completion claim.
    fn runtime_retain_vm_result<T>(&self,request_id:u64,stage:u64,result:Result<T,Errno>)->Result<T,RuntimeError>{
        result.map_err(|error|{
            self.runtime_admission_diagnostic(request_id,stage,3,error as i32 as i64 as u64);
            RuntimeError::Retained
        })
    }

    fn runtime_admission_diagnostic(&self,request_id:u64,stage:u64,domain:u64,raw_error:u64){
        let custody=u64::from(self.pending.is_some())
            | (u64::from(self.runtime.admission.is_some())<<1)
            | (u64::from(self.receipt.is_some())<<2)
            | (u64::from(self.runtime.child.is_some())<<3)
            | (u64::from(self.runtime.child.as_ref().is_some_and(|c|c.released))<<4);
        let actor=self.owner.actor;
        #[cfg(feature="v0303-group-arena-trial")]
        let actor=if self.runtime_arena(){
            // Observation needs only the retained caller incarnation. Do not
            // reopen a VM/root lookup or add a fatal path during cancellation.
            let Some(key)=self.runtime.current_key else{return;};
            let Some(context)=self.runtime.contexts.get(key.slot()) else{return;};
            if !context.record.matches(key){return;}
            context.record.actor()
        }else{actor};
        let values=[request_id,actor.id,actor.generation,
            stage,domain,raw_error,custody,now_ns()];
        // The serialized Group owner is the only writer. A debugger snapshot
        // taken during publication has no valid magic, never a success claim.
        ADMISSION_DIAGNOSTIC[0].store(0,Ordering::Release);
        for (slot,value) in ADMISSION_DIAGNOSTIC.iter().skip(1).zip(values){slot.store(value,Ordering::Relaxed);}
        ADMISSION_DIAGNOSTIC[0].store(ADMISSION_DIAGNOSTIC_MAGIC,Ordering::Release);
    }

    /// This kernel clone caller consumes the exact Rejected result while it
    /// still holds both the Group and the original scheduler/D02 gate. A
    /// same-root thread never passed Created, so no TID stores, private VM,
    /// FD table or runnable context can have escaped this attempt. Independent
    /// launch requests and previously unseen replay keys cannot use this path.
    fn runtime_acknowledge_rejected_thread(
        &mut self, request: d02::Request, d02: &mut d02::Owner, scheduler: &Scheduler,
    ) {
        let Some(child) = self.runtime.child.as_ref() else { return; };
        let actor = self.child.actor;
        let root_asid = self.owner.root() | u64::from(self.owner.asid) << 48;
        let context = &self.runtime.contexts[1];
        if child.mode != Mode::Thread || child.released
            || child.request != request.request_id || child.digest != request.digest
            || self.pending != Some(request) || self.runtime.admission.is_some()
            || self.receipt.is_some() || self.runtime.child_retired.is_some()
            || self.runtime_current_actor() != request.caller || request.caller != self.owner.actor
            || !actor.valid() || actor == request.caller || actor.generation != request.caller.generation
            || child.registration.authenticate(actor, root_asid).is_none()
            || self.runtime.processes[1].descriptors.is_some() || self.runtime.launch.is_some()
            || self.runtime.exec.is_some() || self.join.is_some() || self.linux.pending()
            || self.native_owner_pending(actor) || self.native_owner_pending(request.caller)
            || context.retained || context.exit_pending || context.wait.is_some()
            || context.pipe_operation.is_some() || context.wake_result.is_some()
            || context.interrupted_syscall.is_some() || context.robust_list != 0 || context.clear_tid != 0
            || scheduler.thread_affinity(self.child_key()) != Err(cyxia_prototype::domains::Error::Stale)
        { return; }
        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
        if context.ipc_input.is_some() || context.poll.is_some() || context.wait_sigmask.is_some() {
            return;
        }
        // Retire exactly one original row. The kernel allocates clone IDs
        // monotonically. A missing summary slot or a proof failure leaves the
        // full rejection in D02, without changing errno or refunding a token.
        // The staged independent root belongs to the group, not this thread.
        let _ = d02.retire_acknowledged(request, d02::State::Rejected, now_ns(), |original, state| {
            if original != request || state != d02::State::Rejected { return Err(Error::Stale); }
            self.runtime.child.as_mut().ok_or(Error::Stale)?.registration.retire();
            self.runtime.child = None;
            self.child_context = user::Context::empty();
            Ok(())
        });
    }

    fn runtime_admit(&mut self, request_id: u64, digest: [u8;32]) -> Result<(), RuntimeError> {
        #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
        if parallel::retirement_requested(self.owner.actor.generation) { return Err(RuntimeError::Retained); }
        if self.receipt.is_some_and(|r|r.request_id==request_id && r.digest==digest) {return Ok(());}
        let epoch = self.owner.actor.generation;
        let child = self.child_key();
        let child_cpu = GROUP_CPU;
        #[cfg(feature = "v0303-group-parallel-trial")]
        let child_cpu = self.runtime_child_cpu();
        let group = self.grant.group(epoch);
        let req = d02::Request { caller:self.owner.actor, request_id,
            package:Identity{id:self.grant.package_id,generation:epoch},
            group:Identity{id:group.id,generation:epoch}, digest };
        if self.pending.is_some_and(|old|old!=req)
            || self.runtime.admission.is_some_and(|old|old.started.request!=req)
            || self.receipt.is_some(){return Err(RuntimeError::Retained);}
        let budget_ns = self.grant.child_budget_ns;
        let result = try_scheduler(|scheduler| {
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            if parallel::retirement_requested(epoch) { return Err(RuntimeError::Retained); }
            let authorize = |_: &d02::Request| {
                if !is_live_epoch(epoch) || recovery::audit_degraded() {Err(Error::Denied)} else {Ok(())}
            };
            let d02 = unsafe { &mut *addr_of_mut!(D02) };
            let state=d02.submit(req, now_ns(), authorize).map_err(|error| {
                self.runtime_admission_diagnostic(request_id,2,1,error as u64);
                if self.pending.is_some() || self.runtime.admission.is_some(){RuntimeError::Retained}else{RuntimeError::Rejected(-11)}
            })?;
            match state {
                d02::State::Created(actor) if actor==self.child.actor && scheduler.thread_affinity(child)==Ok(1<<child_cpu)=>{
                    self.pending=None;
                    self.runtime.admission=None;
                    self.receipt=Some(ChildReceipt{request_id,digest,terminal:None});
                    return Ok(());
                },
                d02::State::Rejected=>{
                    self.runtime_admission_diagnostic(request_id,3,0,0);
                    self.runtime_acknowledge_rejected_thread(req,d02,scheduler);
                    self.pending=None;return Err(RuntimeError::Rejected(-11));
                },
                d02::State::Queued=>{
                    self.pending=Some(req);
                    if self.runtime.admission.is_some(){return Err(RuntimeError::Retained);}
                    let started=match d02.start_one_with_registry(
                        now_ns(), scheduler.thread_count(),
                        |actor| scheduler.thread_affinity(ObjectKey {
                            id:actor.id, generation:actor.generation,
                        }).is_ok(),
                        authorize,
                    ){
                        Ok(Some(started))=>started,
                        Ok(None)=>{self.runtime_admission_diagnostic(request_id,4,0,0);return Err(RuntimeError::Retained);},
                        Err(error)=>{self.runtime_admission_diagnostic(request_id,4,1,error as u64);return Err(RuntimeError::Retained);},
                    };
                    if started.request!=req{return Err(RuntimeError::Retained);}
                    self.runtime.admission=Some(Admission{started,
                        outcome:d02::Outcome::Unknown,completed_ns:0});
                },
                d02::State::Unknown=>{},
                _=>return Err(RuntimeError::Retained),
            }
            let mut admitted=self.runtime.admission.ok_or(RuntimeError::Retained)?;
            if admitted.started.request!=req{return Err(RuntimeError::Retained);}
            if admitted.outcome==d02::Outcome::Unknown{
                // Deferred owns no scheduler reservation. Keep the one D02
                // Started obligation across physical windows; never create a
                // replacement request or spend the retired thread's credit.
                admitted.outcome=match scheduler.prepare_admission(ThreadSpec{key:child,group,cpu:child_cpu as u16,
                    allowed_mask:1<<child_cpu,minimum_ns:0,budget_ns},layout(epoch),now_ns()){
                    Ok(Some(_reservation))=>{
                        scheduler.set_runnable(child,false,now_ns()).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
                        d02::Outcome::Created(self.child.actor)
                    },
                    Ok(None)=>{self.runtime_admission_diagnostic(request_id,5,0,0);return Err(RuntimeError::Retained);},
                    Err(error)=>{self.runtime_admission_diagnostic(request_id,5,2,error as u64);d02::Outcome::NoEffect},
                };
                admitted.completed_ns=now_ns();
                self.runtime.admission=Some(admitted);
            }
            let confirmed=d02.complete_started(admitted.started,d02::Completion{outcome:admitted.outcome,completed_ns:admitted.completed_ns},now_ns(),|ticket,completion| {
                if ticket.request != req {return Err(Error::Stale);}
                match completion.outcome {
                    d02::Outcome::Created(actor) if actor == self.child.actor && scheduler.thread_affinity(child)==Ok(1<<child_cpu) => Ok(()),
                    d02::Outcome::NoEffect if scheduler.thread_affinity(child).is_err()=>Ok(()),
                    _=>Err(Error::Stale),
                }
            }).map_err(|error|{
                self.runtime_admission_diagnostic(request_id,6,1,error as u64);RuntimeError::Retained
            })?;
            // D02 can retain a reported scheduler effect as Unknown when the
            // actor is already fenced. Keep the blocked reservation, ticket
            // and original completion sample until the owner confirms them.
            match (confirmed, admitted.outcome) {
                (d02::State::Created(actor), d02::Outcome::Created(effect))
                    if actor == effect && actor == self.child.actor => (),
                (d02::State::Rejected, d02::Outcome::NoEffect) => {
                    self.runtime.admission=None;
                    self.runtime_acknowledge_rejected_thread(req,d02,scheduler);
                    self.pending=None;
                    return Err(RuntimeError::Rejected(-11));
                },
                _ => return Err(RuntimeError::Retained),
            }
            self.runtime.admission=None;
            self.pending=None;
            self.receipt = Some(ChildReceipt{request_id,digest,terminal:None});
            Ok(())
        }).unwrap_or_else(|| {
            self.runtime_admission_diagnostic(request_id,1,0,0);
            // A private child already owns its saved context, copied memory
            // and descriptors before the first D02 submission. Lock contention
            // is not an admission rejection: retain that exact construction
            // and request for the next charged owner turn, without inventing
            // a D02 ticket or publishing the child. Actual D02/scheduler
            // refusals above still complete NoEffect and release resources.
            Err(if self.runtime.child.is_some() || self.pending.is_some()
                || self.runtime.admission.is_some() || self.receipt.is_some(){
                RuntimeError::Retained
            }else{RuntimeError::Rejected(-11)})
        });
        if matches!(result,Err(RuntimeError::Rejected(_))) && self.pending.is_none() && self.receipt.is_none() {
            if let Some(table)=self.runtime.processes[1].descriptors.as_mut() {table.close_all(&mut self.runtime.pipes)?;}
            self.runtime.processes[1].descriptors=None;
            self.runtime.child=None;
        }
        result
    }

    pub(super) fn runtime_write_child_reply(&mut self, address:u64, bytes:&[u8]) -> Result<(),RuntimeError> {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_child_reply(address,bytes);}
        let child=self.runtime.child.as_ref().ok_or(RuntimeError::Rejected(-3))?;
        if child.mode != Mode::Fork {return Err(RuntimeError::Rejected(-22));}
        if child.released && self.receipt.is_some_and(|r|r.request_id==child.request&&r.digest==child.digest){return Ok(());}
        self.runtime_user_write(self.child,address,bytes)
    }
    pub(super) fn runtime_release_child(&mut self, request_id:u64) -> Result<(),RuntimeError> {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_release_child(request_id);}
        let child=self.runtime.child.as_ref().ok_or(RuntimeError::Rejected(-3))?;
        if child.request!=request_id || !child.sandbox.authentic(self.runtime_profile(),self.child.actor,child.sandbox.root_asid)
            || self.receipt.is_none() {return Err(RuntimeError::Retained);}
        if child.released {return Ok(());}
        if !is_live_epoch(self.owner.actor.generation) || recovery::audit_degraded() {return Err(RuntimeError::Retained);}
        let key=self.child_key();
        try_scheduler(|scheduler| {
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            if parallel::retirement_requested(self.owner.actor.generation) { return Err(RuntimeError::Retained); }
            if !is_live_epoch(self.owner.actor.generation) {return Err(RuntimeError::Retained);}
            scheduler.set_runnable(key,true,now_ns()).map_err(|_|RuntimeError::Retained)?;
            self.runtime.child.as_mut().unwrap().released=true;
            // The fixed root and a blocked D02 receipt are still private.
            // Publish either a thread or an independent process while the
            // scheduler gate still excludes the first dispatch.
            NATIVE_CHILD_ID.store(key.id,Ordering::Release);
            Ok(())
        }).unwrap_or(Err(RuntimeError::Retained))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FutexKey {
    root: u64,
    address: u64,
    physical: u64,
    frame: Option<cyxia_kernel_core::frame_meta_v0199::Handle>,
}

impl Group {
    /// Called only after the old context/root have been disconnected, the
    /// scheduler record removed, and the existing D02 owner recorded exit.
    /// This is a native lifecycle receipt, never an EL0 supplied assertion.
    pub(super) fn runtime_child_retirement_complete(&mut self) {
        if self.receipt.is_none_or(|r| r.terminal.is_none())
            || self.runtime.child.as_ref().is_none_or(|c| c.released)
            || self.child.tables.is_some()
        { fatal(BUSINESS_FAULT); }
        self.runtime.child_retired=Some(self.child.actor);
        NATIVE_CHILD_ID.store(0,Ordering::Release);
    }

    /// Reuse saved-context storage, not the old task identity or ASID. Only
    /// same-root threads qualify: independent processes need new roots.
    fn runtime_recycle_thread_slot(&mut self)->Result<(),RuntimeError>{
        let Some(old)=self.runtime.child.as_ref() else{return Ok(());};
        if old.mode!=Mode::Thread || old.released
            || self.runtime.child_retired!=Some(self.child.actor)
            || self.receipt.is_none_or(|r|r.terminal.is_none())
            || self.pending.is_some() || self.runtime.admission.is_some()
            || self.runtime.launch.is_some() || self.runtime.exec.is_some()
            || self.runtime.processes[1].descriptors.is_some() || self.runtime.contexts[1].wait.is_some()
            || self.runtime.contexts[1].pipe_operation.is_some()
            || self.runtime.contexts[1].wake_result.is_some() || self.runtime.contexts[1].clear_tid!=0
            || self.runtime.contexts[1].robust_list!=0 || self.runtime.contexts[1].retained
            || self.runtime.contexts[1].exit_pending || self.child.tables.is_some()
        {return Err(RuntimeError::Rejected(-11));}
        // Only the prevalidated serial thread path can use this namespace.
        // Check both ends before confirming or clearing any old custody.
        let next=self.child.actor.id.checked_add(1).filter(|id|*id>CHILD_ID && *id<CHILD_ID+THREAD_LIFETIMES)
            .ok_or(RuntimeError::Rejected(-11))?;
        if next>=u64::from(self.grant.group_id)
            || !self.native_owner_can_recycle_child(self.child.actor){return Err(RuntimeError::Rejected(-11));}
        // This next native clone is the protected recipient's confirmation
        // of the prior kernel-allocated clone result. Every old obligation
        // above and the exact physical retirement marker must already hold.
        // No new request ID or child identity has been allocated yet.
        self.runtime_retire_thread_receipt()?;
        if !self.native_owner_recycle_child(self.child.actor){fatal(BUSINESS_FAULT);}
        self.runtime.child=None;self.runtime.child_retired=None;self.receipt=None;
        self.child.actor.id=next;
        self.runtime.contexts[1].interrupted_syscall=None;
        self.runtime.contexts[1].signals=Signals::new();self.runtime.contexts[1].altstack=AltStack::DISABLED;
        self.runtime.contexts[1].signal_stopped=false;self.runtime.contexts[1].signal_resume=false;
        continuation_count(5);
        Ok(())
    }

    /// Called only from the fully validated same-root thread recycler. The
    /// original D02 owner keeps the replay frontier and actor-generation
    /// floor; this method is not a second history store or an EL0 ack API.
    fn runtime_retire_thread_receipt(&mut self)->Result<(),RuntimeError>{
        let child=self.runtime.child.as_ref().ok_or(RuntimeError::Retained)?;
        let receipt=self.receipt.ok_or(RuntimeError::Retained)?;
        if child.request!=receipt.request_id || child.digest!=receipt.digest{
            return Err(RuntimeError::Retained);
        }
        let actor=self.child.actor;let key=self.child_key();let epoch=self.owner.actor.generation;
        let request=d02::Request{caller:self.owner.actor,request_id:receipt.request_id,
            package:Identity{id:self.grant.package_id,generation:epoch},
            group:Identity{id:u64::from(self.grant.group_id),generation:epoch},digest:receipt.digest};
        try_scheduler(|scheduler|{
            // Even an idempotent acknowledgement retry must recheck the real
            // scheduler before this caller recycles its physical context.
            if scheduler.thread_affinity(key).is_ok(){return Err(RuntimeError::Retained);}
            // SAFETY: the existing serialized Group/scheduler gate is the
            // same sole D02 constructor and retirement owner. Gate failure
            // leaves the complete old receipt and endpoint replay lane intact.
            unsafe{&mut *addr_of_mut!(D02)}.retire_acknowledged_thread(request,actor,now_ns(),|original,state|{
                if original==request && state==d02::State::Created(actor)
                    && scheduler.thread_affinity(key).is_err(){Ok(())}else{Err(Error::Stale)}
            }).map_err(|_|RuntimeError::Retained)
        }).unwrap_or(Err(RuntimeError::Retained))
    }

    pub(super) fn runtime_manifest(&self) -> VerifiedNativeOwnerRuntime { self.runtime_profile() }
    pub(super) fn runtime_is_child(&self) -> bool {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_selected_process().record.parent().is_some();}
        self.runtime.current==1
    }
    pub(super) fn runtime_process_identity(&self) -> Identity {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_selected_process().record.actor(); }
        if self.runtime.current == 1 && self.runtime.child.as_ref().is_some_and(|c| c.mode != Mode::Thread) {
            self.child.actor
        } else { self.owner.actor }
    }
    pub(super) fn runtime_session_id(&self) -> u64 {
        self.runtime.processes[self.runtime_table()].session
    }
    pub(super) fn runtime_child_session_id(&self) -> u64 {
        self.runtime.processes[if self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread){0}else{1}].session
    }
    pub(super) fn runtime_child_session(&self) -> Option<(Identity, u64, u8)> {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_child_session();}
        let child = self.runtime.child.as_ref()?;
        Some((if child.mode == Mode::Thread {self.owner.actor}else{self.child.actor},
            self.runtime_child_session_id(), child.role))
    }
    pub(super) fn runtime_copy_in(&mut self, address:u64, bytes:&mut [u8]) -> Result<(),RuntimeError> {
        self.runtime_user_read(self.runtime_current_space(),address,bytes)
    }
    pub(super) fn runtime_copy_out(&mut self, address:u64, bytes:&[u8]) -> Result<(),RuntimeError> {
        self.runtime_user_write(self.runtime_current_space(),address,bytes)
    }
    pub(super) fn runtime_table(&self) -> usize {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() { return self.runtime_selected_context().record.process().unwrap().slot(); }
        if self.runtime.current == 1 && self.runtime.child.as_ref().is_some_and(|c|c.mode!=Mode::Thread) {1}else{0}
    }
    fn runtime_space_for(&self, index:usize) -> Space {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            let context=self.runtime_checked_context(index).unwrap_or_else(||fatal(BUSINESS_FAULT));
            let process=context.process().unwrap_or_else(||fatal(BUSINESS_FAULT));
            let key=self.runtime.processes[process.slot()].record.space().unwrap_or_else(||fatal(BUSINESS_FAULT));
            return self.vm.space(key).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
        }
        if index==0 || self.runtime.child.as_ref().is_some_and(|c|matches!(c.mode,Mode::Thread|Mode::Vfork)) {self.owner}else{self.child}
    }
    fn runtime_futex_key(&mut self, space:Space, address:u64, private:bool)->Result<FutexKey,RuntimeError> {
        if address & 3 != 0 {return Err(RuntimeError::Rejected(-22));}
        let fragment=self.runtime_memory_call(space, |view|
            space.fragment(view,address,4,false))?;
        Ok(FutexKey {root:if private{space.root()}else{0}, address:if private{address}else{0},
            physical:fragment.physical,frame:fragment.managed})
    }
    fn runtime_futex_probe(&mut self,space:Space,address:u64,private:bool)->Result<(FutexKey,u32),RuntimeError>{
        if address & 3 != 0{return Err(RuntimeError::Rejected(-22));}
        self.runtime_memory_call(space,|view|{
            let fragment=space.fragment(view,address,4,false)?;
            let key=FutexKey{root:if private{space.root()}else{0},address:if private{address}else{0},
                physical:fragment.physical,frame:fragment.managed};
            let value=vm::pinned(fragment,|physical|unsafe{
                copy_window::load_futex_word(physical,space.actor,space.asid)
            })?;
            Ok((key,value))
        })
    }
    fn runtime_read_u32(&mut self,space:Space,address:u64)->Result<u32,RuntimeError> {
        let mut bytes=[0u8;4];self.runtime_user_read(space,address,&mut bytes)?;Ok(u32::from_le_bytes(bytes))
    }
    fn runtime_read_u64(&mut self,space:Space,address:u64)->Result<u64,RuntimeError> {
        let mut bytes=[0u8;8];self.runtime_user_read(space,address,&mut bytes)?;Ok(u64::from_le_bytes(bytes))
    }

    /// Actual same-root thread creation. Complete integer/FP/TLS state lives
    /// in the existing kernel child slot and executes through the D01 owner.
    fn runtime_clone(&mut self, context:&user::Context)->Result<u64,RuntimeError> {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return Err(RuntimeError::Rejected(-11));} // Signed one-context process bound.
        let flags=context.regs[0];let stack=context.regs[1];let parent_tid=context.regs[2];
        let tls=context.regs[3];let child_tid=context.regs[4];
        if self.runtime.current!=0 || flags & THREAD_REQUIRED != THREAD_REQUIRED
            || flags & !(THREAD_REQUIRED|THREAD_OPTIONAL)!=0 || stack==0 || stack & 15 != 0
        {return Err(RuntimeError::Rejected(-38));}
        if self.runtime_profile().max_threads_per_process()<2 || self.runtime_profile().max_contexts()<2
        {return Err(RuntimeError::Rejected(-11));}
        self.runtime_validate_write(self.owner,stack.checked_sub(16).ok_or(RuntimeError::Rejected(-14))?,16)?;
        if flags & CLONE_SETTLS != 0 && tls!=0 {self.runtime_user_read(self.owner,tls,&mut [0u8;1])?;}
        if flags & CLONE_PARENT_SETTID!=0 {self.runtime_validate_write(self.owner,parent_tid,4)?;}
        if flags & (CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID)!=0 {self.runtime_validate_write(self.owner,child_tid,4)?;}
        let replay=self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread&&!c.released)
            && self.receipt.is_none_or(|r|r.terminal.is_none());
        if !replay && self.runtime.child.is_some(){
            let recycled=self.runtime_recycle_thread_slot();
            if matches!(recycled,Err(RuntimeError::Retained)) {
                // D02 still holds the previous terminal receipt. There is
                // no new child request to drive the in-flight clone wake
                // path yet. Re-enter the original trap on the parent's next
                // paid turn, before allocating an identity or storing a TID.
                self.runtime.contexts[0].wake_result=Some(i64::MIN);
            }
            recycled?;
        }
        if !replay && (self.runtime.launch.is_some()||self.runtime.child.is_some()||self.receipt.is_some()||self.pending.is_some()) {
            return Err(RuntimeError::Rejected(-11));
        }
        let request=if replay {self.runtime.child.as_ref().unwrap().request}
            else{self.linux.allocate_vm_request_id().map_err(|_|RuntimeError::Rejected(-12))?};
        let mut hash=Sha256::new();hash.update(b"NATIVE-CLONE-THREAD");
        for word in [flags,stack,parent_tid,tls,child_tid,request] {hash.update(word.to_le_bytes());}
        let digest:[u8;32]=hash.finalize().into();
        if replay {
            if self.runtime.child.as_ref().unwrap().digest!=digest{return Err(RuntimeError::Retained);}
        }else{
            self.child_context=clone_context(context);
            self.child_context.regs[0]=0;
            self.child_context.sp=stack;
            if flags & CLONE_SETTLS!=0 {self.child_context.tpidr_el0=tls;}
            let registration=Registration::new(self.linux.qualified_package(),self.child.actor,
                self.owner.root()|u64::from(self.owner.asid)<<48).map_err(|_|RuntimeError::Rejected(-1))?;
            let sandbox=StaticSandbox::install(self.runtime_profile(),self.child.actor,
                self.owner.root()|u64::from(self.owner.asid)<<48,self.runtime_profile().role(),true,false)?;
            self.runtime.child=Some(Child {mode:Mode::Thread,role:self.runtime_profile().role(),registration,
                request,digest,sandbox,released:false,reaped:false,tid_bytes:[0;2]});
            self.runtime.contexts[1].signals=self.runtime.contexts[0].signals.for_fork();
            self.runtime.contexts[1].altstack=AltStack::DISABLED;
            count(4,1);
        }
        self.runtime_admit(request,digest)?;
        #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-native-fork-vm-trial")))]
        if self.child.tables.is_some()
            && self.receipt.is_some_and(|receipt|receipt.request_id==request
                && receipt.digest==digest && receipt.terminal.is_none())
            && self.runtime.child.as_ref().is_some_and(|child|child.mode==Mode::Thread&&!child.released)
        {
            // Created still leaves this child BLOCKED. The parent discharges
            // the unused independent root under its existing fixed-root
            // authority before publishing a same-root thread on another CPU.
            // Retained/Rejected admission preserves that root for a possible
            // process fallback; replay after this clear owns no such debt.
            let child_context=core::mem::replace(&mut self.child_context,user::Context::empty());
            self.disconnect_child();
            self.child_context=child_context;
        }
        let tid=(self.child.actor.id as u32).to_le_bytes();
        // A busy second page, second output or release gate must not cause
        // an already confirmed user write to run again. The original raw
        // flags and both addresses were checked against the retained digest.
        let outputs=[(CLONE_PARENT_SETTID,parent_tid),(CLONE_CHILD_SETTID,child_tid)];
        for (slot,(flag,base)) in outputs.into_iter().enumerate() {
            if flags & flag==0 {continue;}
            let mut done=usize::from(self.runtime.child.as_ref().ok_or(RuntimeError::Retained)?.tid_bytes[slot]);
            if done>tid.len(){return Err(RuntimeError::Retained);}
            // A four-byte word occupies at most two checked page fragments.
            while done<tid.len() {
                let at=base.checked_add(done as u64).ok_or(RuntimeError::Retained)?;
                let end=tid.len().min(done+PAGE-(at as usize % PAGE));
                self.runtime_user_write(self.owner,at,&tid[done..end]).map_err(|_|RuntimeError::Retained)?;
                self.runtime.child.as_mut().ok_or(RuntimeError::Retained)?.tid_bytes[slot]=end as u8;
                done=end;
            }
        }
        if flags & CLONE_CHILD_CLEARTID!=0 {self.runtime.contexts[1].clear_tid=child_tid;}
        self.runtime_release_child(request)?;
        Ok(self.child.actor.id)
    }

    fn runtime_wake_futex(&mut self,key:FutexKey,maximum:u64,bitset:u32)->u64 {
        let mut count=0;
        for index in 0..RUNTIME_CONTEXT_SLOTS {
            #[cfg(feature="v0303-group-arena-trial")]
            if self.runtime_arena()&&self.runtime_checked_context(index).and_then(|r|r.key()).is_none_or(|key|!self.runtime_context_live(key)){continue;}
            if count==maximum {break;}
            let Some(Wait::Futex {key:old,bitset:mask,..})=self.runtime.contexts[index].wait else {continue;};
            if old==key && mask & bitset!=0 && self.runtime_publish_wait(index,0) {
                count+=1;
            }
        }
        self::count(8,count);
        count
    }

    /// The existing Group metadata owner makes this one finite queue commit.
    /// All keys and optional comparison were checked before the first wake.
    /// Only PRIVATE keys are admitted: their shared root gives every moved
    /// waiter the same target virtual address and exact backing incarnation.
    fn runtime_requeue_futex(&mut self,source:FutexKey,target:FutexKey,target_address:u64,
        wake_max:u64,requeue_max:u64)->u64{
        let woken=self.runtime_wake_futex(source,wake_max,u32::MAX);
        let mut requeued=0;
        for index in 0..RUNTIME_CONTEXT_SLOTS{
            if requeued==requeue_max{break;}
            #[cfg(feature="v0303-group-arena-trial")]
            if self.runtime_arena()&&self.runtime_checked_context(index).and_then(|r|r.key()).is_none_or(|key|!self.runtime_context_live(key)){continue;}
            let row=&mut self.runtime.contexts[index];
            if row.wake_result.is_some(){continue;}
            let Some(Wait::Futex{key,bitset,deadline,..})=row.wait else{continue;};
            if key!=source{continue;}
            row.wait=Some(Wait::Futex{address:target_address,key:target,bitset,deadline});
            requeued+=1;
        }
        woken+requeued
    }

    fn runtime_futex(&mut self,regs:&[u64;31])->Result<Option<i64>,RuntimeError> {
        let address=regs[0];let operation=regs[1];let value=regs[2];let timeout=regs[3];
        if operation & !0x1ff != 0 {return Err(RuntimeError::Rejected(-38));}
        let command=operation & 0x7f;
        if !matches!(command,0|1|3|4|9|10) || operation & 0x100 != 0 {return Err(RuntimeError::Rejected(-38));}
        let private=operation & 0x80 != 0;
        let space=self.runtime_current_space();
        if command==3 || command==4{
            // Shared requeue needs a per-waiter alias/offset owner protocol;
            // PI requeue has independent owner-transfer and blocking duties.
            if !private{return Err(RuntimeError::Rejected(-38));}
            // Linux's val/val2 syscall words are u32, consumed as signed
            // nonnegative queue counts. The fourth argument is not a pointer.
            let wake_max=value as u32 as i32;let requeue_max=timeout as u32 as i32;
            if wake_max<0 || requeue_max<0{return Err(RuntimeError::Rejected(-22));}
            let source=self.runtime_futex_key(space,address,true)?;
            let target=self.runtime_futex_key(space,regs[4],true)?;
            if command==4{
                let (observed_key,observed)=self.runtime_futex_probe(space,address,true)?;
                if observed_key!=source{return Err(RuntimeError::Retained);}
                if observed!=regs[5] as u32{return Err(RuntimeError::Rejected(-11));}
            }
            return Ok(Some(self.runtime_requeue_futex(source,target,regs[4],wake_max as u64,requeue_max as u64)as i64));
        }
        let bitset=if command==9 || command==10 {u32::try_from(regs[5]).map_err(|_|RuntimeError::Rejected(-22))?}else{u32::MAX};
        if bitset==0 {return Err(RuntimeError::Rejected(-22));}
        if command==1 || command==10 {
            let key=self.runtime_futex_key(space,address,private)?;
            return Ok(Some(self.runtime_wake_futex(key,value,bitset) as i64));
        }
        let expected=u32::try_from(value).map_err(|_|RuntimeError::Rejected(-22))?;
        let deadline=if timeout==0 {None}else{
            let mut bytes=[0u8;16];self.runtime_user_read(space,timeout,&mut bytes)?;
            let sec=i64::from_le_bytes(bytes[..8].try_into().unwrap());
            let nanos=i64::from_le_bytes(bytes[8..].try_into().unwrap());
            if sec<0 || !(0..1_000_000_000).contains(&nanos) {return Err(RuntimeError::Rejected(-22));}
            let duration=(sec as u64).checked_mul(1_000_000_000).and_then(|n|n.checked_add(nanos as u64)).ok_or(RuntimeError::Rejected(-22))?;
            Some(if command==9 {duration}else{now_ns().checked_add(duration).ok_or(RuntimeError::Rejected(-22))?})
        };
        // EL0 peers can run concurrently. Their aligned word is read once
        // through a pinned window; the same Group metadata owner serializes
        // this compare/enqueue with every actual wake/requeue queue commit.
        let (key,observed)=self.runtime_futex_probe(space,address,private)?;
        if observed!=expected {return Err(RuntimeError::Rejected(-11));}
        if deadline.is_some_and(|deadline|deadline<=now_ns()) {return Err(RuntimeError::Rejected(-110));}
        self.runtime.contexts[self.runtime.current].wait=Some(Wait::Futex {address,key,bitset,deadline});
        count(7,1);
        Ok(None)
    }
}

impl Group {
    fn runtime_pipe_io(&mut self,regs:&[u64;31],write:bool)->Result<Option<i64>,RuntimeError> {
        let index=self.runtime.current;
        let space=self.runtime_current_space();
        if self.runtime.contexts[index].pipe_operation.is_none(){
            let fd=i32::try_from(regs[0]).map_err(|_|RuntimeError::Rejected(-9))?;
            let requested=usize::try_from(regs[2]).unwrap_or(usize::MAX);
            let length=requested.min(PAGE);
            // Check descriptor rights and pin the original open description
            // before the first fallible VM access. Busy copy windows retain
            // this exact request, even when local IPC is disabled.
            let lease=self.runtime.processes[self.runtime_table()].descriptors.as_ref().unwrap().lease_pipe(fd,write)?;
            self.runtime.contexts[index].pipe_operation=Some(PipeOperation{
                actor:self.runtime_current_actor(),lease,address:regs[1],requested,length,bytes:[0;PAGE],write,
                phase:if write && length!=0 { PipePhase::CopyInput } else { PipePhase::Waiting },
            });
        }
        let mut operation=self.runtime.contexts[index].pipe_operation.take().unwrap();
        if operation.actor!=self.runtime_current_actor() || operation.write!=write {
            self.runtime.contexts[index].pipe_operation=Some(operation);return Err(RuntimeError::Retained);
        }
        if matches!(operation.phase, PipePhase::CopyInput) {
            match self.runtime_user_read(space, operation.address, &mut operation.bytes[..operation.length]) {
                Ok(()) => operation.phase = PipePhase::Waiting,
                Err(RuntimeError::Rejected(-11) | RuntimeError::Retained) => {
                    // Discard any prefix from a partial walk. Nothing has
                    // reached the pipe yet. After success the bytes freeze.
                    operation.bytes[..operation.length].fill(0);
                    self.runtime.contexts[index].pipe_operation = Some(operation);
                    self.runtime.contexts[index].retained = true;
                    return Err(RuntimeError::Retained);
                }
                Err(RuntimeError::Rejected(error)) => operation.phase = PipePhase::Release(error),
            }
        }
        if matches!(operation.phase,PipePhase::Waiting){
            // Revalidate output before consuming bytes. The actual page may
            // have been unmapped while another same-root thread executed.
            if !write && operation.length!=0 {
                match self.runtime_validate_write(space,operation.address,operation.length){
                    Ok(())=>{},
                    Err(RuntimeError::Rejected(-11))|Err(RuntimeError::Retained)=>{
                        self.runtime.contexts[index].pipe_operation=Some(operation);
                        self.runtime.contexts[index].retained=true;return Err(RuntimeError::Retained);
                    },
                    Err(RuntimeError::Rejected(error))=>operation.phase=PipePhase::Release(error),
                }
            }
        }
        if matches!(operation.phase,PipePhase::Waiting){
            let result=if write{
                operation.lease.write(&mut self.runtime.pipes,&operation.bytes[..operation.length],operation.requested)
            }else{
                operation.lease.read(&mut self.runtime.pipes,&mut operation.bytes[..operation.length])
            };
            match result {
                Ok(n)=>{
                    self::count(if write{10}else{9},n as u64);
                    operation.phase=if !write && n!=0{PipePhase::Deliver(n)}else{PipePhase::Release(n as i64)};
                },
                Err(PosixError::Again)=>{
                    match operation.lease.flags(){
                        Ok(flags) if flags & cyxia_posix::O_NONBLOCK==0=>{
                            self.runtime.contexts[index].retained=false;
                            self.runtime.contexts[index].wait=Some(Wait::Pipe);
                            self.runtime.contexts[index].pipe_operation=Some(operation);
                            continuation_count(2);return Ok(None);
                        },
                        Ok(_)=>operation.phase=PipePhase::Release(-11),
                        Err(error)=>operation.phase=PipePhase::Release(-(error as i32 as i64)),
                    }
                },
                Err(error)=>operation.phase=PipePhase::Release(-(error as i32 as i64)),
            }
        }
        if let PipePhase::Deliver(n)=operation.phase {
            match self.runtime_user_write(space,operation.address,&operation.bytes[..n]){
                Ok(())=>operation.phase=PipePhase::Release(n as i64),
                Err(RuntimeError::Rejected(-11))|Err(RuntimeError::Retained)=>{
                    self.runtime.contexts[index].pipe_operation=Some(operation);
                    self.runtime.contexts[index].retained=true;return Err(RuntimeError::Retained);
                },
                // The backend read has already consumed these exact bytes.
                // A revoked output buffer completes with EFAULT; it never
                // restarts the read or turns a failed copy into a success.
                // The result remains on this operation until lease release.
                Err(RuntimeError::Rejected(error))=>operation.phase=PipePhase::Release(error),
            }
        }
        let PipePhase::Release(result)=operation.phase else{unreachable!()};
        if operation.lease.finish(&mut self.runtime.pipes).is_err(){
            self.runtime.contexts[index].pipe_operation=Some(operation);
            self.runtime.contexts[index].retained=true;return Err(RuntimeError::Retained);
        }
        self.runtime.contexts[index].retained=false;self.runtime.contexts[index].wait=None;
        continuation_count(7);
        Ok(Some(result))
    }

    fn runtime_cancel_wait(&mut self,index:usize,result:i64)->bool {
        // A resolved wait owns its reply until its original context consumes
        // it. Repeated cancellation must not replace wake/timeout/error facts.
        // CopyInput is a retained, not-yet-effective pipe preparation and may
        // be cancelled even before it has enrolled a backend readiness wait.
        if self.runtime.contexts[index].wake_result.is_some()
            || self.runtime.contexts[index].wait.is_none()
                && self.runtime.contexts[index].pipe_operation.is_none()
        {return false;}
        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
        if matches!(self.runtime.contexts[index].wait, Some(Wait::Poll)) {
            if !self.runtime_cancel_ipc_wait(index, result) { return false; }
        }
        if let Some(operation)=self.runtime.contexts[index].pipe_operation.as_mut(){
            // Only a not-yet-effective backend wait is interruptible. A read
            // already consumed bytes and keeps its frozen copy-out obligation.
            if !matches!(operation.phase,PipePhase::CopyInput|PipePhase::Waiting){return false;}
            operation.phase=PipePhase::Release(result);
            continuation_count(4);
        }
        if self.runtime.contexts[index].wait.is_some(){
            self.runtime_publish_wait(index,result)
        }else{
            // Only the checked pre-effect pipe continuation reaches this arm.
            // Its release phase still owns the lease and the original result.
            self.runtime.contexts[index].wake_result=Some(result);
            true
        }
    }

    fn runtime_pipe2(&mut self, address:u64, flags:u64)->Result<i64,RuntimeError> {
        let space=self.runtime_current_space();let table=self.runtime_table();
        let flags=u32::try_from(flags).map_err(|_|RuntimeError::Rejected(-22))?;
        self.runtime_validate_write(space,address,8)?;
        let pair=self.runtime.processes[table].descriptors.as_mut().unwrap().pipe2(&mut self.runtime.pipes,flags)?;
        let mut bytes=[0u8;8];bytes[..4].copy_from_slice(&pair[0].to_le_bytes());bytes[4..].copy_from_slice(&pair[1].to_le_bytes());
        self.runtime_user_write(space,address,&bytes).map(|()|0).map_err(|_|RuntimeError::Retained)
    }

    fn runtime_fcntl(&mut self, regs:&[u64;31])->Result<i64,RuntimeError> {
        let table=self.runtime_table();let descriptors=self.runtime.processes[table].descriptors.as_mut().unwrap();
        let fd=i32::try_from(regs[0]).map_err(|_|RuntimeError::Rejected(-9))?;
        match regs[1] {
            0=>descriptors.dup(fd,i32::try_from(regs[2]).map_err(|_|RuntimeError::Rejected(-22))?,false).map(i64::from).map_err(Into::into),
            1=>descriptors.close_on_exec(fd).map(|v|if v{1}else{0}).map_err(Into::into),
            2 if regs[2]<=1=>descriptors.set_close_on_exec(fd,regs[2]!=0).map(|()|0).map_err(Into::into),
            3=>descriptors.flags(fd).map(i64::from).map_err(Into::into),
            4=>descriptors.set_flags(fd,u32::try_from(regs[2]).map_err(|_|RuntimeError::Rejected(-22))?).map(|()|0).map_err(Into::into),
            1030=>descriptors.dup(fd,i32::try_from(regs[2]).map_err(|_|RuntimeError::Rejected(-22))?,true).map(i64::from).map_err(Into::into),
            _=>Err(RuntimeError::Rejected(-22)),
        }
    }
}

impl Group {
    fn runtime_signal_target(&self,index:usize)->usize {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_checked_context(index).and_then(|r|r.process()).unwrap_or_else(||fatal(BUSINESS_FAULT)).slot();}
        if index==1 && self.runtime.child.as_ref().is_some_and(|c|c.mode!=Mode::Thread){1}else{0}
    }
    fn runtime_send_signal(&mut self,regs:&[u64;31])->Result<i64,RuntimeError>{
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_send_signal(regs);}
        let (tid,number)=if regs[8]==131{(regs[1],regs[2])}else{(regs[0],regs[1])};
        let signal=u32::try_from(number).map_err(|_|RuntimeError::Rejected(-22))?;
        if signal>64{return Err(RuntimeError::Rejected(-22));}
        let index=if tid==self.owner.actor.id {
            if self.runtime.parent_exited || self.runtime.contexts[0].exit_pending {
                if regs[8]==129 && self.has_child() && self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread){1}
                else{return Err(RuntimeError::Rejected(-3));}
            }else{0}
        }else if tid==self.child.actor.id && self.has_child() && !self.runtime.contexts[1].exit_pending{1}
            else{return Err(RuntimeError::Rejected(-3));};
        let table=self.runtime_signal_target(index);let caller=self.runtime_table();
        if caller!=table && !(caller==0 && index==1 && regs[8]==129){return Err(RuntimeError::Rejected(-1));}
        let pid=if table==0{self.owner.actor.id}else{self.child.actor.id};
        if regs[8]==131 && regs[0]!=pid{return Err(RuntimeError::Rejected(-3));}
        if signal==0{return Ok(0);}
        let group=matches!(signal,9|18|19|20|21|22);
        let sender_pid=self.runtime_process_identity().id as u32;
        for target in 0..2 {
            if target==0 && self.runtime.parent_exited || self.runtime.contexts[target].exit_pending{continue;}
            if target==1 && !self.has_child(){continue;}
            if target!=index && (!group || self.runtime_signal_target(target)!=table){continue;}
            if signal==18 || signal==9{self.runtime.contexts[target].signal_stopped=false;self.runtime.contexts[target].signal_resume=true;}
            self.runtime.contexts[target].signals.raise(&self.runtime.processes[table].actions,signal,
                signal::Info{code:if regs[8]==131{-6}else{0},sender_pid,address:0},false)?;
            if self.runtime.contexts[target].signals.ready() && self.runtime.contexts[target].wait.is_some(){
                self.runtime_cancel_wait(target,-4);
            }
        }
        Ok(0)
    }

    fn runtime_complete_wait(&mut self,context:&mut user::Context,result:i64) {
        let row = &mut self.runtime.contexts[self.runtime.current];
        // Cancellation must have completed under the original owner first.
        // The handler never acquires or abandons an in-flight I/O obligation.
        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
        let adapter_finished = row.ipc_input.is_none() && row.poll.is_none();
        #[cfg(not(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial")))]
        let adapter_finished = true;
        row.interrupted_syscall = if result == -4 && row.wait.is_none()
            && row.pipe_operation.is_none() && !row.retained && adapter_finished {
            InterruptedSyscall::after_no_effect_wait(&context.regs, context.pc, context.sp, context.esr)
        } else { None };
        context.regs[0] = result as u64;
        #[cfg(feature="v0303-group-arena-trial")]
        if context.regs[8]==260&&result>0{self.runtime_commit_arena_wait(context,result);}
    }

    pub(super) fn runtime_deliver_signal(&mut self,context:&mut user::Context)->Option<RunState>{
        let index=self.runtime.current;let table=self.runtime_table();let space=self.runtime_current_space();
        if self.runtime.contexts[index].retained || self.runtime.contexts[index].exit_pending || self.runtime.exec_in_progress==Some(table)
            || index==0 && self.runtime.parent_exited {return Some(RunState::Blocked);}
        if self.runtime.contexts[index].wait.is_some() || self.runtime.contexts[index].pipe_operation.is_some() {
            if self.runtime.contexts[index].signals.ready() { self.runtime_cancel_wait(index,-4); }
            return Some(RunState::Blocked);
        }
        self.runtime.contexts[index].signal_resume=false;
        if self.runtime.contexts[index].signal_stopped {return Some(RunState::Blocked);}
        for _ in 0..64 {
            let delivery = self.runtime.contexts[index].signals.next(&self.runtime.processes[table].actions);
            #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
            let delivery = if delivery.is_none() {
                self.runtime_restore_wait_mask(index);
                self.runtime.contexts[index].signals.next(&self.runtime.processes[table].actions)
            } else { delivery };
            let Some(delivery) = delivery else {
                // A disposition may become ignored while its original wait
                // cancellation completes. No caught handler means no EINTR
                // for an otherwise restartable wait.
                if let Some(restart) = self.runtime.contexts[index].interrupted_syscall.take() {
                    restart.apply(&mut context.regs, &mut context.pc, context.sp);
                }
                return None;
            };
            match delivery {
                signal::Delivery::Ignore(signal)=>{let _=self.runtime.contexts[index].signals.consume(signal);},
                signal::Delivery::Stop(signal)=>{
                    let _=self.runtime.contexts[index].signals.consume(signal);self.runtime.contexts[index].signal_stopped=true;
                    return Some(RunState::Blocked);
                },
                signal::Delivery::Terminate(signal)=>{
                    self.runtime.processes[table].exit_signal=Some(signal);
                    context.regs[0]=u64::from(128+signal);context.regs[8]=94;context.esr=0x5600_0000;
                    return Some(self.runtime_finish_exit(context,now_ns()));
                },
                signal::Delivery::Handler{signal,action,info}=>{
                    let mut saved=signal::FrameState{regs:context.regs,sp:context.sp,pc:context.pc,pstate:context.status,
                        fault_address:context.far,simd:context.simd,fpsr:context.fpsr as u32,fpcr:context.fpcr as u32};
                    if action.flags & signal::SA_RESTART != 0
                        && let Some(restart) = self.runtime.contexts[index].interrupted_syscall {
                        restart.apply(&mut saved.regs, &mut saved.pc, saved.sp);
                    }
                    let stack=self.runtime.contexts[index].altstack;
                    let result=(||->Result<(),RuntimeError>{
                        let vdso = if action.flags & signal::SA_RESTORER == 0 { Some(space.sigreturn_vdso()?) } else { None };
                        let restorer = signal::vdso_trampoline::handler_return_address(&action, cyxia_posix::ImageAbi::Aarch64, vdso.as_ref())?;
                        let address=stack.frame_address(context.sp,action.flags & signal::SA_ONSTACK!=0)?;
                        let mut bytes=[0u8;signal::FRAME_BYTES];
                        #[cfg(not(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial")))]
                        let mask = self.runtime.contexts[index].signals.mask();
                        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
                        let mask = self.runtime_signal_frame_mask(index);
                        signal::encode_frame(&mut bytes,&saved,mask,signal,info)?;
                        signal::set_frame_stack(&mut bytes,stack,context.sp);
                        self.runtime_user_write(space,address,&bytes)?;
                        self.runtime.contexts[index].signals.enter(&mut self.runtime.processes[table].actions,signal,address)?;
                        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
                        self.runtime_signal_mask_delivered(index);
                        self.runtime.contexts[index].interrupted_syscall=None;
                        context.regs[0]=u64::from(signal);context.regs[1]=address;context.regs[2]=address+signal::UCONTEXT_OFFSET as u64;
                        context.regs[29]=address+signal::RT_FRAME_BYTES as u64;context.regs[30]=restorer;
                        context.sp=address;context.pc=action.handler;Ok(())
                    })();
                    if result.is_ok(){return Some(RunState::Runnable);}
                    if matches!(result,Err(RuntimeError::Retained|RuntimeError::Rejected(-11))){return Some(RunState::Blocked);}
                    #[cfg(feature = "v0303-native-fork-vm-trial")]
                    if self.runtime_is_ordinary_arena()||index==1{return Some(self.runtime_queue_child_exit(139));}
                    return Some(RunState::Exited);
                },
            }
        }
        Some(RunState::Blocked)
    }

    /// A native shutdown or a failed cleanup can supersede a signal before
    /// terminal publication. Only translate the matching, recorded cause.
    fn runtime_wait_word(&self, table: usize, code: i32) -> [u8; 4] {
        let status = match self.runtime.processes[table].exit_signal {
            Some(signal @ 1..=64) if code == 128 + signal as i32 => signal,
            _ => (code as u8 as u32) << 8,
        };
        status.to_le_bytes()
    }

    fn runtime_wait4(&mut self,regs:&[u64;31])->Result<Option<i64>,RuntimeError> {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_wait4(regs);}
        wait_diagnostic::begin(self.runtime_current_actor(),self.child.actor,regs);
        // Linux wait4 takes a signed pid_t and 32-bit options. A write to
        // W0 leaves -1 zero-extended in X0. Keep pointers, the protected
        // actor ID and the raw diagnostic registers at full width.
        let pid=regs[0] as i32;
        let options=regs[2] as u32;
        let result=(||{
        if self.runtime.current!=0 || self.runtime.child.as_ref().is_none_or(|c|c.mode==Mode::Thread||c.reaped)
            || (pid != -1 && (pid<=0 || pid as u64!=self.child.actor.id))
        {return Err(RuntimeError::Rejected(-10));}
        if options & !1 !=0 || regs[3]!=0 {return Err(RuntimeError::Rejected(-38));}
        if let Some((code,_))=self.receipt.and_then(|r|r.terminal) {
            if regs[1]!=0 {
                let copied=self.runtime_user_write(self.owner,regs[1],&self.runtime_wait_word(1,code));
                wait_diagnostic::probe(2,copied);
                match copied {
                    Ok(())=>(),
                    Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>{
                        // The terminal child remains unreaped until this exact
                        // status copy has completed on a later wake attempt.
                        self.runtime.contexts[0].wait=Some(Wait::Child{status:regs[1]});
                        return Ok(None);
                    },
                    Err(error)=>return Err(error),
                }
            }
            self.runtime.child.as_mut().unwrap().reaped=true;
            return Ok(Some(self.child.actor.id as i64));
        }
        if options&1!=0 {return Ok(Some(0));}
        if regs[1]!=0 {
            let validated=self.runtime_validate_write(self.owner,regs[1],4);
            wait_diagnostic::probe(1,validated);
            match validated {
                Ok(())|Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>(),
                Err(error)=>return Err(error),
            }
        }
        self.runtime.contexts[0].wait=Some(Wait::Child{status:regs[1]});
        Ok(None)
        })();
        wait_diagnostic::immediate(&result);
        result
    }

    fn runtime_signal_state(&mut self,context:&mut user::Context)->Result<i64,RuntimeError>{
        let regs=context.regs;let index=self.runtime.current;let table=self.runtime_table();let space=self.runtime_current_space();
        match regs[8] {
            134=>{
                if regs[3]!=8{return Err(RuntimeError::Rejected(-22));}
                let signal=u32::try_from(regs[0]).map_err(|_|RuntimeError::Rejected(-22))?;
                let old=self.runtime.processes[table].actions.action(signal)?;
                let action=if regs[1]==0{None}else{
                    let mut bytes=[0u8;32];self.runtime_user_read(space,regs[1],&mut bytes)?;
                    let vdso=space.sigreturn_vdso()?;
                    let action=Action::decode_with_vdso(&bytes,&vdso)?;
                    Actions::validate_action_with_vdso(signal,action,&vdso)?;Some((action,vdso))
                };
                if regs[2]!=0{self.runtime_user_write(space,regs[2],&old.encode())?;}
                if let Some((action,vdso))=action{self.runtime.processes[table].actions.set_action_with_vdso(signal,action,&vdso)?;}
                Ok(0)
            },
            135=>{
                if regs[3]!=8{return Err(RuntimeError::Rejected(-22));}
                let old=self.runtime.contexts[index].signals.mask();
                let new=if regs[1]==0{None}else{Some({let mask=self.runtime_read_u64(space,regs[1])?;self.runtime.contexts[index].signals.changed_mask(regs[0],mask)?})};
                if regs[2]!=0{self.runtime_user_write(space,regs[2],&old.to_le_bytes())?;}
                if let Some(mask)=new{self.runtime.contexts[index].signals.set_mask(mask);}
                Ok(0)
            },
            132=>{
                let old=self.runtime.contexts[index].altstack;
                let new=if regs[0]==0{None}else{
                    if old.contains(context.sp){return Err(RuntimeError::Rejected(-1));}
                    let mut bytes=[0u8;24];self.runtime_user_read(space,regs[0],&mut bytes)?;
                    let stack=AltStack::decode(&bytes,true)?;
                    if stack.size!=0{self.runtime_validate_write(space,stack.base,usize::try_from(stack.size).map_err(|_|RuntimeError::Rejected(-12))?)?;}
                    Some(stack)
                };
                if regs[1]!=0{self.runtime_user_write(space,regs[1],&old.encode(context.sp))?;}
                if let Some(stack)=new{self.runtime.contexts[index].altstack=stack;}
                Ok(0)
            },
            136=>{
                if regs[1]!=8{return Err(RuntimeError::Rejected(-22));}
                // This owner routes signals to the selected context. Only
                // blocked pending signals belong in its rt_sigpending view.
                let signals = &self.runtime.contexts[index].signals;
                let blocked = signals.pending() & signals.mask();
                self.runtime_user_write(space, regs[0], &blocked.to_le_bytes())?;
                Ok(0)
            },
            139=>{
                let mut bytes=[0u8;signal::FRAME_BYTES];self.runtime_user_read(space,context.sp,&mut bytes)?;
                let (saved,mask)=signal::decode_frame(&bytes)?;let alt=signal::frame_stack(&bytes)?;
                if alt.size!=0{self.runtime_validate_write(space,alt.base,usize::try_from(alt.size).map_err(|_|RuntimeError::Rejected(-14))?)?;}
                context.regs=saved.regs;context.pc=saved.pc;context.sp=saved.sp;context.status=saved.pstate;
                context.far=saved.fault_address;context.simd=saved.simd;context.fpsr=u64::from(saved.fpsr);context.fpcr=u64::from(saved.fpcr);
                self.runtime.contexts[index].signals.set_mask(mask);self.runtime.contexts[index].altstack=alt;
                Ok(context.regs[0] as i64)
            },
            _=>Err(RuntimeError::Rejected(-38)),
        }
    }

    fn runtime_finish_exit(&mut self,context:&mut user::Context,deadline:u64)->RunState {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return self.runtime_arena_finish_exit(context,deadline);}
        let index=self.runtime.current;
        #[cfg(feature = "v0303-browser-capacity-trial")]
        if index==1 && self.runtime.terminate_group {
            // Called only with this context's actual return/continuation
            // custody. Never rewrite a peer context still executing in EL0.
            context.regs[0]=u64::from(self.runtime.exit_code);
            context.regs[8]=93;context.esr=0x5600_0000;
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if index==1 && let Some(code)=self.runtime.child_failure {
            context.regs[0]=code as u64;context.regs[8]=93;context.esr=0x5600_0000;
        }
        let nr=context.regs[8];
        // clear_tid and robust-list live in the still-mapped libc/TLS pages.
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        let thread_exit_done = index == 0 && self.dynamic_thread_exit_complete();
        #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
        let thread_exit_done = false;
        if !thread_exit_done && !self.runtime_thread_exit(index){self.runtime.contexts[index].exit_pending=true;return RunState::Blocked;}
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        // A shared-root thread may still need its TLS, clear_tid and stack.
        // Only the terminal scheduler receipt releases the parent's pin on
        // image mappings and FILE leases. The normal thread/group exit below
        // records the original code and wakes the final owner continuation.
        if index == 0 && !self.has_child() {
            match self.dynamic_exit_step(context) {
                Ok(true) => (),
                Ok(false) | Err(Errno::Again) => {
                    self.runtime.contexts[index].exit_pending = true;
                    return RunState::Blocked;
                },
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        self.runtime.contexts[index].exit_pending=false;
        if index==0 {
            if nr==93 && self.has_child() && self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread){
                self.runtime.parent_exited=true;self.runtime.exit_code=context.regs[0] as u8;
                return RunState::Blocked;
            }
            #[cfg(feature = "v0303-browser-capacity-trial")]
            {
                if self.has_child() {
                    // This finite executor has a paired process lifetime:
                    // parent shutdown closes its controlled child as before.
                    // Keep the original parent request/code until the native
                    // child terminal receipt, not merely a returned context.
                    if !self.runtime.terminate_group {
                        self.runtime.terminate_group=true;
                        self.runtime.exit_code=context.regs[0] as u8;
                        // The existing wake path schedules exit_pending even
                        // for a child waiting on a pipe, futex, or signal stop.
                        self.runtime.contexts[1].exit_pending=true;
                    }
                    self.runtime.parent_exited=true;
                    self.runtime.contexts[0].exit_pending=true;
                    return RunState::Blocked;
                }
                // Drain enlarged VM responsibility within D01 turns before
                // publishing the Linux exit or settling its worker receipt.
                match self.runtime_vm_retire_step(self.owner) {
                    Ok(()) => (),
                    Err(Errno::Again) => {
                        self.runtime.contexts[index].exit_pending=true;
                        return RunState::Blocked;
                    }
                    Err(_) => fatal(BUSINESS_FAULT),
                }
            }
            return self.runtime_linux_syscall(context,self.owner.root()|u64::from(self.owner.asid)<<48,deadline);
        }
        if nr==94 && self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread){
            self.runtime.parent_exited=true;self.runtime.exit_code=context.regs[0] as u8;self.runtime.terminate_group=true;
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if self.runtime.child.as_ref().is_some_and(|child|child.mode!=Mode::Thread) {
            // This is still the actual charged child syscall continuation.
            // Return between batches; the post-settlement finalizer must not
            // turn an enlarged child VM into uncharged synchronous work.
            match self.runtime_vm_retire_step(self.child) {
                Ok(()) => (),
                Err(Errno::Again) => {
                    self.runtime.contexts[index].exit_pending=true;
                    return RunState::Blocked;
                }
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        RunState::Exited
    }

    /// Runs only after the caller's actual stopped root was authenticated.
    /// None delegates to the original protected Linux decoder, never ABI3.
    pub(super) fn runtime_syscall(&mut self,context:&mut user::Context,captured_root:u64,_deadline:u64)->Option<RunState> {
        if !self.runtime_authenticate(captured_root) {
            count(15,1);
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            if self.runtime_is_ordinary_arena()||self.runtime.current==1{
                #[cfg(not(feature = "v0303-group-arena-trial"))]
                parallel::observe_child_auth_failure(self.child.actor, 4, context, captured_root);
                return Some(self.runtime_queue_child_exit(125));
            }
            return Some(RunState::Exited);
        }
        if context.esr!=0x5600_0000 {context.regs[0]=(-22i64) as u64;return Some(RunState::Runnable);}
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if let Some(state) = self.dynamic_syscall(context, captured_root, _deadline) { return Some(state); }
        let nr=context.regs[8];let regs=context.regs;let index=self.runtime.current;let table=self.runtime_table();
        self.runtime_linux().observe_native_runtime(0x100,nr);
        let allowed = self.runtime_sandbox().allows(nr);
        #[cfg(feature = "v0303-browser-image-trial")]
        let allowed = allowed && (nr != linux_vm::MADVISE
            || self.grant.dynamic.as_ref().is_some_and(|bundle| bundle.is_active_browser_trial()));
        if !allowed {
            #[cfg(feature="v0303-native-ipc-trial")]
            if nr==199 && self.runtime_arena() && self.runtime_role()==2 {ipc::renderer_pair_denied();}
            context.regs[0]=(-38i64) as u64;return Some(RunState::Runnable);
        }
        use cyxia_posix::process_identity::{ProcessCall, decode_process_call};
        let mut blocked = false;
        let complete_or_block = |value: Option<i64>| match value {
            Some(value) => value,
            None => { blocked = true; 0 }
        };
        let operation = decode_process_call(nr, regs[0]);
        let result: Result<i64, RuntimeError> = match operation {
            Err(error) => Err(error.into()),
            Ok(Some(ProcessCall::Clone)) => self.runtime_clone(context).map(|value| value as i64),
            Ok(Some(ProcessCall::Fork)) => self.runtime_linux_fork(context, false).map(|pid| pid as i64),
            Ok(Some(ProcessCall::Vfork)) => match self.runtime_linux_fork(context, true) {
                // In this serial profile the stopped parent still owns the
                // Group. The child cannot enter before this turn settles.
                Ok(_) => {
                    self.runtime.contexts[index].retained=true;
                    return Some(RunState::Blocked);
                }
                Err(error) => Err(error),
            },
            Ok(Some(ProcessCall::Execve)) => self.runtime_exec(context),
            Ok(Some(ProcessCall::Kill)) => self.runtime_send_signal(&regs),
            Ok(Some(ProcessCall::RtSigaction)) => self.runtime_signal_state(context),
            Ok(Some(ProcessCall::Wait4)) => self.runtime_wait4(&regs).map(complete_or_block),
            Ok(Some(ProcessCall::Futex)) => self.runtime_futex(&regs).map(complete_or_block),
            Ok(Some(call @ (ProcessCall::Read | ProcessCall::Write))) => {
                #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
                if self.runtime_socket_io(regs[0]) {
                    return Some(self.runtime_ipc_call(context, captured_root));
                }
                self.runtime_pipe_io(&regs, call == ProcessCall::Write).map(complete_or_block)
            }
            Ok(None) => match nr {
                172=>Ok(self.runtime_process_identity().id as i64),
                173=>Ok(self.runtime_parent_pid()),
                178=>Ok(self.runtime_current_actor().id as i64),
                96=>{self.runtime.contexts[index].clear_tid=regs[0];Ok(self.runtime_current_actor().id as i64)},
                99=>{
                    if regs[1]!=24 || regs[0] & 7!=0 {Err(RuntimeError::Rejected(-22))}
                    else {self.runtime.contexts[index].robust_list=regs[0];Ok(0)}
                },
                124=>Ok(0),
                132|135|136|139=>self.runtime_signal_state(context),
                #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
                20|21|22|73|199|211|212=>return Some(self.runtime_ipc_call(context,captured_root)),
                59=>self.runtime_pipe2(regs[0],regs[1]),
                57=>match i32::try_from(regs[0]) {
                    Ok(fd)=>self.runtime.processes[table].descriptors.as_mut().unwrap().close(&mut self.runtime.pipes,fd).map(|()|0).map_err(Into::into),
                    Err(_)=>Err(RuntimeError::Rejected(-9)),
                },
                25=>self.runtime_fcntl(&regs),
                93|94=>return Some(self.runtime_finish_exit(context,_deadline)),
                _ if index==1 && !self.runtime_is_ordinary_arena()=>Err(RuntimeError::Rejected(-38)),
                _=>return None,
            },
        };
        match result {
            Ok(_) if blocked=>{
                // A handler may already be pending when this call enrolls.
                // Cancel through the same exact wait/pipe owner before any
                // handler can run; a committed delivery remains in custody.
                if self.runtime.contexts[index].signals.ready() {
                    self.runtime_cancel_wait(index,-4);
                }
                Some(RunState::Blocked)
            },
            Ok(value)=>{
                context.regs[0]=value as u64;
                #[cfg(feature="v0303-group-arena-trial")]
                if operation == Ok(Some(ProcessCall::Wait4)) && value > 0 { self.runtime_commit_arena_wait(context,value); }
                Some(RunState::Runnable)
            },
            Err(RuntimeError::Rejected(-11)) if nr==139=>{
                // A busy frame copy or alternate-stack validation has not
                // committed any restored state. Keep the original trap for
                // the existing paid syscall continuation; returning EAGAIN
                // to the signal restorer or treating it as a bad frame would
                // lose the interrupted context. The next turn reauthenticates
                // and revalidates the user frame before the sole commit.
                self.runtime.contexts[index].wake_result=Some(i64::MIN);
                Some(RunState::Blocked)
            },
            Err(RuntimeError::Rejected(_)) if nr==139=>{
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                if self.runtime_is_ordinary_arena()||index==1{return Some(self.runtime_queue_child_exit(139));}
                Some(RunState::Exited)
            },
            Err(RuntimeError::Rejected(error))=>{context.regs[0]=error as u64;Some(RunState::Runnable)},
            Err(RuntimeError::Retained)=>{
                if matches!(operation, Ok(Some(ProcessCall::Fork | ProcessCall::Vfork))) {
                    // Re-enter the same stopped SVC on a fresh charged turn.
                    // No PID is returned while the snapshot or admission is pending.
                    self.runtime.contexts[index].wake_result=Some(i64::MIN);
                } else if operation != Ok(Some(ProcessCall::Clone)) && !(operation == Ok(Some(ProcessCall::Execve))
                    && self.runtime.exec.as_ref().is_some_and(|p|p.caller==index)) {
                    self.runtime.contexts[index].retained=true;
                }
                Some(RunState::Blocked)
            },
        }
    }
}

impl Group {
    fn runtime_exit_store(&mut self,space:Space,address:u64,value:u32,maximum:u64)->Result<bool,()> {
        let mut keys=[None;2];
        for (index,private) in [false,true].into_iter().enumerate(){
            keys[index]=match self.runtime_futex_key(space,address,private){
                Ok(key)=>Some(key),Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return Err(()),Err(_)=>None,
            };
        }
        match self.runtime_user_write(space,address,&value.to_le_bytes()){
            Ok(())=>{for key in keys.into_iter().flatten(){self.runtime_wake_futex(key,maximum,u32::MAX);}Ok(true)},
            Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>Err(()),
            Err(_)=>Ok(false),
        }
    }
    fn runtime_owner_died(&mut self,index:usize,space:Space,address:u64)->bool {
        let actor=if index==0{self.owner.actor}else{self.child.actor};
        #[cfg(feature="v0303-group-arena-trial")]
        let actor=if self.runtime_arena(){self.runtime_checked_context(index).unwrap_or_else(||fatal(BUSINESS_FAULT)).actor()}else{actor};
        let value=match self.runtime_read_u32(space,address){
            Ok(value)=>value,Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return false,Err(_)=>return true,
        };
        if value & 0x3fff_ffff != actor.id as u32 {return true;}
        let died=(value & 0x8000_0000)|0x4000_0000;
        self.runtime_exit_store(space,address,died,1).is_ok()
    }

    fn runtime_thread_exit(&mut self,index:usize)->bool {
        let space=self.runtime_space_for(index);
        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
        {
            if !self.runtime_finish_ipc_wait(index) { return false; }
            self.runtime.contexts[index].ipc_input=None;
        }
        if let Some(operation)=self.runtime.contexts[index].pipe_operation.as_mut(){
            if operation.lease.finish(&mut self.runtime.pipes).is_err(){return false;}
        }
        self.runtime.contexts[index].pipe_operation=None;
        self.runtime.contexts[index].retained=false;
        let head=self.runtime.contexts[index].robust_list;
        // Linux robust traversal is bounded and best effort on invalid user
        // pointers; an invalid node cannot authorize a write or loop forever.
        if head!=0 {
            let header=[self.runtime_read_u64(space,head),self.runtime_read_u64(space,head.saturating_add(8)),self.runtime_read_u64(space,head.saturating_add(16))];
            if header.iter().any(|r|matches!(r,Err(RuntimeError::Retained|RuntimeError::Rejected(-11)))){return false;}
            if let [Ok(mut node),Ok(offset),Ok(pending)]=header {
                if pending!=0 && pending & 1==0 {
                    if let Some(address)=pending.checked_add_signed(offset as i64){if !self.runtime_owner_died(index,space,address){return false;}}
                }
                for _ in 0..64 {
                    if node==head || node==0 || node & 1!=0 {break;}
                    if node!=pending {
                        if let Some(address)=node.checked_add_signed(offset as i64){if !self.runtime_owner_died(index,space,address){return false;}}
                    }
                    match self.runtime_read_u64(space,node){Ok(next)=>node=next,Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return false,Err(_)=>break,}
                }
            }
        }
        self.runtime.contexts[index].robust_list=0;
        let address=self.runtime.contexts[index].clear_tid;
        if address!=0 {
            match self.runtime_exit_store(space,address,0,u64::MAX){
                Ok(true)=>count(14,1),Ok(false)=>{},Err(())=>return false,
            }
        }
        self.runtime.contexts[index].clear_tid=0;
        self.runtime.contexts[index].wait=None;
        self.runtime.contexts[index].wake_result=None;
        self.runtime.contexts[index].interrupted_syscall=None;
        #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
        { self.runtime.contexts[index].wait_sigmask=None; }
        self.runtime.contexts[index].signals=Signals::new();self.runtime.contexts[index].signal_resume=false;
        true
    }

    /// Shared probe for the fixed and arena runtime profiles. Temporary VM
    /// custody preserves the same enrollment and absolute deadline; remapping
    /// is judged by the original physical frame generation, not the address.
    fn runtime_futex_wait_result(&mut self,space:Space,address:u64,key:FutexKey,deadline:Option<u64>)->Option<i64> {
        match self.runtime_futex_key(space,address,key.root!=0) {
            Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>None,
            Ok(current) if current==key=>deadline.filter(|deadline|now_ns()>=*deadline).map(|_|-110),
            _=>Some(-14),
        }
    }

    fn runtime_pipe_wait_result(&self,index:usize)->Option<i64> {
        match self.runtime.contexts[index].pipe_operation.as_ref().map(|p|p.lease.ready(&self.runtime.pipes)) {
            Some(Ok(true))=>Some(i64::MIN),Some(Ok(false))=>None,
            Some(Err(error))=>Some(-(error as i32 as i64)),None=>Some(-9),
        }
    }

    /// Resolve the one enrollment stored by this context. Callers hold the
    /// Group metadata owner and validate the source key before this commit.
    /// D01 wake may be Busy: retain the committed reply until resume consumes
    /// it. This publishes neither I/O completion nor an epoll subscription's
    /// retirement; those remain with their existing object owners.
    fn runtime_publish_wait(&mut self,index:usize,result:i64)->bool {
        let row=&mut self.runtime.contexts[index];
        if row.wait.is_none() || row.wake_result.is_some(){return false;}
        row.wait=None;
        row.wake_result=Some(result);
        true
    }

    /// Poll protected wait records without running an untrusted context.
    /// A futex address remap is detected with the actual frame generation.
    pub(super) fn runtime_wake(&mut self, mut retain: impl FnMut(ObjectKey)) {
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){self.runtime_arena_wake(retain);return;}
        for index in 0..2 {
            if index==1 && (!self.has_child() || self.runtime.child.as_ref().is_none_or(|c|!c.released)){continue;}
            let Some(wait)=self.runtime.contexts[index].wait else{continue;};
            let space=self.runtime_space_for(index);
            let result=match wait {
                Wait::Futex{address,key,deadline,..}=>self.runtime_futex_wait_result(space,address,key,deadline),
                Wait::Pipe=>self.runtime_pipe_wait_result(index),
                #[cfg(feature="v0303-group-arena-trial")]
                Wait::ArenaChild{..}=>None,
                #[cfg(any(feature="v0303-native-ipc-trial", feature="v0303-dynamic-channel-trial"))]
                Wait::Poll=>{
                    #[cfg(feature="v0303-dynamic-channel-trial")]
                    if self.runtime_channel_enabled() && self.runtime_poll_ready_for(index, 0) {
                        Some(i64::MIN)
                    } else { None }
                    #[cfg(not(feature="v0303-dynamic-channel-trial"))]
                    None
                },
                Wait::Child{status}=>self.receipt.and_then(|r|r.terminal).and_then(|(code,_)| {
                    if status!=0 {
                        let copied=self.runtime_user_write(space,status,&self.runtime_wait_word(1,code));
                        wait_diagnostic::probe(3,copied);
                        match copied {
                            Ok(())=>(),
                            Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return None,
                            Err(_)=>return Some(-14),
                        }
                    }
                    self.runtime.child.as_mut().unwrap().reaped=true;
                    Some(self.child.actor.id as i64)
                }),
            };
            if let Some(result)=result {
                let resolved=if matches!(wait,Wait::Pipe) && result!=i64::MIN{
                    self.runtime_cancel_wait(index,result)
                }else{
                    self.runtime_publish_wait(index,result)
                };
                if resolved && matches!(wait,Wait::Child{..}){wait_diagnostic::wake_result(result);}
            }
        }
        for index in 0..2 {
            // Leave caller signals queued while the child still borrows its
            // root. Even a pending signal must not spend D01 caller credits.
            if index == 0 && self.runtime.child.as_ref()
                .is_some_and(|child| child.mode == Mode::Vfork && child.released)
            {
                continue;
            }
            let continuation=index==0 && (self.runtime.parent_exited && !self.has_child()
                || self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread&&!c.released)
                    && self.receipt.is_none_or(|r|r.terminal.is_none()));
            let signal=self.runtime.contexts[index].signal_resume || self.runtime.contexts[index].signals.ready() && !self.runtime.contexts[index].signal_stopped;
            let exec=self.runtime.exec.as_ref().is_some_and(|p|p.caller==index);
            let pipe=self.runtime.contexts[index].pipe_operation.is_some() && self.runtime.contexts[index].wait.is_none();
            if self.runtime.contexts[index].wake_result.is_none() && !continuation && !signal && !self.runtime.contexts[index].exit_pending && !exec && !pipe {continue;}
            let key=if index==0{thread(GROUP_CPU,self.owner.actor.generation)}else{self.child_key()};
            retain(key);
        }
    }

    pub(super) fn runtime_resume_wait(&mut self,context:&mut user::Context,deadline:u64)->Option<RunState> {
        if self.runtime.contexts[self.runtime.current].exit_pending{return Some(self.runtime_finish_exit(context,deadline));}
        if let Some(state)=self.runtime_resume_exec(context){return Some(state);}
        let index=self.runtime.current;let table=self.runtime_table();
        #[cfg(feature="v0303-dynamic-channel-trial")]
        if self.runtime_channel_enabled() && self.runtime.contexts[index].ipc_input.is_some() {
            if self.runtime.contexts[index].wait.is_some() { return Some(RunState::Blocked); }
            self.runtime.contexts[index].wake_result=None;
            let space=self.runtime_current_space();
            // Resume the same IPC adapter. A reused integer must never
            // redirect a pending socket call into the FILE/pipe decoder.
            return Some(self.runtime_ipc_call(context,space.root()|u64::from(space.asid)<<48));
        }
        if self.runtime.contexts[index].pipe_operation.as_ref().is_some_and(|operation|
                operation.actor==self.runtime_current_actor())
            && self.runtime.exec_in_progress!=Some(table) && !self.runtime.contexts[index].signal_stopped
            && !(index==0 && self.runtime.parent_exited){
            // Signals were queued through the authenticated runtime path.
            // A selected fatal disposition needs no user copy-out. Hand it
            // to actual exit custody before a busy pipe window can starve it;
            // thread_exit retains the original lease if release must retry.
            // Catchable handlers keep the committed pipe delivery obligation.
            match self.runtime.contexts[index].signals.next(&self.runtime.processes[table].actions) {
                Some(signal::Delivery::Terminate(signal))=>{
                    self.runtime.processes[table].exit_signal=Some(signal);
                    context.regs[0]=u64::from(128+signal);context.regs[8]=94;context.esr=0x5600_0000;
                    return Some(self.runtime_finish_exit(context,deadline));
                },
                Some(signal::Delivery::Handler{..}) if self.runtime.contexts[index].retained=>{
                    // A busy pre-effect copy can outlive its readiness wait.
                    // Cancel through the original owner before retrying it.
                    // Published replies, committed bytes and release results
                    // are protected by runtime_cancel_wait's phase checks.
                    self.runtime_cancel_wait(index,-4);
                },
                _=>(),
            }
        }
        if self.runtime.contexts[self.runtime.current].pipe_operation.is_some()
            && self.runtime.contexts[self.runtime.current].wait.is_none(){
            self.runtime.contexts[self.runtime.current].wake_result=None;
            continuation_count(3);
            return Some(match self.runtime_pipe_io(&context.regs,context.regs[8]==64){
                Ok(Some(result))=>{self.runtime_complete_wait(context,result);RunState::Runnable},
                Ok(None)|Err(RuntimeError::Retained)=>RunState::Blocked,
                Err(RuntimeError::Rejected(error))=>{context.regs[0]=error as u64;RunState::Runnable},
            });
        }
        if self.runtime.contexts[self.runtime.current].retained || self.runtime.exec_in_progress==Some(self.runtime_table()){return Some(RunState::Blocked);}
        if self.runtime.current==0 && self.runtime.parent_exited && self.has_child(){return Some(RunState::Blocked);}
        if self.runtime.current==0 && self.runtime.parent_exited && !self.has_child() {
            context.regs[8]=94;context.regs[0]=u64::from(self.runtime.exit_code);context.esr=0x5600_0000;
            return Some(self.runtime_finish_exit(context,deadline));
        }
        if self.runtime.current==0 && self.runtime.child.as_ref().is_some_and(|c|c.mode==Mode::Thread&&!c.released)
            && self.receipt.is_none_or(|r|r.terminal.is_none()) {
            return Some(match self.runtime_clone(context) {
                Ok(tid)=>{context.regs[0]=tid;RunState::Runnable},
                Err(RuntimeError::Rejected(_)) if self.runtime.child.is_some()=>RunState::Blocked,
                Err(RuntimeError::Rejected(error))=>{context.regs[0]=error as u64;RunState::Runnable},
                Err(RuntimeError::Retained)=>RunState::Blocked,
            });
        }
        let result=self.runtime.contexts[self.runtime.current].wake_result.take()?;
        if result==i64::MIN {
            let space=self.runtime_current_space();
            return self.runtime_syscall(context,space.root()|u64::from(space.asid)<<48,deadline);
        }
        if context.regs[8]==260 { wait_diagnostic::delivered(self.runtime_current_actor(),context.regs[1],result); }
        self.runtime_complete_wait(context,result);
        Some(RunState::Runnable)
    }

    pub(super) fn runtime_retire_child(&mut self) {
        count(11,1);
        while !self.runtime_thread_exit(1){poll_later();}
        self.runtime.contexts[1].exit_pending=false;
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        { self.runtime.child_failure=None; }
        if let Some(child)=self.runtime.child.as_mut(){child.registration.retire();child.released=false;}
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        loop {
            match self.runtime_vm_retire(self.child) {
                Ok(()) => break,
                Err(Errno::Again) => poll_later(),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        if let Some(table)=self.runtime.processes[1].descriptors.as_mut(){
            table.close_all(&mut self.runtime.pipes).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
        }
        self.runtime.processes[1].descriptors=None;
    }
    pub(super) fn runtime_retire(&mut self) {
        self.publish_application_retirement(1);
        while !self.runtime_thread_exit(0){poll_later();}
        self.runtime.contexts[0].exit_pending=false;
        if let Some(table)=self.runtime.prepared_exec.as_mut(){table.close_all(&mut self.runtime.pipes).unwrap_or_else(|_|fatal(BUSINESS_FAULT));}
        self.runtime.prepared_exec=None;
        self.runtime.exec=None;
        self.runtime.exec_in_progress=None;
        if let Some(table)=self.runtime.processes[1].descriptors.as_mut(){table.close_all(&mut self.runtime.pipes).unwrap_or_else(|_|fatal(BUSINESS_FAULT));}
        self.runtime.processes[1].descriptors=None;
        self.runtime.launch=None;
        if let Some(table)=self.runtime.processes[0].descriptors.as_mut(){
            table.close_all(&mut self.runtime.pipes).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
        }
        self.runtime.processes[0].descriptors=None;
        let objects=unsafe{&*addr_of!(OBJECTS)};
        report(12,objects.snapshot().references as u64);
        report(13,self.runtime.contexts.iter().filter(|context|context.wait.is_some()).count() as u64);
        CONTINUATION_REPORT[6].store(self.runtime.contexts.iter().filter(|context|context.pipe_operation.is_some()).count() as u64,Ordering::Release);
        if objects.snapshot().references!=0 || self.runtime.contexts.iter().any(|context|context.wait.is_some())
            || self.runtime.contexts.iter().any(|context|context.pipe_operation.is_some()){fatal(BUSINESS_FAULT);}
        report(2,4);
    }
}

impl Group {
    pub(super) fn runtime_thread_context(&self, context:&user::Context)->bool {
        // The tracked entry path must recognize the actual borrowed root.
        self.runtime.current==1 && self.runtime.child.as_ref().is_some_and(|c|matches!(c.mode,Mode::Thread|Mode::Vfork))
            && self.runtime.entering == core::ptr::from_ref(context) as usize
    }

    pub(super) fn runtime_drive_child(&mut self,exec:signed_exec_trap::Execution,deadline:u64)->(RunState,i32,bool) {
        let Some(child)=self.runtime.child.as_ref() else {return (RunState::Blocked,0,false);};
        if !child.released {return (RunState::Blocked,0,false);}
        let shared=matches!(child.mode,Mode::Thread|Mode::Vfork);
        self.runtime.current=1;
        let mut context=core::mem::replace(&mut self.child_context,user::Context::empty());
        let result=self.runtime_drive_child_context(&mut context,exec,deadline,shared);
        self.child_context=context;
        self.runtime.entering=0;
        self.runtime.current=0;
        result
    }

    fn runtime_drive_child_context(&mut self,context:&mut user::Context,exec:signed_exec_trap::Execution,deadline:u64,shared:bool)->(RunState,i32,bool) {
        let deadline_ns=((u128::from(deadline)*1_000_000_000)/u128::from(timer::frequency())) as u64;
        let space=self.runtime_current_space();
        if !self.runtime_authenticate(space.root()|u64::from(space.asid)<<48){count(15,1);return (RunState::Exited,-1,false);}
        // Finish an accepted shared-root FILE operation in the original
        // stopped worker before signal/exit cleanup can retire its context.
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if let Some(state)=self.dynamic_resume(context,deadline_ns){return (state,context.regs[0] as i32,false);}
        if let Some(state)=self.resume_native_owner(context,deadline_ns){return (state,context.regs[0] as i32,false);}
        if let Some(state)=self.runtime_resume_wait(context,deadline_ns){return (state,context.regs[0] as i32,false);}
        if let Some(state)=self.runtime_deliver_signal(context){return (state,context.regs[0] as i32,false);}
        if shared && (self.linux.pending() || !self.runtime_jit_allows_entry(self.owner,self.child.actor)) {
            return (RunState::Runnable,0,false);
        }
        let tables=if shared{self.owner.tables}else{self.child.tables}.and_then(RootProvenance::fixed).unwrap_or_else(||fatal(BUSINESS_FAULT));
        self.runtime.entering=core::ptr::from_ref(context) as usize;
        let returned=if shared {
            enter_tracked(GROUP_CPU,context,tables,exec,deadline,Some(self))
        }else{
            enter(super::super::business_record(GROUP_CPU),context,tables,exec,deadline)
        };
        let Some(returned)=returned else{return (RunState::Runnable,0,false);};
        count(6,1);
        if !self.runtime_authenticate(returned.root_asid){return (RunState::Exited,-1,true);}
        let code=context.regs[0] as i32;
        let state=match returned.event {
            signed_exec_trap::Return::Syscall=>{
                if let Some(state)=self.native_owner_call(context,returned.root_asid,deadline_ns){state}
                else {self.runtime_syscall(context,returned.root_asid,deadline_ns).unwrap_or_else(|| {
                    context.regs[0]=(-38i64) as u64;RunState::Runnable
                })}
            },
            signed_exec_trap::Return::TerminateTask if shared && {let owner=self.owner;self.runtime_vm_call(owner,|view|Ok(view.fault(owner,context))).unwrap_or(false)}=>RunState::Runnable,
            signed_exec_trap::Return::TerminateTask=>RunState::Exited,
            signed_exec_trap::Return::FailStop=>fatal(BUSINESS_FAULT),
            _=>RunState::Runnable,
        };
        (state,code,true)
    }
}

impl Group {
    /// Revocation cannot cancel UNKNOWN construction as queued work. Reconcile
    /// the retained native ticket against the actual scheduler before teardown.
    fn runtime_drain_creation_step(&mut self) -> bool {
        let Some(req)=self.pending else{return true;};
        let child_cpu = GROUP_CPU;
        #[cfg(feature = "v0303-group-parallel-trial")]
        let child_cpu = self.runtime_child_cpu();
        let result=try_scheduler(|scheduler|{
                let d02=unsafe{&mut *addr_of_mut!(D02)};
                let state=d02.query(req.caller,req.request_id).map_err(|_|())?;
                let state=if state==d02::State::Unknown {
                    let mut a=self.runtime.admission.ok_or(())?;
                    if a.started.request!=req{return Err(());}
                    if a.outcome==d02::Outcome::Unknown{
                        // A deferred reservation never installed this key.
                        // Revocation proves that absence under the same gate
                        // and closes the exact ticket without fresh admission.
                        if scheduler.thread_affinity(self.child_key()).is_ok(){return Err(());}
                        a.outcome=d02::Outcome::NoEffect;a.completed_ns=now_ns();
                        self.runtime.admission=Some(a);
                    }
                    d02.complete_started(a.started,d02::Completion{outcome:a.outcome,completed_ns:a.completed_ns},now_ns(),|ticket,completion|{
                        if ticket.request!=req{return Err(Error::Stale);}
                        match completion.outcome {
                            d02::Outcome::Created(actor) if actor==self.child.actor && scheduler.thread_affinity(self.child_key())==Ok(1<<child_cpu)=>Ok(()),
                            d02::Outcome::NoEffect if scheduler.thread_affinity(self.child_key()).is_err()=>Ok(()),
                            _=>Err(Error::Stale),
                        }
                    }).map_err(|_|())?
                }else{state};
                match state {
                    d02::State::Queued=>{
                        d02.cancel_queued(req.caller,req.request_id,now_ns(),|r|{
                            if *r==req && scheduler.thread_affinity(self.child_key()).is_err(){Ok(())}else{Err(Error::Stale)}
                        }).map_err(|_|())?;
                    },
                    d02::State::Created(actor) if actor==self.child.actor=>{
                        if scheduler.thread_affinity(self.child_key())!=Ok(1<<child_cpu){return Err(());}
                        self.receipt=Some(ChildReceipt{request_id:req.request_id,digest:req.digest,terminal:None});
                    },
                    d02::State::Rejected=>{},
                    _=>return Err(()),
                }
                self.pending=None;self.runtime.admission=None;Ok(())
            });
        result == Some(Ok(()))
    }

    pub(super) fn runtime_drain_creation(&mut self) {
        while !self.runtime_drain_creation_step() {
            // Unknown effects remain in their original protected custody.
            poll_later();
        }
    }
}

impl Group {
    pub(super) fn runtime_linux(&self) -> &linux_process::Process {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            let table=self.runtime_table();
            if table!=0 {return self.runtime.processes[table].linux.as_ref().unwrap_or_else(||fatal(BUSINESS_FAULT));}
        }
        &self.linux
    }
    pub(super) fn runtime_linux_mut(&mut self) -> &mut linux_process::Process {
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.runtime_arena() {
            let table=self.runtime_table();
            if table!=0 {return self.runtime.processes[table].linux.as_mut().unwrap_or_else(||fatal(BUSINESS_FAULT));}
        }
        &mut self.linux
    }
    pub(super) fn runtime_linux_resume(&mut self, context:&mut user::Context, deadline:u64)->Option<RunState> {
        if !self.runtime_linux().pending() {return None;}
        let space=self.runtime_current_space();
        let key=match self.vm.key_for_space(space){Ok(key)=>key,Err(_)=>return Some(RunState::Blocked)};
        let table=self.runtime_table();
        let linux=&mut self.linux;
        #[cfg(feature="v0303-group-arena-trial")]
        let linux=if self.runtime.profile.unwrap().group_policy().is_some() && table!=0 {
            self.runtime.processes[table].linux.as_mut().unwrap_or_else(||fatal(BUSINESS_FAULT))
        }else{linux};
        self.vm.with_space(key,|view|Ok(linux.resume(space,context,view,deadline)))
            .unwrap_or(Some(RunState::Blocked))
    }
    pub(super) fn runtime_linux_syscall(&mut self,context:&mut user::Context,root:u64,deadline:u64)->RunState {
        #[cfg(feature="v0303-native-ipc-trial")]
        let ipc_slot = match self.runtime_ipc_mapping(&context.regs, root) {
            Ok(slot) => slot,
            Err(error) => { context.regs[0] = error as u64; return RunState::Runnable; }
        };
        let space=self.runtime_current_space();
        let key=match self.vm.key_for_space(space){Ok(key)=>key,Err(_)=>return RunState::Blocked};
        let table=self.runtime_table();
        let linux=&mut self.linux;
        #[cfg(feature="v0303-group-arena-trial")]
        let linux=if self.runtime.profile.unwrap().group_policy().is_some() && table!=0 {
            self.runtime.processes[table].linux.as_mut().unwrap_or_else(||fatal(BUSINESS_FAULT))
        }else{linux};
        self.vm.with_space(key,|view|Ok(linux.syscall(space,root,context,view,deadline,
            #[cfg(feature="v0303-native-ipc-trial")] ipc_slot)))
            .unwrap_or(RunState::Blocked)
    }
    fn runtime_vm_retire(&mut self,space:Space)->Result<(),Errno>{
        self.runtime_vm_call(space,|view|view.try_retire())
    }
    fn runtime_vm_retire_step(&mut self,space:Space)->Result<(),Errno>{
        self.runtime_vm_call(space,|view|view.try_retire_step())
    }
    fn runtime_jit_allows_entry(&mut self,space:Space,actor:Identity)->bool{
        self.vm.key_for_space(space)
            .and_then(|key| self.vm.with_execution(key, |view| Ok(view.jit_allows_entry(actor))))
            .unwrap_or(false)
    }
    fn runtime_exec_allowed(&mut self,space:Space)->bool{
        #[cfg(not(any(feature = "v0303-native-fork-vm-trial", feature = "v0303-group-arena-trial")))]
        let space=match self.runtime_legacy_fixed_child(space){
            // The old fixed-only child shares its parent's conservative VM
            // admission guard; it does not acquire an unregistered Vm view.
            Ok(true)=>self.owner,Ok(false)=>space,Err(_)=>return false,
        };
        self.runtime_vm_call(space,|view|Ok(view.linux_retirement_usage().1==0&&view.jit_allows_exec())).unwrap_or(false)
    }
    #[cfg(feature = "v0303-native-fork-vm-trial")]
    fn runtime_legacy_fork_registration(&self)->Option<owner_context::Registration>{
        self.vm.legacy_child_key().and_then(|key|self.vm.registration(key).ok())
    }
}

impl Group {
    pub(super) fn runtime_memory_owner(&self)->bool { self.runtime_sandbox().memory_owner }
    pub(super) fn runtime_replay_slot(&self,actor:Identity)->Option<usize> {
        if actor!=self.runtime_current_actor(){return None;}
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){return Some(self.runtime_table());}
        Some(usize::from(actor!=self.owner.actor))
    }
    #[cfg(feature="v0303-group-arena-trial")]
    pub(super) fn runtime_current_context_key(&self)->Option<ContextKey>{
        if !self.runtime_arena(){return None;}
        let key=self.runtime.current_key?;
        self.runtime_checked_context(key.slot()).filter(|record|record.matches(key)).map(|_|key)
    }
}

impl Group{
    fn runtime_is_ordinary_arena(&self)->bool {
        #[cfg(feature="v0303-group-arena-trial")]
        {self.runtime_arena()}
        #[cfg(not(feature="v0303-group-arena-trial"))]
        {false}
    }
    fn runtime_parent_pid(&self)->i64{
        #[cfg(feature="v0303-group-arena-trial")]
        if self.runtime_arena(){
            return self.runtime_selected_process().record.parent().and_then(|key|{
                let row=&self.runtime.processes[key.slot()].record;
                (row.matches(key)&&row.phase()!=arena::Phase::Zombie).then_some(row.actor().id as i64)
            }).unwrap_or(0);
        }
        if self.runtime_table()==0{0}else{self.owner.actor.id as i64}
    }
}
