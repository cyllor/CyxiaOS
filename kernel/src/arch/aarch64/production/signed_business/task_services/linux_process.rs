//! One protected Linux owner, using the existing scheduler and native VM.
//!
//! The vector's observed root is carried out of the trap, never reread from
//! expired per-CPU scratch. A deferred operation owns its complete stopped
//! context and original key; no user entry is possible until it completes.
use super::*;
use cyxia_kernel_core::security::{
    linux_process::Registration,
    linux_vm::{Call, Error as LinuxError},
    startup_catalog_v0199::VerifiedLinuxPackage,
    syscall_binding::{AbiBinding, Dispatch},
};

const MAGIC: u64 = 0x4359584c50524331;
#[used]
#[unsafe(export_name = "V0303_LINUX_PROCESS_REPORT")]
static REPORT: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];

// Bounded trial observation, never authority or a substitute for D01's ledger.
// VM stage/result, then the exact reserved/actual/finished values submitted to
// the scheduler and its result. Signed errors retain their two's-complement bits.
#[used]
#[unsafe(export_name = "V0303_LINUX_PROCESS_DIAGNOSTIC")]
static DIAGNOSTIC: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

// Separate from the existing fixed VM/retirement wire. The owner publishes
// a witness only after the checked copy window read back the entire zero.
#[cfg(not(feature = "v0303-native-owner-trial"))]
#[used]
#[unsafe(export_name = "V0303_LINUX_CLEARED_TID")]
static CLEARED_TID: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

fn observe_vm(stage: u64, result: &Result<vm::linux::Outcome, LinuxError>) {
    let value = match result {
        Ok(vm::linux::Outcome::Complete(_)) => 1,
        Ok(vm::linux::Outcome::Pending) => 2,
        Ok(vm::linux::Outcome::Refused(error)) => *error as i64 as u64,
        Err(error) => *error as i64 as u64,
    };
    DIAGNOSTIC[0].store(stage, Ordering::Relaxed);
    DIAGNOSTIC[1].store(value, Ordering::Release);
}

fn write(index: usize, value: u64) {
    REPORT[index].store(value, Ordering::Release);
}

/// An executor failure belongs to the whole arena even when every process
/// already accepted exit(0). Preserve those process codes, but never replace
/// a nonzero protected-report outcome with a concurrent normal close.
#[cfg(feature = "v0303-group-parallel-trial")]
pub(super) fn retain_arena_exit_error(code: u8) {
    // new_kind's MAX means no accepted exit yet. A normal close may publish
    // zero once; a racing failure may replace only that zero. Two CASes suffice
    // because every nonzero outcome is terminal for this boot-owned report.
    if REPORT[8].compare_exchange(u64::MAX, u64::from(code), Ordering::AcqRel, Ordering::Acquire)
        == Err(0) && code != 0
    {
        let _ = REPORT[8].compare_exchange(0, u64::from(code), Ordering::AcqRel, Ordering::Acquire);
    }
}

fn count(index: usize) {
    REPORT[index]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            old.checked_add(1)
        })
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

struct PendingVm {
    request_id: u64,
    call: Call,
    accepted: bool,
}

enum Operation {
    Vm(PendingVm),
    // Native-owner builds already own a per-context clear_tid and futex
    // queues. Only this single-context profile needs a local continuation.
    #[cfg(not(feature = "v0303-native-owner-trial"))]
    ClearTid { address: u64, written: usize, code: u8 },
}

struct PendingCall {
    binding: AbiBinding,
    root_asid: u64,
    operation: Operation,
    context: user::Context,
}

pub(super) struct Process {
    registration: Registration,
    binding: AbiBinding,
    root_asid: u64,
    request_id: u64,
    pending: Option<PendingCall>,
    #[cfg(not(feature = "v0303-native-owner-trial"))]
    clear_tid: u64,
    exit_code: Option<u8>,
    vm_reclaimed: bool,
    report_owner: bool,
}

impl Process {
    /// Perform every fallible registration check before Vm::prepare allocates
    /// frames. This owner is still unpublished and cannot enter EL0.
    pub(super) fn new(package: VerifiedLinuxPackage, space: Space) -> Result<Self, Error> {
        Self::new_kind(package,space,true)
    }
    #[cfg(feature="v0303-group-arena-trial")]
    pub(super) fn new_child(package:VerifiedLinuxPackage,space:Space)->Result<Self,Error>{
        Self::new_kind(package,space,false)
    }
    fn new_kind(package:VerifiedLinuxPackage,space:Space,report_owner:bool)->Result<Self,Error>{
        // A Linux pid_t must be positive and representable without truncating
        // the protected actor. Reject before any root is published.
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        if space.actor.id > i32::MAX as u64 {
            return Err(Error::Denied);
        }
        let root_asid = space.root() | u64::from(space.asid) << 48;
        let registration =
            Registration::new(package, space.actor, root_asid).map_err(|_| Error::Denied)?;
        let binding = registration
            .authenticate(space.actor, root_asid)
            .ok_or(Error::Denied)?;
        if report_owner {
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            for value in &CLEARED_TID {
                value.store(0, Ordering::Relaxed);
            }
            for value in &REPORT {
                value.store(0, Ordering::Relaxed);
            }
            for value in &DIAGNOSTIC {
                value.store(0, Ordering::Relaxed);
            }
            write(0, MAGIC);
            write(1, 1);
            write(3, space.actor.id);
            write(4, space.actor.generation);
            write(8, u64::MAX);
            write(2, 1);
        }
        Ok(Self {
            registration,
            binding,
            root_asid,
            request_id: 0,
            pending: None,
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            clear_tid: 0,
            exit_code: None,
            vm_reclaimed: false,
            report_owner,
        })
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn qualified_package(&self) -> VerifiedLinuxPackage {
        self.registration.qualified_package()
    }

    pub(super) fn authenticate_stop(&self, space: Space, captured_root: u64) -> bool {
        captured_root == self.root_asid
            && captured_root == (space.root() | u64::from(space.asid) << 48)
            && self.registration.authenticate(space.actor, captured_root) == Some(self.binding)
    }

    /// VM requests from the native-owner endpoint and ordinary Linux syscalls
    /// share this one monotonic owner namespace. A pending endpoint stores the
    /// returned key once and never reallocates it while resuming.
    pub(super) fn allocate_vm_request_id(&mut self) -> Result<u64, LinuxError> {
        let request_id = self.request_id.checked_add(1).ok_or(LinuxError::NoMemory)?;
        self.request_id = request_id;
        if self.report_owner { write(11, request_id); }
        Ok(request_id)
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Native runtime work shares this bounded diagnostic header; values
    /// 0x100 and above denote native stages and slot 1 is the Linux syscall.
    /// Legacy launch 0x120..0x124 denotes snapshot start, fixed memory,
    /// anonymous copy, child installation and scheduler admission respectively.
    /// The existing dispatch cost/settlement words and success report stay
    /// unchanged. This observation confers no completion or authority.
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn observe_native_runtime(&self, stage: u64, syscall: u64) {
        DIAGNOSTIC[0].store(stage, Ordering::Relaxed);
        DIAGNOSTIC[1].store(syscall, Ordering::Release);
    }

    pub(super) fn syscall(
        &mut self,
        space: Space,
        captured_root: u64,
        context: &mut user::Context,
        _vm: &mut vm::Vm,
        _deadline_ns: u64,
        #[cfg(feature = "v0303-native-ipc-trial")] ipc_slot: Option<u32>,
    ) -> RunState {
        // A later call cannot overwrite an in-flight key, arguments or context.
        if self.pending() {
            return RunState::Blocked;
        }
        if !self.authenticate_stop(space, captured_root) || !is_live_epoch(space.actor.generation) {
            self.close();
            return RunState::Exited;
        }
        let current = self
            .registration
            .authenticate(space.actor, captured_root)
            .unwrap_or_else(|| fatal(BUSINESS_FAULT));
        if self.report_owner { write(2, 2); }
        if self.report_owner { count(5); }
        // The protected binding is checked before the decoder can inspect x8.
        let decoded = self
            .binding
            .dispatch_aarch64(current, context.esr, &context.regs, |_, _| false);
        match decoded {
            Ok(Dispatch::Return(result)) => {
                context.regs[0] = result as u64;
                RunState::Runnable
            }
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            Ok(Dispatch::LinuxThread(call)) => {
                use cyxia_kernel_core::security::syscall_binding::LinuxThreadCall;
                match call {
                    LinuxThreadCall::GetPid | LinuxThreadCall::GetTid => (),
                    // Register the virtual address only. No access or mapping
                    // lifetime is implied, and NULL cancels the previous slot.
                    LinuxThreadCall::SetTidAddress(address) => self.clear_tid = address,
                }
                context.regs[0] = space.actor.id;
                RunState::Runnable
            }
            Ok(Dispatch::LinuxExit(code)) => {
                #[cfg(not(feature = "v0303-native-owner-trial"))]
                if self.clear_tid != 0 {
                    // Do not spend the captured return's exit margin on a user
                    // write. The same stopped-context slot excludes a second
                    // syscall until the next paid owner turn.
                    self.pending = Some(PendingCall {
                        binding: current,
                        root_asid: captured_root,
                        operation: Operation::ClearTid {
                            address: core::mem::take(&mut self.clear_tid),
                            written: 0,
                            code: code as u8,
                        },
                        context: core::mem::replace(context, user::Context::empty()),
                    });
                    return RunState::Blocked;
                }
                self.exit_code = Some(code as u8);
                self.close();
                RunState::Exited
            }
            Ok(Dispatch::LinuxVm(call)) => {
                // Keep the raw stopped registers intact. A file-backed mmap
                // must resolve its actual local FD before selecting the
                // protected VM slot. No other slot is exposed by this trial.
                #[cfg(feature = "v0303-native-ipc-trial")]
                let call = {
                    use cyxia_kernel_core::security::linux_vm::Backing;
                    let mut call = call;
                    if let Call::Mmap { backing: Backing::File { fd, .. }, .. } = &mut call {
                        let Some(slot) = ipc_slot else {
                            context.regs[0] = (-9i64) as u64;
                            return RunState::Runnable;
                        };
                        *fd = slot;
                    }
                    call
                };
                let Ok(request_id) = self.allocate_vm_request_id() else {
                    self.close();
                    return RunState::Exited;
                };
                // The captured EL0 return already spent this dispatch's entry
                // and execution time. Keep the exact stopped call for a fresh
                // paid turn instead of starting VM preflight in its exit margin.
                // Capture alone admits no VM effects and owns no native receipt.
                self.pending = Some(PendingCall {
                    binding: current,
                    root_asid: captured_root,
                    operation: Operation::Vm(PendingVm {
                        request_id,
                        call,
                        accepted: false,
                    }),
                    context: core::mem::replace(context, user::Context::empty()),
                });
                RunState::Blocked
            }
            // A Linux registration can never fall back to a native dispatcher.
            _ => {
                self.close();
                RunState::Exited
            }
        }
    }

    /// Runs under the owner's next scheduler credit. Its original captured
    /// root is task-owned; another CPU trap or a child cannot replace it.
    pub(super) fn resume(
        &mut self,
        space: Space,
        context: &mut user::Context,
        vm: &mut vm::Vm,
        deadline_ns: u64,
    ) -> Option<RunState> {
        let pending = self.pending.as_ref()?;
        if !self.authenticate_stop(space, pending.root_asid) || pending.binding != self.binding {
            self.close();
            return Some(RunState::Exited);
        }
        if self.report_owner { count(7); }
        let pending = match &mut self.pending.as_mut().unwrap().operation {
            Operation::Vm(request) => request,
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            Operation::ClearTid { address, written, code } => {
                if !is_live_epoch(space.actor.generation) {
                    self.close();
                    return Some(RunState::Exited);
                }
                // The address may have been unmapped since registration. Use
                // the current writable leaf and pin, never a cached user PA.
                // There are no peer contexts or enrolled futex waits here.
                const ZERO: [u8; 4] = [0; 4];
                if address.checked_add(ZERO.len() as u64).is_some() {
                    // At most two page fragments. Retain confirmed progress
                    // across transient pin or copy-window contention.
                    while *written < ZERO.len() {
                        let at = *address + *written as u64;
                        let end = ZERO.len().min(*written + PAGE - at as usize % PAGE);
                        match copy_out(space, Some(vm), at, &ZERO[*written..end]) {
                            Ok(()) => *written = end,
                            Err(Errno::Again | Errno::Busy | Errno::Budget) => {
                                return Some(RunState::Blocked);
                            }
                            // A bad user pointer cannot hold exit hostage.
                            Err(Errno::Fault) => break,
                            Err(_) => {
                                self.close();
                                return Some(RunState::Exited);
                            }
                        }
                    }
                }
                if *written == ZERO.len() {
                    CLEARED_TID[0].store(space.actor.id, Ordering::Relaxed);
                    CLEARED_TID[1].store(space.actor.generation, Ordering::Relaxed);
                    CLEARED_TID[2].store(*written as u64, Ordering::Release);
                }
                self.exit_code = Some(*code);
                self.pending = None;
                self.close();
                return Some(RunState::Exited);
            }
        };
        let result = vm.linux_vm(space, deadline_ns, pending.request_id, pending.call);
        observe_vm(2, &result);
        let value = match result {
            Ok(vm::linux::Outcome::Pending) => {
                pending.accepted = true;
                return Some(RunState::Blocked);
            }
            Err(LinuxError::Again) => return Some(RunState::Blocked),
            Ok(vm::linux::Outcome::Complete(value)) => value,
            Ok(vm::linux::Outcome::Refused(error)) => error as i64 as u64,
            Err(error) if !pending.accepted => error as i64 as u64,
            Err(_) => {
                // Keep accepted obligations and the saved context in custody.
                // Retirement drains the native owner, even after epoch fencing.
                self.close();
                return Some(RunState::Exited);
            }
        };
        let pending = self.pending.take().unwrap();
        *context = pending.context;
        context.regs[0] = value;
        Some(RunState::Runnable)
    }

    pub(super) fn fault(&self) {
        if self.report_owner { count(6); }
    }

    pub(super) fn observe_dispatch(
        &self,
        reserved: u64,
        actual: u64,
        finished: u64,
        settled: bool,
        phases: [u64; 3],
    ) {
        DIAGNOSTIC[2].store(reserved, Ordering::Relaxed);
        DIAGNOSTIC[3].store(actual, Ordering::Relaxed);
        DIAGNOSTIC[4].store(finished, Ordering::Relaxed);
        for (cell, value) in DIAGNOSTIC[6..].iter().zip(phases) {
            cell.store(value, Ordering::Relaxed);
        }
        DIAGNOSTIC[5].store(if settled { 1 } else { 2 }, Ordering::Release);
    }

    pub(super) fn exit_native(&mut self, code: u8) -> u8 {
        // Decoder/authentication failure may already own the terminal code.
        // A later native retirement turn must not replace it with stale x0.
        let terminal = *self.exit_code.get_or_insert(code);
        self.close();
        terminal
    }

    pub(super) fn close(&mut self) {
        self.registration.retire();
        let code=*self.exit_code.get_or_insert(125);
        if self.report_owner {
            #[cfg(feature = "v0303-group-parallel-trial")]
            retain_arena_exit_error(code);
            #[cfg(not(feature = "v0303-group-parallel-trial"))]
            write(8, u64::from(code));
            write(2, 3);
        }
    }

    /// Called only after native pending/BBM/physical and anonymous-table
    /// retirement returned. Fixed pinned image/root arenas are not heap pages.
    pub(super) fn vm_retired(&mut self, vm: &vm::Vm) {
        let (physical, reservations) = vm.linux_retirement_usage();
        if self.report_owner { write(9, physical); }
        if self.report_owner { write(10, reservations); }
        if physical != 0 || reservations != 0 {
            fatal(BUSINESS_FAULT);
        }
        self.vm_reclaimed = true;
        self.pending = None;
    }

    /// The outer owner has also cleared its fixed root and Context and removed
    /// its scheduler record. State 4 is the last publication, never an intention.
    pub(super) fn finish_retirement(&self, space: Space) {
        if !self.vm_reclaimed
            || self.pending.is_some()
            || self
                .registration
                .authenticate(space.actor, self.root_asid)
                .is_some()
        {
            fatal(BUSINESS_FAULT);
        }
        if self.report_owner { write(2, 4); }
    }
}
