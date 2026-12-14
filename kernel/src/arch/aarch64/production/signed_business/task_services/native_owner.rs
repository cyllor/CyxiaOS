//! Source-port trial endpoint on the existing Linux ioctl namespace.
//! The FD is only a protected registration locator. Deferred calls retain the
//! complete copied request, original key and stopped context in native custody.
use super::*;
use super::native_runtime::{Descriptor, RuntimeError};
use cyxia_kernel_core::security::linux_vm::{self, Backing as LinuxBacking, Call, Protection};
const MAGIC: u64 = 0x4359_584f_574e_5231;
const ENDPOINT: u64 = 1023;
const IOCTL: u64 = 0xd000_5943;
const WORDS: usize = 512;
const PAYLOAD: usize = 256;
const BYTES: usize = WORDS * 8;
#[cfg(feature="v0303-group-arena-trial")]
const LANES:usize=3;
#[cfg(not(feature="v0303-group-arena-trial"))]
const LANES:usize=2;
type Message = [u64; WORDS];
struct Pending {
    message: Message, context: user::Context, actor: Identity,
    root: u64, vm_key: u64, space: Option<vm::AddressSpaceKey>, session: u64,
    #[cfg(feature="v0303-group-arena-trial")]
    caller: Option<native_runtime::ContextKey>,
    // Before acceptance, None is unvalidated, never a fixed-child proof.
    // A complete input snapshot survives subsequent validation contention.
    accepted: bool, input_copied: bool,
    completed: bool,
}
pub(super) struct State { last_request: [u64; LANES], last_session: [u64; LANES], actors: [Option<Identity>;LANES], pending: Option<Pending> }
impl State {
    pub(super) const fn new() -> Self { Self { last_request: [0; LANES], last_session: [0; LANES], actors:[None;LANES], pending: None } }
    pub(super) fn pending_for(&self, actor: Identity) -> bool {
        self.pending.as_ref().is_some_and(|p| p.actor == actor)
    }
}
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<State>();
fn bytes(message: &Message) -> &[u8] {
    // The AArch64 trial is little endian; integer arrays contain no padding.
    unsafe { core::slice::from_raw_parts(message.as_ptr().cast(), BYTES) }
}
fn bytes_mut(message: &mut Message) -> &mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(message.as_mut_ptr().cast(), BYTES) }
}
fn failure(message: &mut Message, retained: bool, error: i64) {
    message[13] = if retained {2} else {1}; message[14] = error as u64; message[21] = 0;
}
fn errno(error: Errno) -> i64 {
    match error {
        Errno::Auth => -13, Errno::Capacity | Errno::NoMemory => -12,
        Errno::Format | Errno::Schema => -22,
        Errno::Fault => -14, Errno::Stale => -116, Errno::Conflict => -17,
        Errno::Again | Errno::Busy | Errno::Budget => -11,
        Errno::Timeout | Errno::Expired => -110, Errno::Unsupported => -95,
        Errno::NoSpace => -28, Errno::Io => -5,
    }
}
impl Group {
    fn owner_message_session(&self, message: &mut Message) {
        self.owner_message_identity(message, self.runtime_process_identity(), self.runtime_session_id());
    }
    fn owner_message_identity(&self, message: &mut Message, actor: Identity, session: u64) {
        let runtime = self.runtime_profile();
        message[4] = actor.id; message[5] = actor.generation;
        message[6] = session; message[7] = self.owner.actor.generation;
        message[8] = runtime.generation();
        bytes_mut(message)[72..104].copy_from_slice(&runtime.manifest_digest());
    }
    fn owner_message_authenticated(&self, message: &Message) -> bool {
        let actor = self.runtime_process_identity();
        let profile = self.runtime_profile();
        message[4] == actor.id && message[5] == actor.generation
            && message[6] == self.runtime_session_id()
            && message[7] == self.owner.actor.generation
            && message[8] == profile.generation()
            && bytes(message)[72..104] == profile.manifest_digest()
    }
    fn owner_copy_out(&mut self, address: u64, message: &Message) -> Result<(), RuntimeError> {
        self.runtime_copy_out(address, bytes(message))
    }
    fn owner_jit_reply_delivered(&mut self, message: &Message, copied: &Result<(), RuntimeError>) {
        if copied.is_ok() && (4..=9).contains(&message[2]) && message[13] == 0 {
            let space=self.runtime_current_space();
            self.runtime_vm_call(space,|view|view.jit_receipt_delivered(message[6],message[3]))
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        }
    }
    pub(super) fn native_owner_pending(&self, actor: Identity) -> bool {
        self.native_owner.pending_for(actor)
    }
    #[cfg(feature="v0303-group-arena-trial")]
    pub(super) fn native_owner_quiescent(&self) -> bool {
        self.native_owner.pending.is_none()
    }
    /// Only the protected exec path can mint a new session. Never discard a
    /// retained operation merely because a userspace request changed its token.
    pub(super) fn native_owner_reset_session(&mut self, actor: Identity) -> bool {
        if self.native_owner.pending.is_some() || actor != self.runtime_current_actor() { return false; }
        let slot = self.runtime_replay_slot(actor).unwrap_or_else(||fatal(BUSINESS_FAULT));
        self.native_owner.last_request[slot] = 0;
        self.native_owner.last_session[slot] = self.runtime_session_id();
        self.native_owner.actors[slot] = Some(actor);
        true
    }
    /// Rebind only the retired child's replay lane. The lifecycle owner calls
    /// this after Context destruction, scheduler removal and the D02 terminal
    /// receipt, and before installing a fresh, never-reused TID. Neither a
    /// userspace session change nor a new clone request can erase an accepted
    /// operation. The parent's replay frontier and all VM/JIT receipts remain.
    pub(super) fn native_owner_can_recycle_child(&self, old_actor: Identity) -> bool {
        !( !old_actor.valid() || old_actor != self.child.actor || old_actor == self.owner.actor
            || old_actor.generation != self.owner.actor.generation
            || self.runtime_current_actor() != self.owner.actor
            || self.native_owner.pending.is_some() || self.pending.is_some() || self.join.is_some()
            || self.receipt.is_none_or(|receipt| receipt.terminal.is_none()) )
    }
    pub(super) fn native_owner_recycle_child(&mut self, old_actor: Identity) -> bool {
        if !self.native_owner_can_recycle_child(old_actor) { return false; }
        self.native_owner.last_request[1] = 0;
        self.native_owner.last_session[1] = 0;
        self.native_owner.actors[1] = None;
        true
    }
    pub(super) fn resume_native_owner(&mut self, context: &mut user::Context,
        deadline_ns: u64,
    ) -> Option<RunState> {
        if !self.native_owner.pending_for(self.runtime_current_actor()) { return None; }
        let mut pending = self.native_owner.pending.take().unwrap();
        let exact = self.runtime_current_actor()==pending.actor
            && self.runtime_session_id()==pending.session;
        #[cfg(feature="v0303-group-arena-trial")]
        let exact=exact && pending.caller==self.runtime_current_context_key();
        if !exact || !self.runtime_authenticate(pending.root) || !is_live_epoch(pending.actor.generation) {
            self.native_owner.pending = Some(pending); return Some(RunState::Exited);
        }
        if !pending.accepted {
            if pending.input_copied {
                match self.runtime_validate_write(self.runtime_current_space(),pending.context.regs[2],BYTES) {
                    Ok(()) => (),
                    Err(RuntimeError::Retained | RuntimeError::Rejected(-11)) => {
                        self.native_owner.pending=Some(pending);return Some(RunState::Blocked);
                    }
                    Err(_) => {
                        *context=pending.context;context.regs[0]=(-14i64) as u64;
                        return Some(RunState::Runnable);
                    }
                }
                *context=pending.context;
                return self.owner_accept_message(context,pending.root,deadline_ns,&mut pending.message);
            }
            // No complete message has been accepted. Re-read only through
            // the original authenticated stopped Context and user pointer.
            *context=pending.context;
            return self.native_owner_call(context,pending.root,deadline_ns);
        }
        // A legacy fixed child has no pool slot. Its exact sealed identity is
        // checked again; a transient validation never consumes its request.
        let space_exact = match self.runtime_endpoint_space(self.runtime_current_space()) {
            Ok(space) => space == pending.space,
            Err(RuntimeError::Retained | RuntimeError::Rejected(-11)) => {
                self.native_owner.pending = Some(pending);
                return Some(RunState::Blocked);
            }
            Err(_) => false,
        };
        if !space_exact {
            self.native_owner.pending = Some(pending); return Some(RunState::Exited);
        }
        let execution=if pending.completed {Ok(false)}else{
            self.owner_execute(&mut pending.message,&pending.context,pending.vm_key,deadline_ns)
        };
        match execution {
            Ok(true) | Err((true, _)) => { self.native_owner.pending = Some(pending); Some(RunState::Blocked) }
            result => {
                if let Err((retained, code)) = result {
                    failure(&mut pending.message, retained, code);
                }
                pending.completed=true;
                self.owner_message_session(&mut pending.message);
                let copied = self.owner_copy_out(pending.context.regs[2], &pending.message);
                self.owner_jit_reply_delivered(&pending.message, &copied);
                if copied.is_err() {
                    self.native_owner.pending=Some(pending);
                    return Some(RunState::Blocked);
                }
                if copied.is_ok() && pending.message[2] == 3 && pending.message[13] == 0
                    && self.runtime_release_child(pending.message[3]).is_err()
                {
                    self.native_owner.pending = Some(pending);
                    return Some(RunState::Blocked);
                }
                *context = pending.context;
                context.regs[0] = copied.map_or(-14i64, |_|0) as u64;
                Some(RunState::Runnable)
            }
        }
    }
    fn owner_execute(&mut self, message: &mut Message, context: &user::Context,
        vm_key: u64, deadline_ns: u64,
    ) -> Result<bool, (bool, i64)> {
        if !self.runtime_is_installed() { return Err((false,-13)); }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if self.grant.dynamic.as_ref().is_none_or(|bundle| !bundle.is_active_browser_trial())
            || !self.runtime_memory_owner() || self.runtime_role() > 2
            || !matches!(message[2], 1 | 2 | 4..=10)
        {
            // The dynamic browser trial binds session/role, VM and JIT only.
            // Launch (3) cannot inherit a bootstrap process/child capability.
            return Err((false,-13));
        }
        match message[2] {
            1 => { self.owner_message_session(message); Ok(false) }
            2 => {
                if message[22] != u64::from(self.runtime_role()) || message[23] > 1
                    || (message[23] == 1 && (!self.runtime_is_child() || self.runtime_role() != 2)) {
                    return Err((false,-13));
                }
                self.owner_message_session(message); Ok(false)
            }
            3 => self.owner_launch(message, context),
            4..=9 => {
                if !self.runtime_memory_owner() { return Err((false,-13)); }
                let command = match message[2] {
                    4 => vm::jit::Command::BeginWrite, 5 => vm::jit::Command::EndWrite,
                    6 => vm::jit::Command::Flush, 7 => vm::jit::Command::RegisterObject,
                    8 => vm::jit::Command::RetireObject, _ => vm::jit::Command::RetireRange,
                };
                let request = vm::jit::Request { request_id:message[3], session_id:message[6],
                    writer:self.runtime_current_actor(), command, address:message[19], length:message[20],
                    ticket:vm::jit::Ticket {request_id:message[16], content_generation:message[17], session_id:message[18]} };
                let space=self.runtime_current_space();
                match self.runtime_vm_call(space,|view|view.jit(space,deadline_ns,request)) {
                    Ok(vm::jit::Outcome::Pending) => Ok(true),
                    Ok(vm::jit::Outcome::Complete(ticket)) => {
                        message[16]=ticket.request_id; message[17]=ticket.content_generation;
                        message[18]=ticket.session_id; Ok(false)
                    }
                    // Metadata admission can exhaust this owner turn before
                    // the VM has a pending transition. Keep the original
                    // snapshot/context in endpoint custody and retry with the
                    // next turn's deadline; a nested Begin still returns Busy.
                    Err(Errno::Again) => Ok(true),
                    Err(error) => Err((self.runtime_vm_call(space,|view|Ok(view.jit_request_retained(request.request_id))).unwrap_or(true), errno(error))),
                }
            }
            10 => self.owner_memory(message, vm_key, deadline_ns),
            _ => Err((false,-38)),
        }
    }
    fn owner_launch(&mut self, message: &mut Message, context: &user::Context) -> Result<bool,(bool,i64)> {
        let argc = usize::try_from(message[22]).map_err(|_|(false,-22))?;
        let count = usize::try_from(message[23]).map_err(|_|(false,-22))?;
        if argc == 0 || argc > native_runtime::MAX_ARGUMENTS || count > native_runtime::MAX_DESCRIPTORS
            || message[24] > 4 || message[25] > 1 { return Err((false,-22)); }
        let payload = &bytes(message)[PAYLOAD..PAYLOAD + message[15] as usize];
        if payload.len() < count * 32 { return Err((false,-22)); }
        let empty = Descriptor {source:0,destination:0,kind:0,whole_file:true,region_offset:0,region_bytes:0};
        let mut descriptors = [empty; native_runtime::MAX_DESCRIPTORS];
        for (index, slot) in descriptors[..count].iter_mut().enumerate() {
            let at=index*32;
            let u32_at=|offset| u32::from_le_bytes(payload[at+offset..at+offset+4].try_into().unwrap());
            if u32_at(12)>1 {return Err((false,-22));}
            *slot=Descriptor {source:u32_at(0) as i32,destination:u32_at(4),kind:u32_at(8),whole_file:u32_at(12)==1,
                region_offset:i64::from_le_bytes(payload[at+16..at+24].try_into().unwrap()),
                region_bytes:u64::from_le_bytes(payload[at+24..at+32].try_into().unwrap())};
        }
        let mut arguments: [&[u8]; native_runtime::MAX_ARGUMENTS] = [&[]; native_runtime::MAX_ARGUMENTS];
        let mut rest = &payload[count*32..];
        for arg in &mut arguments[..argc] {
            let end=rest.iter().position(|b|*b==0).ok_or((false,-22))?;
            *arg=&rest[..end]; rest=&rest[end+1..];
        }
        if !rest.is_empty() || arguments[0].is_empty() {return Err((false,-22));}
        let pid=match self.runtime_launch(message[24] as u8,message[25]==1,message[3],
            &arguments[..argc],&descriptors[..count],context) {
                Ok(pid)=>pid,
                Err(RuntimeError::Rejected(code))=>return Err((false,code)),
                Err(RuntimeError::Retained)=>return Ok(true),
            };
        if message[25]==1 {
            let mut child=*message; child[21]=0;
            let (actor,session,_)=self.runtime_child_session().ok_or((true,-115))?;
            self.owner_message_identity(&mut child,actor,session);
            self.runtime_write_child_reply(context.regs[2],bytes(&child)).map_err(|_|(true,-115))?;
        }
        message[21]=pid; Ok(false)
    }
    fn owner_memory(&mut self, message:&mut Message, key:u64, deadline_ns:u64) -> Result<bool,(bool,i64)> {
        if !self.runtime_memory_owner() || message[28] & !3 != 0
            || message[20]==0 || !message[20].is_multiple_of(PAGE as u64)
            || !message[19].is_multiple_of(PAGE as u64) {return Err((false,-22));}
        let permission=match message[23] {
            0|5=>Protection::None, 1=>Protection::Read, 2|4=>Protection::ReadWrite,
            _=>return Err((false,-95)),
        };
        let call=match message[22] {
            0=>{
                // An anonymous V8 shared allocation carries no descriptor or
                // offset. Do not interpret a supplied OFD as an anonymous page.
                if message[27]!=0 || message[26]!=u64::MAX { return Err((false,-95)); }
                let backing = if message[28]&1!=0 {
                    if !cfg!(feature = "v0303-browser-image-trial") || message[28]!=1
                        || message[23]>2 || message[25]!=PAGE as u64 || message[24]!=0
                    { return Err((false,-95)); }
                    LinuxBacking::AnonymousShared
                } else {
                    #[cfg(not(feature = "v0303-browser-runtime-trial"))]
                    {
                        if message[25]!=PAGE as u64 {return Err((false,-95));}
                        LinuxBacking::Anonymous
                    }
                    #[cfg(feature = "v0303-browser-runtime-trial")]
                    { LinuxBacking::ProcessPrivate {
                        alignment:message[25], jit:matches!(message[23],4|5),
                    } }
                };
                Call::Mmap {hint:message[19],length:message[20],protection:permission,
                    fixed_noreplace:message[28]&2!=0,backing}
            }
            1=>Call::Munmap {address:message[19],length:message[20]},
            2|3=>Call::Mprotect {address:message[19],length:message[20],protection:permission},
            // V8 kDiscard and kDecommit use the same range-only request.
            // A claimed OFD, remap destination or new permissions must not
            // be normalized into a private discard.
            #[cfg(feature = "v0303-browser-image-trial")]
            4 | 5 => {
                if message[23..29] != [0, 0, PAGE as u64, u64::MAX, 0, 0] {
                    return Err((false, -95));
                }
                Call::ReclaimPrivate {
                    address: message[19],
                    length: message[20],
                    decommit: message[22] == 5,
                }
            }
            // PROT_NONE cannot pretend to remap or seal.
            _=>return Err((false,-95)),
        };
        let space=self.runtime_current_space();
        let outcome=self.runtime_vm_call(space,|view|Ok(view.linux_vm(space,deadline_ns,key,call)))
            .map_err(|_|(true,-115))?;
        match outcome {
            Ok(vm::linux::Outcome::Pending)=>Ok(true),
            Ok(vm::linux::Outcome::Refused(error))=>Err((false,error as i64)),
            Ok(vm::linux::Outcome::Complete(address))=>{
                // Linux unmap/protect return 0; the source-port Memory receipt
                // binds the exact completed range address, not Linux's scalar.
                message[21]=if message[22]==0 {address} else {message[19]}; Ok(false)
            }
            Err(linux_vm::Error::Again)=>Ok(true),
            Err(error)=>Err((self.runtime_vm_call(space,|view|Ok(view.linux_request_retained(key))).unwrap_or(true),error as i64)),
        }
    }
    pub(super) fn native_owner_call(&mut self, context: &mut user::Context,
        captured_root: u64, deadline_ns: u64,
    ) -> Option<RunState> {
        if context.regs[8] != 29 || context.regs[0] != ENDPOINT { return None; }
        if !self.runtime_authenticate(captured_root) || context.esr != 0x5600_0000
            || !is_live_epoch(self.runtime_current_actor().generation)
        {
            return Some(RunState::Exited);
        }
        #[cfg(feature = "v0303-dynamic-thread-trial")]
        if self.runtime_is_child() {
            // Do not transfer the root's FILE/VM/JIT endpoint to a worker.
            context.regs[0] = (-13i64) as u64;
            return Some(RunState::Runnable);
        }
        if context.regs[1] != IOCTL { context.regs[0] = (-25i64) as u64; return Some(RunState::Runnable); }
        if self.native_owner.pending.is_some() {
            context.regs[0] = (-11i64) as u64; return Some(RunState::Runnable);
        }
        let mut message = [0u64; WORDS];
        let space = self.runtime_current_space();
        let input = self.runtime_copy_in(context.regs[2], bytes_mut(&mut message));
        let output = self.runtime_validate_write(space,context.regs[2],BYTES);
        if matches!(input,Err(RuntimeError::Rejected(code)) if code != -11)
            || matches!(output,Err(RuntimeError::Rejected(code)) if code != -11) {
            context.regs[0] = (-14i64) as u64; return Some(RunState::Runnable);
        }
        if input.is_err() || output.is_err() {
            return self.owner_retain_input(context,captured_root,&message,input.is_ok());
        }
        self.owner_accept_message(context,captured_root,deadline_ns,&mut message)
    }
    fn owner_retain_input(&mut self,context:&mut user::Context,captured_root:u64,
        message:&Message,input_copied:bool,
    )->Option<RunState>{
        let actor=self.runtime_current_actor();let session=self.runtime_session_id();
        #[cfg(feature="v0303-group-arena-trial")]
        let caller=self.runtime_current_context_key();
        self.native_owner.pending=Some(Pending{message:*message,actor,root:captured_root,
            vm_key:0,space:None,session,
            #[cfg(feature="v0303-group-arena-trial")] caller,
            accepted:false,input_copied,completed:false,
            context:core::mem::replace(context,user::Context::empty())});
        Some(RunState::Blocked)
    }
    fn owner_accept_message(&mut self,context:&mut user::Context,captured_root:u64,
        deadline_ns:u64,message:&mut Message,
    )->Option<RunState>{
        let space=self.runtime_current_space();
        let actor = self.runtime_current_actor();
        let slot = self.runtime_replay_slot(actor).unwrap_or_else(||fatal(BUSINESS_FAULT));
        let session = self.runtime_session_id();
        if self.native_owner.last_session[slot] != session || self.native_owner.actors[slot]!=Some(actor) {
            self.native_owner.last_request[slot] = 0;
            self.native_owner.last_session[slot] = session;
            self.native_owner.actors[slot] = Some(actor);
        }
        if message[0] != MAGIC || message[1] != 1 || !(1..=10).contains(&message[2])
            || message[3] == 0 || message[3] <= self.native_owner.last_request[slot]
            || message[13] != 0 || message[14] != 0 || message[21] != 0
            || message[15] > (BYTES - PAYLOAD) as u64 || message[29..32] != [0;3]
            || (message[2] != 3 && message[15] != 0)
            || (message[2] != 1 && !self.owner_message_authenticated(message))
        {
            failure(message, false, -22);
            context.regs[0] = self.owner_copy_out(context.regs[2], message).map_or(-14i64, |_|0) as u64;
            return Some(RunState::Runnable);
        }
        // Validate the original space before accepting its replay frontier or
        // allocating a VM request. None is minted only for the exact legacy
        // fixed child; registered fork/arena processes always retain Some(key).
        let space_key=match self.runtime_endpoint_space(space) {
            Ok(key)=>key,
            Err(RuntimeError::Retained | RuntimeError::Rejected(-11))=>{
                return self.owner_retain_input(context,captured_root,message,true);
            }
            Err(error)=>{
                context.regs[0]=match error {RuntimeError::Retained=>-11,RuntimeError::Rejected(code)=>code} as u64;
                return Some(RunState::Runnable);
            }
        };
        self.native_owner.last_request[slot] = message[3];
        let vm_key = if message[2] == 10 {
            match self.runtime_linux_mut().allocate_vm_request_id() {
                Ok(key) => key,
                Err(error) => {
                    failure(message, false, error as i64);
                    context.regs[0] = self.owner_copy_out(context.regs[2], message).map_or(-14i64, |_|0) as u64;
                    return Some(RunState::Runnable);
                }
            }
        } else { 0 };
        #[cfg(feature="v0303-group-arena-trial")]
        let caller=self.runtime_current_context_key();
        // The image endpoint already copied and authenticated one full page
        // and sampled resident state. Begin the page-table walk on a fresh
        // paid turn with the same request, context and address-space identity.
        // The first JIT object may still need real frames. Unmap,
        // protect, discard and decommit can require a complete PTE image.
        // Reuse the saved VM key even when reply delivery later blocks.
        let execution = if cfg!(feature = "v0303-browser-image-trial")
            && (matches!(message[2], 4 | 5 | 7..=9)
                || (message[2] == 10 && matches!(message[22], 1..=5)))
        {
            Ok(true)
        } else {
            self.owner_execute(message, context, vm_key, deadline_ns)
        };
        match execution {
            Ok(true) | Err((true, _)) => {
                self.native_owner.pending = Some(Pending { message:*message, actor, root: captured_root,
                    vm_key, space:space_key,session,
                    #[cfg(feature="v0303-group-arena-trial")] caller,
                    accepted:true,input_copied:true,completed:false,
                    context: core::mem::replace(context, user::Context::empty()) });
                Some(RunState::Blocked)
            }
            result => {
                if let Err((retained, code)) = result { failure(message, retained, code); }
                self.owner_message_session(message);
                let copied = self.owner_copy_out(context.regs[2], message);
                self.owner_jit_reply_delivered(message, &copied);
                if copied.is_err() {
                    self.native_owner.pending=Some(Pending {message:*message,actor,root:captured_root,vm_key,
                        space:space_key,session,
                        #[cfg(feature="v0303-group-arena-trial")] caller,
                        accepted:true,input_copied:true,completed:true,
                        context:core::mem::replace(context,user::Context::empty())});
                    return Some(RunState::Blocked);
                }
                if copied.is_ok() && message[2] == 3 && message[13] == 0 {
                    if self.runtime_release_child(message[3]).is_err() {
                        self.native_owner.pending = Some(Pending {message:*message, actor, root:captured_root,
                            vm_key, space:space_key,session,
                            #[cfg(feature="v0303-group-arena-trial")] caller,
                            accepted:true,input_copied:true,completed:true,
                            context:core::mem::replace(context,user::Context::empty())});
                        return Some(RunState::Blocked);
                    }
                }
                context.regs[0] = copied.map_or(-14i64, |_|0) as u64;
                Some(RunState::Runnable)
            }
        }
    }
}

#[cfg(feature="v0303-group-arena-trial")]
impl Group {
    /// All AS and D02 effects have drained before dead endpoint custody drops.
    pub(super) fn native_owner_shutdown_complete(&mut self)->bool{
        if let Some(pending)=self.native_owner.pending.as_ref(){
            if let Some(key)=self.runtime_context_key(ObjectKey{id:pending.actor.id,generation:pending.actor.generation}){
                if self.runtime_context_live(key)||self.runtime_context_closing(key){return false;}
            }
        }
        self.native_owner.pending=None;true
    }
}

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
impl Group {
    /// Only physical/D02/FD completion discharges an accepted request's saved
    /// message and stopped context. Endpoint timeout supplies no such proof.
    pub(super) fn native_owner_fork_shutdown_complete(&mut self) -> bool {
        if !self.runtime_fork_effects_retired() { return false; }
        self.native_owner.pending = None;
        true
    }
}

#[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
impl Group {
    pub(super) fn native_owner_legacy_shutdown_complete(&mut self) -> bool {
        if !self.runtime_legacy_effects_retired() { return false; }
        self.native_owner.pending = None;
        true
    }
}
