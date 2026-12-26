//! Identity and lifecycle records selected under the Group metadata guard.
//! A physical slot is never an identity. Boot/D01 generation, process/context
//! incarnation and address-space incarnation remain separate domains.
use super::super::vm::AddressSpaceKey;
use super::{Identity, RuntimeError};

pub(in super::super) const SLOTS: usize = 3;
static PUBLISHED_ACTORS:[core::sync::atomic::AtomicU64;SLOTS]=[const{core::sync::atomic::AtomicU64::new(0)};SLOTS];
static PUBLISHED_EPOCHS:[core::sync::atomic::AtomicU64;SLOTS]=[const{core::sync::atomic::AtomicU64::new(0)};SLOTS];
#[used]
#[unsafe(export_name="V0303_NATIVE_ARENA_REPORT")]
static ARENA_REPORT:[core::sync::atomic::AtomicU64;16]=[const{core::sync::atomic::AtomicU64::new(0)};16];
// Optional observation only: one bounded row per Context incarnation, plus
// the retained constructor. This never participates in admission or verdicts.
const PROGRESS_MAGIC:u64=0x4359584152504731;
const PROGRESS_WORDS:usize=8+16+SLOTS*16+1;
#[used]
#[unsafe(export_name="V0303_NATIVE_ARENA_PROGRESS_DIAGNOSTIC")]
static ARENA_PROGRESS:[core::sync::atomic::AtomicU64;PROGRESS_WORDS]=[const{core::sync::atomic::AtomicU64::new(0)};PROGRESS_WORDS];
fn arena_observe(index:usize,value:u64){ARENA_REPORT[index].store(value,Ordering::Release);}
pub(super) fn initialize_report(epoch:u64){arena_observe(0,0x4359584152454e31);arena_observe(1,1);arena_observe(2,1);arena_observe(15,epoch);}
pub(super) const PUBLICATION_BYTES:usize=core::mem::size_of_val(&ARENA_REPORT)+core::mem::size_of_val(&ARENA_PROGRESS)+core::mem::size_of_val(&PUBLISHED_ACTORS)+core::mem::size_of_val(&PUBLISHED_EPOCHS);
pub(super) fn published_actor(actor:Identity)->bool{
    actor.valid()&&PUBLISHED_ACTORS.iter().enumerate().any(|(slot,value)|{
        let id=value.load(Ordering::Acquire);
        id==actor.id&&PUBLISHED_EPOCHS[slot].load(Ordering::Acquire)==actor.generation&&value.load(Ordering::Acquire)==id
    })
}
pub(super) fn publish_actor(slot:usize,actor:Identity){
    PUBLISHED_EPOCHS[slot].store(actor.generation,Ordering::Relaxed);
    PUBLISHED_ACTORS[slot].store(actor.id,Ordering::Release);
}
fn unpublish_actor(slot:usize,actor:Identity){
    PUBLISHED_ACTORS[slot].compare_exchange(actor.id,0,Ordering::AcqRel,Ordering::Acquire).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct ProcessKey { slot: u16, generation: u64 }
impl ProcessKey {
    pub(in super::super) const fn slot(self) -> usize { self.slot as usize }
    pub(in super::super) const fn generation(self) -> u64 { self.generation }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct ContextKey { slot: u16, generation: u64 }
impl ContextKey {
    pub(in super::super) const fn slot(self) -> usize { self.slot as usize }
    pub(in super::super) const fn generation(self) -> u64 { self.generation }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) enum Phase { Vacant, Reserved, Prepared, Live, Closing, Zombie }

pub(in super::super) struct ProcessRecord {
    generation: u64,
    key: Option<ProcessKey>,
    actor: Identity,
    parent: Option<ProcessKey>,
    space: Option<AddressSpaceKey>,
    role: u8,
    phase: Phase,
    exit_code: i32,
    reaped: bool,
    // A copied status is not yet the original parent's committed wait reply.
    wait_recipient: Option<ContextKey>,
    wait_committed: bool,
    // Non-spendable admission projection of successful D02 history acks.
    // This actor's exec session cannot reset it; only a new Process identity can.
    spawn_frontier: u64,
}

impl ProcessRecord {
    pub(in super::super) const fn empty() -> Self {
        Self { generation: 0, key: None, actor: Identity { id: 0, generation: 0 },
            parent: None, space: None, role: 0, phase: Phase::Vacant, exit_code: 0, reaped: false,
            wait_recipient: None, wait_committed: false, spawn_frontier: 0 }
    }

    pub(in super::super) fn reserve(&mut self, slot: usize, actor: Identity, parent: Option<ProcessKey>,
        role: u8) -> Result<ProcessKey, RuntimeError> {
        if slot >= SLOTS || !actor.valid() || role > 4 || self.phase != Phase::Vacant {
            return Err(RuntimeError::Rejected(-11));
        }
        let generation = self.generation.checked_add(1).ok_or(RuntimeError::Rejected(-12))?;
        let key = ProcessKey { slot: slot as u16, generation };
        self.generation = generation;
        self.key = Some(key); self.actor = actor; self.parent = parent; self.space = None;
        self.role = role; self.phase = Phase::Reserved; self.exit_code = 0; self.reaped = false;
        self.wait_recipient = None; self.wait_committed = false; self.spawn_frontier = 0;
        Ok(key)
    }

    pub(in super::super) fn matches(&self, key: ProcessKey) -> bool {
        self.key == Some(key) && self.phase != Phase::Vacant
    }
    pub(in super::super) fn key(&self) -> Option<ProcessKey> { self.key }
    pub(in super::super) fn actor(&self) -> Identity { self.actor }
    pub(in super::super) fn parent(&self) -> Option<ProcessKey> { self.parent }
    pub(in super::super) fn space(&self) -> Option<AddressSpaceKey> { self.space }
    pub(in super::super) fn role(&self) -> u8 { self.role }
    pub(in super::super) fn phase(&self) -> Phase { self.phase }

    pub(in super::super) fn attach_space(&mut self, key: ProcessKey, space: AddressSpaceKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Reserved || self.space.is_some() {
            return Err(RuntimeError::Retained);
        }
        self.space = Some(space); self.phase = Phase::Prepared; Ok(())
    }

    /// The Group calls this only after native registration publication, FD
    /// installation, endpoint binding and the original D02 Created receipt.
    pub(in super::super) fn publish(&mut self, key: ProcessKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Prepared || self.space.is_none() {
            return Err(RuntimeError::Retained);
        }
        self.phase = Phase::Live; Ok(())
    }

    pub(in super::super) fn close(&mut self, key: ProcessKey, code: i32) -> Result<(), RuntimeError> {
        if !self.matches(key) || matches!(self.phase, Phase::Vacant | Phase::Zombie) {
            return Err(RuntimeError::Rejected(-116));
        }
        if self.phase != Phase::Closing { self.exit_code = code; self.phase = Phase::Closing; }
        Ok(())
    }

    /// AS retirement is owned by VmPool/root finalization. The Group must
    /// consume their exact retirement receipts before clearing this link.
    pub(in super::super) fn retired(&mut self, key: ProcessKey, space: AddressSpaceKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Closing || self.space != Some(space) {
            return Err(RuntimeError::Retained);
        }
        self.space = None; self.phase = Phase::Zombie; Ok(())
    }

    pub(in super::super) fn terminal(&self, parent: ProcessKey) -> Option<i32> {
        (self.phase == Phase::Zombie && !self.reaped && self.parent == Some(parent)).then_some(self.exit_code)
    }

    pub(in super::super) fn reap(&mut self, key: ProcessKey, parent: ProcessKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.terminal(parent).is_none() { return Err(RuntimeError::Rejected(-10)); }
        self.reaped = true; Ok(())
    }

    fn reap_for_wait(&mut self,key:ProcessKey,parent:ProcessKey,recipient:ContextKey)->Result<(),RuntimeError>{
        self.reap(key,parent)?;
        self.wait_recipient=Some(recipient);self.wait_committed=false;Ok(())
    }

    fn allow_new_spawn(&self,key:ProcessKey,caller:Identity,request:u64)->Result<(),RuntimeError>{
        if !self.matches(key)||self.actor!=caller||self.phase!=Phase::Live{return Err(RuntimeError::Rejected(-116));}
        if request==0||request<=self.spawn_frontier{return Err(RuntimeError::Rejected(-116));}
        Ok(())
    }

    pub(in super::super) fn release(&mut self, key: ProcessKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Zombie || !self.reaped || self.space.is_some() {
            return Err(RuntimeError::Retained);
        }
        self.key = None; self.parent = None; self.phase = Phase::Vacant; Ok(())
    }

    pub(in super::super) fn abandon_unattached(&mut self, key: ProcessKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Reserved || self.space.is_some() {
            return Err(RuntimeError::Retained);
        }
        self.key = None; self.parent = None; self.phase = Phase::Vacant; Ok(())
    }
}

pub(in super::super) struct ContextRecord {
    generation: u64,
    key: Option<ContextKey>,
    actor: Identity,
    process: Option<ProcessKey>,
    phase: Phase,
    loaned: bool,
}

impl ContextRecord {
    pub(in super::super) const fn empty() -> Self {
        Self { generation: 0, key: None, actor: Identity { id: 0, generation: 0 },
            process: None, phase: Phase::Vacant, loaned: false }
    }

    pub(in super::super) fn reserve(&mut self, slot: usize, actor: Identity, process: ProcessKey) -> Result<ContextKey, RuntimeError> {
        if slot >= SLOTS || !actor.valid() || self.phase != Phase::Vacant {
            return Err(RuntimeError::Rejected(-11));
        }
        let generation = self.generation.checked_add(1).ok_or(RuntimeError::Rejected(-12))?;
        let key = ContextKey { slot: slot as u16, generation };
        self.generation = generation; self.key = Some(key); self.actor = actor;
        self.process = Some(process); self.phase = Phase::Prepared; self.loaned = false;
        Ok(key)
    }
    pub(in super::super) fn matches(&self, key: ContextKey) -> bool { self.key == Some(key) && self.phase != Phase::Vacant }
    pub(in super::super) fn key(&self) -> Option<ContextKey> { self.key }
    pub(in super::super) fn actor(&self) -> Identity { self.actor }
    pub(in super::super) fn process(&self) -> Option<ProcessKey> { self.process }
    pub(in super::super) fn phase(&self) -> Phase { self.phase }
    pub(in super::super) fn loaned(&self) -> bool { self.loaned }
    pub(in super::super) fn publish(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Prepared || self.loaned { return Err(RuntimeError::Retained); }
        self.phase = Phase::Live; Ok(())
    }
    pub(in super::super) fn lend(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || !matches!(self.phase, Phase::Live | Phase::Closing) || self.loaned {
            return Err(RuntimeError::Retained);
        }
        self.loaned = true; Ok(())
    }
    pub(in super::super) fn return_loan(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || !self.loaned { return Err(RuntimeError::Rejected(-116)); }
        self.loaned = false; Ok(())
    }
    pub(in super::super) fn close(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase == Phase::Zombie { return Err(RuntimeError::Rejected(-116)); }
        // Closing never fabricates the return of an already lent Context.
        self.phase = Phase::Closing; Ok(())
    }
    pub(in super::super) fn retired(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Closing || self.loaned { return Err(RuntimeError::Retained); }
        self.phase = Phase::Zombie; Ok(())
    }
    pub(in super::super) fn release(&mut self, key: ContextKey) -> Result<(), RuntimeError> {
        if !self.matches(key) || self.phase != Phase::Zombie || self.loaned { return Err(RuntimeError::Retained); }
        self.key = None; self.process = None; self.phase = Phase::Vacant; Ok(())
    }
}

use super::*;
use super::super::managed_roots::RootLease;
use super::super::super::super::frames::with_business_ledger;

#[derive(Clone, Copy, Eq, PartialEq)]
enum ConstructionPhase {
    Root,
    Install,
    #[cfg(feature = "v0303-native-ipc-trial")]
    ImportPage,
    Memory,
    Admit,
    Ready,
    Abort,
}

/// One finite constructor owns all unpublished resources and the original
/// endpoint request. A busy constructor rejects a different caller before it
/// accepts another request; it never overwrites an existing D02 ticket.
pub(in super::super) struct Construction {
    caller: ContextKey,
    parent: ProcessKey,
    source: AddressSpaceKey,
    process: ProcessKey,
    context: ContextKey,
    destination: AddressSpaceKey,
    actor: Identity,
    request: u64,
    digest: [u8; 32],
    role: u8,
    fork: bool,
    reservation: Option<owner_context::RuntimeReservation>,
    lease: Option<RootLease>,
    prepared: Option<owner_context::PreparedRegistration>,
    registration: Option<owner_context::Registration>,
    charge: Option<vm::RootDataCharge>,
    phase: ConstructionPhase,
    page: usize,
    pending: Option<d02::Request>,
    admission: Option<Admission>,
    receipt: Option<ChildReceipt>,
    failure: i64,
}

/// An accepted constructor retains its request until either publication or
/// complete rollback. A temporary copy failure is not an endpoint receipt.
fn construction_response(txn:&mut Construction,result:Result<u64,RuntimeError>,reclaimed:bool)
    ->Result<u64,RuntimeError>{
    match result{
        Err(RuntimeError::Rejected(code)) if txn.phase==ConstructionPhase::Abort&&reclaimed=>Err(RuntimeError::Rejected(code)),
        Err(RuntimeError::Rejected(code))=>{
            if txn.phase!=ConstructionPhase::Abort&&code != -11{
                txn.failure=code;txn.phase=ConstructionPhase::Abort;
            }
            Err(RuntimeError::Retained)
        },
        other=>other,
    }
}

impl Group {
    /// Group serialization is the sole writer. Read existing retained records
    /// directly; diagnostics must not reopen a VM, acquire authority or make a
    /// failed/cancelled construction fatal. Sequence markers reject torn reads.
    pub(in super::super) fn runtime_observe_arena_progress(&self,key:ContextKey,context:&user::Context){
        let Some(row)=self.runtime.contexts.get(key.slot())else{return;};
        if !row.record.matches(key){return;}
        let Some(process_key)=row.record.process()else{return;};
        let Some(process)=self.runtime.processes.get(process_key.slot())else{return;};
        if !process.record.matches(process_key)||process.record.actor()!=row.record.actor(){return;}
        let actor=row.record.actor();let at=now_ns();
        let sequence=ARENA_PROGRESS[2].load(Ordering::Relaxed).wrapping_add(2)&!1;
        ARENA_PROGRESS[0].store(0,Ordering::Release);
        ARENA_PROGRESS[2].store(sequence.wrapping_sub(1),Ordering::Release);
        ARENA_PROGRESS[1].store(1,Ordering::Relaxed);
        for (slot,value) in ARENA_PROGRESS[3..8].iter().zip([key.slot() as u64,key.generation(),at,u64::from(self.runtime.constructor.is_some()),0]){
            slot.store(value,Ordering::Relaxed);
        }
        let mut construction=[0u64;16];
        if let Some(txn)=self.runtime.constructor.as_ref(){
            let flags=u64::from(txn.reservation.is_some())|(u64::from(txn.lease.is_some())<<1)
                |(u64::from(txn.prepared.is_some())<<2)|(u64::from(txn.registration.is_some())<<3)
                |(u64::from(txn.charge.is_some())<<4)|(u64::from(txn.pending.is_some())<<5)
                |(u64::from(txn.admission.is_some())<<6)|(u64::from(txn.receipt.is_some())<<7)|(u64::from(txn.fork)<<8);
            construction=[txn.caller.slot() as u64,txn.caller.generation(),txn.process.slot() as u64,txn.process.generation(),
                txn.actor.id,txn.actor.generation,txn.request,txn.phase as u64,txn.page as u64,txn.failure as u64,flags,
                txn.source.slot() as u64,txn.source.generation(),txn.destination.slot() as u64,txn.destination.generation(),txn.context.slot() as u64];
        }
        for (slot,value) in ARENA_PROGRESS[8..24].iter().zip(construction){slot.store(value,Ordering::Relaxed);}
        let start=24+key.slot()*16;
        if ARENA_PROGRESS[start].load(Ordering::Relaxed)!=key.generation()
            ||ARENA_PROGRESS[start+1].load(Ordering::Relaxed)!=actor.id
            ||ARENA_PROGRESS[start+2].load(Ordering::Relaxed)!=actor.generation{
            for value in &ARENA_PROGRESS[start..start+16]{value.store(0,Ordering::Relaxed);}
        }
        let linux_pending=if process_key.slot()==0{self.linux.pending()}
            else{process.linux.as_ref().is_some_and(|linux|linux.pending())};
        let flags=u64::from(row.record.loaned())|(u64::from(linux_pending)<<1)|(u64::from(row.exit_pending)<<2)
            |(u64::from(row.forced_exit.is_some())<<3)|(u64::from(row.signal_resume)<<4)
            |(u64::from(row.signal_stopped)<<5)|(u64::from(self.native_owner_pending(actor))<<6)
            |(u64::from(row.pipe_operation.is_some())<<7)|(u64::from(row.wake_result.is_some())<<8);
        let wait=match row.wait{None=>0,Some(Wait::Futex{..})=>1,Some(Wait::Pipe)=>2,Some(Wait::Child{..})=>3,Some(Wait::ArenaChild{..})=>4,
            #[cfg(feature="v0303-native-ipc-trial")]
            Some(Wait::Poll)=>5};
        let state=[key.generation(),actor.id,actor.generation,process_key.slot() as u64,process_key.generation(),
            row.record.phase() as u64,process.record.phase() as u64,flags,wait];
        for (slot,value) in ARENA_PROGRESS[start..start+9].iter().zip(state){slot.store(value,Ordering::Relaxed);}
        // A Pending Linux call temporarily owns the stopped Context. Preserve
        // its last actual trap instead of replacing it with the empty loan.
        if context.pc!=0{
            for (slot,value) in ARENA_PROGRESS[start+9..start+14].iter().zip([context.regs[8],context.regs[19],context.pc,context.esr,context.far]){
                slot.store(value,Ordering::Relaxed);
            }
        }
        ARENA_PROGRESS[start+14].store(self.parallel_faults.get(key.slot()).copied().flatten().unwrap_or(0),Ordering::Relaxed);
        ARENA_PROGRESS[start+15].store(at,Ordering::Relaxed);
        ARENA_PROGRESS[PROGRESS_WORDS-1].store(sequence,Ordering::Release);
        ARENA_PROGRESS[2].store(sequence,Ordering::Release);
        ARENA_PROGRESS[0].store(PROGRESS_MAGIC,Ordering::Release);
    }

    pub(in super::super) fn runtime_arena(&self) -> bool {
        self.runtime.profile.is_some_and(|profile| profile.group_policy().is_some())
    }

    /// Validate the complete relationship before exposing any record. Slot
    /// bounds only locate storage; both process and AS incarnations authorize.
    pub(super) fn runtime_checked_context(&self, index: usize) -> Option<&ContextRecord> {
        let record = &self.runtime.contexts.get(index)?.record;
        let key = record.key()?;
        if key.slot() != index || !record.matches(key) { return None; }
        let process_key = record.process()?;
        let process = &self.runtime.processes.get(process_key.slot())?.record;
        if !process.matches(process_key) || process.actor() != record.actor() { return None; }
        if let Some(as_key) = process.space() {
            let space = self.vm.space(as_key).ok()?;
            if space.actor != process.actor() || self.vm.key_for_space(space).ok()? != as_key { return None; }
        } else if !matches!(process.phase(), Phase::Reserved | Phase::Zombie) { return None; }
        Some(record)
    }

    pub(super) fn runtime_selected_context(&self) -> &ContextRuntime {
        let key = self.runtime.current_key.unwrap_or_else(|| fatal(BUSINESS_FAULT));
        let record = self.runtime_checked_context(key.slot()).unwrap_or_else(|| fatal(BUSINESS_FAULT));
        if !record.matches(key) || self.runtime.current != key.slot() { fatal(BUSINESS_FAULT); }
        &self.runtime.contexts[key.slot()]
    }
    pub(super) fn runtime_selected_process(&self) -> &ProcessRuntime {
        let key = self.runtime_selected_context().record.process().unwrap_or_else(|| fatal(BUSINESS_FAULT));
        &self.runtime.processes[key.slot()]
    }
    pub(in super::super) fn runtime_context_key(&self, actor: ObjectKey) -> Option<ContextKey> {
        if !self.runtime_arena() { return None; }
        self.runtime.contexts.iter().enumerate().find_map(|(index,_)| {
            let record = self.runtime_checked_context(index)?;
            let identity = record.actor();
            (identity.id == actor.id && identity.generation == actor.generation).then(|| record.key()).flatten()
        })
    }
    pub(in super::super) fn runtime_select_key(&mut self, key: ContextKey, entering: usize) -> Result<(), RuntimeError> {
        let record = self.runtime_checked_context(key.slot()).ok_or(RuntimeError::Rejected(-116))?;
        if !record.matches(key) || !matches!(record.phase(), Phase::Live | Phase::Closing) {
            return Err(RuntimeError::Rejected(-116));
        }
        self.runtime.current_key = Some(key);
        self.runtime.current = key.slot();
        self.runtime.entering = entering;
        Ok(())
    }
    pub(in super::super) fn runtime_clear_selection(&mut self) {
        self.runtime.current_key = None;
        self.runtime.entering = 0;
    }
    pub(in super::super) fn runtime_context_actor(&self, key: ContextKey) -> Result<Identity, RuntimeError> {
        let record = self.runtime_checked_context(key.slot()).ok_or(RuntimeError::Rejected(-116))?;
        if !record.matches(key) { return Err(RuntimeError::Rejected(-116)); }
        Ok(record.actor())
    }
    pub(in super::super) fn runtime_context_space(&self, key: ContextKey) -> Result<Space, RuntimeError> {
        let record = self.runtime_checked_context(key.slot()).ok_or(RuntimeError::Rejected(-116))?;
        if !record.matches(key) { return Err(RuntimeError::Rejected(-116)); }
        let process = &self.runtime.processes[record.process().unwrap().slot()].record;
        let as_key = process.space().ok_or(RuntimeError::Rejected(-116))?;
        self.vm.space(as_key).map_err(RuntimeError::from)
    }
    pub(in super::super) fn runtime_context_live(&self, key: ContextKey) -> bool {
        self.runtime_checked_context(key.slot()).is_some_and(|context| {
            context.matches(key) && context.phase()==Phase::Live
                && self.runtime.processes[context.process().unwrap().slot()].record.phase()==Phase::Live
        })
    }
    pub(in super::super) fn runtime_context_closing(&self, key: ContextKey) -> bool {
        self.runtime_checked_context(key.slot()).is_some_and(|context| context.matches(key) && context.phase()==Phase::Closing)
    }
    pub(in super::super) fn runtime_install_root_context(&mut self, source: &mut user::Context) -> Result<(), RuntimeError> {
        let context = &mut self.runtime.contexts[0];
        let key = context.record.key().ok_or(RuntimeError::Rejected(-116))?;
        if context.record.actor()!=self.owner.actor || context.record.phase()!=Phase::Live
            || context.record.loaned() || context.saved.is_some() || key.slot()!=0 {
            return Err(RuntimeError::Rejected(-17));
        }
        context.saved = Some(core::mem::replace(source,user::Context::empty()));
        Ok(())
    }
    pub(in super::super) fn runtime_take_context(&mut self, key: ContextKey) -> Result<user::Context, RuntimeError> {
        let record = self.runtime_checked_context(key.slot()).ok_or(RuntimeError::Rejected(-116))?;
        if !record.matches(key) || self.runtime.contexts[key.slot()].saved.is_none() { return Err(RuntimeError::Retained); }
        self.runtime.contexts[key.slot()].record.lend(key)?;
        Ok(self.runtime.contexts[key.slot()].saved.take().unwrap())
    }
    pub(in super::super) fn runtime_return_context(&mut self, key: ContextKey, context: user::Context)
        -> Result<(), (user::Context, RuntimeError)> {
        let Some(row) = self.runtime.contexts.get_mut(key.slot()) else { return Err((context,RuntimeError::Rejected(-116))); };
        if !row.record.matches(key) || !row.record.loaned() || row.saved.is_some() {
            return Err((context,RuntimeError::Rejected(-116)));
        }
        if let Err(error)=row.record.return_loan(key) { return Err((context,error)); }
        row.saved = Some(context);
        Ok(())
    }
    pub(super) fn runtime_arena_authenticate(&self, root: u64) -> bool {
        // The Group guard holds the entire selection stable. Check the
        // context/process/VM incarnations together once on each EL0 turn.
        let Some(key) = self.runtime.current_key else { return false };
        let Some(record) = self.runtime_checked_context(key.slot()) else { return false };
        if key.slot() != self.runtime.current || !record.matches(key) || record.phase() != Phase::Live {
            return false;
        }
        let Some(process_key) = record.process() else { return false };
        let process = &self.runtime.processes[process_key.slot()];
        let (Some(space_key), Some(sandbox)) = (process.record.space(), process.sandbox) else { return false };
        let Ok(space) = self.vm.space(space_key) else { return false };
        let profile = self.runtime_profile();
        if process.record.phase() != Phase::Live || process.record.role() != sandbox.role
            || !sandbox.authentic(profile, space.actor, root)
        {
            return false;
        }
        // A busy scheduler can leave a live record with an unpublished birth.
        // Only the signed initial process has no constructor receipt.
        let linux = match (process.record.parent(), self.runtime.contexts[key.slot()].birth.as_ref()) {
            (None, None) if process_key.slot() == 0 && space.actor == self.owner.actor
                && sandbox.role == profile.initial_role() => &self.linux,
            (Some(_), Some(birth)) if process_key.slot() != 0 && birth.released && !birth.reaped
                && birth.sandbox == sandbox && birth.role == sandbox.role => {
                let Some(linux) = process.linux.as_ref() else { return false };
                linux
            }
            _ => return false,
        };
        linux.authenticate_stop(space, root)
    }
    pub(in super::super) fn runtime_context_object(&self, key: ContextKey) -> Result<ObjectKey,RuntimeError> {
        let actor=self.runtime_context_actor(key)?;
        Ok(ObjectKey { id: actor.id, generation: actor.generation })
    }
}

impl ContextRecord {
    fn abandon_prepared(&mut self,key:ContextKey)->Result<(),RuntimeError>{
        if !self.matches(key)||self.phase!=Phase::Prepared||self.loaned{return Err(RuntimeError::Retained);}
        self.key=None;self.process=None;self.phase=Phase::Vacant;Ok(())
    }
}

impl Group {
    /// Replay the one original constructor before applying the admission
    /// projection to a new request. This check has no actor/VM/FD effect.
    fn runtime_arena_replay_or_admit(&self,caller:ContextKey,parent:ProcessKey,actor:Identity,
        request:u64,digest:[u8;32])->Result<bool,RuntimeError>{
        let parent_record=&self.runtime.processes.get(parent.slot()).ok_or(RuntimeError::Rejected(-116))?.record;
        if !parent_record.matches(parent)||parent_record.actor()!=actor{return Err(RuntimeError::Rejected(-116));}
        if let Some(txn)=self.runtime.constructor.as_ref(){
            if txn.caller!=caller||txn.parent!=parent||txn.request!=request||txn.digest!=digest{
                return Err(RuntimeError::Rejected(-11));
            }
            return Ok(true);
        }
        parent_record.allow_new_spawn(parent,actor,request)?;
        Ok(false)
    }

    pub(super) fn runtime_arena_launch(&mut self,role:u8,fork:bool,request:u64,arguments:&[&[u8]],
        descriptors:&[Descriptor],source_context:&user::Context)->Result<u64,RuntimeError>{
        let caller=self.runtime.current_key.ok_or(RuntimeError::Rejected(-13))?;
        let source_space=self.runtime_current_space();
        if !self.runtime_authenticate(source_space.root()|u64::from(source_space.asid)<<48)
            || !self.runtime_context_live(caller){return Err(RuntimeError::Rejected(-13));}
        let profile=self.runtime_profile();
        let policy=profile.group_policy().ok_or(RuntimeError::Rejected(-13))?;
        let parent=self.runtime_selected_context().record.process().ok_or(RuntimeError::Rejected(-116))?;
        let caller_role=policy.role(self.runtime_role()).ok_or(RuntimeError::Rejected(-13))?;
        let child_role=policy.role(role).ok_or(RuntimeError::Rejected(-13))?;
        if request==0||!caller_role.allows_child(role,fork)||descriptors.len()>usize::from(child_role.max_fds())
            || !is_live_epoch(source_space.actor.generation)||recovery::audit_degraded(){
            return Err(if self.runtime.constructor.is_some(){RuntimeError::Retained}else{RuntimeError::Rejected(-13)});
        }
        let table=parent.slot();
        let mut hash=Sha256::new();
        hash.update(source_space.actor.id.to_le_bytes());hash.update(source_space.actor.generation.to_le_bytes());
        hash.update(parent.generation().to_le_bytes());hash.update(self.runtime_session_id().to_le_bytes());
        hash.update(request.to_le_bytes());hash.update([role,u8::from(fork)]);
        for argument in arguments{hash.update((argument.len() as u64).to_le_bytes());hash.update(argument);}
        let mut mappings=[Mapping{source:0,destination:0,description:0};MAX_DESCRIPTORS];let mut mapped=0;
        for descriptor in descriptors{
            hash.update(descriptor.source.to_le_bytes());hash.update(descriptor.destination.to_le_bytes());
            hash.update(descriptor.kind.to_le_bytes());hash.update(descriptor.region_offset.to_le_bytes());
            hash.update(descriptor.region_bytes.to_le_bytes());hash.update([u8::from(descriptor.whole_file)]);
            if descriptor.kind>4||!descriptor.whole_file||descriptor.region_offset!=0||descriptor.region_bytes!=0{
                return Err(RuntimeError::Rejected(-38));
            }
            let identity=self.runtime.processes[table].descriptors.as_ref().ok_or(RuntimeError::Rejected(-9))?.identity(descriptor.source)?;
            hash.update(identity.to_le_bytes());
            if descriptor.kind==4{continue;}
            let destination=if fork||descriptor.kind!=0{descriptor.source}else{i32::try_from(descriptor.destination).map_err(|_|RuntimeError::Rejected(-9))?};
            if !(0..i32::from(child_role.max_fds())).contains(&destination){return Err(RuntimeError::Rejected(-9));}
            mappings[mapped]=Mapping{source:descriptor.source,destination,description:identity};mapped+=1;
        }
        let digest:[u8;32]=hash.finalize().into();
        if !self.runtime_arena_replay_or_admit(caller,parent,source_space.actor,request,digest)?{
            // An existing constructor above keeps its exact old request even
            // if another acknowledged result advanced this caller's frontier.
            // New closed IDs cannot allocate an actor, root, FD or VM effect.
            if self.runtime.processes.iter().filter(|p|p.record.phase()!=Phase::Vacant).count()>=usize::from(profile.max_processes())
                || self.runtime.contexts.iter().filter(|c|c.record.phase()!=Phase::Vacant).count()>=usize::from(profile.max_contexts())
                || self.runtime.processes.iter().filter(|p|p.record.phase()!=Phase::Vacant&&p.record.role()==role).count()>=usize::from(child_role.max_processes()) {
                return Err(RuntimeError::Rejected(-11));
            }
            let process_slot=self.runtime.processes.iter().position(|p|p.record.phase()==Phase::Vacant).ok_or(RuntimeError::Rejected(-11))?;
            let context_slot=self.runtime.contexts.iter().position(|c|c.record.phase()==Phase::Vacant).ok_or(RuntimeError::Rejected(-11))?;
            let id=self.runtime.next_actor;
            let next=id.checked_add(1).filter(|id|*id<=CHILD_ID+CHILD_LIFETIMES&&*id<u64::from(self.grant.group_id)).ok_or(RuntimeError::Rejected(-11))?;
            let actor=Identity{id,generation:source_space.actor.generation};
            let source=self.vm.key_for_space(source_space).map_err(RuntimeError::from)?;
            let destination=self.vm.reserve_key().map_err(RuntimeError::from)?;
            let process=match self.runtime.processes[process_slot].record.reserve(process_slot,actor,Some(parent),role){
                Ok(key)=>key,Err(error)=>{self.vm.cancel_key(destination).unwrap_or_else(|_|fatal(BUSINESS_FAULT));return Err(error);}
            };
            let context=match self.runtime.contexts[context_slot].record.reserve(context_slot,actor,process){
                Ok(key)=>key,Err(error)=>{
                    self.runtime.processes[process_slot].record.abandon_unattached(process).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
                    self.vm.cancel_key(destination).unwrap_or_else(|_|fatal(BUSINESS_FAULT));return Err(error);
                }
            };
            self.runtime.next_actor=next;
            self.runtime.contexts[context_slot].saved=Some(clone_context(source_context));
            let mut txn=Construction{caller,parent,source,process,context,destination,actor,request,digest,role,fork,
                reservation:None,lease:None,prepared:None,registration:None,charge:None,phase:ConstructionPhase::Root,
                page:0,pending:None,admission:None,receipt:None,failure:-12};
            match self.runtime.processes[table].descriptors.as_ref().unwrap().prepare_child(actor.id as u32,&mappings[..mapped],fork){
                Ok(descriptors)=>{
                    self.runtime.processes[process_slot].descriptors=Some(descriptors);
                    if self.runtime.processes[process_slot].descriptors.as_mut().unwrap()
                        .restrict_fds(usize::from(child_role.max_fds())).is_err(){
                        txn.failure=-13;txn.phase=ConstructionPhase::Abort;
                    }
                },
                Err(error)=>{txn.failure=match RuntimeError::from(error){RuntimeError::Rejected(code)=>code,_=>-11};txn.phase=ConstructionPhase::Abort;}
            }
            self.runtime.processes[process_slot].actions=if fork{self.runtime.processes[table].actions.for_fork()}else{Actions::new()};
            self.runtime.contexts[context_slot].signals=if fork{self.runtime.contexts[caller.slot()].signals.for_fork()}else{Signals::new()};
            self.runtime.contexts[context_slot].altstack=if fork{self.runtime.contexts[caller.slot()].altstack}else{AltStack::DISABLED};
            self.runtime.constructor=Some(txn);count(3,1);
            return Err(RuntimeError::Retained);
        }
        let mut txn=self.runtime.constructor.take().unwrap();
        let result=self.runtime_construction_step(&mut txn,arguments);
        let reclaimed=self.runtime.processes[txn.process.slot()].record.phase()==Phase::Vacant;
        let result=construction_response(&mut txn,result,reclaimed);
        if matches!(result,Err(RuntimeError::Rejected(_)))&&txn.phase==ConstructionPhase::Abort
            &&self.runtime.processes[txn.process.slot()].record.phase()==Phase::Vacant{return result;}
        self.runtime.constructor=Some(txn);result
    }

    fn runtime_construction_step(&mut self,txn:&mut Construction,arguments:&[&[u8]])->Result<u64,RuntimeError>{
        if self.runtime.current_key!=Some(txn.caller)||!self.runtime.processes[txn.parent.slot()].record.matches(txn.parent)
            ||self.runtime.processes[txn.parent.slot()].record.space()!=Some(txn.source){return Err(RuntimeError::Retained);}
        let image=self.runtime.image.ok_or(RuntimeError::Retained)?;
        let layout=self.vm.space(txn.source).map_err(RuntimeError::from)?.layout;
        match txn.phase{
            ConstructionPhase::Root=>{
                if txn.reservation.is_none(){
                    txn.reservation=Some(owner_context::reserve_runtime(txn.actor,txn.actor.generation).map_err(|_|RuntimeError::Retained)?);
                }
                if txn.lease.is_none(){
                    if txn.charge.is_none(){
                        match self.vm.reserve_root_data(txn.destination,RootLease::data_pages()){
                            Ok(charge)=>txn.charge=Some(charge),
                            Err(error)=>{txn.failure=match RuntimeError::from(error){RuntimeError::Rejected(code)=>code,_=>-12};txn.phase=ConstructionPhase::Abort;return Err(RuntimeError::Retained);}
                        }
                    }
                    match RootLease::begin(txn.reservation.as_ref().unwrap(),txn.destination,layout,txn.charge.take().unwrap(),image){
                        Ok(lease)=>txn.lease=Some(lease),
                        Err((charge,_))=>{txn.charge=Some(charge);txn.phase=ConstructionPhase::Abort;return Err(RuntimeError::Retained);}
                    }
                }
                let prepared=with_business_ledger(|ledger|txn.lease.as_mut().unwrap().prepare_step(ledger,&image));
                if let Err(error)=prepared{self.runtime_admission_diagnostic(txn.request,0x200,4,error as u64);}
                match prepared{
                    Ok(true)=>txn.phase=ConstructionPhase::Install,
                    Ok(false)=>(),
                    Err(SvcError::Busy)=>(),
                    Err(_)=>{txn.failure=-12;txn.phase=ConstructionPhase::Abort;}
                }
                Err(RuntimeError::Retained)
            },
            ConstructionPhase::Install=>{
                if !self.runtime.processes[txn.process.slot()].record.matches(txn.process)||self.runtime.processes[txn.process.slot()].record.phase()!=Phase::Reserved||self.runtime.processes[txn.process.slot()].record.space().is_some(){return Err(RuntimeError::Retained);}
                let token=txn.lease.as_ref().unwrap().token().map_err(|_|RuntimeError::Retained)?;
                if txn.prepared.is_none(){
                    match owner_context::complete_runtime(txn.reservation.take().unwrap(),token){
                        Ok(prepared)=>txn.prepared=Some(prepared),
                        Err((reservation,_))=>{txn.reservation=Some(reservation);return Err(RuntimeError::Retained);}
                    }
                }
                let space=Space{actor:txn.actor,backing:core::ptr::null_mut(),layout,asid:token.asid(),tables:Some(RootProvenance::Managed(token))};
                let role=self.runtime_profile().group_policy().unwrap().role(txn.role).ok_or(RuntimeError::Rejected(-13))?;
                let package=self.runtime_linux().qualified_package();
                owner_context::with_prepared(txn.prepared.as_ref().unwrap(),||->Result<(),RuntimeError>{
                    // All fallible identity preparation precedes moving the
                    // canonical root lease into the pool.
                    let linux=linux_process::Process::new_child(package,space).map_err(|_|RuntimeError::Retained)?;
                    let sandbox=StaticSandbox::install(self.runtime_profile(),txn.actor,space.root()|u64::from(space.asid)<<48,
                        txn.role,role.memory_owner(),role.may_derive())?;
                    let registration=Registration::new(package,txn.actor,space.root()|u64::from(space.asid)<<48).map_err(|_|RuntimeError::Retained)?;
                    if !txn.fork{self.runtime.contexts[txn.context.slot()].saved=Some(txn.lease.as_ref().unwrap().initial_context(&image).map_err(|_|RuntimeError::Retained)?);}
                    self.runtime.contexts[txn.context.slot()].saved.as_mut().unwrap().regs[0]=0;
                    self.vm.install_space(txn.destination,space,None,&mut txn.lease,self.grant.owned_pages,
                        #[cfg(feature = "v0303-browser-runtime-trial")]
                        cyxia_kernel_core::security::memory::browser_layout::ProcessClass::for_runtime_role(txn.role)
                            .map_err(|_|RuntimeError::Rejected(-13))?,
                    ).map_err(RuntimeError::from)?;
                    self.runtime.processes[txn.process.slot()].record.attach_space(txn.process,txn.destination).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
                    self.runtime.processes[txn.process.slot()].linux=Some(linux);
                    self.runtime.processes[txn.process.slot()].sandbox=Some(sandbox);
                    self.runtime.contexts[txn.context.slot()].birth=Some(Child{mode:if txn.fork{Mode::Fork}else{Mode::Exec},role:txn.role,
                        registration,request:txn.request,digest:txn.digest,sandbox,released:false,reaped:false,tid_bytes:[0;2]});
                    Ok(())
                }).map_err(|_|RuntimeError::Retained)??;
                // The root has moved. Never replay Install or consume the
                // inherited descriptor ticket a second time.
                txn.phase=ConstructionPhase::Memory;
                #[cfg(feature="v0303-native-ipc-trial")]
                if txn.role == 2 && txn.fork {
                    match self.runtime_authorize_ipc_page(txn.request, txn.process, txn.destination) {
                        Ok(true) => txn.phase = ConstructionPhase::ImportPage,
                        Ok(false) => (),
                        Err(error) => {
                            txn.failure=match error {RuntimeError::Rejected(code)=>code,_=>-11};
                            txn.phase=ConstructionPhase::Abort;
                        }
                    }
                }
                Err(RuntimeError::Retained)
            },
            #[cfg(feature="v0303-native-ipc-trial")]
            ConstructionPhase::ImportPage => {
                match self.runtime_stage_ipc_page(
                    txn.request, txn.process, txn.destination, txn.prepared.as_ref().unwrap(),
                ) {
                    Ok(true) => txn.phase = ConstructionPhase::Memory,
                    // The ledger gate was busy. Yield without a partial Share.
                    Ok(false) => (),
                    Err(error) => {
                        txn.failure=match error {RuntimeError::Rejected(code)=>code,_=>-11};
                        txn.phase=ConstructionPhase::Abort;
                    }
                }
                Err(RuntimeError::Retained)
            },
            ConstructionPhase::Memory=>{
                if txn.fork{
                    // Destination metadata is authorized only by its Prepared
                    // token; source accesses independently activate its key.
                    let ready=self.vm.fork_start(txn.source,txn.destination,txn.request,txn.digest);
                    if let Err(error)=ready{self.runtime_admission_diagnostic(txn.request,0x220,3,error as i32 as i64 as u64);}
                    match ready{
                        Ok(true)=>(),Ok(false)=>return Err(RuntimeError::Retained),
                        Err(_) if self.vm.fork_pending(txn.source,txn.destination,txn.request,txn.digest)=>return Err(RuntimeError::Retained),
                        Err(error)=>{txn.failure=match RuntimeError::from(error){RuntimeError::Rejected(code)=>code,_=>-11};txn.phase=ConstructionPhase::Abort;return Err(RuntimeError::Retained);}
                    }
                    self.runtime_construction_copy(txn)?;
                    if txn.page<(IMAGE_BYTES+ROLE_STACK_BYTES)/PAGE{return Err(RuntimeError::Retained);}
                    let copied=self.vm.fork_copy_step_prepared(txn.source,txn.destination,txn.request,txn.digest,txn.prepared.as_ref().unwrap());
                    if !self.runtime_retain_vm_result(txn.request,0x222,copied)?{
                        return Err(RuntimeError::Retained);
                    }
                }else{
                    let space=self.vm.space(txn.destination).map_err(RuntimeError::from)?;
                    let entry=space.layout.image+image.entry;
                    let sp=owner_context::with_prepared(txn.prepared.as_ref().unwrap(),||self.runtime_argument_stack(space,entry,arguments))
                        .map_err(|_|RuntimeError::Retained)??;
                    self.runtime.contexts[txn.context.slot()].saved.as_mut().unwrap().sp=sp;
                }
                txn.phase=ConstructionPhase::Admit;Err(RuntimeError::Retained)
            },
            ConstructionPhase::Admit=>{
                match self.runtime_construction_admit(txn){
                    Ok(())=>{txn.phase=ConstructionPhase::Ready;Ok(txn.actor.id)},
                    Err(RuntimeError::Rejected(code))=>{txn.phase=ConstructionPhase::Abort;txn.failure=code;Err(RuntimeError::Retained)},
                    Err(error)=>Err(error),
                }
            },
            ConstructionPhase::Ready=>Ok(txn.actor.id),
            ConstructionPhase::Abort=>self.runtime_construction_abort(txn),
        }
    }

    fn runtime_construction_copy(&mut self,txn:&mut Construction)->Result<(),RuntimeError>{
        let source=self.vm.space(txn.source).map_err(RuntimeError::from)?;
        let destination=self.vm.space(txn.destination).map_err(RuntimeError::from)?;
        let total=(IMAGE_BYTES+ROLE_STACK_BYTES)/PAGE;let mut count=0;let mut bytes=[0u8;PAGE];
        while txn.page<total&&count<LAUNCH_COPY_PAGES_PER_TURN{
            count+=1;let offset=txn.page*PAGE;
            let address=if offset<IMAGE_BYTES{destination.layout.image+offset as u64}else{destination.layout.stack_top-ROLE_STACK_BYTES as u64+(offset-IMAGE_BYTES) as u64};
            let writable=owner_context::with_prepared(txn.prepared.as_ref().unwrap(),||self.runtime_fixed_writable(destination,address))
                .map_err(|_|RuntimeError::Retained)??;
            if offset<IMAGE_BYTES&&!writable{txn.page+=1;continue;}
            self.runtime_user_read(source,address,&mut bytes).map_err(|_|RuntimeError::Retained)?;
            owner_context::with_prepared(txn.prepared.as_ref().unwrap(),||self.runtime_user_write(destination,address,&bytes))
                .map_err(|_|RuntimeError::Retained)??;
            txn.page+=1;
        }
        Ok(())
    }
}

impl Group {
    fn runtime_construction_admit(&mut self,txn:&mut Construction)->Result<(),RuntimeError>{
        if txn.receipt.is_some(){return Ok(());}
        let epoch=txn.actor.generation;let child=ObjectKey{id:txn.actor.id,generation:epoch};
        let caller=self.runtime.processes[txn.parent.slot()].record.actor();
        let group=self.grant.group(epoch);let cpu=GROUP_CPU+1;
        let req=d02::Request{caller,request_id:txn.request,package:Identity{id:self.grant.package_id,generation:epoch},
            group:Identity{id:group.id,generation:epoch},digest:txn.digest};
        if txn.pending.is_some_and(|old|old!=req)||txn.admission.is_some_and(|old|old.started.request!=req){return Err(RuntimeError::Retained);}
        try_scheduler(|scheduler|{
            let authorize=|_:&d02::Request|if is_live_epoch(epoch)&&!recovery::audit_degraded(){Ok(())}else{Err(Error::Denied)};
            let owner=unsafe{&mut *addr_of_mut!(D02)};
            match owner.submit(req,now_ns(),authorize).map_err(|_|RuntimeError::Retained)?{
                d02::State::Created(actor) if actor==txn.actor&&scheduler.thread_affinity(child)==Ok(1<<cpu)=>{
                    txn.pending=None;txn.admission=None;txn.receipt=Some(ChildReceipt{request_id:txn.request,digest:txn.digest,terminal:None});return Ok(());
                },
                d02::State::Rejected=>{txn.pending=None;txn.admission=None;return Err(RuntimeError::Rejected(-11));},
                d02::State::Queued=>{
                    txn.pending=Some(req);
                    if txn.admission.is_some(){return Err(RuntimeError::Retained);}
                    let started=owner.start_one_with_registry(
                        now_ns(), scheduler.thread_count(),
                        |actor| scheduler.thread_affinity(ObjectKey {
                            id:actor.id, generation:actor.generation,
                        }).is_ok(),
                        authorize,
                    ).map_err(|_|RuntimeError::Retained)?.ok_or(RuntimeError::Retained)?;
                    if started.request!=req{fatal(BUSINESS_FAULT);}
                    txn.admission=Some(Admission{started,outcome:d02::Outcome::Unknown,completed_ns:0});
                },
                d02::State::Unknown=>(),_=>return Err(RuntimeError::Retained),
            }
            let mut admission=txn.admission.ok_or(RuntimeError::Retained)?;
            if admission.outcome==d02::Outcome::Unknown{
                admission.outcome=match scheduler.prepare_admission(ThreadSpec{key:child,group,cpu:cpu as u16,
                    allowed_mask:1<<cpu,minimum_ns:0,budget_ns:self.grant.child_budget_ns},layout(epoch),now_ns()){
                    Ok(Some(_))=>{scheduler.set_runnable(child,false,now_ns()).unwrap_or_else(|_|fatal(BUSINESS_FAULT));d02::Outcome::Created(txn.actor)},
                    Ok(None)=>return Err(RuntimeError::Retained),Err(_)=>d02::Outcome::NoEffect,
                };
                admission.completed_ns=now_ns();txn.admission=Some(admission);
            }
            let confirmed=owner.complete_started(admission.started,d02::Completion{outcome:admission.outcome,completed_ns:admission.completed_ns},now_ns(),|ticket,completion|{
                if ticket.request!=req{return Err(Error::Stale);}
                match completion.outcome{
                    d02::Outcome::Created(actor) if actor==txn.actor&&scheduler.thread_affinity(child)==Ok(1<<cpu)=>Ok(()),
                    d02::Outcome::NoEffect if scheduler.thread_affinity(child).is_err()=>Ok(()),_=>Err(Error::Stale),
                }
            }).map_err(|_|RuntimeError::Retained)?;
            // Only the D02 owner can confirm the staged scheduler effect.
            // Unknown retains the exact constructor in Admit, never Ready or Abort.
            match (confirmed, admission.outcome) {
                (d02::State::Created(actor), d02::Outcome::Created(effect))
                    if actor == effect && actor == txn.actor => (),
                (d02::State::Rejected, d02::Outcome::NoEffect) => {
                    txn.pending=None;txn.admission=None;
                    return Err(RuntimeError::Rejected(-11));
                },
                _ => return Err(RuntimeError::Retained),
            }
            txn.pending=None;txn.admission=None;
            txn.receipt=Some(ChildReceipt{request_id:txn.request,digest:txn.digest,terminal:None});Ok(())
        }).unwrap_or(Err(RuntimeError::Retained))
    }

    pub(super) fn runtime_arena_child_session(&self)->Option<(Identity,u64,u8)>{
        let txn=self.runtime.constructor.as_ref()?;
        if self.runtime.current_key!=Some(txn.caller)||txn.phase!=ConstructionPhase::Ready{return None;}
        Some((txn.actor,self.runtime.processes[txn.process.slot()].session,txn.role))
    }
    pub(super) fn runtime_arena_child_reply(&mut self,address:u64,bytes:&[u8])->Result<(),RuntimeError>{
        let txn=self.runtime.constructor.take().ok_or(RuntimeError::Rejected(-3))?;
        let result=(||{
            if txn.phase!=ConstructionPhase::Ready||!txn.fork||self.runtime.current_key!=Some(txn.caller){return Err(RuntimeError::Retained);}
            let space=self.vm.space(txn.destination).map_err(RuntimeError::from)?;
            if let Some(prepared)=txn.prepared.as_ref(){
                owner_context::with_prepared(prepared,||self.runtime_user_write(space,address,bytes)).map_err(|_|RuntimeError::Retained)?
            }else{self.runtime_user_write(space,address,bytes)}
        })();
        self.runtime.constructor=Some(txn);result
    }
    /// Called under the Group guard and scheduler lock, including on retries.
    /// Re-read the actual stopped parent, the staged child and the original
    /// D02 result before publishing a root or making its context runnable.
    /// A mismatch retains the constructor for the existing recovery owner.
    fn runtime_sandbox_release_allowed(&self, txn: &Construction) -> bool {
        let Some(receipt) = txn.receipt else { return false };
        if receipt.request_id != txn.request || receipt.digest != txn.digest || receipt.terminal.is_some()
            || txn.source == txn.destination || txn.parent == txn.process || txn.caller == txn.context
        {
            return false;
        }
        let Ok(source) = self.vm.space(txn.source) else { return false };
        let source_root = source.root() | u64::from(source.asid) << 48;
        if !self.runtime_arena_authenticate(source_root) || source.actor.generation != txn.actor.generation
            || source.actor == txn.actor
        {
            return false;
        }
        let parent = self.runtime_selected_process();
        let profile = self.runtime_profile();
        let Some(policy) = profile.group_policy() else { return false };
        if !parent.record.matches(txn.parent) || parent.record.space() != Some(txn.source)
            || !parent.sandbox.is_some_and(|s| s.may_derive)
            || !policy.role(parent.record.role()).is_some_and(|r| r.allows_child(txn.role, txn.fork))
        {
            return false;
        }
        let Some(record) = self.runtime_checked_context(txn.context.slot()) else { return false };
        if !record.matches(txn.context) || record.process() != Some(txn.process)
            || record.actor() != txn.actor || record.loaned()
            || !matches!(record.phase(), Phase::Prepared | Phase::Live)
        {
            return false;
        }
        let context = &self.runtime.contexts[txn.context.slot()];
        let child = &self.runtime.processes[txn.process.slot()];
        let (Some(birth), Some(sandbox), Some(linux)) = (context.birth.as_ref(), child.sandbox, child.linux.as_ref())
            else { return false };
        if !matches!(child.record.phase(), Phase::Prepared | Phase::Live)
            || child.record.parent() != Some(txn.parent) || child.record.space() != Some(txn.destination)
            || child.record.role() != txn.role || sandbox.role != txn.role || birth.role != txn.role
            || birth.sandbox != sandbox || birth.mode != (if txn.fork { Mode::Fork } else { Mode::Exec })
            || birth.request != txn.request || birth.digest != txn.digest || birth.released || birth.reaped
            || context.saved.is_none() || child.descriptors.is_none()
        {
            return false;
        }
        let Ok(space) = self.vm.space(txn.destination) else { return false };
        let root = space.root() | u64::from(space.asid) << 48;
        let package = linux.qualified_package();
        package == self.runtime_linux().qualified_package()
            && package.digest() == profile.package_digest()
            && package.config_digest() == profile.config_digest()
            && birth.registration.qualified_package() == package
            && birth.registration.authenticate(txn.actor, root).is_some()
            && linux.authenticate_stop(space, root)
            && sandbox.authentic(profile, txn.actor, root)
    }

    pub(super) fn runtime_arena_release_child(&mut self,request:u64)->Result<(),RuntimeError>{
        let mut txn=self.runtime.constructor.take().ok_or(RuntimeError::Rejected(-3))?;
        let result=(||{
            if txn.caller!=self.runtime.current_key.ok_or(RuntimeError::Retained)?||txn.request!=request
                ||txn.phase!=ConstructionPhase::Ready||txn.receipt.is_none(){return Err(RuntimeError::Retained);}
            let key=ObjectKey{id:txn.actor.id,generation:txn.actor.generation};
            try_scheduler(|scheduler|{
                if !is_live_epoch(txn.actor.generation)||recovery::audit_degraded(){return Err(RuntimeError::Retained);}
                if scheduler.thread_affinity(key)!=Ok(1<<(GROUP_CPU+1))
                    || !self.runtime_sandbox_release_allowed(&txn)
                {
                    return Err(RuntimeError::Retained);
                }
                if txn.registration.is_none(){
                    match owner_context::publish_runtime(txn.prepared.take().ok_or(RuntimeError::Retained)?){
                        Ok(registration)=>txn.registration=Some(registration),
                        Err((prepared,_))=>{txn.prepared=Some(prepared);return Err(RuntimeError::Retained);}
                    }
                }
                self.vm.set_registration(txn.destination,txn.registration.unwrap()).map_err(RuntimeError::from)?;
                if self.runtime.processes[txn.process.slot()].record.phase()==Phase::Prepared{self.runtime.processes[txn.process.slot()].record.publish(txn.process)?;}
                if self.runtime.contexts[txn.context.slot()].record.phase()==Phase::Prepared{self.runtime.contexts[txn.context.slot()].record.publish(txn.context)?;}
                scheduler.set_runnable(key,true,now_ns()).map_err(|_|RuntimeError::Retained)?;
                self.runtime.contexts[txn.context.slot()].birth.as_mut().unwrap().released=true;publish_actor(txn.context.slot(),txn.actor);ARENA_REPORT[2].fetch_add(1,Ordering::AcqRel);Ok(())
            }).unwrap_or(Err(RuntimeError::Retained))
        })();
        if result.is_err(){self.runtime.constructor=Some(txn);}
        result
    }

    /// A Prepared root can outlive a failed VM-header installation. Move
    /// that same canonical lease into an empty retirement header before
    /// cancellation, so the existing close/fresh-fence path owns every frame.
    fn runtime_construction_adopt_for_abort(&mut self,txn:&mut Construction)->Result<(),RuntimeError>{
        let process=&self.runtime.processes[txn.process.slot()].record;
        if process.space().is_some()||txn.prepared.is_none(){return Ok(());}
        let context=&self.runtime.contexts[txn.context.slot()].record;
        if !process.matches(txn.process)||process.phase()!=Phase::Reserved
            ||!context.matches(txn.context)||context.phase()!=Phase::Prepared
            ||context.process()!=Some(txn.process)||context.loaned()
            ||txn.reservation.is_some()||txn.registration.is_some(){return Err(RuntimeError::Retained);}
        let space=txn.lease.as_ref().ok_or(RuntimeError::Retained)?.space().map_err(|_|RuntimeError::Retained)?;
        if space.actor!=txn.actor{return Err(RuntimeError::Retained);}
        owner_context::with_prepared(txn.prepared.as_ref().unwrap(),||{
            self.vm.install_space(txn.destination,space,None,&mut txn.lease,0,
                #[cfg(feature = "v0303-browser-runtime-trial")]
                cyxia_kernel_core::security::memory::browser_layout::ProcessClass::Service,
            )
        }).map_err(|_|RuntimeError::Retained)?.map_err(|_|RuntimeError::Retained)?;
        self.runtime.processes[txn.process.slot()].record.attach_space(txn.process,txn.destination)
            .unwrap_or_else(|_|fatal(BUSINESS_FAULT));
        Ok(())
    }

    fn runtime_construction_abort(&mut self,txn:&mut Construction)->Result<u64,RuntimeError>{
        if txn.pending.is_some()||txn.admission.is_some()||txn.receipt.is_some(){return Err(RuntimeError::Retained);}
        let slot=txn.process.slot();
        if let Some(table)=self.runtime.processes[slot].descriptors.as_mut(){table.close_all(&mut self.runtime.pipes)?;}
        self.runtime.processes[slot].descriptors=None;
        self.runtime_construction_adopt_for_abort(txn)?;
        if self.runtime.processes[slot].record.space().is_some(){
            if self.runtime.processes[slot].finalizer.is_none(){
                if let Some(registration)=txn.registration{
                    self.runtime.processes[slot].finalizer=Some(owner_context::begin_close(registration).map_err(|_|RuntimeError::Retained)?);
                }else{
                    let prepared=txn.prepared.take().ok_or(RuntimeError::Retained)?;
                    match owner_context::cancel_prepared(prepared){
                        Ok(finalizer)=>self.runtime.processes[slot].finalizer=Some(finalizer),
                        Err((prepared,_))=>{txn.prepared=Some(prepared);return Err(RuntimeError::Retained);}
                    }
                }
                self.runtime.processes[slot].record.close(txn.process,125)?;
                self.runtime.contexts[txn.context.slot()].record.close(txn.context)?;
            }
            self.vm.drain_fork_jobs(txn.destination).map_err(RuntimeError::from)?;
            let binding=self.vm.binding(txn.destination).map_err(RuntimeError::from)?;
            let mut finalizer=self.runtime.processes[slot].finalizer.take().unwrap();
            let finished=(||{
                if !finalizer.finished_for(binding){
                    let proof=owner_context::with_finalizer(&finalizer,||{
                        self.vm.retire_space(txn.destination)?;
                        self.vm.root_retired(txn.destination)
                    }).map_err(|_|RuntimeError::Retained)?.map_err(RuntimeError::from)?;
                    owner_context::finish_retirement(&mut finalizer,&proof).map_err(|_|RuntimeError::Retained)?;
                }
                self.vm.release_retired_space(txn.destination,&finalizer).map_err(RuntimeError::from)
            })();
            if let Err(error)=finished{self.runtime.processes[slot].finalizer=Some(finalizer);return Err(error);}
            self.runtime.processes[slot].record.retired(txn.process,txn.destination)?;
            self.runtime.processes[slot].record.reap(txn.process,txn.parent)?;
            self.runtime.processes[slot].record.release(txn.process)?;
            self.runtime.contexts[txn.context.slot()].record.retired(txn.context)?;
            self.runtime.contexts[txn.context.slot()].record.release(txn.context)?;
        }else{
            if let Some(lease)=txn.lease.as_mut(){
                if !with_business_ledger(|ledger|lease.rollback_step(ledger,txn.reservation.as_ref().unwrap())).map_err(|_|RuntimeError::Retained)?{
                    return Err(RuntimeError::Retained);
                }
                txn.charge=lease.take_charge().map_err(|_|RuntimeError::Retained)?;txn.lease=None;
            }
            if let Some(reservation)=txn.reservation.take(){
                if let Err((reservation,_))=owner_context::cancel_unused(reservation){txn.reservation=Some(reservation);return Err(RuntimeError::Retained);}
            }
            if let Some(charge)=txn.charge.as_mut(){self.vm.release_root_data(charge).map_err(RuntimeError::from)?;}
            txn.charge=None;
            self.vm.cancel_key(txn.destination).map_err(RuntimeError::from)?;
            self.runtime.contexts[txn.context.slot()].record.abandon_prepared(txn.context)?;
            self.runtime.processes[slot].record.abandon_unattached(txn.process)?;
        }
        self.runtime.contexts[txn.context.slot()].saved=None;
        self.runtime.contexts[txn.context.slot()].birth=None;
        self.runtime.processes[slot].linux=None;self.runtime.processes[slot].sandbox=None;
        self.runtime.processes[slot].scheduler_removed=false;
        self.runtime.processes[slot].d02_exited=false;
        self.runtime.contexts[txn.context.slot()].forced_exit=None;
        Err(RuntimeError::Rejected(txn.failure))
    }
}

impl Group {
    fn runtime_wait_target(&self,parent:ProcessKey,pid:i32)->Result<Option<ProcessKey>,RuntimeError>{
        if pid == -1{
            return self.runtime.processes.iter().any(|p|p.record.parent()==Some(parent)&&p.record.phase()!=Phase::Vacant&&!p.record.reaped)
                .then_some(None).ok_or(RuntimeError::Rejected(-10));
        }
        if pid<=0{return Err(RuntimeError::Rejected(-10));}
        self.runtime.processes.iter().find_map(|p|{
            (p.record.parent()==Some(parent)&&p.record.actor().id==pid as u64&&p.record.phase()!=Phase::Vacant&&!p.record.reaped)
                .then(||p.record.key()).flatten()
        }).map(Some).ok_or(RuntimeError::Rejected(-10))
    }
    fn runtime_wait_status(&mut self,parent:ProcessKey,target:Option<ProcessKey>,status:u64)->Result<Option<i64>,RuntimeError>{
        let terminal=self.runtime.processes.iter().find_map(|p|{
            let key=p.record.key()?;
            if target.is_some_and(|target|target!=key){return None;}
            p.record.terminal(parent).map(|code|(key,p.record.actor(),code))
        });
        let Some((key,actor,code))=terminal else{return Ok(None);};
        let recipient=self.runtime.current_key.ok_or(RuntimeError::Retained)?;
        let current=self.runtime_checked_context(recipient.slot()).ok_or(RuntimeError::Retained)?;
        if !current.matches(recipient)||current.process()!=Some(parent)||!self.runtime_context_live(recipient){return Err(RuntimeError::Retained);}
        if status!=0{
            let copied=self.runtime_user_write(self.runtime_current_space(),status,&self.runtime_wait_word(key.slot(),code));
            wait_diagnostic::probe(3,copied);
            match copied{Ok(())=>(),Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return Ok(None),Err(error)=>return Err(error)}
        }
        self.runtime.processes[key.slot()].record.reap_for_wait(key,parent,recipient)?;
        ARENA_REPORT[12].fetch_add(1,Ordering::AcqRel);
        Ok(Some(actor.id as i64))
    }

    /// Only the original borrowed Context can commit its wait result. Wake
    /// publication and status copy-out leave the child birth receipt intact.
    /// Both immediate wait4 and resumed waits call this after writing x0.
    pub(super) fn runtime_commit_arena_wait(&mut self,context:&user::Context,result:i64)->bool{
        if !self.runtime_arena()||result<=0||context.regs[8]!=260||context.regs[0]!=result as u64
            ||context.esr!=0x5600_0000||self.runtime.entering!=core::ptr::from_ref(context) as usize{return false;}
        let Some(recipient)=self.runtime.current_key else{return false;};
        let Some(current)=self.runtime_checked_context(recipient.slot())else{return false;};
        if !current.matches(recipient)||!current.loaned()||!self.runtime_context_live(recipient){return false;}
        let Some(parent)=current.process()else{return false;};
        let row=&self.runtime.contexts[recipient.slot()];
        if row.wait.is_some()||row.wake_result.is_some()||row.retained||row.pipe_operation.is_some(){return false;}
        let Some(child)=self.runtime.processes.iter_mut().find(|child|child.record.parent()==Some(parent)
            &&child.record.phase()==Phase::Zombie&&child.record.actor().id==result as u64
            &&child.record.reaped&&child.record.wait_recipient==Some(recipient))else{return false;};
        child.record.wait_committed=true;
        // Physical release and D02 acknowledgement run in a later bounded
        // owner step, after the original reply has become protected state.
        true
    }
    pub(super) fn runtime_arena_wait4(&mut self,regs:&[u64;31])->Result<Option<i64>,RuntimeError>{
        let parent=self.runtime_selected_context().record.process().ok_or(RuntimeError::Rejected(-116))?;
        // Only the Linux int arguments use the low register words. Resolve
        // the selected child to its complete generation-bearing ProcessKey.
        let options=regs[2] as u32;
        if options&!1!=0||regs[3]!=0{return Err(RuntimeError::Rejected(-38));}
        let target=self.runtime_wait_target(parent,regs[0] as i32)?;
        let child=target.and_then(|key|self.runtime.processes.get(key.slot())).map(|p|p.record.actor()).unwrap_or(Identity{id:0,generation:0});
        wait_diagnostic::begin(self.runtime_current_actor(),child,regs);
        let result=(||{
            let terminal=self.runtime.processes.iter().any(|p|p.record.key().is_some_and(|key|target.is_none_or(|target|target==key))&&p.record.terminal(parent).is_some());
            if let Some(value)=self.runtime_wait_status(parent,target,regs[1])?{return Ok(Some(value));}
            if options&1!=0&&!terminal{return Ok(Some(0));}
            if regs[1]!=0{
                let validated=self.runtime_validate_write(self.runtime_current_space(),regs[1],4);
                wait_diagnostic::probe(1,validated);
                match validated{Ok(())|Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>(),Err(error)=>return Err(error)}
            }
            self.runtime.contexts[self.runtime.current].wait=Some(Wait::ArenaChild{status:regs[1],parent,target});Ok(None)
        })();
        wait_diagnostic::immediate(&result);result
    }
    /// Exact normal retirement plus a committed wait/supervisor receipt may
    /// retire one original D02 row. Summary exhaustion or a busy gate retains
    /// the complete birth and its physical-slot identity for a later attempt.
    fn runtime_acknowledge_arena_history(&mut self,key:ProcessKey)->Result<(),RuntimeError>{
        if key.slot()==0||!self.runtime_arena()||!self.native_owner_quiescent()
            ||self.runtime.constructor.is_some()||self.runtime.exec.is_some()
            ||self.runtime.prepared_exec.is_some()||self.runtime.exec_in_progress.is_some(){return Err(RuntimeError::Retained);}
        let process=self.runtime.processes.get(key.slot()).ok_or(RuntimeError::Retained)?;
        if !process.record.matches(key)||process.record.phase()!=Phase::Zombie||!process.record.reaped
            ||!process.record.wait_committed||process.record.space().is_some()
            ||!process.scheduler_removed||!process.d02_exited||process.finalizer.is_some()
            ||process.descriptors.is_some()||process.linux.as_ref().is_none_or(|linux|linux.pending())
            ||self.runtime.processes.iter().any(|p|p.record.parent()==Some(key)&&p.record.phase()!=Phase::Vacant){return Err(RuntimeError::Retained);}
        let parent=process.record.parent().ok_or(RuntimeError::Retained)?;
        let parent_record=&self.runtime.processes.get(parent.slot()).ok_or(RuntimeError::Retained)?.record;
        let actor=process.record.actor();let caller=parent_record.actor();
        if !parent_record.matches(parent)||!caller.valid()||!actor.valid()||caller==actor
            ||caller.generation!=self.owner.actor.generation||actor.generation!=caller.generation{return Err(RuntimeError::Retained);}
        let mut contexts=self.runtime.contexts.iter().filter(|row|row.record.process()==Some(key));
        let row=contexts.next().ok_or(RuntimeError::Retained)?;
        if contexts.next().is_some()||row.record.key().is_none()||row.record.phase()!=Phase::Zombie
            ||row.record.actor()!=actor||row.record.loaned()||row.saved.is_some()
            ||row.wait.is_some()||row.wake_result.is_some()||row.pipe_operation.is_some()
            ||row.interrupted_syscall.is_some()||row.retained||row.exit_pending
            ||row.clear_tid!=0||row.robust_list!=0{return Err(RuntimeError::Retained);}
        #[cfg(feature="v0303-native-ipc-trial")]
        if row.ipc_input.is_some()||row.poll.is_some()||row.wait_sigmask.is_some(){return Err(RuntimeError::Retained);}
        let birth=row.birth.as_ref().ok_or(RuntimeError::Retained)?;
        if birth.released||birth.reaped||birth.request==0||!matches!(birth.mode,Mode::Exec|Mode::Fork)
            ||birth.role!=process.record.role()||process.sandbox!=Some(birth.sandbox){return Err(RuntimeError::Retained);}
        let request=d02::Request{caller,request_id:birth.request,
            package:Identity{id:self.grant.package_id,generation:actor.generation},
            group:Identity{id:u64::from(self.grant.group_id),generation:actor.generation},digest:birth.digest};
        let object=ObjectKey{id:actor.id,generation:actor.generation};
        try_scheduler(|scheduler|{
            // Check again even for the owner's exact idempotent ack retry.
            if scheduler.thread_affinity(object).is_ok(){return Err(RuntimeError::Retained);}
            // SAFETY: original Group metadata ownership and Scheduler gate
            // are the same sole D02 constructor/retirement serialization.
            unsafe{&mut *addr_of_mut!(D02)}.retire_acknowledged(request,d02::State::Created(actor),now_ns(),|original,state|{
                if original==request&&state==d02::State::Created(actor)&&scheduler.thread_affinity(object).is_err(){Ok(())}
                else{Err(Error::Stale)}
            }).map_err(|_|RuntimeError::Retained)
        }).unwrap_or(Err(RuntimeError::Retained))?;
        // No fallible operation separates the authoritative ack from its
        // admission projection. This exact parent incarnation remains held
        // until every descendant has released its own original obligations.
        let frontier=&mut self.runtime.processes[parent.slot()].record.spawn_frontier;
        *frontier=(*frontier).max(request.request_id);
        Ok(())
    }

    /// A dead parent's protected supervisor can consume an undelivered wait
    /// only after that exact parent's Context and resources have retired.
    fn runtime_reap_orphaned_zombies(&mut self){
        if !self.native_owner_quiescent()||self.runtime.constructor.is_some()||self.runtime.exec.is_some(){return;}
        for slot in 1..SLOTS{
            let record=&self.runtime.processes[slot].record;
            let (Some(key),Some(parent))=(record.key(),record.parent())else{continue;};
            if record.phase()!=Phase::Zombie||record.wait_committed{continue;}
            let Some(parent_row)=self.runtime.processes.get(parent.slot())else{continue;};
            if !parent_row.record.matches(parent)||parent_row.record.phase()!=Phase::Zombie
                ||parent_row.record.space().is_some()||!parent_row.scheduler_removed
                ||parent_row.finalizer.is_some()||parent_row.descriptors.is_some()
                ||(parent.slot()!=0&&(!parent_row.d02_exited||parent_row.linux.as_ref().is_none_or(|linux|linux.pending())))
                ||(parent.slot()==0&&self.linux.pending()){continue;}
            let mut found=false;let mut retired=true;
            for context in self.runtime.contexts.iter().filter(|row|row.record.process()==Some(parent)){
                found=true;
                retired&=context.record.actor()==parent_row.record.actor()&&context.record.phase()==Phase::Zombie
                    &&!context.record.loaned()&&context.saved.is_none()&&context.wait.is_none()
                    &&context.wake_result.is_none()&&!context.retained&&context.pipe_operation.is_none()
                    &&context.interrupted_syscall.is_none()&&!context.exit_pending
                    &&context.clear_tid==0&&context.robust_list==0;
                #[cfg(feature="v0303-native-ipc-trial")]
                {retired&=context.ipc_input.is_none()&&context.poll.is_none()&&context.wait_sigmask.is_none();}
            }
            if !found||!retired{continue;}
            let record=&mut self.runtime.processes[slot].record;
            if !record.reaped&&record.reap(key,parent).is_err(){continue;}
            record.wait_recipient=None;record.wait_committed=true;
        }
    }

    fn runtime_release_zombies(&mut self){
        // One D02 ack attempt per paid owner step, including a failed try.
        // Cascaded parent releases continue through the existing next wake.
        for slot in 1..SLOTS{
            let record=&self.runtime.processes[slot].record;
            let Some(key)=record.key()else{continue;};
            if record.phase()!=Phase::Zombie||!record.reaped||!record.wait_committed
                ||self.runtime.processes.iter().any(|p|p.record.parent()==Some(key)&&p.record.phase()!=Phase::Vacant){continue;}
            if self.runtime_acknowledge_arena_history(key).is_err(){return;}
            for context in &mut self.runtime.contexts{
                if context.record.process()==Some(key){
                    let context_key=context.record.key().unwrap();
                    context.record.release(context_key).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
                    context.saved=None;context.birth=None;context.forced_exit=None;
                }
            }
            self.runtime.processes[slot].record.release(key).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
            self.runtime.processes[slot].exit_signal=None;
            self.runtime.processes[slot].sandbox=None;self.runtime.processes[slot].linux=None;
            self.runtime.processes[slot].scheduler_removed=false;self.runtime.processes[slot].d02_exited=false;
            return;
        }
    }
    pub(in super::super) fn runtime_prepare_context(&mut self,key:ContextKey,context:&mut user::Context,deadline:u64)->Option<RunState>{
        if self.runtime_select_key(key,core::ptr::from_ref(context) as usize).is_err(){return Some(RunState::Blocked);}
        if self.runtime_context_closing(key)||self.runtime.contexts[key.slot()].exit_pending{
            return Some(self.runtime_arena_finish_exit(context,deadline));
        }
        let space=self.runtime_current_space();
        if !self.runtime_authenticate(space.root()|u64::from(space.asid)<<48){
            context.regs[0]=125;context.regs[8]=93;return Some(self.runtime_arena_finish_exit(context,deadline));
        }
        #[cfg(feature="v0303-native-ipc-trial")]
        if self.runtime.contexts[key.slot()].ipc_input.is_some() {
            return Some(self.runtime_ipc_call(context,space.root()|u64::from(space.asid)<<48));
        }
        if let Some(state)=self.runtime_linux_resume(context,deadline){return Some(state);}
        if let Some(state)=self.resume_native_owner(context,deadline){return Some(state);}
        if let Some(state)=self.runtime_resume_wait(context,deadline){return Some(state);}
        if let Some(state)=self.runtime_deliver_signal(context){return Some(state);}
        if !self.runtime_jit_allows_entry(space,space.actor){return Some(RunState::Blocked);}
        None
    }
    pub(in super::super) fn runtime_complete_context(&mut self,key:ContextKey,context:&mut user::Context,
        event:signed_exec_trap::Return,root:u64,deadline:u64)->parallel::Turn{
        if self.runtime_select_key(key,core::ptr::from_ref(context) as usize).is_err(){fatal(BUSINESS_FAULT);}
        self.runtime_observe_arena_progress(key,context);
        if self.runtime_authenticate(root){self.runtime_observe_arena_entry(root);}
        let state=if !self.runtime_authenticate(root){
            context.regs[0]=125;context.regs[8]=93;self.runtime_arena_finish_exit(context,deadline)
        }else{match event{
            signed_exec_trap::Return::Syscall=>{
                self.native_owner_call(context,root,deadline).or_else(||self.runtime_syscall(context,root,deadline))
                    .unwrap_or_else(||self.runtime_linux_syscall(context,root,deadline))
            },
            signed_exec_trap::Return::TerminateTask if self.parallel_fault(context,root)=>RunState::Runnable,
            signed_exec_trap::Return::TerminateTask=>{context.regs[0]=139;context.regs[8]=93;self.runtime_arena_finish_exit(context,deadline)},
            signed_exec_trap::Return::FailStop=>fatal(BUSINESS_FAULT),_=>RunState::Runnable,
        }};
        parallel::Turn{state,code:context.regs[0] as i32,entered:true,continued:false}
    }
}

impl Group {
    pub(super) fn runtime_arena_finish_exit(&mut self,context:&mut user::Context,deadline:u64)->RunState{
        self.runtime_arena_finish_exit_step(context,Some(deadline))
    }

    // Both an ordinary Context and the closed-Group supervisor supply the
    // deadline of their actual paid turn. Their CPU ledgers stay separate.
    fn runtime_arena_finish_exit_step(&mut self,context:&mut user::Context,deadline:Option<u64>)->RunState{
        let expired=||deadline.is_some_and(|deadline|now_ns()>=deadline);
        let Some(key)=self.runtime.current_key else{return RunState::Blocked;};
        if let Some(code)=self.runtime.contexts[key.slot()].forced_exit {context.regs[0]=code as u64;context.regs[8]=93;}
        let process=self.runtime_selected_context().record.process().unwrap();let slot=process.slot();
        let space=self.runtime_current_space();let as_key=self.runtime.processes[slot].record.space().unwrap();
        // Retain the stopped Context before checking the remaining dispatch.
        // An expired syscall turn must wake this same exit, never reenter EL0.
        self.runtime.contexts[key.slot()].exit_pending=true;
        // Accepted IPC/epoll operation references remain in this context
        // until runtime_thread_exit runs in the actual paid cleanup turn.
        if expired(){return RunState::Blocked;}
        if self.runtime.processes[slot].record.phase()==Phase::Live{
            if !self.runtime_thread_exit(key.slot()){
                self.runtime.contexts[key.slot()].exit_pending=true;return RunState::Blocked;
            }
            if let Some(table)=self.runtime.processes[slot].descriptors.as_mut(){
                if table.close_all(&mut self.runtime.pipes).is_err(){self.runtime.contexts[key.slot()].exit_pending=true;return RunState::Blocked;}
            }
            self.runtime.processes[slot].descriptors=None;
            let terminal=self.runtime_linux_mut().exit_native(context.regs[0] as u8);
            context.regs[0]=u64::from(terminal);
            self.runtime.processes[slot].record.close(process,i32::from(terminal)).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
            self.runtime.contexts[key.slot()].record.close(key).unwrap_or_else(|_|fatal(BUSINESS_FAULT));
            self.publish_application_retirement(1);
            // Thread/FD closure follows the user's EL0 work in this dispatch.
            // VM retirement gets a fresh paid turn; Closing plus exit_pending
            // preserves the first terminal code and the existing wake path.
            return RunState::Blocked;
        }
        if slot!=0&&self.runtime.processes[slot].finalizer.is_none(){
            let Ok(registration)=self.vm.registration(as_key)else{return RunState::Blocked;};
            let Ok(finalizer)=owner_context::begin_close(registration)else{return RunState::Blocked;};
            self.runtime.processes[slot].finalizer=Some(finalizer);
        }
        if expired(){return RunState::Blocked;}
        if self.vm.drain_fork_jobs(as_key).is_err(){return RunState::Blocked;}
        if expired(){return RunState::Blocked;}
        let finalizer=self.runtime.processes[slot].finalizer.take();
        let drained=if let Some(token)=finalizer.as_ref(){
            owner_context::with_finalizer(token,||self.vm.retire_space(as_key)).ok().and_then(Result::ok).is_some()
        }else{self.vm.retire_space(as_key).is_ok()};
        if !drained{self.runtime.processes[slot].finalizer=finalizer;return RunState::Blocked;}
        if expired(){self.runtime.processes[slot].finalizer=finalizer;return RunState::Blocked;}
        let linux=if slot==0{&mut self.linux}else{self.runtime.processes[slot].linux.as_mut().unwrap()};
        let pool=&mut self.vm;
        let mut finalize=||pool.with_space(as_key,|view|{linux.vm_retired(view);Ok(())});
        let recorded=if let Some(token)=finalizer.as_ref(){owner_context::with_finalizer(token,finalize).ok().and_then(Result::ok).is_some()}
            else{finalize().is_ok()};
        self.runtime.processes[slot].finalizer=finalizer;
        if !recorded{return RunState::Blocked;}
        let _=space;
        self.runtime.contexts[key.slot()].exit_pending=false;
        context.regs[0]=self.runtime.processes[slot].record.exit_code as u64;
        RunState::Exited
    }

    /// Invoked only after the worker settled its actual Dispatch and returned
    /// the exact Context loan. Busy keeps every token and the original code.
    pub(in super::super) fn runtime_retire_context(&mut self,key:ContextKey,code:i32)->Result<bool,RuntimeError>{
        let record=self.runtime.contexts.get(key.slot()).ok_or(RuntimeError::Rejected(-116))?;
        if !record.record.matches(key){return Err(RuntimeError::Rejected(-116));}
        let process=record.record.process().ok_or(RuntimeError::Rejected(-116))?;let slot=process.slot();
        if self.runtime.processes[slot].record.phase()==Phase::Zombie{return Ok(true);}
        if record.record.loaned(){return Ok(false);}
        self.runtime_select_key(key,0)?;
        if self.runtime.processes[slot].record.phase()!=Phase::Closing||self.runtime.contexts[key.slot()].exit_pending{
            if let Some(context)=self.runtime.contexts[key.slot()].saved.as_mut(){
                if self.runtime.processes[slot].record.phase()==Phase::Live{context.regs[0]=code as u64;context.regs[8]=93;}
            }
            self.runtime.contexts[key.slot()].exit_pending=true;
            self.wake_retained(self.runtime_context_object(key)?);
            return Ok(false);
        }
        let actor=self.runtime.processes[slot].record.actor();let object=ObjectKey{id:actor.id,generation:actor.generation};
        if !self.runtime.processes[slot].scheduler_removed{
            match try_scheduler(|scheduler|scheduler.remove(object)){
                Some(Ok(()))=>{self.runtime.processes[slot].scheduler_removed=true;unpublish_actor(key.slot(),actor);},
                _=>return Ok(false),
            }
        }
        if slot!=0&&!self.runtime.processes[slot].d02_exited{
            let exited=try_scheduler(|scheduler|{
                unsafe{&mut *addr_of_mut!(D02)}.exited(actor,now_ns(),||{
                    if scheduler.thread_affinity(object).is_err(){Ok(())}else{Err(Error::Stale)}
                })
            });
            if exited!=Some(Ok(())){return Ok(false);}
            self.runtime.processes[slot].d02_exited=true;
        }
        let as_key=self.runtime.processes[slot].record.space().ok_or(RuntimeError::Retained)?;
        let space=self.vm.space(as_key).map_err(RuntimeError::from)?;
        if slot!=0{
            let binding=self.vm.binding(as_key).map_err(RuntimeError::from)?;
            let mut finalizer=self.runtime.processes[slot].finalizer.take().ok_or(RuntimeError::Retained)?;
            let result=(||{
                if !finalizer.finished_for(binding){
                    let proof=self.vm.root_retired(as_key).map_err(RuntimeError::from)?;
                    owner_context::finish_retirement(&mut finalizer,&proof).map_err(|_|RuntimeError::Retained)?;
                }
                self.vm.release_retired_space(as_key,&finalizer).map_err(RuntimeError::from)
            })();
            if let Err(error)=result{self.runtime.processes[slot].finalizer=Some(finalizer);return Err(error);}
        }else{
            let tables=space.tables.and_then(RootProvenance::fixed).ok_or(RuntimeError::Retained)?;
            owner_context::with_registration(self.registration,||clear_fixed_root(tables)).map_err(|_|RuntimeError::Retained)?;
            self.owner.tables=None;
        }
        if slot!=0{self.runtime.processes[slot].linux.as_ref().unwrap().finish_retirement(space);}
        self.runtime.contexts[key.slot()].saved=None;
        if let Some(birth)=self.runtime.contexts[key.slot()].birth.as_mut(){birth.registration.retire();birth.released=false;}
        self.runtime.contexts[key.slot()].record.retired(key)?;
        self.runtime.processes[slot].record.retired(process,as_key)?;
        let role=self.runtime.processes[slot].record.role();
        ARENA_REPORT[5].fetch_or(1u64<<role,Ordering::AcqRel);
        ARENA_REPORT[13].fetch_or(self.runtime.processes[slot].record.exit_code as u64,Ordering::AcqRel);
        ARENA_REPORT[14].fetch_add(1,Ordering::AcqRel);
        observe_child_terminal(actor,self.runtime.processes[slot].record.exit_code,now_ns());
        self.publish_application_retirement(1);
        if self.runtime.processes.iter().all(|p|matches!(p.record.phase(),Phase::Vacant|Phase::Zombie)){
            // All original context/VM retirements are complete. Publish this
            // diagnostic before the protected terminal sentinel can stop a
            // capture reader; the observation does not grant completion.
            self.publish_application_retirement(2);
            self.linux.finish_retirement(self.owner);
            let objects=unsafe{&*addr_of!(OBJECTS)};report(12,objects.snapshot().references as u64);
            report(13,self.runtime.contexts.iter().filter(|c|c.wait.is_some()).count() as u64);report(2,4);
        }
        Ok(true)
    }
}

impl Group {
    pub(in super::super) fn runtime_arena_wake(&mut self,mut retain:impl FnMut(ObjectKey)){
        let selected=self.runtime.current_key;let entering=self.runtime.entering;
        for index in 0..SLOTS{
            let Some(key)=self.runtime.contexts[index].record.key()else{continue;};
            if self.runtime_context_closing(key){
                if !self.runtime.contexts[index].record.loaned()&&!self.runtime.contexts[index].exit_pending{
                    let process=self.runtime.contexts[index].record.process().unwrap();
                    let code=self.runtime.processes[process.slot()].record.exit_code;
                    let _=self.runtime_retire_context(key,code);
                }else if let Ok(object)=self.runtime_context_object(key){retain(object);}
                continue;
            }
            if !self.runtime_context_live(key)||self.runtime_select_key(key,0).is_err(){continue;}
            if let Some(wait)=self.runtime.contexts[index].wait{
                let space=self.runtime_current_space();
                let result=match wait{
                    Wait::Futex{address,key,deadline,..}=>self.runtime_futex_wait_result(space,address,key,deadline),
                    Wait::Pipe=>self.runtime_pipe_wait_result(index),
                    Wait::ArenaChild{status,parent,target}=>match self.runtime_wait_status(parent,target,status){
                        Ok(value)=>value,Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>None,
                        Err(RuntimeError::Rejected(error))=>Some(error),
                    },
                    Wait::Child{..}=>Some(-10),
                    #[cfg(feature="v0303-native-ipc-trial")]
                    Wait::Poll=>None,
                };
                if let Some(result)=result{
                    let resolved=if matches!(wait,Wait::Pipe)&&result!=i64::MIN{self.runtime_cancel_wait(index,result)}
                        else{self.runtime_publish_wait(index,result)};
                    if resolved&&matches!(wait,Wait::ArenaChild{..}){wait_diagnostic::wake_result(result);}
                }
            }
            let row=&self.runtime.contexts[index];
            // A Linux VM continuation owns its saved Context after Blocked.
            // Wake the selected process under a new D01 credit; only resume
            // may consume that request, including after a Busy scheduler wake.
            let ready=row.wake_result.is_some()||row.exit_pending||row.signal_resume
                ||self.runtime_linux().pending()
                ||row.signals.ready()&&!row.signal_stopped||row.pipe_operation.is_some()&&row.wait.is_none()
                ||self.runtime.exec.as_ref().is_some_and(|exec|exec.caller==index)
                ||self.native_owner_pending(row.record.actor());
            #[cfg(feature="v0303-native-ipc-trial")]
            let ready=ready || matches!(row.wait,Some(Wait::Poll)) && self.runtime_poll_ready();
            if ready{if let Ok(object)=self.runtime_context_object(key){retain(object);}}
        }
        self.runtime_reap_orphaned_zombies();
        self.runtime_release_zombies();
        if let Some(key)=selected{
            if self.runtime_select_key(key,entering).is_err(){self.runtime_clear_selection();}
        }else{self.runtime_clear_selection();}
    }
}

impl Group {
    pub(super) fn runtime_arena_send_signal(&mut self,regs:&[u64;31])->Result<i64,RuntimeError>{
        let (tid,number)=if regs[8]==131{(regs[1],regs[2])}else{(regs[0],regs[1])};
        let signal=u32::try_from(number).map_err(|_|RuntimeError::Rejected(-22))?;
        if signal>64{return Err(RuntimeError::Rejected(-22));}
        let target=self.runtime.contexts.iter().enumerate().find_map(|(index,c)|{
            let key=c.record.key()?;
            (c.record.actor().id==tid&&self.runtime_context_live(key)&&!self.runtime.contexts[index].exit_pending).then_some(key)
        }).ok_or(RuntimeError::Rejected(-3))?;
        let process=self.runtime.contexts[target.slot()].record.process().unwrap();
        let caller=self.runtime_selected_context().record.process().unwrap();
        let target_record=&self.runtime.processes[process.slot()].record;
        if caller!=process&&!(regs[8]==129&&target_record.parent()==Some(caller)){return Err(RuntimeError::Rejected(-1));}
        if regs[8]==131&&regs[0]!=target_record.actor().id{return Err(RuntimeError::Rejected(-3));}
        if signal==0{return Ok(0);}
        let sender=self.runtime_process_identity().id as u32;
        let row=&mut self.runtime.contexts[target.slot()];
        if signal==18||signal==9{row.signal_stopped=false;row.signal_resume=true;}
        row.signals.raise(&self.runtime.processes[process.slot()].actions,signal,
            signal::Info{code:if regs[8]==131{-6}else{0},sender_pid:sender,address:0},false)?;
        if row.signals.ready()&&row.wait.is_some(){self.runtime_cancel_wait(target.slot(),-4);}
        Ok(0)
    }
}

impl Group {
    fn runtime_cancel_construction(&mut self)->Result<bool,RuntimeError>{
        let Some(mut txn)=self.runtime.constructor.take()else{return Ok(true);};
        let result=(||{
            if txn.pending.is_some()||txn.admission.is_some()||txn.receipt.is_some(){
                let actor=txn.actor;let key=ObjectKey{id:actor.id,generation:actor.generation};
                let caller=self.runtime.processes[txn.parent.slot()].record.actor();
                try_scheduler(|scheduler|->Result<(),RuntimeError>{
                    let owner=unsafe{&mut *addr_of_mut!(D02)};
                    let mut state=owner.query(caller,txn.request).map_err(|_|RuntimeError::Retained)?;
                    if state==d02::State::Unknown{
                        let mut admission=txn.admission.ok_or(RuntimeError::Retained)?;
                        if admission.started.request.caller!=caller||admission.started.request.request_id!=txn.request
                            ||admission.started.request.digest!=txn.digest{return Err(RuntimeError::Retained);}
                        if admission.outcome==d02::Outcome::Unknown{
                            if scheduler.thread_affinity(key).is_ok(){return Err(RuntimeError::Retained);}
                            admission.outcome=d02::Outcome::NoEffect;admission.completed_ns=now_ns();txn.admission=Some(admission);
                        }
                        state=owner.complete_started(admission.started,d02::Completion{outcome:admission.outcome,completed_ns:admission.completed_ns},now_ns(),|ticket,completion|{
                            if ticket.request.caller!=caller||ticket.request.request_id!=txn.request||ticket.request.digest!=txn.digest{return Err(Error::Stale);}
                            match completion.outcome{
                                d02::Outcome::Created(created) if created==actor&&scheduler.thread_affinity(key)==Ok(1<<(GROUP_CPU+1))=>Ok(()),
                                d02::Outcome::NoEffect if scheduler.thread_affinity(key).is_err()=>Ok(()),_=>Err(Error::Stale),
                            }
                        }).map_err(|_|RuntimeError::Retained)?;
                    }
                    match state{
                        d02::State::Queued=>{owner.cancel_queued(caller,txn.request,now_ns(),|request|{
                            if request.digest==txn.digest&&scheduler.thread_affinity(key).is_err(){Ok(())}else{Err(Error::Stale)}
                        }).map_err(|_|RuntimeError::Retained)?;},
                        d02::State::Created(created) if created==actor=>{
                            if !self.runtime.processes[txn.process.slot()].scheduler_removed{
                                scheduler.remove(key).map_err(|_|RuntimeError::Retained)?;
                                self.runtime.processes[txn.process.slot()].scheduler_removed=true;
                            }
                            if !self.runtime.processes[txn.process.slot()].d02_exited{
                                owner.exited(actor,now_ns(),||if scheduler.thread_affinity(key).is_err(){Ok(())}else{Err(Error::Stale)})
                                    .map_err(|_|RuntimeError::Retained)?;
                                self.runtime.processes[txn.process.slot()].d02_exited=true;
                            }
                        },
                        d02::State::Rejected=>(),_=>return Err(RuntimeError::Retained),
                    }
                    Ok(())
                }).unwrap_or(Err(RuntimeError::Retained))?;
                txn.pending=None;txn.admission=None;txn.receipt=None;
            }
            txn.phase=ConstructionPhase::Abort;txn.failure=-116;
            match self.runtime_construction_abort(&mut txn){
                Err(RuntimeError::Rejected(_)) if self.runtime.processes[txn.process.slot()].record.phase()==Phase::Vacant=>Ok(true),
                _=>Ok(false),
            }
        })();
        if result!=Ok(true){self.runtime.constructor=Some(txn);}
        result
    }
}

impl Group {
    /// Pure proof for the outer worker after closed custody drained. Missing
    /// scheduler state alone is never evidence that this exact root retired.
    pub(in super::super) fn runtime_root_retired(&self,task:ObjectKey)->bool{
        if !self.runtime_arena()||!self.owner.actor.valid()
            ||task.id!=self.owner.actor.id||task.generation!=self.owner.actor.generation
            ||self.owner.tables.is_some()||self.runtime.constructor.is_some()
            ||self.runtime.exec.is_some()||self.runtime.prepared_exec.is_some()
            ||self.runtime.exec_in_progress.is_some(){return false;}
        let root=&self.runtime.processes[0];let context=&self.runtime.contexts[0];
        let (Some(process_key),Some(context_key))=(root.record.key(),context.record.key())else{return false;};
        if process_key.slot()!=0||process_key.generation()==0||context_key.slot()!=0||context_key.generation()==0
            ||!root.record.matches(process_key)||!context.record.matches(context_key)
            ||root.record.actor()!=self.owner.actor||context.record.actor()!=self.owner.actor
            ||root.record.parent().is_some()||context.record.process()!=Some(process_key)
            ||root.record.phase()!=Phase::Zombie||context.record.phase()!=Phase::Zombie
            ||!root.scheduler_removed||context.record.loaned()||context.saved.is_some(){return false;}
        if !self.runtime.processes.iter().enumerate().all(|(index,process)|{
            process.record.space().is_none()&&process.finalizer.is_none()&&process.descriptors.is_none()
                &&match process.record.phase(){
                    Phase::Vacant=>process.record.key().is_none(),
                    Phase::Zombie=>index==0&&process.scheduler_removed,
                    _=>false,
                }
        }){return false;}
        self.runtime.contexts.iter().all(|row|{
            if row.record.loaned()||row.saved.is_some(){return false;}
            match row.record.phase(){
                Phase::Vacant=>row.record.key().is_none()&&row.record.process().is_none(),
                Phase::Zombie=>row.record.process().is_some_and(|process_key|{
                    self.runtime.processes.get(process_key.slot()).is_some_and(|process|{
                        process.record.matches(process_key)&&process.record.phase()==Phase::Zombie
                            &&process.record.actor()==row.record.actor()
                    })
                }),
                _=>false,
            }
        })
    }

    /// Whole-Group revocation: caller closes custody before requesting drain.
    /// Each step retains original tickets and waits for real scheduler removal.
    pub(in super::super) fn runtime_arena_shutdown_step(&mut self,code:i32,deadline:u64)->bool{
        if now_ns()>=deadline{return false;}
        if !self.runtime_arena()||self.runtime.contexts.iter().any(|c|c.record.loaned()){return false;}
        ARENA_REPORT[13].fetch_or(code as u64,Ordering::AcqRel);
        if self.runtime_cancel_construction()!=Ok(true){return false;}
        if now_ns()>=deadline{return false;}
        if let Some(table)=self.runtime.prepared_exec.as_mut(){if table.close_all(&mut self.runtime.pipes).is_err(){return false;}}
        self.runtime.prepared_exec=None;self.runtime.exec=None;self.runtime.exec_in_progress=None;
        for index in (0..SLOTS).rev(){
            if now_ns()>=deadline{return false;}
            let Some(key)=self.runtime.contexts[index].record.key()else{continue;};
            if matches!(self.runtime.contexts[index].record.phase(),Phase::Vacant|Phase::Zombie){continue;}
            if self.runtime_select_key(key,0).is_err(){return false;}
            let Some(mut context)=self.runtime.contexts[index].saved.take()else{return false;};
            if self.runtime.contexts[index].record.phase()==Phase::Live{
                self.runtime.contexts[index].forced_exit.get_or_insert(code);context.regs[0]=code as u64;context.regs[8]=93;
            }
            let state=self.runtime_arena_finish_exit_step(&mut context,Some(deadline));self.runtime.contexts[index].saved=Some(context);
            if state==RunState::Exited{let _=self.runtime_retire_context(key,code);}
            self.runtime_clear_selection();return false;
        }
        if now_ns()>=deadline{return false;}
        if !self.native_owner_shutdown_complete(){return false;}
        self.runtime_reap_orphaned_zombies();
        self.runtime_release_zombies();
        if self.runtime.processes.iter().skip(1).any(|p|p.record.phase()!=Phase::Vacant){return false;}
        let objects=unsafe{&*addr_of!(OBJECTS)};
        if objects.snapshot().references!=0||self.runtime.contexts.iter().any(|c|c.pipe_operation.is_some()||c.wait.is_some()){return false;}
        report(12,0);report(13,0);report(2,4);self.runtime_clear_selection();true
    }
}

impl Group{
    fn runtime_observe_arena_entry(&self,root:u64){
        let role=self.runtime_role();let bit=1u64<<role;
        if ARENA_REPORT[4].load(Ordering::Acquire)&bit!=0{return;}
        if role<3{arena_observe(6+usize::from(role),self.runtime_current_actor().id);arena_observe(9+usize::from(role),root&0x0000_ffff_ffff_ffff);}
        ARENA_REPORT[4].fetch_or(bit,Ordering::AcqRel);
        let live=self.runtime.processes.iter().filter(|p|p.record.phase()==Phase::Live).count() as u64;
        ARENA_REPORT[3].fetch_max(live,Ordering::AcqRel);
    }
}
