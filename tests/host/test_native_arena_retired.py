"""Actual root-retirement proof, closed wrapper and outer removal adapter.

Registry activation, custody status and scheduler replies are explicit seams.
No host result substitutes for physical return, TLB completion or D01 settlement.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).parent))
from test_chromium_native_vm import ROOT,block,declaration


def actual_parts():
    business=(ROOT/'kernel/src/arch/aarch64/production/signed_business.rs').read_text()
    directory=ROOT/'kernel/src/arch/aarch64/production/signed_business'
    arena=(directory/'task_services/native_runtime/arena.rs').read_text()
    parallel=(directory/'task_services/parallel.rs').read_text()
    pool=(directory/'task_vm/pool.rs').read_text()
    runtime=(directory/'task_services/native_runtime.rs').read_text()
    records='\n'.join((declaration(arena,'SLOTS'),
        block(runtime,'pub(super) enum RuntimeError {',True),
        block(pool,'pub(in super::super) struct AddressSpaceKey {',True),
        *(block(arena,marker,True) for marker in (
            'pub(in super::super) struct ProcessKey {','impl ProcessKey {',
            'pub(in super::super) struct ContextKey {','impl ContextKey {',
            'pub(in super::super) enum Phase {','pub(in super::super) struct ProcessRecord {',
            'impl ProcessRecord {','pub(in super::super) struct ContextRecord {','impl ContextRecord {'))))
    proof=block(arena,'pub(in super::super) fn runtime_root_retired(')
    # Keep the real arena cfg: static fork has an earlier same-name wrapper.
    wrapper=block(parallel,'#[cfg(feature = "v0303-group-arena-trial")]\n'
        'pub(in super::super) fn root_retirement_complete(')
    # Compile the real gate. CPU0 must be able to retire while a peer holds
    # an admission reservation, without admitting ordinary scheduler work.
    remove='\n'.join((
        declaration(business,'SCHEDULER_HELD'),
        declaration(business,'SCHEDULER_GATE','static'),
        block((directory/'settlement.rs').read_text(),'fn admission_bit('),
        *(block(business,marker) for marker in (
            'fn try_claim_scheduler(', 'fn try_claim_settlement_scheduler(',
            'pub(super) fn try_scheduler<T>(', 'fn access_scheduler<T>(',
            'fn release_scheduler(', 'fn remove_retiring_worker(')),
    ))
    return [text.replace('pub(in super::super)','pub').replace('pub(super)','pub')
            for text in (records,proof,wrapper,remove)]


HARNESS=r'''
#![allow(dead_code)]
use std::cell::RefCell;
use std::ptr::addr_of_mut;
use std::sync::atomic::{AtomicBool,AtomicU16,AtomicU64,Ordering};
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Identity{id:u64,generation:u64}
impl Identity{fn valid(self)->bool{self.id!=0&&self.generation!=0}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct ObjectKey{id:u64,generation:u64}
#[derive(Clone,Copy)]struct Space{actor:Identity,tables:Option<()>}
// Keep the production control-plane and scheduler error domains distinct.
// A helper accidentally returning unqualified Error must fail compilation.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum Error{Denied}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum SvcError{Unauthorized,Busy}
mod cyxia_prototype{pub mod domains{
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Error{Stale,Busy}
}}
use cyxia_prototype::domains::Error as SchedulerError;
const GROUP_CPU:usize=2;
// RECORDS
struct ProcessRuntime{record:ProcessRecord,scheduler_removed:bool,d02_exited:bool,
    finalizer:Option<()>,descriptors:Option<()>}
struct ContextRuntime{record:ContextRecord,saved:Option<()>}
struct Runtime{processes:[ProcessRuntime;3],contexts:[ContextRuntime;3],
    constructor:Option<()>,exec:Option<()>,prepared_exec:Option<()>,exec_in_progress:Option<usize>}
struct Group{runtime:Runtime,owner:Space,arena:bool}
impl Group{
    fn runtime_arena(&self)->bool{self.arena}
    // PROOF
}
thread_local!{
    static GROUP:RefCell<Option<Group>>=const{RefCell::new(None)};
    static SCHED_REPLY:RefCell<Result<(),SchedulerError>>=const{RefCell::new(Err(SchedulerError::Stale))};
}
static mut SCHEDULER:Scheduler=Scheduler;
static SCHED_CALLS:AtomicU64=AtomicU64::new(0);
static REG_OK:AtomicBool=AtomicBool::new(true);
static ACT_OK:AtomicBool=AtomicBool::new(true);
static ACTIVE:AtomicBool=AtomicBool::new(false);
static META_CALLS:AtomicU64=AtomicU64::new(0);
struct Scheduler;
impl Scheduler{fn remove(&mut self,_:ObjectKey)->Result<(),SchedulerError>{
    SCHED_CALLS.fetch_add(1,Ordering::AcqRel);SCHED_REPLY.with(|cell|*cell.borrow())
}}
// Exercise the interval between peer reservation and mailbox publication.
mod settlement{
    pub fn occupied()->bool{false}
    pub fn pending()->bool{false}
}
fn signal_scheduler_event(){unreachable!()}
mod owner_context{
    use super::*;
    pub fn registration(actor:Identity)->Result<Identity,SvcError>{
        if REG_OK.load(Ordering::Acquire){Ok(actor)}else{Err(SvcError::Unauthorized)}
    }
    pub struct Activation;
    impl Drop for Activation{fn drop(&mut self){ACTIVE.store(false,Ordering::Release);}}
    pub fn activate(_:Identity)->Result<Activation,SvcError>{
        if !ACT_OK.load(Ordering::Acquire){return Err(SvcError::Busy);}
        assert!(!ACTIVE.swap(true,Ordering::AcqRel));Ok(Activation)
    }
}
mod task_services{pub mod parallel{
    use super::super::*;
    pub struct Custody{pub closed:AtomicBool,pub loans:AtomicU64}
    impl Custody{
        fn closed(&self)->bool{self.closed.load(Ordering::Acquire)}
        fn outstanding(&self)->u64{self.loans.load(Ordering::Acquire)}
    }
    pub static CUSTODY:Custody=Custody{closed:AtomicBool::new(true),loans:AtomicU64::new(0)};
    fn actor(epoch:u64)->Identity{Identity{id:258,generation:epoch}}
    fn finish<T>(operation:impl FnOnce(&Group)->T)->T{
        assert!(ACTIVE.load(Ordering::Acquire));META_CALLS.fetch_add(1,Ordering::AcqRel);
        GROUP.with(|group|operation(group.borrow().as_ref().unwrap()))
    }
    // WRAPPER
}}
// REMOVE
fn task()->ObjectKey{ObjectKey{id:258,generation:7}}
fn unreleased_group()->Group{
    let mut group=Group{runtime:Runtime{
        processes:std::array::from_fn(|_|ProcessRuntime{record:ProcessRecord::empty(),scheduler_removed:false,
            d02_exited:false,finalizer:None,descriptors:None}),
        contexts:std::array::from_fn(|_|ContextRuntime{record:ContextRecord::empty(),saved:None}),
        constructor:None,exec:None,prepared_exec:None,exec_in_progress:None,
    },owner:Space{actor:Identity{id:258,generation:7},tables:None},arena:true};
    for slot in 0..3{
        let parent=if slot==0{None}else{group.runtime.processes[slot-1].record.key()};
        let actor=Identity{id:258+slot as u64,generation:7};
        let process=group.runtime.processes[slot].record.reserve(slot,actor,parent,slot as u8).unwrap();
        let space=AddressSpaceKey{slot:slot as u16,generation:1};
        group.runtime.processes[slot].record.attach_space(process,space).unwrap();
        group.runtime.processes[slot].record.publish(process).unwrap();
        let context=group.runtime.contexts[slot].record.reserve(slot,actor,process).unwrap();
        group.runtime.contexts[slot].record.publish(context).unwrap();
        group.runtime.processes[slot].record.close(process,0).unwrap();
        group.runtime.processes[slot].record.retired(process,space).unwrap();
        group.runtime.contexts[slot].record.close(context).unwrap();
        group.runtime.contexts[slot].record.retired(context).unwrap();
        group.runtime.processes[slot].scheduler_removed=true;
        group.runtime.processes[slot].d02_exited=slot!=0;
    }group
}
fn terminal_group()->Group{
    let mut group=unreleased_group();
    // This proof-only suite starts after the external D02 acknowledgement.
    // The real original-Owner handshake is in test_native_arena_history.
    for slot in (1..3).rev(){
        let key=group.runtime.processes[slot].record.key().unwrap();
        let parent=group.runtime.processes[slot].record.parent().unwrap();
        group.runtime.processes[slot].record.reap(key,parent).unwrap();
        group.runtime.processes[slot].record.release(key).unwrap();
        let context=group.runtime.contexts[slot].record.key().unwrap();
        group.runtime.contexts[slot].record.release(context).unwrap();
        group.runtime.processes[slot].scheduler_removed=false;
        group.runtime.processes[slot].d02_exited=false;
    }
    group
}
fn reset(){
    GROUP.with(|value|*value.borrow_mut()=Some(terminal_group()));
    SCHED_REPLY.with(|value|*value.borrow_mut()=Err(SchedulerError::Stale));
    SCHEDULER_GATE.store(0,Ordering::Release);SCHED_CALLS.store(0,Ordering::Release);
    REG_OK.store(true,Ordering::Release);ACT_OK.store(true,Ordering::Release);
    ACTIVE.store(false,Ordering::Release);META_CALLS.store(0,Ordering::Release);
    task_services::parallel::CUSTODY.closed.store(true,Ordering::Release);
    task_services::parallel::CUSTODY.loans.store(0,Ordering::Release);
}
#[test]
fn exact_terminal_root_skips_only_its_duplicate_remove(){
    reset();assert_eq!(remove_retiring_worker(GROUP_CPU,task()),Some(Ok(())));
    assert_eq!(SCHED_CALLS.load(Ordering::Acquire),0);
    assert_eq!(META_CALLS.load(Ordering::Acquire),1);assert!(!ACTIVE.load(Ordering::Acquire));
}
#[test]
fn actor_epoch_and_full_record_relationship_are_required(){
    let mut group=terminal_group();assert!(group.runtime_root_retired(task()));
    assert!(!group.runtime_root_retired(ObjectKey{id:259,..task()}));
    assert!(!group.runtime_root_retired(ObjectKey{generation:8,..task()}));
    group.runtime.contexts[0].record.process.as_mut().unwrap().generation+=1;
    assert!(!group.runtime_root_retired(task()));
    group=terminal_group();group.runtime.contexts[0].record.actor.id+=1;
    assert!(!group.runtime_root_retired(task()));
    group=terminal_group();group.runtime.processes[0].record.parent=Some(ProcessKey{slot:1,generation:1});
    assert!(!group.runtime_root_retired(task()));
}
#[test]
fn real_removal_root_clear_and_all_descendant_debts_are_required(){
    let mutations:[fn(&mut Group);12]=[
        |g|g.runtime.processes[0].scheduler_removed=false,
        |g|g.owner.tables=Some(()),|g|g.runtime.contexts[0].record.loaned=true,
        |g|g.runtime.contexts[0].saved=Some(()),|g|g.runtime.constructor=Some(()),
        |g|g.runtime.exec=Some(()),|g|g.runtime.processes[2].record.phase=Phase::Closing,
        |g|g.runtime.processes[2].record.phase=Phase::Zombie,|g|g.runtime.processes[2].finalizer=Some(()),
        |g|g.runtime.processes[2].descriptors=Some(()),|g|g.runtime.contexts[2].saved=Some(()),
        |g|g.runtime.contexts[2].record.loaned=true,
    ];
    for mutate in mutations{let mut group=terminal_group();mutate(&mut group);assert!(!group.runtime_root_retired(task()));}
    assert!(!unreleased_group().runtime_root_retired(task()),"physical retirement alone leaves child history owed");
}
#[test]
fn missing_proof_preserves_stale_busy_and_lock_contention(){
    reset();GROUP.with(|group|group.borrow_mut().as_mut().unwrap().runtime.processes[0].scheduler_removed=false);
    assert_eq!(remove_retiring_worker(GROUP_CPU,task()),Some(Err(SchedulerError::Stale)));
    SCHED_REPLY.with(|reply|*reply.borrow_mut()=Err(SchedulerError::Busy));
    assert_eq!(remove_retiring_worker(GROUP_CPU,task()),Some(Err(SchedulerError::Busy)));
    SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    assert_eq!(remove_retiring_worker(GROUP_CPU,task()),None);
    assert_eq!(SCHED_CALLS.load(Ordering::Acquire),2);
}
#[test]
fn cpu0_retirement_preserves_peer_reservation_and_respects_held_gate(){
    reset();
    let root=ObjectKey{id:256,generation:7};
    let peer=admission_bit(GROUP_CPU);
    SCHEDULER_GATE.store(peer|SCHEDULER_HELD,Ordering::Release);
    assert_eq!(remove_retiring_worker(0,root),None);
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),peer|SCHEDULER_HELD);
    release_scheduler();
    assert_eq!(remove_retiring_worker(3,ObjectKey{id:259,generation:7}),None);
    assert_eq!(SCHED_CALLS.load(Ordering::Acquire),0);
    assert_eq!(remove_retiring_worker(0,root),Some(Err(SchedulerError::Stale)));
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),peer);
    SCHED_REPLY.with(|reply|*reply.borrow_mut()=Ok(()));
    assert_eq!(remove_retiring_worker(0,root),Some(Ok(())));
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),peer);
    assert_eq!(SCHED_CALLS.load(Ordering::Acquire),2);
    assert_eq!(META_CALLS.load(Ordering::Acquire),0);
}
#[test]
fn other_workers_always_take_the_real_scheduler_path(){
    reset();SCHED_REPLY.with(|reply|*reply.borrow_mut()=Ok(()));
    assert_eq!(remove_retiring_worker(3,ObjectKey{id:259,generation:7}),Some(Ok(())));
    assert_eq!(SCHED_CALLS.load(Ordering::Acquire),1);assert_eq!(META_CALLS.load(Ordering::Acquire),0);
}
#[test]
fn wrapper_requires_closed_custody_zero_loans_and_exact_activation(){
    reset();task_services::parallel::CUSTODY.closed.store(false,Ordering::Release);
    assert!(!task_services::parallel::root_retirement_complete(task()));
    task_services::parallel::CUSTODY.closed.store(true,Ordering::Release);
    task_services::parallel::CUSTODY.loans.store(1,Ordering::Release);
    assert!(!task_services::parallel::root_retirement_complete(task()));
    task_services::parallel::CUSTODY.loans.store(0,Ordering::Release);REG_OK.store(false,Ordering::Release);
    assert!(!task_services::parallel::root_retirement_complete(task()));
    REG_OK.store(true,Ordering::Release);ACT_OK.store(false,Ordering::Release);
    assert!(!task_services::parallel::root_retirement_complete(task()));
    assert_eq!(META_CALLS.load(Ordering::Acquire),0);
}
'''


class ArenaRetiredTests(unittest.TestCase):
    def test_actual_root_proof_wrapper_and_outer_remove(self):
        records,proof,wrapper,remove=actual_parts()
        no_identity=proof.replace('||task.id!=self.owner.actor.id||task.generation!=self.owner.actor.generation','')
        no_removed=proof.replace('||!root.scheduler_removed','').replace(
            'Phase::Zombie=>index==0&&process.scheduler_removed',
            'Phase::Zombie=>index==0')
        ignore_error=remove.replace('try_scheduler(|scheduler| scheduler.remove(task))',
            'try_scheduler(|scheduler| scheduler.remove(task)).map(|_| Ok(()))')
        variants=(('actual',proof,remove,None,0),
            ('missing-root-identity',no_identity,remove,'actor_epoch_and_full_record_relationship_are_required',101),
            ('missing-root-remove-proof',no_removed,remove,'real_removal_root_clear_and_all_descendant_debts_are_required',101),
            ('promotes-stale-remove',proof,ignore_error,'missing_proof_preserves_stale_busy_and_lock_contention',101))
        for name,selected,remove_body,case,expected in variants:
            with self.subTest(variant=name),tempfile.TemporaryDirectory(prefix='cyx-arena-retired-') as directory:
                if case:self.assertTrue(selected!=proof or remove_body!=remove)
                source=HARNESS.replace('// RECORDS',records).replace('// PROOF',selected).replace('// WRAPPER',wrapper).replace('// REMOVE',remove_body)
                directory=Path(directory);path=directory/'retired.rs';binary=directory/'retired';path.write_text(source)
                # Direct rustc does not resolve Cargo feature implications:
                # arena -> native-fork-vm -> group-parallel. Keep the extracted
                # outer adapter on the same production branch as the arena.
                built=subprocess.run([os.environ.get('RUSTC','rustc'),'--edition=2024','--test','--cfg',
                    'feature="v0303-group-arena-trial"','--cfg',
                    'feature="v0303-group-parallel-trial"',str(path),'-o',str(binary)],capture_output=True,text=True,timeout=60)
                self.assertEqual(built.returncode,0,built.stdout+built.stderr)
                command=[str(binary),'--test-threads=1','--nocapture']
                if case:command+=['--exact',case]
                ran=subprocess.run(command,capture_output=True,text=True,timeout=30)
                self.assertEqual(ran.returncode,expected,ran.stdout+ran.stderr)
                self.assertIn('7 passed' if not case else '1 failed',ran.stdout)


if __name__=='__main__':unittest.main()
