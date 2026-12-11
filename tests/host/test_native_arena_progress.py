"""Execute the actual bounded arena observer; tokens/VM storage are host seams.

The observer can read retained metadata but this harness gives it no VM lookup,
authorization, allocation or scheduler API. It proves observation semantics,
not Guest progress or physical retirement.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration


ARENA = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs"
HARNESS = r'''
#![allow(dead_code)]
mod native { mod arena {
    use std::sync::atomic::Ordering;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] struct Identity { id:u64,generation:u64 }
    impl Identity { fn valid(self)->bool {self.id!=0&&self.generation!=0} }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] enum RuntimeError { Retained,Rejected(i64) }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] struct AddressSpaceKey { slot:u16,generation:u64 }
    impl AddressSpaceKey {fn slot(self)->usize{self.slot as usize} fn generation(self)->u64{self.generation}}
    mod user { // ACTUAL_CONTEXT
    }
    mod owner_context {pub type RuntimeReservation=();pub type PreparedRegistration=();pub type Registration=();}
    mod vm {pub type RootDataCharge=();}
    mod d02 {pub type Request=();}
    type RootLease=();type Admission=();type ChildReceipt=();
    #[derive(Clone,Copy)] enum Wait { Futex{},Pipe,Child{},ArenaChild{} }
    struct Linux { pending:Option<u64> }
    impl Linux { // ACTUAL_PENDING
    }
    struct ContextRuntime {record:ContextRecord,wait:Option<Wait>,exit_pending:bool,forced_exit:Option<i32>,
        signal_resume:bool,signal_stopped:bool,pipe_operation:Option<()>,wake_result:Option<i64>}
    struct ProcessRuntime {record:ProcessRecord,linux:Option<Linux>}
    struct Runtime {contexts:[ContextRuntime;3],processes:[ProcessRuntime;3],constructor:Option<Construction>}
    struct Group {runtime:Runtime,linux:Linux,parallel_faults:[Option<u64>;3],pending_actor:Option<Identity>}
    fn now_ns()->u64{900}
    impl Group {
        fn native_owner_pending(&self,actor:Identity)->bool{self.pending_actor==Some(actor)}
        // ACTUAL_OBSERVER
    }
    // ACTUAL_ITEMS
    fn snapshot()->Vec<u64>{ARENA_PROGRESS.iter().map(|word|word.load(Ordering::Relaxed)).collect()}
    fn group()->(Group,ContextKey){
        for word in &ARENA_PROGRESS{word.store(0,Ordering::Relaxed);}
        let mut group=Group{runtime:Runtime{
            contexts:std::array::from_fn(|_|ContextRuntime{record:ContextRecord::empty(),wait:None,exit_pending:false,
                forced_exit:None,signal_resume:false,signal_stopped:false,pipe_operation:None,wake_result:None}),
            processes:std::array::from_fn(|_|ProcessRuntime{record:ProcessRecord::empty(),linux:None}),constructor:None},
            linux:Linux{pending:None},parallel_faults:[None;3],pending_actor:None};
        let actor=Identity{id:288,generation:7};
        let process=group.runtime.processes[1].record.reserve(1,actor,None,1).unwrap();
        group.runtime.processes[1].record.attach_space(process,AddressSpaceKey{slot:1,generation:9}).unwrap();
        group.runtime.processes[1].record.publish(process).unwrap();
        group.runtime.processes[1].linux=Some(Linux{pending:None});
        let key=group.runtime.contexts[1].record.reserve(1,actor,process).unwrap();
        group.runtime.contexts[1].record.publish(key).unwrap();(group,key)
    }
    #[test] fn retained_context_and_constructor_are_observed_without_consuming_custody(){
        let (mut group,key)=group();let actor=group.runtime.contexts[1].record.actor();
        group.runtime.contexts[1].record.lend(key).unwrap();
        group.runtime.processes[1].linux.as_mut().unwrap().pending=Some(44);
        group.parallel_faults[1]=Some(0xc000004000);group.pending_actor=Some(actor);
        group.runtime.constructor=Some(Construction{caller:key,parent:ProcessKey{slot:1,generation:1},
            source:AddressSpaceKey{slot:1,generation:9},process:ProcessKey{slot:2,generation:3},
            context:ContextKey{slot:2,generation:5},destination:AddressSpaceKey{slot:2,generation:11},
            actor:Identity{id:289,generation:7},request:45,digest:[3;32],role:2,fork:true,
            reservation:None,lease:Some(()),prepared:Some(()),registration:None,charge:None,
            phase:ConstructionPhase::Memory,page:7,pending:None,admission:None,receipt:None,failure:-12});
        let mut context=user::Context::empty();context.pc=0x1234;context.esr=0x96000006;
        context.far=0x4444;context.regs[8]=29;context.regs[19]=7;
        group.runtime_observe_arena_progress(key,&context);let words=snapshot();
        assert_eq!(words.len()*8,584);assert_eq!(PUBLICATION_BYTES,128+48+584);
        assert_eq!(&words[0..8],&[PROGRESS_MAGIC,1,2,1,1,900,1,0]);assert_eq!(words[72],2);
        assert_eq!(&words[8..24],&[1,1,2,3,289,7,45,2,7,(-12i64) as u64,262,1,9,2,11,2]);
        assert_eq!(&words[40..56],&[1,288,7,1,1,3,3,67,0,29,7,0x1234,0x96000006,0x4444,0xc000004000,900]);
        group.runtime_observe_arena_progress(key,&user::Context::empty());let later=snapshot();
        assert_eq!(later[2],4);assert_eq!(later[72],4);assert_eq!(&later[49..54],&words[49..54]);
        assert!(group.runtime.contexts[1].record.loaned());
        assert_eq!(group.runtime.processes[1].linux.as_ref().unwrap().pending,Some(44));
        assert_eq!(group.parallel_faults[1],Some(0xc000004000));
        let txn=group.runtime.constructor.as_ref().unwrap();assert_eq!((txn.request,txn.page),(45,7));
        assert!(txn.lease.is_some()&&txn.prepared.is_some());assert_eq!(txn.digest,[3;32]);
    }
    #[test] fn invalid_or_stale_identity_cannot_publish_or_reopen_a_space(){
        let (mut group,key)=group();let context=user::Context::empty();let empty=snapshot();
        group.runtime_observe_arena_progress(ContextKey{slot:3,generation:1},&context);assert_eq!(snapshot(),empty);
        group.runtime_observe_arena_progress(ContextKey{slot:1,generation:2},&context);assert_eq!(snapshot(),empty);
        group.runtime.contexts[1].record.process.as_mut().unwrap().generation+=1;
        group.runtime_observe_arena_progress(key,&context);assert_eq!(snapshot(),empty);
        group.runtime.contexts[1].record.process.as_mut().unwrap().generation-=1;
        group.runtime.processes[1].record.actor.id+=1;
        group.runtime_observe_arena_progress(key,&context);assert_eq!(snapshot(),empty);
    }
    #[test] fn reused_context_clears_the_old_trap_and_completed_constructor(){
        let (mut group,key)=group();let mut context=user::Context::empty();context.pc=0x1234;
        group.runtime_observe_arena_progress(key,&context);assert_eq!(snapshot()[51],0x1234);
        let replacement=ContextKey{slot:1,generation:key.generation()+1};
        group.runtime.contexts[1].record.key=Some(replacement);
        group.runtime.contexts[1].record.generation=replacement.generation();
        group.runtime_observe_arena_progress(replacement,&user::Context::empty());let words=snapshot();
        assert_eq!(words[40],replacement.generation());assert!(words[49..54].iter().all(|word|*word==0));
        assert_eq!(words[6],0);assert!(words[8..24].iter().all(|word|*word==0));
    }
}}
'''


class NativeArenaProgressTests(unittest.TestCase):
    def test_actual_observer_preserves_contexts_tokens_and_incarnations(self):
        arena=ARENA.read_text()
        items="\n".join((
            *(declaration(arena,name) for name in ('SLOTS','PROGRESS_MAGIC','PROGRESS_WORDS','PUBLICATION_BYTES')),
            *(line for line in arena.splitlines() if line.startswith(('static ARENA_REPORT:','static ARENA_PROGRESS:',
                'static PUBLISHED_ACTORS:','static PUBLISHED_EPOCHS:'))),
            *(block(arena,marker,True) for marker in ('pub(in super::super) struct ProcessKey {','impl ProcessKey {',
                'pub(in super::super) struct ContextKey {','impl ContextKey {','pub(in super::super) enum Phase {',
                'pub(in super::super) struct ProcessRecord {','impl ProcessRecord {',
                'pub(in super::super) struct ContextRecord {','impl ContextRecord {',
                'enum ConstructionPhase {','pub(in super::super) struct Construction {')),
        ))
        context=(ROOT/'crates/arch-aarch64/src/user.rs').read_text()
        linux=(ARENA.parent.parent/'linux_process.rs').read_text()
        source=HARNESS.replace('// ACTUAL_ITEMS',items).replace('// ACTUAL_OBSERVER',block(arena,
            'pub(in super::super) fn runtime_observe_arena_progress(')).replace('// ACTUAL_PENDING',
            block(linux,'pub(super) fn pending(')).replace('// ACTUAL_CONTEXT',block(context,'pub struct Context {',True)
            +'\nimpl Context {\n'+block(context,'pub const fn empty(')+'\n}')
        with tempfile.TemporaryDirectory(prefix='cyx-arena-progress-') as folder:
            folder=Path(os.environ.get('CYX_ARENA_PROGRESS_EVIDENCE_DIR',folder));folder.mkdir(parents=True,exist_ok=True)
            path=folder/'observer.rs';path.write_text(source)
            built=subprocess.run([os.environ.get('RUSTC','rustc'),'--edition=2024','--test',str(path),'-o',str(folder/'observer')],
                capture_output=True,text=True,timeout=60)
            (folder/'compile.log').write_text(built.stdout+built.stderr)
            self.assertEqual(built.returncode,0,built.stdout+built.stderr)
            ran=subprocess.run([str(folder/'observer'),'--test-threads=1'],capture_output=True,text=True,timeout=30)
            (folder/'run.log').write_text(ran.stdout+ran.stderr)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr);self.assertIn('3 passed',ran.stdout)


if __name__=='__main__':unittest.main()
