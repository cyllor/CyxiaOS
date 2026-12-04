"""Submitted initial custody and real Control poll/Task settlement.

Registry/resource/hardware/capture boundaries are explicit; host timing is not WCET.
"""
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from doctor import RUST_BIN,env
from test_governance_billing_priority import function


def root_support(observe_stale=False):
    replay=(ROOT/'kernel/src/runtime/control/domain_control/replay.rs').read_text()
    control=(ROOT/'kernel/src/runtime/control/domain_control.rs').read_text()
    support=(ROOT/'tests/host/candidate_initial_support.rs').read_text()
    initial='#[derive(Clone,Copy)] struct CandidatePublication;'
    if 'struct CandidatePublication' in replay:
        initial='#[derive(Clone,Copy)]\n'+function(replay,'struct CandidatePublication')
    hook='pub(super) fn candidate_execution(_:ApplyId,_:PolicyStamp,_:ExecutionState) {}'
    if 'fn candidate_execution(' in replay: hook=function(replay,'pub(super) fn candidate_execution(')
    support=support.replace('// CANDIDATE_GUARD',function(control,'impl Drop for Guard').replace('impl Drop for Guard','struct Guard;\nimpl Drop for Guard'))
    support=support.replace('// CANDIDATE_TOKEN','#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n'+function(replay,'pub struct Token'))
    support=support.replace('// CANDIDATE_INITIAL_TYPE',initial)
    support=support.replace('// CANDIDATE_ROOT_BODIES','\n'.join([
        re.search(r'^static BASELINE_ACTIVATION_PENDING:.*;$',replay,re.M)[0],
        function(replay,'pub(super) fn publish_baseline_activation_hint('),
        function(replay,'pub fn baseline_activation_pending('),function(replay,'pub(super) fn published<P: PlanView>('),hook]))
    stale='pub(super) fn candidate_stale<T>(_: &T) {}'
    if observe_stale and 'fn candidate_stale(' in replay:stale=function(replay,'pub(super) fn candidate_stale(')
    support=support.replace('// CANDIDATE_STALE_HOOK',stale)
    support=support.replace('// CANDIDATE_STALE_CASE',(ROOT/'tests/host/candidate_stale_support.rs').read_text() if observe_stale else '')
    extra=', stamp' if 'first_stamp: Option<PolicyStamp>' in replay else ''
    return support.replace('// CANDIDATE_PUBLISHED_CALL',f'published(&plan,id.boot_epoch{extra})?;')


class CandidatePublicationProgress(unittest.TestCase):
    def test_submitted_identity_and_terminal_updates(self):
        task=(ROOT/'kernel/src/runtime/tasks/domain_tasks.rs').read_text()
        control=(ROOT/'kernel/src/runtime/control/domain_control.rs').read_text()
        template=(ROOT/'tests/host/execution_trace_hooks_harness.rs').read_text()
        pieces=[re.search(r'^static LOCK:.*;$',task,re.M)[0],
            '#[path='+json.dumps(str(ROOT/'kernel/src/runtime/tasks/domain_tasks/owner_gate.rs'))+'] mod owner_gate;']
        pieces += [function(task,s) for s in ['struct Guard','impl Guard','impl Drop for Guard',
            'fn acquire_guard()','fn locked<R>','fn locked_with_guard<R>','fn complete_locked(']]
        program=template[:template.index('mod warm {')]
        program=program.replace(function(program,'mod replay {'),'')
        program=program.replace('// TRACE_MODULE','#[path='+json.dumps(str(ROOT/'kernel/src/runtime/learning/learning_evidence/execution_trace.rs'))+'] pub(crate) mod trace;')
        program=program.replace('// TASK_BODIES','\n'.join(pieces))
        program=program.replace('struct State {owner:Owner,registry:Registry}', 'pub struct State {owner:Owner,registry:Registry}')
        program=program.replace('struct Registry; impl Registry {','static REGISTRY_FAIL:AtomicBool=AtomicBool::new(false);\nstruct Registry; impl Registry {')
        program=program.replace('fn reconcile(&mut self,_:ApplyId,_:u64,_:ExecutionState)->Result<(),Error>{Ok(())}',
            'fn reconcile(&mut self,_:ApplyId,_:u64,_:ExecutionState)->Result<(),Error>{if REGISTRY_FAIL.load(Ordering::Acquire){Err(Error::Stale)}else{Ok(())}}')
        program=program.replace('// CONTROL_BODIES','\n'.join(function(control,s) for s in [
            'fn execution_blocks_replacement(','fn execution_limit(','pub fn poll('])+root_support(True))
        # Execute native precommit through the actual post-commit Root hook.
        # Desired writes after that hook remain the original Control fixture's
        # explicit publication boundary; commit itself is a counted facade.
        publication=(ROOT/'tests/host/native_publication_clock_harness.rs').read_text()
        publication=publication.replace('#![allow(dead_code)]','').replace('extern crate self as cyxia_arch_aarch64;','')
        publication=publication.replace('use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};',
            'use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};\nuse super::replay;')
        publication=publication.replace('policy::{self, ModelBinding', 'policy::{self, PlanView, ModelBinding')
        publication=publication.replace('// NATIVE_CLOCK',function(control,'impl policy::Clock for NativeClock'))
        resolved=function(control,"impl<S: PublicationScope> Executor<'_, S>")
        resolved=resolved.replace("impl<S: PublicationScope> Executor<'_, S>",'impl Executor')
        publication=publication.replace('// NATIVE_RESOLVED_SLOT',resolved)
        publication=publication.replace('// SUBMISSION_TRACE_MODULE','#[path='+json.dumps(str(ROOT/'kernel/src/runtime/control/domain_control/submission.rs'))+'] mod submission;')
        # Keep the real diagnostic call and its Job input. This Root bridge
        # does not begin a diagnostic row or prove publication-cost accounting.
        publication+='\n#[path='+json.dumps(str(ROOT/'kernel/src/runtime/control/domain_control/publication_cost.rs'))+'] mod publication_cost;\n'
        publish=function(control,'fn publish(&mut self, plan: &P, version: u64, at: u64)').replace('plan: &P,','plan: &Plan,')
        cutoff=publish.index('        for (index, d) in plan.iter().enumerate() {',publish.index('self.scope.commit('));cutoff=publish.rfind('\n',0,cutoff)+1
        suffix=publish[publish.rfind('\n        })();'):] if 'let result = (|| {' in publish else '\n}'
        publish=publish[:cutoff]+'self.published+=1;Ok(())'+suffix
        publication=publication.replace('// NATIVE_PRECOMMIT',publish)
        publication=publication.replace('wall_deadline: u64, published: usize,','wall_deadline: u64, published: usize,boot:u64,job:u64,')
        publication=publication.replace('wall_deadline: 150_000_000, published: 0','wall_deadline: 150_000_000, published: 0,boot:7,job:51')
        publication=publication.replace('id: 1, generation: 1','id: 12, generation: 1').replace('plan_seq: 1,','plan_seq: 51,')
        publication=publication.replace('controller_epoch: 1,','controller_epoch: 2,').replace('snapshot_seq: 1,','snapshot_seq: 51,')
        publication+='''
impl Scope {fn commit(&self,_:&Owner,_:ModelBinding,_:&Plan,stamps:&[PolicyStamp],boot:u64,_:u64)->Result<(),Error>{
    assert_eq!(boot,7);assert_eq!(stamps.first().copied(),Some(super::STAMP));
    assert!(!replay::baseline_activation_pending(),"initial hint preceded commit");Ok(())}}
pub fn scenario(){replay::reset();let(mut executor,wire)=fixture(100,1);
    super::with(|_|executor.publish(&policy_wire::decode_plan(&wire).unwrap(),41,100_000_010)).unwrap();
    assert!(replay::baseline_activation_pending(),"native publication did not bind its actual initial stamp");
    println!("candidate native publication bridge passed");}
'''
        program=program.replace('    pub fn observe(){poll(now()).unwrap();}',
            '    pub fn observe(){poll(now()).unwrap();}\n pub mod publication{'+publication+'}\n')
        program=program.replace(function(program,'mod domain_evidence {'),'// ACTUAL_DOMAIN_EVIDENCE')
        program+='\nmod domain_platform {pub fn now_ns()->u64{super::now()}}\n'
        program=program.replace('fn bind_dependencies(_: &Owner,_:Action,_:ObjectKey,_:u64)->Result<[Option<u8>;2],Error>{Ok([None;2])}',
            'static BIND_MODE:AtomicU64=AtomicU64::new(0);\nfn bind_dependencies(_: &Owner,_:Action,_:ObjectKey,_:u64)->Result<[Option<u8>;2],Error>{match BIND_MODE.load(Ordering::Acquire){2=>Err(Error::Stale),4=>Ok([Some(1),None]),_=>Ok([None;2])}}')
        old='fn with<T>(f:impl FnOnce(&mut State)->Result<T,Error>)->Result<T,Error>{let mut guard=STATE.try_lock().map_err(|_|Error::Busy)?;f(&mut guard)}'
        program=program.replace(old,'''pub fn with<T>(f:impl FnOnce(&mut State)->Result<T,Error>)->Result<T,Error>{
            let mut guard=STATE.try_lock().map_err(|_|Error::Busy)?;
            CLAIMED.store(true,Ordering::Release);let _root_guard=Guard;f(&mut guard)}''')
        program+='\nfn main(){trace::begin(RUN,Family{domain:1,kind:1},key(12),STAMP.snapshot_ns);task::initialize();match std::env::args().nth(1).unwrap_or_default().as_str(){"denial_scope"=>control::replay::stale_scope_scenario(),"root"=>control::replay::scenario(),"renewal"=>control::replay::renewal_scenario(),"publish"=>control::publication::scenario(),_=>control::candidate_poll_scenario()}}\n'
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);evidence=d/'evidence.rs'
            evidence.write_text((ROOT/'kernel/src/diagnostics/domain_evidence.rs').read_text()+'\npub fn candidate_stale_header()->[u64;36]{core::array::from_fn(|i|get(220+i))}\n')
            program=program.replace('// ACTUAL_DOMAIN_EVIDENCE','#[path='+json.dumps(str(evidence))+'] mod domain_evidence;')
            source=d/'harness.rs';source.write_text(program)
            (d/'Cargo.toml').write_text('[package]\nname="candidate-initial"\nversion="0.1.0"\nedition="2024"\n[[bin]]\nname="initial"\npath="harness.rs"\n[dependencies]\ncyxia-prototype={path='+json.dumps(str(ROOT/'crates/prototype'))+'}\n[workspace]\n')
            command=[str(RUST_BIN/'cargo'),'run','--offline','--manifest-path',str(d/'Cargo.toml'),'--target-dir',str(ROOT/'target/host-candidate-initial')]
            failures=[]
            for case in ['denial_scope','denial_core','denial_ledger','denial_binder','denial_binding','denial_executor','root','renewal','renewal_stale','publish','stale','failed','busy','deadline','unknown','applied','registry','registry_first_apply']:
                r=subprocess.run(command+['--',case],cwd=ROOT,env=env(),capture_output=True,text=True,timeout=120)
                if r.returncode: failures.append(case+'\n'+r.stdout+r.stderr)
            self.assertFalse(failures,'\n'.join(failures))
            hook='            replay::candidate_execution(d.apply, d.stamp, d.state);'
            mutants=[
                (program.replace('        replay::published(plan, self.boot, stamps[..plan.len()].first().copied())?;',''),
                 'publish','native publication did not bind its actual initial stamp'),
                (program.replace('replay::published(plan, self.boot, stamps[..plan.len()].first().copied())?',
                    'replay::published(plan, self.boot, None)?'),
                 'publish','native publication did not bind its actual initial stamp'),
                (program.replace(hook,''),'stale','real final Control state did not update the initial hint'),
                (program.replace('                replay::candidate_stale(&denial);',''),'denial_ledger','actual candidate pre-executor Stale lost its original denial facts'),
                (program.replace(function(program,'pub(super) fn candidate_stale('),'pub(super) fn candidate_stale<T>(_:&T){}'),'denial_core','actual candidate pre-executor Stale lost its original denial facts'),
                (program.replace('e.current_ledger,','e.expected_ledger,'),'denial_ledger','assertion `left == right` failed'),

                (program.replace(hook,'if d.apply.plan_seq==51{'+hook+'}'),'renewal_stale','real final Control state did not update the initial hint'),
                (program.replace('old.state.terminal()','true'),'renewal','new publication replaced an unresolved renewal'),
                (program.replace('first.plan_seq <= apply.plan_seq','first.plan_seq == apply.plan_seq'),'renewal','terminal actual renewal retained priority'),
                (program.replace('initial.apply.plan_seq > first_apply.plan_seq','false'),'renewal','actual candidate renewal lost its paid progress opportunity'),
                (program.replace('        if first {','        if true {'),'renewal','renewal replaced the original captured first identity'),

                (program.replace(hook,'if executor_trace.is_some(){'+hook+'}'),'stale','real final Control state did not update the initial hint'),
                (program.replace(hook,'').replace('            d.observed_ns = observed;',hook+'\n            d.observed_ns = observed;'),
                 'deadline','real final Control state did not update the initial hint'),
                (program.replace('&& !initial.state.terminal()',''),'root','terminal initial was resurrected by a delayed update'),
                (program.replace('        replay::publish_baseline_activation_hint();',''),'root','submitted candidate initial lost its progress opportunity'),
            ]
            for mutant,case,failure in mutants:
                self.assertNotEqual(mutant,program)
                source.write_text(mutant)
                negative=subprocess.run(command+['--',case],cwd=ROOT,env=env(),capture_output=True,text=True,timeout=120)
                self.assertNotEqual(negative.returncode,0,negative.stdout+negative.stderr)
                self.assertNotIn('error[E',negative.stdout+negative.stderr)
                self.assertNotIn('could not compile',negative.stdout+negative.stderr)
                self.assertIn('Running `',negative.stderr)
                self.assertIn(failure,negative.stdout+negative.stderr)
            original_evidence=evidence.read_text();self.assertIn('if get(223) == 0 {',original_evidence)
            evidence.write_text(original_evidence.replace('if get(223) == 0 {','if true {'))
            source.write_text(program)
            negative=subprocess.run(command+['--','denial_scope'],cwd=ROOT,env=env(),capture_output=True,text=True,timeout=120)
            self.assertNotEqual(negative.returncode,0,negative.stdout+negative.stderr)
            self.assertNotIn('error[E',negative.stdout+negative.stderr)
            self.assertNotIn('could not compile',negative.stdout+negative.stderr)
            self.assertIn('Running `',negative.stderr)
            self.assertIn('first candidate stale facts were overwritten',negative.stdout+negative.stderr)


if __name__=='__main__':unittest.main()
