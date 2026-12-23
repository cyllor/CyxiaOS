"""Actual Linux Process constructors/terminal methods, with explicit registry/VM seams.

These tests establish terminal-code and protected-report custody only; they do
not claim native execution, real frame retirement, or scheduler settlement.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).parent))
from test_chromium_native_vm import ROOT,block,declaration


def actual_source():
    source=(ROOT/'kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs').read_text()
    return '\n'.join((declaration(source,'MAGIC'),
        block(source,'pub(super) struct Process {'),
        'impl Process {',*(block(source,marker) for marker in (
            'pub(super) fn new(', 'pub(super) fn new_child(', 'fn new_kind(',
            'pub(super) fn exit_native(', 'pub(super) fn close(',
            'pub(super) fn vm_retired(', 'pub(super) fn finish_retirement(')), '}')).replace('pub(super)','pub')


HARNESS=r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64,Ordering};
static REPORT:[AtomicU64;12]=[const{AtomicU64::new(0)};12];
static DIAGNOSTIC:[AtomicU64;9]=[const{AtomicU64::new(0)};9];
const BUSINESS_FAULT:u64=1;
fn write(index:usize,value:u64){REPORT[index].store(value,Ordering::Release);}
fn fatal(_:u64)->!{panic!("retirement has outstanding responsibility")}
#[derive(Clone,Copy,PartialEq,Eq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy)]
struct Space{actor:Identity,asid:u8}
impl Space{fn root(self)->u64{0x1000*self.actor.id}}
#[derive(Clone,Copy)]
struct VerifiedLinuxPackage;
#[derive(Clone,Copy,PartialEq,Eq)]
struct AbiBinding;
#[derive(Debug)]
enum Error{Denied}
struct PendingCall;
struct Registration{live:bool,actor:Identity,root:u64}
impl Registration{
    fn new(_:VerifiedLinuxPackage,actor:Identity,root:u64)->Result<Self,Error>{Ok(Self{live:true,actor,root})}
    fn authenticate(&self,actor:Identity,root:u64)->Option<AbiBinding>{
        (self.live&&self.actor==actor&&self.root==root).then_some(AbiBinding)
    }
    fn retire(&mut self){self.live=false;}
}
mod vm{
    pub struct Vm{pub pages:u64,pub promises:u64}
    impl Vm{pub fn linux_retirement_usage(&self)->(u64,u64){(self.pages,self.promises)}}
}
// ACTUAL_SOURCE
fn space(id:u64)->Space{Space{actor:Identity{id,generation:7},asid:id as u8}}
fn report()->[u64;12]{std::array::from_fn(|index|REPORT[index].load(Ordering::Acquire))}
#[test]
fn first_failure_survives_stale_zero_x0(){
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
    root.close();assert_eq!(root.exit_code,Some(125));
    assert_eq!(root.exit_native(0),125);
    root.vm_retired(&vm::Vm{pages:0,promises:0});root.finish_retirement(space(8));
    assert_eq!((report()[2],report()[8]),(4,125));
}
#[test]
fn first_native_code_survives_repeated_retirement(){
    let mut child=Process::new_child(VerifiedLinuxPackage,space(9)).unwrap();
    assert_eq!(child.exit_native(9),9);assert_eq!(child.exit_native(0),9);
    assert_eq!(child.exit_code,Some(9));
}
#[test]
fn child_constructor_and_terminal_do_not_publish_root_completion(){
    let _root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
    write(2,2);write(5,19);let before=report();
    let mut child=Process::new_child(VerifiedLinuxPackage,space(9)).unwrap();
    assert_eq!(report(),before);
    child.exit_native(0);assert_eq!(report(),before);
    child.vm_retired(&vm::Vm{pages:0,promises:0});child.finish_retirement(space(9));
    assert_eq!(report(),before);
}
#[test]
fn physical_responsibility_must_finish_before_root_terminal(){
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();root.exit_native(0);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||root.vm_retired(&vm::Vm{pages:1,promises:0}))).is_err());
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||root.finish_retirement(space(8)))).is_err());
    assert_eq!(report()[2],3);
    root.vm_retired(&vm::Vm{pages:0,promises:0});root.finish_retirement(space(8));
    assert_eq!(report()[2],4);
}
'''


class ArenaExitTests(unittest.TestCase):
    def test_actual_first_terminal_code_and_root_report_ownership(self):
        actual=actual_source()
        overwrite=actual.replace('let terminal = *self.exit_code.get_or_insert(code);',
            'self.exit_code=Some(code); let terminal=code;')
        child_publish=actual.replace('if report_owner {','if true {')
        variants=(('actual',actual,None,0),
            ('overwrites-first-terminal',overwrite,'first_failure_survives_stale_zero_x0',101),
            ('child-publishes-root',child_publish,'child_constructor_and_terminal_do_not_publish_root_completion',101))
        for name,source,case,expected in variants:
            with self.subTest(variant=name),tempfile.TemporaryDirectory(prefix='cyx-arena-exit-') as directory:
                if case:self.assertNotEqual(actual,source,'negative control must mutate the source gate')
                directory=Path(directory);path=directory/'exit.rs';binary=directory/'exit'
                path.write_text(HARNESS.replace('// ACTUAL_SOURCE',source))
                # The child constructor belongs to the native-owner profile.
                built=subprocess.run([os.environ.get('RUSTC','rustc'),'--edition=2024',
                    '--cfg','feature="v0303-native-owner-trial"','--test',str(path),'-o',str(binary)],capture_output=True,text=True,timeout=60)
                self.assertEqual(built.returncode,0,built.stdout+built.stderr)
                command=[str(binary),'--test-threads=1','--nocapture']
                if case:command+=['--exact',case]
                ran=subprocess.run(command,capture_output=True,text=True,timeout=30)
                self.assertEqual(ran.returncode,expected,ran.stdout+ran.stderr)
                self.assertIn('4 passed' if not case else '1 failed',ran.stdout)


if __name__=='__main__':unittest.main()
