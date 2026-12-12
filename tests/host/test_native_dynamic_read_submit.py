"""Exercise real page staging, Source, FILE poll/authentication and cancellation.

Boot registration and signature qualification are host fixtures. The CPU3
owner is an explicit receipt-publication seam. Exercise one submission per
file mmap page and the boot loader's bounded 256-byte successor path. CPU3
completion and native dispatch timing are outside this harness.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from tests.host.test_file_execution_lease import rust_item

ROOT = Path(__file__).resolve().parents[2]
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"


def source(directory, historical=False):
    dynamic = (BUSINESS / "task_services/dynamic_runtime.rs").read_text()
    bridge = (BUSINESS / "file_owner/execution_bridge.rs").read_text()
    proof = (ROOT / "crates/kernel-core/src/security/dynamic_runtime.rs").read_text()
    lease = directory / "execution_lease.rs"
    # Visibility alone changes to expose the real lease types to this harness.
    lease.write_text((BUSINESS / "file_owner/execution_lease.rs").read_text()
                     .replace("pub(super)", "pub"))
    source_items = "\n".join(rust_item(dynamic, item) for item in (
        "struct Source<'a>", "impl paged::AsyncSource for Source<'_>",
        "impl paged::AsyncPageSource for Source<'_>", "fn file_errno"))
    optimized = "impl Source<'_>" in dynamic
    if optimized:
        source_items += "\n" + rust_item(dynamic, "impl Source<'_>")
    map_poll = rust_item(rust_item(dynamic, "fn dynamic_work("),
                        "if !anonymous {\n                    let mut source = Source")
    boot = rust_item(rust_item(dynamic, "fn dynamic_boot_step("), "5 => {")
    boot_poll = boot[boot.index("let mut source = Source"):]
    boot_poll = boot_poll[:boot_poll.index("                file::check_execution_object(")]
    if historical:
        # Exact former single-poll call for the boot page continuation.
        call = r"source\s*\.poll_page\(self\.dynamic\.page\.as_mut\(\)\.unwrap\(\)\)"
        old = "self.dynamic.page.as_mut().unwrap().poll_step(&mut source)"
        boot_poll = re.sub(call, old, boot_poll)
        # The preceding mmap route submitted each 256-byte READ from CPU2.
        page = r"self\s*\.dynamic\s*\.page\s*\.as_mut\(\)\s*\.unwrap\(\)\s*\.poll_file_page\(&mut source\)"
        map_poll = re.sub(page, "source.poll_page(self.dynamic.page.as_mut().unwrap())", map_poll)
    bridge_items = "\n".join("#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(bridge, item)
                              for item in ("struct Caller", "struct Registration", "enum Command"))
    bridge_items += "\n" + "\n".join(rust_item(bridge, item) for item in (
        "enum Reply", "struct Mail", "enum DrainAction", "fn lease_errno", "fn registration",
        "fn caller", "fn poll(", "fn drain_completed", "fn valid_page",
        "pub(in super::super::super) fn check_execution_object",
        "pub(in super::super::super) fn poll_read_execution",
        "pub(in super::super::super) fn poll_read_execution_page",
        "pub(in super::super::super) fn poll_drain_execution_after_vm_retirement"))
    bridge_items = bridge_items.replace("pub(in super::super::super)", "pub")
    proof_items = "\n".join("#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(proof, item)
                             for item in ("pub enum Role", "pub struct VerifiedRuntimeObject"))
    proof_items += "\n" + rust_item(proof, "impl VerifiedRuntimeObject")
    result = HARNESS.replace("// ACTUAL_SOURCE", source_items)
    result = result.replace("// ACTUAL_PROOF", proof_items)
    result = result.replace("// ACTUAL_BRIDGE", bridge_items)
    result = result.replace("// ACTUAL_LEASE", "#[path=" + json.dumps(str(lease)) + "] mod execution_lease;")
    return result.replace("// ACTUAL_MAP_POLL", map_poll).replace("// ACTUAL_BOOT_POLL", boot_poll)


def libraries():
    cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
    found = {}
    for package in ("cyxia-posix", "sha2"):
        command = [cargo, "build", "--locked", "--offline", "--lib", "-p", package,
                   "--config", 'profile.dev.panic="unwind"', "--message-format=json"]
        if package == "cyxia-posix":
            command += ["--features", "linux-elf"]
        built = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        for line in built.stdout.splitlines():
            row = json.loads(line)
            name = row.get("target", {}).get("name")
            if row.get("reason") == "compiler-artifact" and name in ("cyxia_posix", "sha2"):
                for path in row["filenames"]:
                    if path.endswith(".rlib"):
                        found[name] = Path(path)
    if set(found) != {"cyxia_posix", "sha2"}:
        raise AssertionError(f"missing current Cargo libraries: {found}")
    return found


def execute(libs, historical=False, selected=()):
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-submit-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "submit.rs", directory / "submit"
        code.write_text(source(directory, historical))
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(code),
                   "--cfg", 'feature="v0303-dynamic-runtime-trial"', "-o", str(binary)]
        for name, path in libs.items():
            deps = path.parent if path.parent.name == "deps" else path.parent / "deps"
            command += ["--extern", name + "=" + str(path), "-L", "dependency=" + str(deps)]
        built = subprocess.run(command, text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        return subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                              text=True, capture_output=True, timeout=30)


class NativeDynamicReadSubmitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libs = libraries()

    def test_actual_page_receipt_and_submission(self):
        result = execute(self.libs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_historical_empty_mailbox_control(self):
        result = execute(self.libs, historical=True,
                         selected=("first_receipt_submits_only_the_next_chunk",
                                   "mapped_file_submits_whole_page_once"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("receipt consumption left a submit-only CPU2 turn", result.stdout + result.stderr)
        self.assertIn("mmap page still uses per-chunk CPU2 handoffs", result.stdout + result.stderr)
        print("historical RED: consumed first 256 B but left mailbox EMPTY")
        print("historical RED: file mmap submitted just 256 B from CPU2")


HARNESS = r'''
#![allow(dead_code,unused_imports)]
use core::sync::atomic::{AtomicBool,AtomicU8,AtomicU64,Ordering};
static LIVE:AtomicU64=AtomicU64::new(7);
fn is_live_epoch(epoch:u64)->bool{LIVE.load(Ordering::Acquire)==epoch}
mod cpu {
 use super::*;pub static SLOT:AtomicU64=AtomicU64::new(2);
 pub fn registered_slot()->Option<usize>{Some(SLOT.load(Ordering::Acquire)as usize)}
}
mod production {use super::*;mod native {use super::*;
use core::{mem::MaybeUninit,ops::Range,ptr::addr_of_mut};
use cyxia_posix::executable::{self,paged};
use paged::OwnedPageRead;
use sha2::{Digest,Sha256};
#[derive(Clone,Copy,Eq,PartialEq)]struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy)]struct Space{actor:Identity,root_value:u64,asid:u8}
impl Space{fn root(self)->u64{self.root_value}}
// ACTUAL_PROOF
static READS:AtomicU64=AtomicU64::new(0);
fn add(index:usize,value:u64){assert_eq!(index,10);READS.fetch_add(value,Ordering::AcqRel);}
fn bit(index:usize,object:usize){assert_eq!((index,object),(8,2));}
mod file {use super::*;
// ACTUAL_LEASE
pub use execution_lease::*;
const EMPTY:u8=0;const QUEUED:u8=1;const READY:u8=2;const RUNTIME_CPU:usize=2;
const READ_BYTES:usize=256;const E_AUTH:i64=-1;const E_FORMAT:i64=-2;const E_STALE:i64=-4;
const E_CONFLICT:i64=-5;const EAGAIN:i64=-13;enum IpcError{Capacity=-8}
const FENCED:u8=8;const REBIND:u8=16;const MAINTENANCE:u8=32;
static REGISTERED:AtomicBool=AtomicBool::new(false);
static PHASE:AtomicU8=AtomicU8::new(EMPTY);static CANCEL:AtomicBool=AtomicBool::new(false);
static ACTIVE:[AtomicU64;3]=[const{AtomicU64::new(0)};3];
static LIVE_VIEW:AtomicU8=AtomicU8::new(1);static FILE_BOOT_EPOCH:AtomicU64=AtomicU64::new(7);
pub static FILE_SERVICE_GENERATION:AtomicU64=AtomicU64::new(4);
static mut REGISTRATION:MaybeUninit<Registration>=MaybeUninit::uninit();
static mut MAILBOX:MaybeUninit<Mail>=MaybeUninit::uninit();
const BLOCK:usize=4096;static mut PAGE_STAGING:[u8;BLOCK]=[0;BLOCK];
fn live_epoch()->u64{9}
// ACTUAL_BRIDGE
pub fn fixture(data:&[u8])->(Leases,ExecutableToken,VerifiedRuntimeObject,Space){
 LIVE.store(7,Ordering::Release);cpu::SLOT.store(2,Ordering::Release);READS.store(0,Ordering::Release);
 PHASE.store(EMPTY,Ordering::Release);CANCEL.store(false,Ordering::Release);
 FILE_SERVICE_GENERATION.store(4,Ordering::Release);for a in &ACTIVE{a.store(0,Ordering::Release);}
 let space=Space{actor:Identity{id:258,generation:7},root_value:0x44000000,asid:21};
 let binding=Binding{boot_epoch:7,live_view_epoch:9,actor:(258,7),root:space.root(),asid:21,
  principal:(2,1),service:(12,4),fs_uuid:[3;16],cap:0xf211,inode:1,inode_generation:3,
  acl_generation:8,file_bytes:data.len()as u64,write_seq:2};
 let object=TrustedObject{manifest:[11;32],generation:1,digest:Sha256::digest(data).into(),
  offset:0,bytes:data.len()as u64,container_bytes:data.len()as u64};
 let mut leases=Leases::new();let verifier=leases.acquire(binding,object).unwrap();
 for (i,chunk) in data.chunks(256).enumerate(){leases.observe_ack(binding,i as u64+1,i as u64*256,chunk).unwrap();}
 let token=leases.finish(&verifier,binding).unwrap();let reference=token.reference();
 ACTIVE[reference.slot()].store(reference.incarnation(),Ordering::Release);
 let registered=Registration{caller:Caller{epoch:7,actor:space.actor,root:space.root(),asid:21},
  cap:binding.cap,manifest:object.manifest};
 unsafe{(*addr_of_mut!(REGISTRATION)).write(registered)};REGISTERED.store(true,Ordering::Release);
 let proof=VerifiedRuntimeObject{manifest:object.manifest,generation:1,container_bytes:data.len()as u64,
  offset:0,bytes:data.len()as u64,bias:0x2003000000,base:0x2003000000,span:4096,digest:object.digest,
  role:Role::Library,path:[0;64],path_len:0};(leases,token,proof,space)
}
pub fn phase()->u8{PHASE.load(Ordering::Acquire)}
pub fn queued()->(u64,usize){assert_eq!(phase(),QUEUED);
 let mail=unsafe{(*addr_of_mut!(MAILBOX)).assume_init_ref()};
 match mail.command{Command::Read(_,offset,len)|Command::Page(_,offset,len)=>(offset,len),_=>panic!("not READ")}}
pub fn page_reply(data:&[u8],short:bool){
 let(offset,len)=queued();let mail=unsafe{(*addr_of_mut!(MAILBOX)).assume_init_mut()};
 assert!(matches!(mail.command,Command::Page(..)));
 let page=unsafe{&mut *addr_of_mut!(PAGE_STAGING)};page.fill(0xcc);
 page[..len].copy_from_slice(&data[offset as usize..offset as usize+len]);
 mail.reply=Some(Ok(Reply::Page(len-usize::from(short))));PHASE.store(READY,Ordering::Release);
}
// Explicit CPU3 boundary seam: no reply is published until the fixture has
// supplied all three prerequisites. Native receipt machinery is tested by
// test_file_execution_open; it is not reimplemented or claimed here.
pub fn owner_reply(data:&[u8],admitted:bool,complete:bool,work_ack:bool)->bool{
 let(offset,len)=queued();if !(admitted&&complete&&work_ack){return false;}
 assert!((1..=256).contains(&len));let mut bytes=[0;256];
 bytes[..len].copy_from_slice(&data[offset as usize..offset as usize+len]);
 let mail=unsafe{(*addr_of_mut!(MAILBOX)).assume_init_mut()};
 mail.reply=Some(Ok(Reply::Read(bytes,len)));PHASE.store(READY,Ordering::Release);true
}
pub fn short_reply(){assert_eq!(phase(),READY);let mail=unsafe{(*addr_of_mut!(MAILBOX)).assume_init_mut()};
 if let Some(Ok(Reply::Read(_,len)))=&mut mail.reply{*len-=1;}else{panic!("not READ reply")}}
pub fn cancelled()->bool{CANCEL.load(Ordering::Acquire)}
}
// ACTUAL_SOURCE
// These borrowed fields are host storage seams; both call-site branches are
// copied verbatim, including production Source construction and error routes.
struct DynamicPage<'a>{page:Option<&'a mut OwnedPageRead>,tokens:[Option<&'a file::ExecutableToken>;1]}
struct Group<'a>{dynamic:DynamicPage<'a>}
impl Group<'_>{
 fn map_page(&mut self,space:Space,proof:VerifiedRuntimeObject)->Result<Option<()>,i64>{
  let object=0;let anonymous=false;
  // ACTUAL_MAP_POLL
  Ok(Some(()))
 }
 fn boot_page(&mut self,space:Space,proof:VerifiedRuntimeObject)->Result<bool,i64>{
  let index=0;
  // ACTUAL_BOOT_POLL
  Ok(true)
 }
}
fn map_step(page:&mut OwnedPageRead,space:Space,object:VerifiedRuntimeObject,token:&file::ExecutableToken)
 ->Result<Option<()>,i64>{
 let mut group=Group{dynamic:DynamicPage{page:Some(page),tokens:[Some(token)]}};
 group.map_page(space,object)
}
fn boot_step(page:&mut OwnedPageRead,space:Space,object:VerifiedRuntimeObject,token:&file::ExecutableToken)
 ->Result<bool,i64>{
 let mut group=Group{dynamic:DynamicPage{page:Some(page),tokens:[Some(token)]}};
 group.boot_page(space,object)
}
// The loader still uses the per-chunk route exercised by the original suite.
fn step(page:&mut OwnedPageRead,space:Space,object:VerifiedRuntimeObject,token:&file::ExecutableToken)
 ->Result<Option<()>,i64>{boot_step(page,space,object,token).map(|ready|ready.then_some(()))}
fn bytes(len:usize)->Vec<u8>{(0..len).map(|i|((i*31+i/256)%251)as u8).collect()}
fn page(object:VerifiedRuntimeObject)->OwnedPageRead{
 OwnedPageRead::new_file(paged::Identity{digest:object.object_digest(),generation:1,bytes:object.object_bytes()},
  object.window().start,0,executable::Permissions{read:true,write:false,execute:true}).unwrap()
}
#[test]fn mapped_file_submits_whole_page_once(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 assert!(map_step(&mut p,space,object,&token).unwrap().is_none());
 assert_eq!(file::queued(),(0,4096),"mmap page still uses per-chunk CPU2 handoffs");
 file::page_reply(&data,false);
 assert!(map_step(&mut p,space,object,&token).unwrap().is_some());
 assert_eq!(p.prepared_bytes().unwrap().as_slice(),data);
 for _ in 0..3{assert!(map_step(&mut p,space,object,&token).unwrap().is_some());}
 assert_eq!(READS.load(Ordering::Acquire),16);assert_eq!(file::phase(),0);
}
#[test]fn mapped_eof_keeps_exact_bounds_and_zero_tail(){
 for len in [1usize,255,256,257,530,4095,4096]{
  let data=bytes(4096+len);let(_leases,token,object,space)=file::fixture(&data);
  let mut p=OwnedPageRead::new_file(paged::Identity{digest:object.object_digest(),generation:1,bytes:object.object_bytes()},
    object.window().start,4096,executable::Permissions{read:true,write:false,execute:true}).unwrap();
  for _ in 0..3{assert!(map_step(&mut p,space,object,&token).unwrap().is_none());
   assert!(p.prepared_bytes().is_none());assert_eq!(file::queued(),(4096,len));assert_eq!(READS.load(Ordering::Acquire),0);}
  file::page_reply(&data,false);assert!(map_step(&mut p,space,object,&token).unwrap().is_some());
  let prepared=p.prepared_bytes().unwrap();assert_eq!(&prepared[..len],&data[4096..]);
  assert!(prepared[len..].iter().all(|b|*b==0));assert_eq!(READS.load(Ordering::Acquire),len.div_ceil(256)as u64);
  assert_eq!(file::phase(),0);}
}
#[test]fn short_mapped_reply_is_terminal_and_never_published(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 map_step(&mut p,space,object,&token).unwrap();file::page_reply(&data,true);
 for _ in 0..2{assert!(map_step(&mut p,space,object,&token).is_err());
  assert!(p.prepared_bytes().is_none());assert_eq!(file::phase(),0);assert_eq!(READS.load(Ordering::Acquire),0);}
}
#[test]fn stale_mapped_reply_remains_owned_until_drain(){
 for variant in 0..4{let data=bytes(4096);let(_leases,token,mut object,space)=file::fixture(&data);let mut p=page(object);
  map_step(&mut p,space,object,&token).unwrap();file::page_reply(&data,false);
  match variant{0=>file::FILE_SERVICE_GENERATION.store(5,Ordering::Release),1=>object.generation+=1,
   2=>object.digest[0]^=1,_=>object.offset+=4096}
  assert!(map_step(&mut p,space,object,&token).is_err());assert_eq!(file::phase(),2);
  assert!(p.prepared_bytes().is_none());assert_eq!(READS.load(Ordering::Acquire),0);
  assert!(file::poll_drain_execution_after_vm_retirement(7,space.actor,space.root(),space.asid).unwrap());
  assert_eq!(file::phase(),0);}
}
#[test]fn abandoned_mapped_page_stays_owned_until_reply(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 map_step(&mut p,space,object,&token).unwrap();drop(p);
 assert!(!file::poll_drain_execution_after_vm_retirement(7,space.actor,space.root(),space.asid).unwrap());
 assert!(file::cancelled());assert_eq!(file::queued(),(0,4096));file::page_reply(&data,false);
 assert!(file::poll_drain_execution_after_vm_retirement(7,space.actor,space.root(),space.asid).unwrap());
 assert_eq!(file::phase(),0);assert_eq!(READS.load(Ordering::Acquire),0);
}
#[test]fn first_receipt_submits_only_the_next_chunk(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 assert!(step(&mut p,space,object,&token).unwrap().is_none());assert_eq!(file::queued(),(0,256));
 assert!(file::owner_reply(&data,true,true,true));assert!(step(&mut p,space,object,&token).unwrap().is_none());
 assert_eq!(READS.load(Ordering::Acquire),1);assert!(p.prepared_bytes().is_none());
 assert_eq!(file::phase(),1,"receipt consumption left a submit-only CPU2 turn");
 assert_eq!(file::queued(),(256,256));
}
#[test]fn boot_page_uses_the_same_bounded_submission_route(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 assert!(!boot_step(&mut p,space,object,&token).unwrap());
 for n in 0..16{assert_eq!(file::queued(),(n*256,256));file::owner_reply(&data,true,true,true);
  assert_eq!(boot_step(&mut p,space,object,&token).unwrap(),n==15);
  assert_eq!(READS.load(Ordering::Acquire),n+1);}
 assert_eq!(file::phase(),0);assert_eq!(p.prepared_bytes().unwrap().as_slice(),data);
}
#[test]fn full_page_keeps_sixteen_receipts_and_seventeen_cpu2_steps(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);let mut calls=1;
 assert!(step(&mut p,space,object,&token).unwrap().is_none());
 for n in 0..16{assert_eq!(file::queued(),(n*256,256));assert!(file::owner_reply(&data,true,true,true));calls+=1;
  let ready=step(&mut p,space,object,&token).unwrap();assert_eq!(ready.is_some(),n==15);
  assert_eq!(READS.load(Ordering::Acquire),n+1);assert_eq!(p.prepared_bytes().is_some(),n==15);}
 assert_eq!(calls,17);assert_eq!(file::phase(),0);assert_eq!(p.prepared_bytes().unwrap().as_slice(),data);
 // A native VM installation may retry this prepared page; it must not READ again.
 for _ in 0..3{assert!(step(&mut p,space,object,&token).unwrap().is_some());}
 assert_eq!(READS.load(Ordering::Acquire),16);assert_eq!(file::phase(),0);
}
#[test]fn pending_receipt_keeps_exact_range_and_staging_unpublished(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 step(&mut p,space,object,&token).unwrap();
 for flags in [(false,false,false),(true,false,false),(true,true,false)]{
  assert!(!file::owner_reply(&data,flags.0,flags.1,flags.2));
  for _ in 0..3{assert!(step(&mut p,space,object,&token).unwrap().is_none());}
  assert_eq!(file::queued(),(0,256));assert_eq!(READS.load(Ordering::Acquire),0);assert!(p.prepared_bytes().is_none());}
}
#[test]fn partial_eof_and_last_chunk_never_submit_past_object(){
 for length in [1,255,256,257,530,4095]{let data=bytes(length);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
  step(&mut p,space,object,&token).unwrap();let chunks=length.div_ceil(256);
  for n in 0..chunks{assert_eq!(file::queued(),((n*256)as u64,(length-n*256).min(256)));
   file::owner_reply(&data,true,true,true);assert_eq!(step(&mut p,space,object,&token).unwrap().is_some(),n+1==chunks);}
  assert_eq!(file::phase(),0);assert_eq!(READS.load(Ordering::Acquire),chunks as u64);
  let prepared=p.prepared_bytes().unwrap();assert_eq!(&prepared[..length],&data);assert!(prepared[length..].iter().all(|b|*b==0));}
}
#[test]fn wrong_binding_or_generation_never_consumes_or_submits(){
 for variant in 0..7{let data=bytes(4096);let(_leases,token,mut object,mut space)=file::fixture(&data);let mut p=page(object);
  step(&mut p,space,object,&token).unwrap();file::owner_reply(&data,true,true,true);
  match variant{0=>space.actor.id+=1,1=>space.root_value+=4096,2=>space.asid+=1,
   3=>cpu::SLOT.store(3,Ordering::Release),4=>LIVE.store(8,Ordering::Release),
   5=>file::FILE_SERVICE_GENERATION.store(5,Ordering::Release),_=>object.generation+=1}
  assert!(step(&mut p,space,object,&token).is_err());assert_eq!(file::phase(),2);
  assert_eq!(READS.load(Ordering::Acquire),0);assert!(p.prepared_bytes().is_none());}
}
#[test]fn short_reply_fails_before_any_successor(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 step(&mut p,space,object,&token).unwrap();file::owner_reply(&data,true,true,true);file::short_reply();
 assert!(step(&mut p,space,object,&token).is_err());assert_eq!(file::phase(),0);
 assert_eq!(READS.load(Ordering::Acquire),0);assert!(p.prepared_bytes().is_none());
 assert!(step(&mut p,space,object,&token).is_err());assert_eq!(file::phase(),0);
}
#[test]fn abandoned_successor_stays_owned_until_ack_then_drains(){
 let data=bytes(4096);let(_leases,token,object,space)=file::fixture(&data);let mut p=page(object);
 step(&mut p,space,object,&token).unwrap();file::owner_reply(&data,true,true,true);
 step(&mut p,space,object,&token).unwrap();assert_eq!(file::queued(),(256,256));drop(p);
 for _ in 0..3{assert!(!file::poll_drain_execution_after_vm_retirement(7,space.actor,space.root(),space.asid).unwrap());}
 assert!(file::cancelled());assert_eq!(file::queued(),(256,256));
 assert!(!file::owner_reply(&data,true,true,false));assert_eq!(file::phase(),1);
 file::owner_reply(&data,true,true,true);
 assert!(file::poll_drain_execution_after_vm_retirement(7,space.actor,space.root(),space.asid).unwrap());
 assert_eq!(file::phase(),0);assert_eq!(READS.load(Ordering::Acquire),1);
}
}}
'''


if __name__ == "__main__":
    unittest.main()
