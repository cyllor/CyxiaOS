"""Execute actual Open/READ bridge and lease SHA; storage/owner replies are seams."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from tests.host.test_file_execution_lease import rust_item

ROOT = Path(__file__).resolve().parents[2]
OWNER = ROOT / "kernel/src/arch/aarch64/production/signed_business/file_owner"


def actual_bridge(source=None):
    source = (OWNER / "execution_bridge.rs").read_text() if source is None else source
    items = ["#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(source, item)
             for item in ("struct Caller", "enum Command")]
    items += [rust_item(source, item) for item in
              ("enum Reply", "struct Mail", "fn lease_errno", "fn valid_page", "fn drive_one", "fn drive_read",
               "fn poll(", "fn poll_read_execution_page", "fn drive(")]
    return "\n".join(items)


def execute(directory, bridge_source=None, selected=()):
    cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
    rustc = os.environ.get("RUSTC") or shutil.which("rustc") or "rustc"
    built = subprocess.run([cargo, "build", "--locked", "--offline", "-p", "sha2", "--lib",
        "--config", 'profile.dev.panic="unwind"', "--message-format=json"], cwd=ROOT,
        text=True, capture_output=True, timeout=180)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    libs = [Path(name) for line in built.stdout.splitlines() for row in [json.loads(line)]
            if row.get("reason") == "compiler-artifact" and row["target"]["name"] == "sha2"
            for name in row["filenames"] if name.endswith(".rlib")]
    if len(libs) != 1:
        raise AssertionError("expected current Cargo sha2 artifact")
    lease = directory / "execution_lease.rs"
    lease.write_text((OWNER / "execution_lease.rs").read_text())
    source, binary = directory / "open.rs", directory / "open"
    source.write_text(HARNESS.replace("// LEASE", "#[path=" + json.dumps(str(lease)) + "] mod execution_lease;")
                      .replace("// BRIDGE", actual_bridge(bridge_source)))
    deps = libs[0].parent if libs[0].parent.name == "deps" else libs[0].parent / "deps"
    compiled = subprocess.run([rustc, "--edition=2024", "--test", "-O", str(source),
        "--cfg", 'feature="v0303-dynamic-runtime-trial"', "--extern", "sha2=" + str(libs[0]),
        "-L", "dependency=" + str(deps), "-o", str(binary)], text=True, capture_output=True, timeout=60)
    if compiled.returncode:
        raise AssertionError(compiled.stdout + compiled.stderr)
    return subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                          text=True, capture_output=True, timeout=30)


class FileExecutionOpenTests(unittest.TestCase):
    def test_actual_open_ack_and_next_read(self):
        with tempfile.TemporaryDirectory(prefix="cyx-file-open-") as temporary:
            result = execute(Path(temporary))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)


HARNESS = r'''
#![allow(dead_code)]
mod owner { mod client {
use core::{mem::MaybeUninit,ptr::addr_of_mut,sync::atomic::AtomicU8};
const BLOCK:usize=4096;static mut PAGE_STAGING:[u8;BLOCK]=[0;BLOCK];
use core::sync::atomic::{AtomicBool,AtomicU64,Ordering};
use sha2::{Digest,Sha256};
// LEASE
use execution_lease::{Binding,Leases,LeaseError,TrustedObject,VerificationToken,
 ExecutableToken,ExecutionMapping,Reference};
const READ_BYTES:usize=256;const REQUEST_HEADER:usize=32;const IO_PREFIX:usize=44;
const REPLY_HEADER:usize=128;const REQUEST_MAGIC:u32=0x43594651;const REQUEST_VERSION:u16=4;
const READ:u16=3;const EAGAIN:i64=-13;const E_STALE:i64=-4;const E_CONFLICT:i64=-5;
const E_FORMAT:i64=-2;const E_AUTH:i64=-1;
enum IpcError {Capacity=-8}mod namespace {pub const E_BUSY:i64=-13;}
#[derive(Clone,Copy,Eq,PartialEq)]struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy)]struct StoppedStack;
// Signature qualification is a separate tested boundary; this seam supplies
// the already qualified object's getters to the actual Open implementation.
#[derive(Clone,Copy,Eq,PartialEq)]
struct VerifiedRuntimeObject{manifest:[u8;32],generation:u64,digest:[u8;32],offset:u64,bytes:u64,container:u64}
impl VerifiedRuntimeObject{
 fn manifest_digest(self)->[u8;32]{self.manifest}fn runtime_generation(self)->u64{self.generation}
 fn object_digest(self)->[u8;32]{self.digest}fn file_offset(self)->u64{self.offset}
 fn object_bytes(self)->u64{self.bytes}fn container_bytes(self)->u64{self.container}
}
static CANCEL:AtomicBool=AtomicBool::new(false);
static ACTIVE:[AtomicU64;3]=[const{AtomicU64::new(0)};3];
const EMPTY:u8=0;const QUEUED:u8=1;const READY:u8=2;
static PHASE:AtomicU8=AtomicU8::new(EMPTY);
static mut MAILBOX:MaybeUninit<Mail>=MaybeUninit::uninit();
static REPORT:[AtomicU64;16]=[const{AtomicU64::new(0)};16];
fn report(_: &ReadState,_: &Mail,_: Option<i64>){}
fn caller(epoch:u64,actor:Identity,root:u64,asid:u8)->Result<Caller,i64>{Ok(Caller{epoch,actor,root,asid})}
mod durable{use super::*;
 pub static TERMINAL:AtomicBool=AtomicBool::new(false);
 pub fn receive_fetch()->Option<()>{TERMINAL.swap(false,Ordering::AcqRel).then_some(())}
}
fn word(b:&[u8],at:usize)->u64{u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
fn errno(_:())->i64{E_FORMAT}
struct Request<'a>{request_id:u64,op:u16,payload:&'a[u8]}
impl<'a> Request<'a>{fn decode(b:&'a[u8],_:u64)->Result<Self,()>{
 if b.len()!=IO_PREFIX||u32::from_le_bytes(b[..4].try_into().unwrap())!=REQUEST_MAGIC{return Err(());}
 Ok(Self{request_id:word(b,16),op:u16::from_le_bytes(b[8..10].try_into().unwrap()),payload:&b[REQUEST_HEADER..]})}}
struct Queue{pending:usize}impl Queue{fn pending(&self)->usize{self.pending}}
struct Job{request_id:u64,operation:u16,cap:u64,frame:[u8;IO_PREFIX],response:[u8;REPLY_HEADER+READ_BYTES],
 response_len:usize,terminal_evidence:Option<[u8;32]>,admitted:bool}
struct ReadState{binding:Binding,cap:u64,runtime_manifest:Option<[u8;32]>,execution:Leases,job:Option<Job>,
 fetching:Option<u8>,work_credit:bool,queue:Option<Queue>,client:Option<StoppedStack>,volatile_hi:u64,
 data:Vec<u8>,counts:[usize;4],cache_ready:bool,cancel_on_retire:bool,hold_prefetch:bool}
impl ReadState{
 // Pending I/O cannot publish a READ job. The cache itself has separate
 // actual-source tests; no cache implementation is substituted into them.
 fn prepare_execution_read(&mut self,b:Binding,offset:u64,len:usize)->Result<(),i64>{
  if b!=self.binding||offset.checked_add(len as u64).is_none_or(|end|end>b.file_bytes){return Err(E_STALE);}
  if !self.cache_ready{self.fetching=Some(1);return Err(EAGAIN);}self.fetching=None;Ok(())}
 // The cache harness executes the actual overlap. Here the CPU0 seam
 // can hold its slot pending to exercise bridge cancellation and drain.
 fn prefetch_open(&mut self,_:Binding,offset:u64,end:u64){
  if offset==0 && end>BLOCK as u64 && self.hold_prefetch {self.fetching=Some(2);}
 }
 // Explicit owner seam: each READ must still be admitted, completed and
 // work-ACKed before the real bridge may client-ACK it and advance real SHA.
 fn start_volatile(&mut self,_:StoppedStack,_:usize,r:Request<'_>,frame:&[u8])->Result<(),i64>{
  assert!(self.job.is_none()&&!self.work_credit);let offset=word(r.payload,0)as usize;
  let len=u32::from_le_bytes(r.payload[8..12].try_into().unwrap())as usize;
  let mut response=[0;REPLY_HEADER+READ_BYTES];response[REPLY_HEADER..REPLY_HEADER+len].copy_from_slice(&self.data[offset..offset+len]);
  response[80..112].copy_from_slice(&Sha256::digest(&self.data[offset..offset+len]));
  self.job=Some(Job{request_id:r.request_id,operation:r.op,cap:self.cap,frame:frame.try_into().unwrap(),
   response,response_len:REPLY_HEADER+len,terminal_evidence:None,admitted:false});
  self.volatile_hi=r.request_id;self.work_credit=true;self.counts[0]+=1;Err(EAGAIN)}
 fn complete_work(&mut self){let j=self.job.as_mut().unwrap();assert!(!j.admitted&&j.terminal_evidence.is_none());
  j.admitted=true;self.counts[1]+=1;j.terminal_evidence=Some([9;32]);self.counts[2]+=1;self.work_credit=false;}
 fn retire_volatile(&mut self,id:u64,digest:[u8;32])->Result<(),i64>{let j=self.job.as_ref().unwrap();
  assert_eq!(j.request_id,id);assert_eq!(j.response[80..112],digest);assert!(j.admitted&&j.terminal_evidence.is_some()&&!self.work_credit);
  self.execution.observe_ack(self.binding,id,word(&j.frame,REQUEST_HEADER),&j.response[REPLY_HEADER..j.response_len]).map_err(lease_errno)?;
  self.counts[3]+=1;self.job=None;if self.cancel_on_retire{CANCEL.store(true,Ordering::Release);}Ok(())}
}
fn live_binding(s:&ReadState,c:Caller)->Result<Binding,i64>{
 if (c.epoch,(c.actor.id,c.actor.generation),c.root,c.asid)!=(s.binding.boot_epoch,s.binding.actor,s.binding.root,s.binding.asid){return Err(E_STALE);}Ok(s.binding)}
// BRIDGE
fn fixture(bytes:usize)->(ReadState,Mail){
 CANCEL.store(false,Ordering::Release);for c in &ACTIVE{c.store(0,Ordering::Release);}
 let data:Vec<u8>=(0..bytes).map(|i|((i*31+i/256)%251)as u8).collect();
 let binding=Binding{boot_epoch:7,live_view_epoch:9,actor:(258,7),root:0x44000000,asid:21,principal:(2,1),
  service:(12,4),fs_uuid:[3;16],cap:0xf211,inode:1,inode_generation:3,acl_generation:8,file_bytes:bytes as u64,write_seq:2};
 let object=VerifiedRuntimeObject{manifest:[11;32],generation:1,digest:Sha256::digest(&data).into(),offset:0,bytes:bytes as u64,container:bytes as u64};
 let s=ReadState{binding,cap:binding.cap,runtime_manifest:Some(object.manifest),execution:Leases::new(),job:None,
  fetching:None,work_credit:false,queue:Some(Queue{pending:0}),client:Some(StoppedStack),volatile_hi:0,data,counts:[0;4],cache_ready:true,cancel_on_retire:false,hold_prefetch:false};
 let m=Mail{caller:Caller{epoch:7,actor:Identity{id:258,generation:7},root:binding.root,asid:binding.asid},
  command:Command::Open(object),verifier:None,read_id:None,copied:0,failure:None,reply:None};(s,m)}
fn prime(s:&mut ReadState,m:&mut Mail){assert!(matches!(drive_one(s,m),Ok(None)));assert_eq!(s.counts,[1,0,0,0]);assert_eq!(m.read_id,Some(1));}
fn opened(bytes:usize)->(ReadState,Caller,ExecutableToken){
 let(mut s,mut m)=fixture(bytes);prime(&mut s,&mut m);
 for _ in 0..bytes.div_ceil(READ_BYTES){s.complete_work();match drive_one(&mut s,&mut m){
  Ok(Some(Reply::Open(token)))=>{assert_eq!(s.counts,[bytes.div_ceil(READ_BYTES);4]);
   s.counts=[0;4];PHASE.store(EMPTY,Ordering::Release);return(s,m.caller,token);}
  Ok(None)=>(),_=>panic!("unexpected Open result")}}
 panic!("verification did not complete")
}
fn page(c:Caller,t:&ExecutableToken,offset:u64,out:&mut[u8])->Result<bool,i64>{
 poll_read_execution_page(c.epoch,c.actor,c.root,c.asid,t,offset,out)
}
#[test]fn mapped_page_matches_every_real_read_and_ack_without_cpu2_between_chunks(){
 for len in [1usize,255,256,257,530,4095,4096]{
  let(mut s,c,t)=opened(BLOCK+len);let mut out=vec![0xcc;len];let chunks=len.div_ceil(READ_BYTES);
  assert_eq!(page(c,&t,4096,&mut out),Ok(false));drive(&mut s);
  for n in 0..chunks{
   assert_eq!(PHASE.load(Ordering::Acquire),QUEUED);assert_eq!(s.counts,[n+1,n,n,n]);
   let j=s.job.as_ref().unwrap();assert_eq!(word(&j.frame,REQUEST_HEADER),4096+(n*READ_BYTES)as u64);
   assert_eq!(j.response_len,REPLY_HEADER+(len-n*READ_BYTES).min(READ_BYTES));
   s.complete_work();drive(&mut s);}
  assert_eq!(PHASE.load(Ordering::Acquire),READY);assert_eq!(s.counts,[chunks;4]);assert!(s.job.is_none()&&!s.work_credit);
  assert_eq!(page(c,&t,4096,&mut out),Ok(true));assert_eq!(PHASE.load(Ordering::Acquire),EMPTY);
  assert_eq!(&out,&s.data[BLOCK..]);}
}
#[test]fn mapped_page_rejects_bad_range_and_conflicting_receipt(){
 let(mut s,c,t)=opened(8192);let mut out=[0xcc;BLOCK+1];
 for (offset,len) in [(0,0),(1,BLOCK),(0,256),(0,BLOCK+1),(8192,1),(u64::MAX,1)]{
  assert_eq!(page(c,&t,offset,&mut out[..len]),Err(E_FORMAT));assert_eq!(PHASE.load(Ordering::Acquire),EMPTY);}
 let out=&mut out[..BLOCK];assert_eq!(page(c,&t,0,out),Ok(false));drive(&mut s);
 for _ in 0..16{s.complete_work();drive(&mut s);}
 assert_eq!(page(c,&t,4096,out),Err(E_CONFLICT));assert_eq!(PHASE.load(Ordering::Acquire),READY);
 assert_eq!(out,&[0xcc;BLOCK]);assert_eq!(page(c,&t,0,out),Ok(true));assert_eq!(out,&s.data[..BLOCK]);
}
#[test]fn mapped_page_waits_for_complete_credit_and_fetch_before_resuming(){
 let(mut s,c,t)=opened(512);let mut out=[0xcc;512];
 assert_eq!(page(c,&t,0,&mut out),Ok(false));drive(&mut s);
 for _ in 0..3{drive(&mut s);assert_eq!(s.counts,[1,0,0,0]);}
 s.complete_work();s.work_credit=true;
 for _ in 0..3{drive(&mut s);assert_eq!(s.counts,[1,1,1,0]);}
 s.work_credit=false;s.cache_ready=false;
 for _ in 0..3{drive(&mut s);assert_eq!(s.counts,[1;4]);assert!(s.fetching.is_some()&&s.job.is_none());
  assert_eq!(page(c,&t,0,&mut out),Ok(false));assert_eq!(out,[0xcc;512]);}
 s.cache_ready=true;drive(&mut s);assert_eq!(s.counts,[2,1,1,1]);s.complete_work();drive(&mut s);
 assert_eq!(page(c,&t,0,&mut out),Ok(true));assert_eq!(&out[..],s.data);assert_eq!(s.counts,[2;4]);
}
#[test]fn mapped_page_cancellation_retires_pending_read_and_stops_before_successor(){
 for len in [256usize,512]{for during_ack in [false,true]{
  let(mut s,c,t)=opened(len);let mut out=vec![0xcc;len];
  assert_eq!(page(c,&t,0,&mut out),Ok(false));drive(&mut s);
  if during_ack{s.cancel_on_retire=true;}else{CANCEL.store(true,Ordering::Release);}
  drive(&mut s);assert_eq!(PHASE.load(Ordering::Acquire),QUEUED);assert_eq!(s.counts,[1,0,0,0]);
  s.complete_work();drive(&mut s);assert_eq!(s.counts,[1;4]);assert!(s.job.is_none());
  assert_eq!(page(c,&t,0,&mut out),Err(E_CONFLICT));assert_eq!(out,vec![0xcc;len]);}}
}
#[test]fn mapped_page_failed_fetch_stays_queued_until_durable_terminal(){
 let(mut s,c,t)=opened(512);let mut out=[0xcc;512];
 assert_eq!(page(c,&t,0,&mut out),Ok(false));drive(&mut s);s.complete_work();s.cache_ready=false;
 drive(&mut s);CANCEL.store(true,Ordering::Release);
 for _ in 0..3{drive(&mut s);assert!(s.fetching.is_some());assert_eq!(PHASE.load(Ordering::Acquire),QUEUED);
  assert_eq!(s.counts,[1;4]);assert_eq!(page(c,&t,0,&mut out),Ok(false));}
 durable::TERMINAL.store(true,Ordering::Release);drive(&mut s);assert!(s.fetching.is_none());
 assert_eq!(page(c,&t,0,&mut out),Err(E_CONFLICT));assert_eq!(s.counts,[1;4]);assert_eq!(out,[0xcc;512]);
}
#[test]fn mapped_page_stale_binding_keeps_read_until_cleanup_and_never_publishes_bytes(){
 let(mut s,c,t)=opened(768);let mut out=[0xcc;768];
 assert_eq!(page(c,&t,0,&mut out),Ok(false));drive(&mut s);s.complete_work();drive(&mut s);
 assert_eq!(s.counts,[2,1,1,1]);s.binding.acl_generation+=1;drive(&mut s);
 assert_eq!(PHASE.load(Ordering::Acquire),QUEUED);assert!(s.job.is_some());assert_eq!(s.counts,[2,1,1,1]);
 s.binding.acl_generation-=1;s.complete_work();drive(&mut s);
 assert_eq!(page(c,&t,0,&mut out),Err(E_STALE));assert_eq!(s.counts,[2;4]);assert_eq!(out,[0xcc;768]);
}
#[test]fn ack_admits_exactly_one_next_read_in_same_turn(){
 let(mut s,mut m)=fixture(768);prime(&mut s,&mut m);s.complete_work();assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));
 assert_eq!(s.counts,[2,1,1,1],"ACK caused an empty turn instead of one successor READ");assert_eq!(m.read_id,Some(2));
 assert_eq!(word(&s.job.as_ref().unwrap().frame,REQUEST_HEADER),256);assert_eq!(s.execution.cursor(m.verifier.as_ref().unwrap(),s.binding).unwrap().verified,256);}
#[test]fn final_ack_finishes_real_digest_in_same_turn(){
 let(mut s,mut m)=fixture(256);prime(&mut s,&mut m);s.complete_work();let token=match drive_one(&mut s,&mut m){
  Ok(Some(Reply::Open(t)))=>t,_=>panic!("final ACK left an empty owner turn")};
 assert_eq!(s.counts,[1;4]);assert!(s.job.is_none()&&m.read_id.is_none()&&m.verifier.is_none());
 assert_eq!(ACTIVE[token.reference().slot()].load(Ordering::Acquire),token.reference().incarnation());}
#[test]fn incomplete_receipt_or_credit_never_admits_successor(){
 let(mut s,mut m)=fixture(512);prime(&mut s,&mut m);for _ in 0..4{assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));}
 assert_eq!(s.counts,[1,0,0,0]);s.complete_work();s.work_credit=true;for _ in 0..4{assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));}
 assert_eq!(s.counts,[1,1,1,0]);assert_eq!(m.read_id,Some(1));assert_eq!(s.execution.cursor(m.verifier.as_ref().unwrap(),s.binding).unwrap().verified,0);}
#[test]fn pending_next_fetch_keeps_pin_without_forged_job(){
 let(mut s,mut m)=fixture(512);prime(&mut s,&mut m);s.complete_work();s.cache_ready=false;
 for _ in 0..4{assert!(matches!(drive_one(&mut s,&mut m),Ok(None)|Err(EAGAIN)));}assert_eq!(s.counts,[1;4]);
 assert!(s.job.is_none()&&m.read_id.is_none()&&s.fetching.is_some());let v=m.verifier.as_ref().unwrap();
 assert_eq!(s.execution.cursor(v,s.binding).unwrap().verified,256);assert_eq!(s.execution.cancel(v,s.binding,true),Err(LeaseError::Pending));
 assert!(!s.execution.mutation_allowed(s.binding.inode,s.binding.inode_generation));}
#[test]fn cancel_during_overlapped_open_waits_for_completed_fetch_and_real_work_ack(){
 let(mut s,mut m)=fixture(4*BLOCK);s.hold_prefetch=true;
 durable::TERMINAL.store(false,Ordering::Release);
 prime(&mut s,&mut m);assert_eq!(s.fetching,Some(2));
 CANCEL.store(true,Ordering::Release);
 assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));
 assert_eq!(s.counts,[1,0,0,0]);assert!(m.read_id.is_some()&&s.work_credit);
 s.complete_work();assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));
 assert!(m.read_id.is_none()&&s.job.is_none());assert_eq!(s.counts,[1;4]);
 for _ in 0..3{
  assert!(matches!(drive_one(&mut s,&mut m),Err(EAGAIN)));
  assert!(m.verifier.is_some()&&!s.execution.is_empty()&&s.fetching.is_some());
  assert!(ACTIVE.iter().all(|c|c.load(Ordering::Acquire)==0));
 }
 durable::TERMINAL.store(true,Ordering::Release);
 assert!(matches!(drive_one(&mut s,&mut m),Ok(Some(Reply::Done))));
 assert!(m.verifier.is_none()&&s.execution.is_empty()&&s.fetching.is_none());assert_eq!(s.counts,[1;4]);
}
#[test]fn cancellation_during_ack_prevents_next_read_or_token(){
 for bytes in [256,512]{let(mut s,mut m)=fixture(bytes);prime(&mut s,&mut m);s.complete_work();s.cancel_on_retire=true;
  assert!(matches!(drive_one(&mut s,&mut m),Ok(Some(Reply::Done))),"post-ACK cancellation skipped");assert_eq!(s.counts,[1;4]);
  assert!(m.verifier.is_none()&&m.read_id.is_none()&&s.job.is_none()&&s.execution.is_empty());
  assert!(ACTIVE.iter().all(|c|c.load(Ordering::Acquire)==0));}}
#[test]fn wrong_digest_never_mints_execution_or_admits_next(){
 let(mut s,mut m)=fixture(256);if let Command::Open(mut o)=m.command{o.digest[0]^=1;m.command=Command::Open(o);}
 prime(&mut s,&mut m);s.complete_work();assert!(matches!(drive_one(&mut s,&mut m),Err(E_AUTH)),"bad SHA was not rejected after final ACK");
 assert_eq!(s.counts,[1;4]);assert!(s.job.is_none()&&m.read_id.is_none());assert!(ACTIVE.iter().all(|c|c.load(Ordering::Acquire)==0));}
#[test]fn stale_caller_cannot_ack_existing_receipt(){
 let(mut s,mut m)=fixture(512);prime(&mut s,&mut m);s.complete_work();m.caller.root+=4096;
 assert!(matches!(drive_one(&mut s,&mut m),Err(E_STALE)));assert_eq!(s.counts,[1,1,1,0]);assert_eq!(m.read_id,Some(1));assert!(s.job.is_some());}
#[test]fn outstanding_work_defers_new_verifier(){
 let(mut s,mut m)=fixture(256);s.work_credit=true;assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));assert!(m.verifier.is_none());
 s.work_credit=false;s.queue.as_mut().unwrap().pending=1;assert!(matches!(drive_one(&mut s,&mut m),Ok(None)));assert!(m.verifier.is_none());
 assert_eq!(s.counts,[0;4]);s.queue.as_mut().unwrap().pending=0;prime(&mut s,&mut m);}
#[test]fn sixteen_chunks_keep_sixteen_owner_lifecycles(){
 let(mut s,mut m)=fixture(4096);prime(&mut s,&mut m);for n in 1..=16{s.complete_work();let r=drive_one(&mut s,&mut m);
  if n==16{assert!(matches!(r,Ok(Some(Reply::Open(_)))));}else{assert!(matches!(r,Ok(None)));}
  assert_eq!(s.counts,[if n<16{n+1}else{16},n,n,n]);}assert!(s.job.is_none()&&m.read_id.is_none());}
}}
'''

if __name__ == "__main__":
    unittest.main()
