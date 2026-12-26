"""Run production zero-read and Disk callers through an explicit I/O seam.

The VirtIO driver's own tests cover DMA validation. This harness
checks the real caller's coverage, token/ACK routing and error propagation;
it does not measure native performance or claim Guest acceptance.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_scratch_block_metered import function, item, observer_module

ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))


def unblock_macos_binary(binary):
    # macOS gates freshly built unsigned binaries (quarantine/provenance), which
    # stalls execution at dyld and masquerades as a timeout. Clear attributes and
    # re-sign so the first-run security assessment completes instead of hanging.
    # No-op where these tools are absent. See memory macos-quarantine-build-sigterm.
    for cmd in (["xattr", "-c", str(binary)],
                ["codesign", "--force", "--sign", "-", str(binary)]):
        try:
            subprocess.run(cmd, capture_output=True, timeout=30)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

SEAM = r'''
#![allow(dead_code)]
extern crate self as cyxia_driver_virtio;
extern crate self as cyxia_kernel_core;
mod queue { pub const MAX_CHAINS: usize = 8; }
mod security { pub(crate) type Error = crate::SecurityError; }
const TRANSFER_BYTES: usize=2048;
const BLOCK_BYTES: usize=4096;
const BLOCK_COUNT: u32=131072;
const SECTORS_PER_TRANSFER:u64=4;
const SECTORS_PER_BLOCK:u64=8;
const CHAINS_PER_BLOCK:usize=2;
const MAX_ZERO_READ_BLOCKS:usize=4;
const EMPTY_INPUT:[u8;TRANSFER_BYTES]=[0;TRANSFER_BYTES];
const KIND_READ:u64=1;
const PHASE_BEGIN:u64=1; const PHASE_DRAIN:u64=2; const PHASE_POLL:u64=3;
const PHASE_ACK:u64=4; const PHASE_MISMATCH:u64=5;
use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
use std::ops::Range;
static SCANNING:AtomicBool=AtomicBool::new(false);
static SCAN_CHECKS:AtomicUsize=AtomicUsize::new(0);
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum SecurityError {Unknown,Budget,Invalid,Busy,Conflict}
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum DriverError {Response}
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum PollError<E> {Driver(DriverError),Checkpoint(E)}
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct Token(usize);
impl Token { fn slot(&self)->u8 {self.0 as u8} }
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum Operation {Read(u64),Write(u64)}
#[derive(Clone,Copy)] struct Completion {token:Token,submission:usize,operation:Operation,latency_ns:u64}
struct Board;
struct ScratchBlock {
 capacity:usize,sectors:u64,requests:Vec<Operation>,pending:[bool;8],returned:[bool;8],
 acks:Vec<Token>,drains:usize,polls:usize,stops:usize,fenced:bool,retained:bool,
 dirty:Option<(u64,usize)>,dirty_byte:u8,reverse:bool,fail_begin:usize,fail_drain:bool,fail_poll:usize,fail_ack:usize,
 corrupt:u8,last:Option<Completion>,slot_op:[Option<Operation>;8],slot_seq:[usize;8],
 scan_checks:Vec<usize>,empty_polls:Vec<usize>,waits:Vec<usize>,copied_bytes:usize,
}
impl Default for ScratchBlock {
 fn default()->Self {Self{capacity:8,sectors:BLOCK_COUNT as u64*8,requests:Vec::new(),pending:[false;8],
  returned:[false;8],acks:Vec::new(),drains:0,polls:0,stops:0,fenced:false,retained:false,
  dirty:None,dirty_byte:1,reverse:false,fail_begin:0,fail_drain:false,fail_poll:0,fail_ack:0,corrupt:0,last:None,slot_op:[None;8],slot_seq:[0;8],scan_checks:Vec::new(),empty_polls:Vec::new(),waits:Vec::new(),copied_bytes:0}}
}
impl ScratchBlock {
 fn sectors(&self)->u64 {self.sectors}
 fn capacity(&self)->usize {self.capacity}
 fn is_quiescent(&self)->bool {!self.fenced&&!self.pending.iter().any(|v|*v)}
 fn begin(&mut self,op:Operation,_:&[u8;TRANSFER_BYTES],_:bool,_:bool,_:&Board)->Result<Token,DriverError> {
  assert!(self.pending.iter().filter(|v|**v).count()<self.capacity);
  // Model the real driver: begin admits into a FREE slot (the pipeline reuses
  // slots as acknowledgments release them). For a submit-all-then-ack batch the
  // free slots are still 0..7 in order, so the legacy contract is unchanged.
  let slot=(0..8).find(|i|!self.pending[*i]).unwrap();let token=Token(slot);
  self.requests.push(op);self.pending[slot]=true;self.returned[slot]=false;self.slot_op[slot]=Some(op);
  self.slot_seq[slot]=self.requests.len();
  // Ambiguous publication keeps its driver-owned token even when begin fails.
  if self.fail_begin==self.requests.len() {Err(DriverError::Response)} else {Ok(token)}
 }
 fn begin_with_checkpoint<E>(&mut self,op:Operation,input:&[u8;TRANSFER_BYTES],sync:bool,isolated:bool,p:&Board,
     checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))->Result<Token,PollError<E>> {
  for _ in 0..4 {checkpoint().map_err(PollError::Checkpoint)?;}
  let token=self.begin(op,input,sync,isolated,p).map_err(PollError::Driver)?;
  checkpoint().map_err(PollError::Checkpoint)?;Ok(token)
 }
 fn drain_with_checkpoint<E>(&mut self,_:&Board,checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))
     ->Result<(),PollError<E>> {
  for _ in 0..3 {checkpoint().map_err(PollError::Checkpoint)?;}
  self.drains+=1;if self.fail_drain {Err(PollError::Driver(DriverError::Response))} else {Ok(())}
 }
 fn poll_with_checkpoint<E>(&mut self,out:&mut [u8;TRANSFER_BYTES],_:&Board,
     checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))->Result<Option<Completion>,PollError<E>> {
  self.poll_inner(Some(out),checkpoint)
 }
 fn poll_retained_with_checkpoint<E>(&mut self,_:&Board,
     checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))->Result<Option<Completion>,PollError<E>> {
  self.poll_inner(None,checkpoint)
 }
 fn retained_read_is_zero_with_checkpoint<E>(&mut self,c:Completion,
     checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))->Result<bool,PollError<E>> {
  assert!(self.pending[c.token.0]&&self.returned[c.token.0]);
  assert_eq!(self.slot_op[c.token.0],Some(c.operation));
  assert_eq!(self.slot_seq[c.token.0],c.submission);
  for _ in 0..TRANSFER_BYTES/256 {checkpoint().map_err(PollError::Checkpoint)?;}
  Ok(!self.dirty.is_some_and(|(sector,offset)| c.operation==Operation::Read(sector)
       &&offset<TRANSFER_BYTES&&self.dirty_byte!=0))
 }
 fn poll_inner<E>(&mut self,out:Option<&mut [u8;TRANSFER_BYTES]>,
     checkpoint:&mut (impl FnMut()->Result<(),E>+?Sized))->Result<Option<Completion>,PollError<E>> {
  checkpoint().map_err(PollError::Checkpoint)?;self.polls+=1;
  if self.fail_poll==self.polls {return Err(PollError::Driver(DriverError::Response));}
  if self.empty_polls.contains(&self.polls) {return Ok(None);}
  if self.corrupt==3&&self.polls==2 {return Ok(self.last);}
  let choices=(0..8).filter(|i|self.pending[*i]&&!self.returned[*i]).collect::<Vec<_>>();
  // Complete in admission (begin) order, not slot order: the pipeline reuses a
  // freed slot immediately, so a slot-extreme policy would starve the rest.
  // For a submit-all-then-ack batch, begin order == slot order, unchanged.
  let i=if self.reverse {*choices.iter().max_by_key(|i|self.slot_seq[**i]).unwrap()}
        else {*choices.iter().min_by_key(|i|self.slot_seq[**i]).unwrap()};
  self.returned[i]=true;
  let op=self.slot_op[i].unwrap();
  if let Some(out)=out {
   out.fill(0);self.copied_bytes+=TRANSFER_BYTES;
   if let Some((sector,offset))=self.dirty {if op==Operation::Read(sector) {out[offset]=self.dirty_byte;}}
  }
  let mut c=Completion{token:Token(i),submission:self.slot_seq[i],operation:op,latency_ns:1};
  if self.corrupt==1 {c.token=Token(999);}
  if self.corrupt==2 {c.operation=Operation::Write(0);}
  self.last=Some(c);checkpoint().map_err(PollError::Checkpoint)?;Ok(Some(c))
 }
 fn wait_for_read_progress(&mut self,_:&Board) {
  assert!(self.pending.iter().any(|v|*v));
  self.waits.push(self.polls);
 }
 fn acknowledge_completion(&mut self,c:Completion)->Result<(),DriverError> {
  let t=c.token;
  assert_eq!(self.slot_op[t.0],Some(c.operation));
  assert_eq!(self.slot_seq[t.0],c.submission);
  if self.fail_ack==self.acks.len()+1 {return Err(DriverError::Response);}
  self.scan_checks.push(SCAN_CHECKS.load(Ordering::Relaxed));SCANNING.store(false,Ordering::Relaxed);
  assert!(self.pending[t.0]&&self.returned[t.0]);self.pending[t.0]=false;self.slot_op[t.0]=None;self.acks.push(t);Ok(())
 }
 fn fence_for_recovery(&mut self) {self.fenced=true;}
}
fn retain_for_recovery(device:&mut ScratchBlock) {device.retained=true;}
fn finish_io(device:&mut ScratchBlock,r:Result<(),SecurityError>,_:&mut dyn FnMut()->Result<(),SecurityError>)
 ->Result<(),SecurityError> {device.stops+=usize::from(r.is_err());r}
fn observe(_:u64,_:u64,_:u64) {SCAN_CHECKS.store(0,Ordering::Relaxed);SCANNING.store(true,Ordering::Relaxed);}
fn record(_:u64,_:u64,_:u64,_:u64)->SecurityError {SecurityError::Unknown}
fn driver(_:u64,_:u64,_:u64)->impl FnOnce(DriverError)->SecurityError { |_|SecurityError::Unknown }
struct Disk<'a> {device:&'a mut ScratchBlock,checkpoint:Option<&'a mut dyn FnMut()->Result<(),SecurityError>>,reads:u64}
trait EpochBlockIo {
 fn check_zero_blocks(&mut self,first:u32,blocks:usize)->Result<(),SecurityError>;
 fn check_zero_range(&mut self,first:u32,blocks:usize)->Result<(),SecurityError>;
}
impl Board {fn now_ns(&self)->u64 {0}}
mod production {
 pub fn pause_scratch_read(_:u64,_:bool,_:&mut (impl FnMut()->Result<(),super::SecurityError>+?Sized))
     ->Result<(),super::SecurityError> {panic!("short reads must not need a timer")}
}
impl Disk<'_> {
 fn read(&mut self,block:u32,out:&mut [u8;BLOCK_BYTES])->Result<(),SecurityError> {
  self.reads+=1;out.fill(0);
  if let Some((sector,offset))=self.device.dirty {if sector/8==block as u64 {out[(sector%8) as usize*512+offset]=self.device.dirty_byte;}}
  Ok(())
 }
}
mod scratch_blk {
 pub(super) fn check_zero_blocks_metered(d:&mut super::ScratchBlock,f:u64,n:usize,c:&mut u64,
     m:&mut dyn FnMut()->Result<(),super::SecurityError>)->Result<bool,super::SecurityError> {
  super::check_zero_blocks_metered(d,f,n,c,m)
 }
 pub(super) fn check_zero_range_metered(d:&mut super::ScratchBlock,f:u64,n:usize,c:&mut u64,
     m:&mut dyn FnMut()->Result<(),super::SecurityError>)->Result<bool,super::SecurityError> {
  super::check_zero_range_metered(d,f,n,c,m)
 }
}
'''

CASES = r'''
fn scan_meter(refuse:usize)->Result<(),SecurityError> {
 if SCANNING.load(Ordering::Relaxed) {
  let checkpoint=SCAN_CHECKS.fetch_add(1,Ordering::Relaxed)+1;
  if checkpoint==refuse {return Err(SecurityError::Budget);}
 }
 Ok(())
}
#[test] fn scan_renews_each_256_bytes_and_before_releasing_completed_dma() {
 SCANNING.store(false,Ordering::Relaxed);
 let mut d=ScratchBlock::default();let mut count=0;
 assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||scan_meter(usize::MAX)),Ok(true));
 assert_eq!(d.scan_checks,vec![9;8],"2048-byte zero scan lacks eight 256-byte grants plus the pre-ACK boundary");
 assert_eq!((d.acks.len(),count),(8,4));assert!(d.is_quiescent());
}
#[test] fn every_slice_refusal_keeps_exact_prefix_and_completed_token_in_custody() {
 for completed_slices in 0usize..=8 {
   // Check the last byte of the scanned prefix and the first unscanned byte.
   let end=completed_slices*256;
   for dirty in [end.saturating_sub(1).min(TRANSFER_BYTES-1),end.min(TRANSFER_BYTES-1)] {
    SCANNING.store(false,Ordering::Relaxed);
    let mut d=ScratchBlock{dirty:Some((64,dirty)),..ScratchBlock::default()};
    let mut nonzero=0;let mut count=0;
    let result=drive_metered(&mut d,&mut ||scan_meter(completed_slices+1),|d,checkpoint|
       read_zero_batch(d,64,4,&mut nonzero,&mut count,checkpoint));
    assert_eq!(result,Err(SecurityError::Budget),"unmetered slice {completed_slices}");
    assert_eq!(nonzero!=0,dirty<completed_slices*256,"wrong scanned prefix at boundary {completed_slices}");
    assert!(d.fenced&&d.retained);assert_eq!(d.stops,0);
    assert!(d.returned[0]&&d.pending[0]);assert!(d.acks.is_empty());
    assert_eq!(d.pending.iter().filter(|v|**v).count(),8);assert_eq!(count,0);
   }
 }
}
#[test] fn word_scan_keeps_every_bit_across_slice_and_completion_boundaries() {
 // The last word of each slice is followed by another grant or the pre-ACK checkpoint.
 for slice in 0..TRANSFER_BYTES/256 {
  for lane in 0..8 {
   for bit in 0..8 {
    let offset=(slice+1)*256-8+lane;
    let mut d=ScratchBlock{dirty:Some((64,offset)),dirty_byte:1<<bit,..ScratchBlock::default()};
    let mut count=0;let mut nonzero=0;
    drive_metered(&mut d,&mut ||Ok(()),|d,checkpoint|
       read_zero_batch(d,64,4,&mut nonzero,&mut count,checkpoint)).unwrap();
    let mut word=[0;8];word[lane]=1<<bit;
    assert_eq!(u64::from(nonzero),u64::from_ne_bytes(word),"slice {slice} lane {lane} bit {bit}");
    assert_eq!((d.acks.len(),count),(8,4));
   }
  }
 }
}
#[test] fn four_blocks_use_eight_existing_slots_and_one_metered_explicit_drain() {
 let mut d=ScratchBlock::default();let mut count=0;
 assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Ok(true));
 assert_eq!(d.requests,(0..8).map(|i|Operation::Read(64+i*4)).collect::<Vec<_>>());
 assert_eq!((d.drains,d.acks.len(),count,d.stops),(1,8,4,0));assert!(d.is_quiescent());
}
#[test] fn repeated_empty_polls_wait_only_after_two_and_resume_full_validation() {
 let mut d=ScratchBlock{empty_polls:vec![1,2,3,5,7,8],..ScratchBlock::default()};
 let mut count=0;
 assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Ok(true));
 assert_eq!(d.waits,vec![2,3,8]);
 assert_eq!((d.polls,d.acks.len(),count),(14,8,4));
 let mut d=ScratchBlock{empty_polls:vec![1,2],fail_poll:3,..ScratchBlock::default()};
 assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Err(SecurityError::Unknown));
 assert_eq!(d.waits,vec![2]);assert!(d.acks.is_empty());assert!(d.pending.iter().all(|b|*b));
}
#[test] fn refused_grant_before_or_after_idle_probe_keeps_all_submitted_reads() {
 // Eight outer begin plus forty inner begin, four drain, two per empty poll.
 for refuse in [57,58] {
  let mut d=ScratchBlock{empty_polls:vec![1,2],..ScratchBlock::default()};
  let mut count=0;let mut calls=0;
  let got=check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||{
   calls+=1;if calls==refuse {Err(SecurityError::Budget)}else{Ok(())}});
  assert_eq!(got,Err(SecurityError::Budget));
  assert_eq!((d.polls,d.waits.len(),d.stops),(2,refuse-57,0));
  assert!(d.fenced&&d.retained);assert!(d.pending.iter().all(|b|*b));assert!(d.acks.is_empty());
 }
}
#[test] fn every_completion_byte_is_checked_and_nonzero_finishes_all_acks() {
 for byte in 0..8*TRANSFER_BYTES {
  let mut d=ScratchBlock{dirty:Some((64+(byte/TRANSFER_BYTES) as u64*4,byte%TRANSFER_BYTES)),..ScratchBlock::default()};
  let mut count=0;assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Ok(false));
  assert_eq!((d.acks.len(),count,d.stops),(8,4,0));assert!(d.is_quiescent());
 }
}
#[test] fn out_of_order_and_short_tail_keep_exact_coverage() {
 for blocks in 1..=4 {
  let mut d=ScratchBlock{reverse:true,..ScratchBlock::default()};let mut count=0;
  assert_eq!(check_zero_blocks_metered(&mut d,64,blocks,&mut count,&mut ||Ok(())),Ok(true));
  assert_eq!(d.requests,(0..blocks*2).map(|i|Operation::Read(64+i as u64*4)).collect::<Vec<_>>());
  assert_eq!(count,blocks as u64);assert!(d.is_quiescent());
 }
}
#[test] fn smaller_queues_split_without_growing_dma_or_request_extent() {
 for capacity in [2,3,4,8] {
  let mut d=ScratchBlock{capacity,reverse:true,..ScratchBlock::default()};let mut count=0;
  assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Ok(true));
  assert_eq!(d.drains,4usize.div_ceil(capacity/2));assert_eq!((d.requests.len(),d.acks.len(),count),(8,8,4));
 }
}
#[test] fn every_refused_checkpoint_retains_unacknowledged_tokens_without_reset() {
 let mut d=ScratchBlock::default();let mut count=0;let mut checks=0;
 check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||{checks+=1;Ok(())}).unwrap();
 for refuse in 1..=checks {
  let mut d=ScratchBlock::default();let mut count=0;let mut calls=0;
  assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||{calls+=1;
    if calls==refuse {Err(SecurityError::Budget)} else {Ok(())}}),Err(SecurityError::Budget));
  assert!(d.fenced&&d.retained);assert_eq!(d.stops,0);assert!(d.acks.len()<8);
  assert_eq!(d.pending.iter().filter(|v|**v).count()+d.acks.len(),d.requests.len());
  assert_eq!(count,d.acks.len() as u64/2);
 }
}
#[test] fn zero_batch_inner_begin_refusal_keeps_each_original_prepared_request() {
 for part in 0..8 {
  for gate in 1..=5 {
   let mut d=ScratchBlock::default();let mut count=0;let mut calls=0;
   let refused_at=part*6+1+gate;
   let result=check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||{
    calls+=1;if calls==refused_at {Err(SecurityError::Budget)}else{Ok(())}});
   assert_eq!(result,Err(SecurityError::Budget));assert_eq!(calls,refused_at);
   let accepted=part+usize::from(gate==5);
   assert_eq!(d.requests.len(),accepted);assert_eq!(d.pending.iter().filter(|v|**v).count(),accepted);
   assert!(d.requests.iter().copied().eq((0..accepted).map(|i|Operation::Read(64+i as u64*4))));
   assert_eq!((d.drains,d.polls,d.acks.len(),count,d.stops),(0,0,0,0,0));
   assert!(d.fenced&&d.retained);
  }
 }
}
#[test] fn io_and_ambiguous_begin_errors_preserve_partial_custody() {
 for phase in 0..4 {
  let mut d=ScratchBlock::default();match phase {0=>d.fail_begin=5,1=>d.fail_drain=true,2=>d.fail_poll=5,_=>d.fail_ack=5};
  let mut count=0;assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Err(SecurityError::Unknown));
  assert_eq!(d.stops,1);assert!(!d.fenced);assert!(d.pending.iter().any(|v|*v));
  assert_eq!(d.pending.iter().filter(|v|**v).count()+d.acks.len(),d.requests.len());
  assert_eq!(count,d.acks.len() as u64/2);
 }
}
#[test] fn unknown_duplicate_and_wrong_operation_completion_is_not_acknowledged() {
 for corrupt in 1..=3 {
  let mut d=ScratchBlock{corrupt,..ScratchBlock::default()};let mut count=0;
  assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||Ok(())),Err(SecurityError::Unknown));
  assert_eq!(d.acks.len(),usize::from(corrupt==3));assert_eq!((count,d.stops),(0,1));
 }
}
#[test] fn invalid_range_or_nonquiescent_owner_has_no_new_io_or_charge() {
 for (first,blocks) in [(64,0),(64,5),(1,1),(u64::MAX,1),(BLOCK_COUNT as u64*8-8,2)] {
  let mut d=ScratchBlock::default();let mut count=0;
  assert_eq!(check_zero_blocks_metered(&mut d,first,blocks,&mut count,&mut ||panic!("invalid range charged")),Err(SecurityError::Invalid));
  assert!(d.requests.is_empty());assert_eq!(d.stops,0);
 }
 let mut d=ScratchBlock::default();d.pending[0]=true;let mut count=0;
 assert_eq!(check_zero_blocks_metered(&mut d,64,4,&mut count,&mut ||panic!("foreign owner charged")),Err(SecurityError::Busy));
 assert!(d.pending[0]&&d.requests.is_empty()&&d.acks.is_empty());
}
#[test] fn disk_rejects_nonzero_after_quiescence_and_counts_completed_blocks() {
 let mut d=ScratchBlock{dirty:Some((64,0)),..ScratchBlock::default()};let mut meter=||Ok(());
 let mut disk=Disk{device:&mut d,checkpoint:Some(&mut meter),reads:7};
 assert_eq!(disk.check_zero_blocks(8,4),Err(SecurityError::Conflict));
 assert_eq!(disk.reads,11);assert!(disk.device.is_quiescent());assert_eq!(disk.device.stops,0);
}
#[test] fn disk_partial_io_error_does_not_become_content_or_zero_success() {
 let mut d=ScratchBlock{dirty:Some((64,0)),fail_poll:5,..ScratchBlock::default()};let mut meter=||Ok(());
 let mut disk=Disk{device:&mut d,checkpoint:Some(&mut meter),reads:7};
 assert_eq!(disk.check_zero_blocks(8,4),Err(SecurityError::Unknown));
 assert_eq!(disk.reads,9);assert!(disk.device.pending.iter().any(|v|*v));
}
#[test] fn cold_owner_redo_tail_reuses_slots_and_rejects_a_dirty_final_bit() {
 // The fresh resident boot pair's tail now runs as one continuous pipeline:
 // the same 8 slots are reused across all 1023 former batches, so only the
 // prime and the tail need an explicit drain. Coverage is still byte-exact.
 for dirty in [None,Some((4098*8-4,TRANSFER_BYTES-1))] {
  let mut d=ScratchBlock{dirty,dirty_byte:0x80,..ScratchBlock::default()};
  SCANNING.store(false,Ordering::Relaxed);
  let mut meter=||scan_meter(usize::MAX);
  let mut disk=Disk{device:&mut d,checkpoint:Some(&mut meter),reads:0};
  let expected=if dirty.is_some(){Err(SecurityError::Conflict)}else{Ok(())};
  assert_eq!(require_zero_blocks(&mut disk,8..4098),expected);
  assert_eq!(disk.reads,4090);
  assert_eq!((d.drains,d.acks.len(),d.stops),(2,8180,0));
  assert_eq!(d.copied_bytes,0,"range scans must reduce retained DMA in place");
  assert!(d.is_quiescent());
  assert!(d.requests.iter().copied().eq((8*8..4098*8).step_by(4).map(Operation::Read)));
  assert!(d.scan_checks.iter().copied().eq(std::iter::repeat_n(9,8180)));
 }
}

// ---- continuous range pipeline: queue-full overlap, no DMA growth ----

#[test] fn range_pipeline_clean_range_counts_every_block_and_reuses_slots() {
 // Ranges both below and far above the 8-slot queue must count each block
 // exactly once and reuse slots in admission order.
 for blocks in [1usize,2,4,5,8,17,40] {
  let mut d=ScratchBlock::default();let mut count=0;
  assert_eq!(check_zero_range_metered(&mut d,64,blocks,&mut count,&mut ||Ok(())),Ok(true));
  assert_eq!(count,blocks as u64,"block count for {blocks}");
  assert_eq!(d.acks.len(),blocks*2);
  assert!(d.is_quiescent());
  assert!(d.requests.iter().copied().eq((0..blocks*2).map(|i|Operation::Read(64+i as u64*4))));
 }
}
#[test] fn range_pipeline_counts_pairs_even_when_one_half_waits_many_queue_turns() {
 // Complete the latest submission first. Older transfers remain in flight
 // while one slot is repeatedly refilled, even across 16 later ACKs.
 for capacity in 1..=8 {
  let mut d=ScratchBlock{capacity,reverse:true,..ScratchBlock::default()};let mut count=0;
  assert_eq!(check_zero_range_metered(&mut d,64,40,&mut count,&mut ||Ok(())),Ok(true));
  assert_eq!(d.acks.len(),80);
  assert_eq!(count,40,"capacity {capacity}");
  assert!(d.is_quiescent());
 }
}
#[test] fn range_pipeline_checks_every_byte_across_batch_boundaries() {
 for byte in 0..6*BLOCK_BYTES {
  let sector=64+(byte/TRANSFER_BYTES) as u64*4;let toff=byte%TRANSFER_BYTES;
  let mut d=ScratchBlock{dirty:Some((sector,toff)),..ScratchBlock::default()};
  let mut count=0;
  assert_eq!(check_zero_range_metered(&mut d,64,6,&mut count,&mut ||Ok(())),Ok(false),"missed byte {byte}");
  assert!(d.is_quiescent());
 }
}
#[test] fn range_pipeline_refuses_foreign_inflight_without_adopting_or_charging() {
 let mut d=ScratchBlock::default();
 d.pending[0]=true;d.returned[0]=false;d.slot_op[0]=Some(Operation::Read(0));d.slot_seq[0]=1;
 let mut count=0;
 assert_eq!(check_zero_range_metered(&mut d,64,4,&mut count,&mut ||panic!("foreign work charged")),Err(SecurityError::Busy));
 assert!(d.requests.is_empty());assert_eq!(count,0);assert!(d.pending[0]);assert!(!d.fenced);
}
#[test] fn range_pipeline_invalid_range_has_no_io_or_charge() {
 for (first,blocks) in [(64u64,0usize),(1,1),(u64::MAX,1),(BLOCK_COUNT as u64*8-8,2)] {
  let mut d=ScratchBlock::default();let mut count=0;
  assert_eq!(check_zero_range_metered(&mut d,first,blocks,&mut count,&mut ||panic!("invalid range charged")),Err(SecurityError::Invalid));
  assert!(d.requests.is_empty());assert_eq!(count,0);
 }
}
#[test] fn range_pipeline_every_refused_checkpoint_retains_all_inflight_tokens() {
 let mut d=ScratchBlock::default();let mut count=0;let mut checks=0;
 check_zero_range_metered(&mut d,64,6,&mut count,&mut ||{checks+=1;Ok(())}).unwrap();
 for refuse in 1..=checks {
  let mut d=ScratchBlock::default();let mut count=0;let mut calls=0;
  assert_eq!(check_zero_range_metered(&mut d,64,6,&mut count,&mut ||{calls+=1;
    if calls==refuse {Err(SecurityError::Budget)} else {Ok(())}}),Err(SecurityError::Budget));
  assert!(d.fenced&&d.retained,"refuse {refuse}");
  assert_eq!(d.stops,0,"no reset on refusal {refuse}");
  assert_eq!(d.pending.iter().filter(|v|**v).count()+d.acks.len(),d.requests.len());
  assert_eq!(count,d.acks.len() as u64/2);
 }
}
#[test] fn range_pipeline_io_error_is_unknown_not_content_and_keeps_custody() {
 let mut d=ScratchBlock{fail_poll:5,..ScratchBlock::default()};let mut count=0;
 assert_eq!(check_zero_range_metered(&mut d,64,6,&mut count,&mut ||Ok(())),Err(SecurityError::Unknown));
 assert!(d.pending.iter().any(|v|*v));
}
#[test] fn disk_range_rejects_nonzero_after_quiescence_without_reset() {
 let mut d=ScratchBlock{dirty:Some((64+5*4,TRANSFER_BYTES-1)),..ScratchBlock::default()};let mut meter=||Ok(());
 let mut disk=Disk{device:&mut d,checkpoint:Some(&mut meter),reads:0};
 assert_eq!(disk.check_zero_range(8,6),Err(SecurityError::Conflict));
 assert!(disk.device.is_quiescent());assert_eq!(disk.device.stops,0);
}
'''


class ScratchZeroBatchTests(unittest.TestCase):
    def test_actual_native_zero_batch_and_disk_error_routes(self):
        source = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
        actual = "\n".join(function(source, name) for name in
                           ("check_zero_blocks_metered", "read_zero_batch", "drive_metered",
                            "check_zero_range_metered", "read_zero_range_pipeline"))
        media = (ROOT / "kernel/src/arch/aarch64/production/media_staging.rs").read_text()
        impl_block = item(media, "impl EpochBlockIo for Disk<'_> {")
        disk = "impl EpochBlockIo for Disk<'_> {" \
            + function(impl_block, "check_zero_blocks") \
            + function(impl_block, "check_zero_range") + "}"
        volume = (ROOT / "kernel/src/arch/aarch64/production/media_staging/volume.rs").read_text()
        disk += function(volume, "require_zero_blocks")
        with tempfile.TemporaryDirectory(prefix="cyx-zero-batch-") as temporary:
            directory = Path(temporary)
            program, binary = directory / "batch.rs", directory / "batch"
            program.write_text(SEAM + observer_module(False) + actual + disk + CASES)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O",
                                    "--cfg", "cyxia_startup_catalog", "--test", str(program), "-o", str(binary)],
                                   text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            unblock_macos_binary(binary)
            # The first execution of newly assessed content can take tens of
            # seconds on this machine; later runs of the same content are fast.
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 text=True, capture_output=True, timeout=120)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
