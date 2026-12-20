"""Exercise FILE and Publisher copies with the production CopyWindow on host RAM.

The harness models register reads, page walks, descriptor installation and the
FILE ledger. It can corrupt a byte after a reply store. Authorization, frame
routing, the copy itself and volatile readback use the production code.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration

ROOT = Path(__file__).resolve().parents[2]
ARCH = ROOT / "kernel/src/arch/aarch64"


def program():
    source = (ARCH / "copy_window.rs").read_text()
    owner = (ARCH / "production/signed_business/file_owner.rs").read_text()
    mem = (ROOT / "crates/kernel-core/src/security/memory.rs").read_text()
    platform = (ROOT / "crates/contracts/src/platform.rs").read_text()
    auth = "\n".join([
        "mod cyxia_contracts {",
        *(declaration(platform, key) for key in ("BOOT_CPUS", "CPU_CAPACITY")),
        "}",
        *(declaration(mem, key) for key in ("PAGE_SIZE", "MAX_CPUS", "COPY_SPAN_ALIGN", "COPY_WINDOW_MAX_PAGES")),
        *(block(mem, key, True) for key in ("pub struct SoftwarePanContext {", "impl SoftwarePanContext {",
            "pub enum CopyWindowState {", "pub struct CopyWindow {", "impl CopyWindow {")),
        block(mem, "pub fn checked_user_span(").replace("fn checked_user_span(", "fn checked_span(")
    ])
    copies = "\n".join(block(source, name) for name in (
        "enum CopyBuffer<", "unsafe fn copy_buffer(",
        "pub(crate) unsafe fn copy_in(", "pub(crate) unsafe fn copy_out_and_check(",
        "unsafe fn matches_reply(", "pub(crate) unsafe fn exchange_and_check<",
        "fn copy_fragment<", "fn copy_fragments<"))
    # Use test register values and stack backing rather than AArch64 asm.
    start = copies.index("    let (root0, root1, daif, tcr):")
    stop = copies.index("    if tcr & TCR_A1", start)
    copies = copies[:start] + """
    let (root0,root1,daif,tcr)=(ptr::addr_of!(empty_l1) as u64, 1,
                                if BAD_PAN.get() {0} else {DAIF_MASK}, TCR_A1);
    """ + copies[stop:]
    copies = copies.replace("ptr::without_provenance_mut(start as usize)", "host(start, leaf)")
    return (HARNESS.replace("// MEMORY", auth).replace("// COPIES", copies)
            .replace("// ROUTE", block(owner, "fn file_auth("))
            .replace("// REPLY", block(owner, "fn auth_reply(")))


class FileOwnerCopyTests(unittest.TestCase):
    def test_actual_copy_and_response(self):
        with tempfile.TemporaryDirectory(prefix="cyx-file-copy-") as tmp:
            source = Path(tmp) / "copy.rs"
            source.write_text(program())
            for dynamic in (False, True):
                with self.subTest(dynamic=dynamic):
                    binary = Path(tmp) / ("dynamic" if dynamic else "ordinary")
                    features = ["--cfg", 'feature="v0303-dynamic-runtime-trial"'] if dynamic else []
                    built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O",
                        "--test", "--cfg", "cyxia_file_read_client", "--cfg", "cyxia_startup_catalog", *features,
                        str(source), "-o", str(binary)], text=True, capture_output=True, timeout=60)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                         text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    print(ran.stdout)


HARNESS = r'''
#![allow(dead_code,non_upper_case_globals)]
use std::cell::{Cell, RefCell};
#[derive(Debug,PartialEq,Eq)] enum Error{Invalid,Unauthorized,Stale,Busy}
#[derive(Clone,Copy)] struct Identity{id:u64,generation:u64}
const OWNER:Identity=Identity{id:12,generation:7};
const PAGE:usize=4096;
const ASID:u8=181;
const RAM_BASE:u64=0x40000000;
const USER_RAM_END:u64=RAM_BASE+8192;
const WINDOW_VA:u64=0xa0000000;
const PAGE_MASK:u64=4095;
const NON_GLOBAL:u64=1<<11;
const TCR_A1:u64=1<<22;
const TCR_EPD0:u64=1<<7;
const DAIF_MASK:u64=0x3c0;
static empty_l1:u64=0;
const EFAULT:i64=-14;
const E_AUTH:i64=-1;
const E_SCHEMA:i32=-2;
const ADMIT_REQUEST_BYTES:usize=128;
const ADMIT_REPLY_BYTES:usize=48;
const COMPLETE_REQUEST_BYTES:usize=56;
const COMPLETE_REPLY_BYTES:usize=8;
// MEMORY
thread_local! {
    static PAGE_BYTES:RefCell<[u8;8192]>=const{RefCell::new([0;8192])};
    static ACTIVE:Cell<bool>=const{Cell::new(false)};
    static FLIP_BYTE:Cell<Option<usize>>=const{Cell::new(None)};
    static WRITABLE:RefCell<Vec<bool>>=const{RefCell::new(Vec::new())};
    static OPENS:Cell<usize>=const{Cell::new(0)};
    static CALLS:Cell<usize>=const{Cell::new(0)};
    static BAD_PAN:Cell<bool>=const{Cell::new(false)};
    static EXPECTED_ROOT:Cell<Option<u64>>=const{Cell::new(Some(1))};
    static DENY_REPLY:Cell<bool>=const{Cell::new(false)};
    static SPANS:RefCell<Vec<(u64,usize)>>=const{RefCell::new(Vec::new())};
}
fn checked_user_span(base:u64,len:usize,start:u64,end:u64)->Result<(u64,u64),Error>{
    SPANS.with_borrow_mut(|v|v.push((base-WINDOW_VA,len)));
    if DENY_REPLY.get() && SPANS.with_borrow(Vec::len)==2{return Err(Error::Unauthorized);}
    checked_span(base,len,start,end)
}
fn host(address:u64,leaf:u64)->*mut u8{
    assert!(ACTIVE.get());
    let offset=(leaf & !PAGE_MASK)-RAM_BASE+address-WINDOW_VA;
    assert!(offset<8192);
    PAGE_BYTES.with(|ram|ram.as_ptr().cast::<u8>().wrapping_add(offset as usize))
}
struct PagePermissions(bool);
impl PagePermissions{fn new(write:bool,exec:bool)->Result<Self,()>{assert!(!exec);Ok(Self(write))}}
struct PhysAddr(u64);
mod mmu {
    use super::*;
    pub enum MemoryAttr{Normal}
    pub fn encode_leaf(p:PhysAddr,perm:PagePermissions,_:MemoryAttr)->Result<u64,()>{Ok(p.0|u64::from(perm.0))}
}
struct MaskDaif;
impl MaskDaif{fn all()->Self{Self}}
mod cpu{pub fn registered_slot()->Option<usize>{Some(3)}}
mod window_path{
    pub const COPY_SLOT:usize=0;
    pub fn root_for_cpu(cpu:usize)->Option<u64>{
        assert_eq!(cpu,3);
        crate::EXPECTED_ROOT.get()
    }
}
mod window_maintenance{
    use super::*;
    pub unsafe fn with_slot<T>(slot:usize,leaf:u64,op:impl FnOnce()->T)->Result<T,Error>{
        assert_eq!(slot,0);assert!(leaf&NON_GLOBAL!=0);
        WRITABLE.with_borrow_mut(|v|v.push(leaf&1!=0));
        assert!(!ACTIVE.replace(true));OPENS.set(OPENS.get()+1);
        let result=op();
        assert!(ACTIVE.replace(false));Ok(result)
    }
}
mod machine{pub mod copy_window{
    use super::super::*;
    // Corruption after an otherwise successful store must reach the real
    // volatile comparison while this same writable lease remains active.
    mod ptr {
        pub use std::ptr::addr_of;
        pub unsafe fn copy_nonoverlapping(src:*const u8,dst:*mut u8,len:usize) {
            unsafe { std::ptr::copy_nonoverlapping(src,dst,len) };
            if let Some(i)=crate::FLIP_BYTE.take() {
                assert!(i<len && crate::ACTIVE.get());
                assert_eq!(crate::WRITABLE.with_borrow(|v|v.last().copied()),Some(true));
                unsafe { *dst.add(i)^=1; }
            }
        }
    }
    // COPIES
}}
struct Stack;
impl Stack {
    fn visit_stack(&self,address:u64,length:usize,mut visit:impl FnMut(u64,usize,usize)->Result<(),i64>)->Result<(),i64>{
        let end=address.checked_add(length as u64).ok_or(EFAULT)?;
        if length==0 || end>8192 {return Err(EFAULT);}
        let mut done=0;
        while done<length{
            let va=address as usize+done;
            let len=(PAGE-va%PAGE).min(length-done);
            visit(RAM_BASE+va as u64,done,len)?;
            done+=len;
        }
        Ok(())
    }
    fn copy_in(&self,addr:u64,out:&mut[u8])->Result<(),i64>{
        self.visit_stack(addr,out.len(),|p,at,n|unsafe{
            machine::copy_window::copy_in(p,OWNER,ASID,&mut out[at..at+n]).map_err(|_|EFAULT)
        })
    }
    fn copy_out(&self,addr:u64,data:&[u8])->Result<(),i64>{
        self.visit_stack(addr,data.len(),|p,at,n|unsafe{
            match machine::copy_window::copy_out_and_check(p,OWNER,ASID,&data[at..at+n]) {
                Ok(true)=>Ok(()),_=>Err(EFAULT)
            }
        })
    }
}
struct AdmitRequestV3(u8);
struct CompleteRequestV1(u8);
impl AdmitRequestV3{fn decode(s:&[u8])->Result<Self,()>{if s.len()!=128||s[0]==0{Err(())}else{Ok(Self(s[0]))}}}
impl CompleteRequestV1{fn decode(s:&[u8])->Result<Self,()>{if s.len()!=56||s[0]==0{Err(())}else{Ok(Self(s[0]))}}}
struct AdmitReply(u8);
impl AdmitReply{fn encode(&self,out:&mut[u8;48])->Result<(),()>{out.fill(self.0);Ok(())}}
mod client_read {
    use super::*;
    pub fn errno(_:())->i64{-5}
    fn handle(epoch:u64,actor:Identity,byte:u8)->Result<(),i64>{
        assert_eq!((epoch,actor.id,actor.generation),(9,12,7));
        CALLS.set(CALLS.get()+1);
        if byte==0x33 {Err(-5)}else{Ok(())}
    }
    pub fn admit(epoch:u64,actor:Identity,r:&AdmitRequestV3)->Result<AdmitReply,i64>{
        handle(epoch,actor,r.0)?; Ok(AdmitReply(r.0+1))
    }
    pub fn complete(epoch:u64,actor:Identity,r:&CompleteRequestV1)->Result<(),i64>{handle(epoch,actor,r.0)}
}
mod business {pub mod owner {
    use super::super::*;
    struct Owner{actor:Identity}
    impl Owner {
        fn stack(&self)->Stack{Stack}
        // ROUTE
        // REPLY
    }
    pub fn call(input:u64,len:u64,output:u64,cap:u64)->Result<(),i64>{
        Owner{actor:OWNER}.file_auth(9,[0xf200,input,len,0,output,cap])
    }
}}
use business::owner::call;
fn reset(fill:u8){
    PAGE_BYTES.with_borrow_mut(|b|b.fill(fill));
    OPENS.set(0);CALLS.set(0);BAD_PAN.set(false);DENY_REPLY.set(false);
    EXPECTED_ROOT.set(Some(1));
    FLIP_BYTE.set(None);WRITABLE.with_borrow_mut(Vec::clear);
    SPANS.with_borrow_mut(Vec::clear);assert!(!ACTIVE.get());
}
#[test]
fn publisher_requests_and_replies_use_separate_exact_permissions() {
    let owner = Identity { id:8, generation:1 };
    for (addr, len, reply, capacity) in [(0xea0,72,0x954,48),(19,72,1001,304),(4095,1,1,1)] {
        reset(0x5a);
        let mut bytes=vec![0;len];
        unsafe{machine::copy_window::copy_in(RAM_BASE+addr,owner,ASID,&mut bytes)}.unwrap();
        assert_eq!(bytes,vec![0x5a;len]);
        assert_eq!(WRITABLE.with_borrow(Clone::clone),[false]);
        assert!(!ACTIVE.get());
        let expected=vec![0x3c;capacity];
        let copy=||unsafe{machine::copy_window::copy_out_and_check(RAM_BASE+reply,owner,ASID,&expected)};
        BAD_PAN.set(true);
        assert!(copy().is_err());
        assert_eq!(WRITABLE.with_borrow(Clone::clone),[false]);
        assert!(PAGE_BYTES.with_borrow(|ram|ram.iter().all(|&b|b==0x5a)));
        BAD_PAN.set(false);
        assert_eq!(copy(),Ok(true));
        assert_eq!(WRITABLE.with_borrow(Clone::clone),[false,true]);
        assert!(!ACTIVE.get());
        PAGE_BYTES.with_borrow(|ram|for (i,&byte) in ram.iter().enumerate(){
            assert_eq!(byte,if (reply as usize..reply as usize+capacity).contains(&i){0x3c}else{0x5a});
        });
    }
}
#[test]
fn shared_copy_rejects_invalid_identity_or_page_without_opening_a_lease() {
    for (id,generation,asid,offset) in [(0,1,ASID,0),(8,0,ASID,0),(8,1,0,0),(8,1,ASID,4095)] {
        reset(0x5a);
        let owner=Identity {id,generation};
        let mut request=[0;72];
        assert!(unsafe{machine::copy_window::copy_in(RAM_BASE+offset,owner,asid,&mut request)}.is_err());
        assert_eq!(request,[0;72]);
        assert!(unsafe{machine::copy_window::copy_out_and_check(RAM_BASE+offset,owner,asid,&[0;48])}.is_err());
        assert_eq!(OPENS.get(),0);
        assert!(PAGE_BYTES.with_borrow(|ram|ram.iter().all(|&b|b==0x5a)));
    }
}
#[test]
fn pan_preflight_rejects_missing_or_wrong_cpu_root_before_authorizing_bytes() {
    for expected in [None, Some(2)] {
        reset(0x5a);
        EXPECTED_ROOT.set(expected);
        let mut out=[0;8];
        assert!(unsafe{machine::copy_window::copy_in(RAM_BASE, OWNER, ASID, &mut out)}.is_err());
        assert!(unsafe{machine::copy_window::copy_out_and_check(RAM_BASE, OWNER, ASID, &[1;8])}.is_err());
        assert_eq!(out,[0;8]);
        assert_eq!(OPENS.get(),0);
        assert!(SPANS.with_borrow(Vec::is_empty));
        assert!(PAGE_BYTES.with_borrow(|ram|ram.iter().all(|&b|b==0x5a)));
    }
}
#[test]
fn publisher_reply_detects_every_single_byte_fault_and_closes_the_window() {
    let owner=Identity { id:8, generation:1 };
    for (offset,len) in [(0x954,48),(1001,304)] {
        let reply=vec![0x3c;len];
        for i in 0..len {
            reset(0x5a);
            FLIP_BYTE.set(Some(i));
            let result=unsafe{machine::copy_window::copy_out_and_check(RAM_BASE+offset,owner,ASID,&reply)};
            assert_eq!(result,Ok(false), "missed corrupted byte {i} of {len}");
            assert_eq!(WRITABLE.with_borrow(Clone::clone),[true]);
            assert!(!ACTIVE.get());
        }
    }
}
#[test]
fn controller_readback_checks_aligned_and_misaligned_replies_to_the_last_byte() {
    #[repr(align(16))]
    struct Reply([u8; 280]);
    let bytes=Reply(std::array::from_fn(|i| (i as u8).wrapping_mul(37)));
    let controller=Identity { id:2, generation:1 };
    // SnapshotReply v3, sequence reply, and both sides of a word boundary.
    for len in [7usize, 8, 9, 263, 264, 265] {
        for src in 0..8 {
            let input=&bytes.0[src..src+len];
            for misalign in 0..8 {
                let offset=PAGE-len-misalign;
                let copy=||unsafe{machine::copy_window::copy_out_and_check(
                    RAM_BASE+offset as u64, controller, ASID, input)};
                reset(0x5a);
                assert_eq!(copy(),Ok(true));
                assert!(!ACTIVE.get());
                PAGE_BYTES.with_borrow(|ram|{
                    assert_eq!(&ram[offset..offset+len],input);
                    assert_eq!(ram[offset-1],0x5a);
                    assert_eq!(ram[offset+len],0x5a);
                });
                for i in 0..len {
                    FLIP_BYTE.set(Some(i));
                    assert_eq!(copy(),Ok(false), "src={src} dst={offset} n={len} byte={i}");
                    assert!(!ACTIVE.get());
                }
                assert_eq!(OPENS.get(),len+1);
            }
        }
    }
}
#[test]
fn actual_owner_layout_both_directions_keeps_two_authorizations_and_exact_reply() {
    // Offsets relative to the signed role12 stack pointer, plus unaligned copies.
    for (a,n,b,m,value) in [(0x280,128,0x3b8,48,0x23),(0x5f0,56,0x348,8,0),
                             (19,128,148,48,0x23),(3950,56,4006,8,0)] {
        reset(0x22);
        call(a,n,b,m).unwrap();
        let mappings=if cfg!(feature="v0303-dynamic-runtime-trial"){1}else{2};
        assert_eq!((OPENS.get(),CALLS.get(),ACTIVE.get()),(mappings,1,false));
        assert_eq!(SPANS.with_borrow(Clone::clone),[
            (a&!7,(n+(a&7))as usize),(b&!7,(m+(b&7))as usize)]);
        PAGE_BYTES.with_borrow(|ram|for (i,&byte) in ram.iter().enumerate(){
            let changed=(b..b+m).contains(&(i as u64));
            assert_eq!(byte,if changed{value}else{0x22});
        });
    }
}
#[test]
fn cross_page_and_long_capacity_keep_separate_checked_copies() {
    for (a,b,m,count) in [(64,4096,48,2),(4090,64,48,3),(128,4080,48,3),(128,4048,64,2)] {
        reset(0x22);call(a,128,b,m).unwrap();
        assert_eq!((OPENS.get(),CALLS.get(),ACTIVE.get()),(count,1,false));
        assert!(PAGE_BYTES.with_borrow(|bytes|bytes[b as usize..b as usize+48].iter().all(|v|*v==0x23)));
    }
}
#[test]
fn malformed_frames_and_failed_ledger_never_publish_or_replay() {
    for (byte,error,calls) in [(0,-2,0),(0x33,-5,1)] {
        reset(byte);assert_eq!(call(128,128,512,48),Err(error));
        assert!(PAGE_BYTES.with_borrow(|ram|ram.iter().all(|v|*v==byte)));
        assert_eq!((CALLS.get(),ACTIVE.get()),(calls,false));
    }
    reset(0x22);
    assert_eq!(call(128,128,512,47),Err(EFAULT));
    assert_eq!(call(128,128,8180,48),Err(EFAULT));
    assert_eq!(call(128,57,512,48),Err(-2));
    BAD_PAN.set(true);assert_eq!(call(128,128,512,48),Err(EFAULT));
    assert_eq!((OPENS.get(),CALLS.get()),(0,0));
}
#[test]
#[cfg(feature="v0303-dynamic-runtime-trial")]
fn both_authorizations_and_page_identity_required_before_handler() {
    reset(0x22);DENY_REPLY.set(true);
    assert_eq!(call(128,128,512,48),Err(EFAULT));
    assert_eq!((OPENS.get(),CALLS.get()),(0,0));
    for (a,b) in [(128,129),(128,100),(128,4097),(4090,128),(128,4090)] {
        reset(0x22);
        let result=unsafe { machine::copy_window::exchange_and_check(
            OWNER,ASID,(RAM_BASE+a,&mut [0u8;128]),(RAM_BASE+b,&mut [0u8;48]),
            |_,_|->Result<(),()>{panic!("invalid exchange entered handler")}) };
        assert_eq!(result,Err(Error::Invalid));
        assert_eq!((OPENS.get(),CALLS.get()),(0,0));
    }
}
'''
