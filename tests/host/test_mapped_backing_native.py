"""Run the real native backing helper with explicit FrameMeta/copy seams.

The seams track mapping/share/pin references and byte storage. The minimal VM
view borrows its staging header and exposes counted receipt state, matching the
production helper's inputs without replacing its import gate or operations.
These seams cannot prove hardware PTE/TLB, cross-CPU ordering or real
file-service authorization.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeMappedBackingTests(unittest.TestCase):
    def test_actual_native_backing_methods(self):
        source = r'''
#![allow(dead_code, unused_imports)]
extern crate self as cyxia_kernel_core;
pub mod control_plane {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Identity { pub id: u64, pub generation: u64 }
    impl Identity { pub fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }
}
pub mod security {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error { Invalid, Unauthorized, Stale, Capacity, Exhausted, Busy, Conflict, Unknown }
    #[path = "DECODER"] pub mod linux_vm;
    pub mod memory { #[path = "CORE"] pub mod mapped_backing; }
}
mod storage {
    use std::sync::{Mutex, atomic::{AtomicBool, Ordering}};
    pub static BYTES: Mutex<[[u8; 4096]; 16]> = Mutex::new([[0; 4096]; 16]);
    pub static FAIL_COPY: AtomicBool = AtomicBool::new(false);
}
pub mod machine {
    pub mod copy_window {
        pub unsafe fn copy_out_and_check(physical:u64, _:crate::control_plane::Identity,
                                        _:u8, input:&[u8]) -> Result<bool,crate::security::Error> {
            if crate::storage::FAIL_COPY.swap(false, std::sync::atomic::Ordering::Relaxed) {
                return Err(crate::security::Error::Unknown);
            }
            let mut bytes = crate::storage::BYTES.lock().unwrap();
            bytes[physical as usize / 4096][..input.len()].copy_from_slice(input);
            Ok(true)
        }
    }
}
mod native {
    use crate::control_plane::Identity;
    use crate::security::{Error as SvcError, linux_vm::{self, Protection}};
    use crate::security::memory::mapped_backing::{ObjectBinding, Kind};
    const PAGE:usize = 4096;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Owner { slot:u32, generation:u64 }
    #[derive(Clone, Copy)]
    struct OwnerBinding { subject:Identity, frames:Owner }
    impl OwnerBinding {
        fn subject(self)->Identity { self.subject }
        fn frames(self)->Owner { self.frames }
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Handle { index:usize, owner:Owner }
    impl Handle { fn owner(self)->Owner { self.owner } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Frame { handle:Handle, address:u64 }
    #[derive(Clone, Copy)]
    enum Reference { Mapping, Pin, Share }
    #[derive(Clone, Copy)]
    struct Row { live:bool, quarantined:bool, counts:[u32;3] }
    struct Ledger<'a> { rows:[Row;16], next:usize, fail_retain:Option<usize>, _life:core::marker::PhantomData<&'a mut ()> }
    impl Ledger<'_> {
        fn new()->Self { Self { rows:[Row { live:false,quarantined:false,counts:[0;3] };16],
                               next:0, fail_retain:None, _life:core::marker::PhantomData } }
        fn frame(&mut self, owner:Owner)->Frame {
            let index = self.next; self.next+=1;
            self.rows[index].live=true;
            crate::storage::BYTES.lock().unwrap()[index].fill(0);
            Frame { handle:Handle { index,owner }, address:index as u64 * PAGE as u64 }
        }
        fn address(&self,h:Handle)->u64 { h.index as u64 * PAGE as u64 }
        fn snapshot_cache_only(&mut self,h:Handle)->Result<bool,SvcError> {
            let row=&self.rows[h.index];
            if !row.live { return Err(SvcError::Stale); }
            Ok(!row.quarantined && row.counts==[0,0,1])
        }
        fn check_unreferenced(&mut self,h:Handle)->Result<(),SvcError> {
            let row=&self.rows[h.index];
            if !row.live { return Err(SvcError::Stale); }
            if row.counts!=[0;3] { return Err(SvcError::Busy); }
            Ok(())
        }
        fn retain(&mut self,h:Handle,k:Reference,verify:impl FnOnce(u64)->Result<(),SvcError>)->Result<(),SvcError> {
            let row=&mut self.rows[h.index];
            if self.fail_retain==Some(h.index) || !row.live || row.quarantined { return Err(SvcError::Busy); }
            verify(h.index as u64 * PAGE as u64)?;
            row.counts[k as usize]=row.counts[k as usize].checked_add(1).ok_or(SvcError::Capacity)?;
            Ok(())
        }
        fn release_ref(&mut self,h:Handle,k:Reference,verify:impl FnOnce(u64)->Result<(),SvcError>)->Result<(),SvcError> {
            let row=&mut self.rows[h.index];
            if !row.live { return Err(SvcError::Stale); }
            verify(h.index as u64 * PAGE as u64)?;
            row.counts[k as usize]=row.counts[k as usize].checked_sub(1).ok_or(SvcError::Conflict)?;
            Ok(())
        }
    }
    fn reclaim(ledger:&mut Ledger<'_>,frame:Frame)->Result<(),SvcError> {
        let row=&mut ledger.rows[frame.handle.index];
        row.quarantined=true;
        if row.counts!=[0;3] { return Err(SvcError::Busy); }
        row.live=false;
        crate::storage::BYTES.lock().unwrap()[frame.handle.index].fill(0);
        Ok(())
    }
    thread_local! {
        static STAGING_LEDGER:std::cell::RefCell<Ledger<'static>>=std::cell::RefCell::new(Ledger::new());
    }
    fn with_business_ledger<T>(f:impl FnOnce(&mut Ledger<'_>)->Result<T,SvcError>)->Result<T,SvcError> {
        STAGING_LEDGER.with(|ledger|f(&mut ledger.borrow_mut()))
    }
    fn frame_for(ledger:&Ledger<'_>,handle:Handle)->Frame { Frame { handle,address:ledger.address(handle) } }
    #[path = "NATIVE"] mod backing;
    use backing::NativeBackings;
    #[derive(Default)]
    struct Execution { seen:u64, running:u64, frozen:Option<u64> }
    impl Execution {
        fn seen_mask(&self)->u64 { self.seen }
        fn running_mask(&self)->u64 { self.running }
        fn frozen_request(&self)->Option<u64> { self.frozen }
    }
    struct VmState {
        backings:NativeBackings, mapping_authority:u64, execution:Execution,
        retiring:bool, pending_unmap:Option<()>, pending_protect:Option<()>,
    }
    struct Receipts { allocated:usize }
    impl Receipts { fn has_local_receipts(&self)->bool { self.allocated != 0 } }
    struct Vm<'a> {
        header:&'a mut VmState, receipts:Receipts, regions:[Option<()>;4],
    }
    impl Vm<'static> {
        fn staged()->Self {
            Self { header:Box::leak(Box::new(VmState {
                   backings:NativeBackings::new(),mapping_authority:31,
                   execution:Execution::default(),retiring:false,pending_unmap:None,
                   pending_protect:None })),
                   receipts:Receipts { allocated:0 },regions:[None;4] }
        }
    }
    impl Vm<'_> {
        fn subject(&self)->Identity { HOLDER }
    }
    const HOLDER:Identity = Identity { id:258,generation:12 };
    const SOURCE_OWNER:Identity = Identity { id:900,generation:27 };
    const FRAME_OWNER:Owner = Owner { slot:4,generation:19 };
    const FOREIGN_FRAME_OWNER:Owner = Owner { slot:8,generation:5 };
    const OBJECT:Identity = Identity { id:501,generation:7 };
    static SNAPSHOT:[u8;4099]=[0x5a;4099];
    fn shared()->ObjectBinding { ObjectBinding::shared_memory(OBJECT,HOLDER,HOLDER,31,8192,true).unwrap() }
    #[test]
    fn native_snapshot_copy_preserves_tail_zero_and_pin_lifetime() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        b.import_snapshot(3,ObjectBinding::file_snapshot(OBJECT,SOURCE_OWNER,HOLDER,31,4099,true).unwrap(),&SNAPSHOT).unwrap();
        let lease=b.acquire(HOLDER,3,4096,4096,Protection::ReadWrite,false,31).unwrap();
        let page=b.page(lease,HOLDER,31,0,Protection::ReadWrite).unwrap();
        let frame=l.frame(FRAME_OWNER);
        b.fill_snapshot(&mut l,page,frame,HOLDER,FRAME_OWNER,0xa1).unwrap();
        let bytes=crate::storage::BYTES.lock().unwrap();
        assert_eq!(&bytes[frame.handle.index][..3],&[0x5a;3]);
        assert!(bytes[frame.handle.index][3..].iter().all(|v|*v==0)); drop(bytes);
        assert_eq!(l.rows[frame.handle.index].counts,[0;3]);
        assert_eq!(b.fill_snapshot(&mut l,page,frame,HOLDER,FOREIGN_FRAME_OWNER,0xa1),Err(SvcError::Unauthorized));
        crate::storage::FAIL_COPY.store(true,std::sync::atomic::Ordering::Relaxed);
        assert_eq!(b.fill_snapshot(&mut l,page,frame,HOLDER,FRAME_OWNER,0xa1),Err(SvcError::Unknown));
        assert_eq!(l.rows[frame.handle.index].counts,[0;3]);
        assert!(l.rows[frame.handle.index].live);
    }
    #[test]
    fn pressure_frees_only_idle_snapshot_offsets_and_reload_restores_bytes() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        b.import_snapshot(3,ObjectBinding::file_snapshot(OBJECT,SOURCE_OWNER,HOLDER,31,4099,true).unwrap(),&SNAPSHOT).unwrap();
        let lease=b.acquire(HOLDER,3,0,8192,Protection::Read,false,31).unwrap();
        let head=b.page(lease,HOLDER,31,0,Protection::Read).unwrap();
        let tail=b.page(lease,HOLDER,31,1,Protection::Read).unwrap();
        let a=l.frame(FRAME_OWNER); let z=l.frame(FRAME_OWNER);
        for (page,frame) in [(head,a),(tail,z)] {
            b.fill_snapshot(&mut l,page,frame,HOLDER,FRAME_OWNER,0xa1).unwrap();
            b.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
            l.retain(frame.handle,Reference::Mapping, |_|Ok(())).unwrap();
        }
        assert!(!b.reclaim_idle_snapshot(&mut l,HOLDER,FRAME_OWNER).unwrap());
        l.release_ref(z.handle,Reference::Mapping, |_|Ok(())).unwrap();
        for kind in [Reference::Pin,Reference::Share] {
            l.retain(z.handle,kind, |_|Ok(())).unwrap();
            assert!(!b.reclaim_idle_snapshot(&mut l,HOLDER,FRAME_OWNER).unwrap());
            l.release_ref(z.handle,kind, |_|Ok(())).unwrap();
        }
        assert!(!b.reclaim_idle_snapshot(&mut l,HOLDER,FOREIGN_FRAME_OWNER).unwrap());
        assert!(!b.reclaim_idle_snapshot(&mut l,SOURCE_OWNER,FRAME_OWNER).unwrap());
        assert!(b.reclaim_idle_snapshot(&mut l,HOLDER,FRAME_OWNER).unwrap());
        assert_eq!(b.committed_pages(),1);
        assert_eq!(b.shared_frame(head).unwrap(),Some(a));
        assert_eq!(b.shared_frame(tail).unwrap(),None);
        assert!(!l.rows[z.handle.index].live);
        assert!(crate::storage::BYTES.lock().unwrap()[z.handle.index].iter().all(|v|*v==0));
        let replacement=l.frame(FRAME_OWNER);
        b.fill_snapshot(&mut l,tail,replacement,HOLDER,FRAME_OWNER,0xa1).unwrap();
        let bytes=crate::storage::BYTES.lock().unwrap();
        assert_eq!(&bytes[replacement.handle.index][..4],&[0x5a,0x5a,0x5a,0]);
    }
    #[test]
    fn native_shared_aliases_keep_one_frame_and_separate_mapping_refs() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        b.import_shared(4,shared()).unwrap();
        let a=b.acquire(HOLDER,4,0,8192,Protection::ReadWrite,true,31).unwrap();
        let c=b.acquire(HOLDER,4,4096,4096,Protection::Read,true,31).unwrap();
        let pa=b.page(a,HOLDER,31,1,Protection::ReadWrite).unwrap();
        let pc=b.page(c,HOLDER,31,0,Protection::Read).unwrap();
        assert_eq!(b.shared_frame(pa).unwrap(),None);
        let frame=l.frame(FRAME_OWNER);
        b.install_shared_frame(&mut l,pa,frame,FRAME_OWNER).unwrap();
        assert_eq!(b.shared_frame(pc).unwrap(),Some(frame));
        assert_eq!(b.committed_pages(),1);
        l.retain(frame.handle,Reference::Mapping, |_|Ok(())).unwrap();
        l.retain(frame.handle,Reference::Mapping, |_|Ok(())).unwrap();
        crate::storage::BYTES.lock().unwrap()[frame.handle.index][7]=0x42;
        assert_eq!(crate::storage::BYTES.lock().unwrap()[b.shared_frame(pc).unwrap().unwrap().handle.index][7],0x42);
        b.close(HOLDER,4).unwrap();
        assert_eq!(b.retire_object(&mut l,OBJECT),Err(SvcError::Busy));
        l.release_ref(frame.handle,Reference::Mapping, |_|Ok(())).unwrap(); b.release(a).unwrap();
        assert_eq!(b.retire_object(&mut l,OBJECT),Err(SvcError::Busy));
        l.release_ref(frame.handle,Reference::Mapping, |_|Ok(())).unwrap(); b.release(c).unwrap();
        b.retire_object(&mut l,OBJECT).unwrap();
        assert!(!l.rows[frame.handle.index].live); assert_eq!(b.committed_pages(),0);
    }
    #[test]
    fn imported_foreign_owner_never_becomes_local_reclaim_authority() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        let frames=[l.frame(FOREIGN_FRAME_OWNER),l.frame(FOREIGN_FRAME_OWNER)];
        let binding=ObjectBinding::shared_memory(OBJECT,SOURCE_OWNER,HOLDER,31,8192,true).unwrap();
        b.import_shared_frames(&mut l,8,binding,FOREIGN_FRAME_OWNER,&frames).unwrap();
        assert_eq!(b.committed_pages(),0); // already charged to the source owner
        let lease=b.acquire(HOLDER,8,0,4096,Protection::Read,true,31).unwrap();
        let page=b.page(lease,HOLDER,31,0,Protection::Read).unwrap();
        assert_eq!(b.shared_frame(page).unwrap(),Some(frames[0]));
        l.retain(frames[0].handle,Reference::Mapping, |_|Ok(())).unwrap();
        b.close(HOLDER,8).unwrap(); b.release(lease).unwrap();
        b.retire_object(&mut l,OBJECT).unwrap();
        assert!(l.rows[0].live && !l.rows[0].quarantined);
        assert_eq!(l.rows[0].counts,[1,0,0]);
        assert_eq!(frames[0].handle.owner(),FOREIGN_FRAME_OWNER);
    }
    #[test]
    fn import_wrong_owner_duplicate_or_partial_failure_keeps_refs_balanced() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        let frames=[l.frame(FOREIGN_FRAME_OWNER),l.frame(FOREIGN_FRAME_OWNER)];
        let binding=ObjectBinding::shared_memory(OBJECT,SOURCE_OWNER,HOLDER,31,8192,true).unwrap();
        assert_eq!(b.import_shared_frames(&mut l,8,binding,FRAME_OWNER,&frames),Err(SvcError::Unauthorized));
        assert_eq!(b.import_shared_frames(&mut l,8,binding,FOREIGN_FRAME_OWNER,&[frames[0];2]),Err(SvcError::Unauthorized));
        l.fail_retain=Some(1);
        assert_eq!(b.import_shared_frames(&mut l,8,binding,FOREIGN_FRAME_OWNER,&frames),Err(SvcError::Busy));
        assert_eq!(l.rows[0].counts,[0;3]); assert_eq!(l.rows[1].counts,[0;3]);
        assert!(!l.rows[0].quarantined); l.fail_retain=None;
        b.import_shared_frames(&mut l,8,binding,FOREIGN_FRAME_OWNER,&frames).unwrap();
        b.retire_all(&mut l,HOLDER).unwrap();
        assert_eq!(l.rows[0].counts,[0;3]); assert!(l.rows[0].live);
    }
    #[test]
    fn unknown_native_reference_preserves_retry_without_double_share_release() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        b.import_shared(4,shared()).unwrap();
        let lease=b.acquire(HOLDER,4,0,4096,Protection::Read,true,31).unwrap();
        let page=b.page(lease,HOLDER,31,0,Protection::Read).unwrap();
        let frame=l.frame(FRAME_OWNER); b.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
        l.retain(frame.handle,Reference::Pin, |_|Ok(())).unwrap();
        b.close(HOLDER,4).unwrap(); b.release(lease).unwrap();
        assert_eq!(b.retire_object(&mut l,OBJECT),Err(SvcError::Busy));
        assert_eq!(l.rows[0].counts,[0,1,0]); assert_eq!(b.committed_pages(),1);
        l.release_ref(frame.handle,Reference::Pin, |_|Ok(())).unwrap();
        b.retire_object(&mut l,OBJECT).unwrap(); assert_eq!(b.committed_pages(),0);
    }
    #[test]
    fn anonymous_shared_needs_no_fake_fd_and_bounds_actual_source_pages() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        assert_eq!(b.anonymous_shared(OBJECT,HOLDER,HOLDER,31,9*4096,Protection::Read),Err(linux_vm::Error::NoMemory));
        let lease=b.anonymous_shared(OBJECT,HOLDER,HOLDER,31,4096,Protection::ReadWrite).unwrap();
        assert_eq!(b.committed_pages(),0);
        let page=b.page(lease,HOLDER,31,0,Protection::ReadWrite).unwrap();
        let frame=l.frame(FRAME_OWNER); b.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
        b.release(lease).unwrap(); b.retire_object(&mut l,OBJECT).unwrap();
        assert!(!l.rows[0].live);
    }
    #[test]
    fn native_retirement_distinguishes_live_custody_from_unknown_hardware_refs() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        b.import_shared(4,shared()).unwrap();
        assert_eq!(b.custody_count(),1);
        let lease=b.acquire(HOLDER,4,0,4096,Protection::Read,true,31).unwrap();
        let page=b.page(lease,HOLDER,31,0,Protection::Read).unwrap();
        let frame=l.frame(FRAME_OWNER);
        b.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
        assert_eq!(b.custody_count(),2);
        b.release(lease).unwrap();
        b.retire_if_unreferenced(&mut l,OBJECT).unwrap();
        assert_eq!(b.custody_count(),2); // fd is still a legitimate owner
        b.close(HOLDER,4).unwrap();
        l.retain(frame.handle,Reference::Pin, |_|Ok(())).unwrap();
        assert_eq!(b.retire_if_unreferenced(&mut l,OBJECT),Err(SvcError::Busy));
        assert_eq!(b.custody_count(),2);
        l.release_ref(frame.handle,Reference::Pin, |_|Ok(())).unwrap();
        b.retire_if_unreferenced(&mut l,OBJECT).unwrap();
        assert_eq!(b.custody_count(),0);
    }
    #[test]
    fn unpublished_anonymous_rollback_does_not_discard_real_frames_or_leases() {
        let mut b=NativeBackings::new(); let mut l=Ledger::new();
        let lease=b.anonymous_shared(OBJECT,HOLDER,HOLDER,31,4096,Protection::Read).unwrap();
        assert_eq!(b.discard_unpublished(OBJECT),Err(linux_vm::Error::Again));
        b.release(lease).unwrap(); b.discard_unpublished(OBJECT).unwrap();
        assert_eq!(b.custody_count(),0);
        let lease=b.anonymous_shared(OBJECT,HOLDER,HOLDER,31,4096,Protection::Read).unwrap();
        let page=b.page(lease,HOLDER,31,0,Protection::Read).unwrap();
        let frame=l.frame(FRAME_OWNER); b.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
        b.release(lease).unwrap();
        assert_eq!(b.discard_unpublished(OBJECT),Err(linux_vm::Error::Again));
        assert_eq!(b.custody_count(),2); b.retire_object(&mut l,OBJECT).unwrap();
    }
    #[test]
    fn trusted_bootstrap_imports_stop_at_first_execution_or_vm_effect() {
        let mut vm=Vm::staged();
        vm.import_trial_snapshot(3,OBJECT,SOURCE_OWNER,&SNAPSHOT,true).unwrap();
        vm.import_trial_shared(4,Identity { id:502,..OBJECT },2,true).unwrap();
        assert_eq!(vm.header.backings.custody_count(),2);
        for reason in 0..9 {
            let mut vm=Vm::staged();
            match reason {
                0=>vm.header.execution.seen=1, 1=>vm.header.execution.running=1,
                2=>vm.header.execution.frozen=Some(7), 3=>vm.header.pending_unmap=Some(()),
                4=>vm.header.pending_protect=Some(()), 5=>vm.header.retiring=true,
                6=>vm.regions[0]=Some(()), 7=>vm.receipts.allocated=1,
                _=>vm.header.mapping_authority=0,
            }
            assert_eq!(vm.import_trial_snapshot(3,OBJECT,SOURCE_OWNER,&SNAPSHOT,true),
                       Err(linux_vm::Error::Access));
            assert_eq!(vm.import_trial_shared(4,OBJECT,2,true),Err(linux_vm::Error::Access));
            assert_eq!(vm.header.backings.custody_count(),0);
        }
    }
    #[test]
    fn source_close_keeps_borrowed_shared_frame_allocated_until_global_drain() {
        let mut source=NativeBackings::new(); let mut borrower=NativeBackings::new();
        let mut l=Ledger::new(); let other=Identity { id:48,generation:13 };
        source.import_shared(4,shared()).unwrap();
        let lease=source.acquire(HOLDER,4,0,4096,Protection::ReadWrite,true,31).unwrap();
        let page=source.page(lease,HOLDER,31,0,Protection::ReadWrite).unwrap();
        let frame=l.frame(FRAME_OWNER); source.install_shared_frame(&mut l,page,frame,FRAME_OWNER).unwrap();
        let binding=ObjectBinding::shared_memory(OBJECT,HOLDER,other,42,4096,true).unwrap();
        borrower.import_shared_frames(&mut l,9,binding,FRAME_OWNER,&[frame]).unwrap();
        source.close(HOLDER,4).unwrap(); source.release(lease).unwrap();
        assert_eq!(source.retire_object(&mut l,OBJECT),Err(SvcError::Busy));
        assert!(!l.rows[frame.handle.index].quarantined,
                "source retirement must preserve the borrowed object's allocation state");
        assert_eq!(source.committed_pages(),1); assert_eq!(borrower.committed_pages(),0);
        let lease=borrower.acquire(other,9,0,4096,Protection::ReadWrite,true,42).unwrap();
        let page=borrower.page(lease,other,42,0,Protection::ReadWrite).unwrap();
        assert_eq!(borrower.shared_frame(page).unwrap(),Some(frame));
        l.retain(frame.handle,Reference::Mapping, |_|Ok(())).unwrap();
        borrower.close(other,9).unwrap(); borrower.release(lease).unwrap();
        borrower.retire_object(&mut l,OBJECT).unwrap();
        assert_eq!(source.retire_object(&mut l,OBJECT),Err(SvcError::Busy));
        l.release_ref(frame.handle,Reference::Mapping, |_|Ok(())).unwrap();
        source.retire_object(&mut l,OBJECT).unwrap();
        assert!(!l.rows[frame.handle.index].live);
        assert_eq!(source.custody_count()+borrower.custody_count(),0);
    }
    #[test]
    fn generic_staging_import_checks_full_binding_and_keeps_source_owner() {
        STAGING_LEDGER.with(|l| *l.borrow_mut()=Ledger::new());
        let frame=STAGING_LEDGER.with(|l|l.borrow_mut().frame(FOREIGN_FRAME_OWNER));
        let source=OwnerBinding { subject:SOURCE_OWNER,frames:FOREIGN_FRAME_OWNER };
        let mut vm=Vm::staged();
        let binding=ObjectBinding::shared_memory(OBJECT,SOURCE_OWNER,HOLDER,31,4096,true).unwrap();
        let wrong_holder=ObjectBinding::shared_memory(OBJECT,SOURCE_OWNER,SOURCE_OWNER,31,4096,true).unwrap();
        let wrong_authority=ObjectBinding::shared_memory(OBJECT,SOURCE_OWNER,HOLDER,32,4096,true).unwrap();
        assert_eq!(vm.import_existing_shared(8,wrong_holder,source,&[frame.handle]),Err(SvcError::Unauthorized));
        assert_eq!(vm.import_existing_shared(8,wrong_authority,source,&[frame.handle]),Err(SvcError::Stale));
        assert_eq!(vm.import_existing_shared(8,binding,OwnerBinding { frames:FRAME_OWNER,..source },
                                             &[frame.handle]),Err(SvcError::Unauthorized));
        STAGING_LEDGER.with(|l|assert_eq!(l.borrow().rows[0].counts,[0;3]));
        vm.import_existing_shared(8,binding,source,&[frame.handle]).unwrap();
        assert_eq!(vm.header.backings.committed_pages(),0); assert_eq!(vm.header.backings.custody_count(),2);
        STAGING_LEDGER.with(|l|assert_eq!(l.borrow().rows[0].counts,[0,0,1]));
        vm.header.execution.seen=1;
        assert_eq!(vm.import_existing_shared(9,binding,source,&[frame.handle]),Err(SvcError::Unauthorized));
        with_business_ledger(|l|vm.header.backings.retire_all(l,HOLDER)).unwrap();
        STAGING_LEDGER.with(|l| {
            let l=l.borrow(); assert_eq!(l.rows[0].counts,[0;3]);
            assert!(l.rows[0].live); assert!(!l.rows[0].quarantined);
        });
    }
}
'''.replace("DECODER", str(ROOT / "crates/kernel-core/src/security/linux_vm.rs")).replace(
            "CORE", str(ROOT / "crates/kernel-core/src/security/memory/mapped_backing.rs")).replace(
            "NATIVE", str(ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm/backing.rs"))
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-native-backing-") as directory:
            path = Path(directory)
            (path / "tests.rs").write_text(source)
            built = subprocess.run([rustc, "--edition=2024", "--test", str(path / "tests.rs"),
                                    "-o", str(path / "tests")], capture_output=True, text=True, timeout=120)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run = subprocess.run([str(path / "tests"), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for name in (
                "native_snapshot_copy_preserves_tail_zero_and_pin_lifetime",
                "pressure_frees_only_idle_snapshot_offsets_and_reload_restores_bytes",
                "native_shared_aliases_keep_one_frame_and_separate_mapping_refs",
                "imported_foreign_owner_never_becomes_local_reclaim_authority",
                "import_wrong_owner_duplicate_or_partial_failure_keeps_refs_balanced",
                "unknown_native_reference_preserves_retry_without_double_share_release",
                "anonymous_shared_needs_no_fake_fd_and_bounds_actual_source_pages",
                "native_retirement_distinguishes_live_custody_from_unknown_hardware_refs",
                "unpublished_anonymous_rollback_does_not_discard_real_frames_or_leases",
                "trusted_bootstrap_imports_stop_at_first_execution_or_vm_effect",
                "source_close_keeps_borrowed_shared_frame_allocated_until_global_drain",
                "generic_staging_import_checks_full_binding_and_keeps_source_owner",
            ):
                self.assertIn(name + " ... ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
