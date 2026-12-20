"""Exercise signed publication and the actual GICv2 route on fake MMIO pages."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import ROOT, RESIDENT, function


def program():
    business = RESIDENT.with_name("signed_business.rs").read_text()
    rt = (RESIDENT.parent / "signed_business/realtime.rs").read_text()
    smp = (RESIDENT.parent.parent / "smp.rs").read_text()
    gic = (ROOT / "crates/driver-gicv2/src/lib.rs").read_text().split("use cyxia_contracts::*;")[1]
    # Observe the actual SGIR store. Neither an activation nor an open gate
    # allows the issuing CPU to send the interrupt ahead of EPOCH.
    gic = gic.replace("unsafe { core::ptr::write_volatile((base + offset)", """
        if offset == 0xf00 { super::on_send(); }
        unsafe { core::ptr::write_volatile((base + offset)""")
    wake = register = irq = ""
    if "fn register_realtime_wake(" in business:
        wake = business[business.index("pub(in super::super) const REALTIME_WAKE_IRQ"):
                        business.index("pub(super) fn realtime_trace_pending(")]
        wake = wake.rsplit("#[cfg", 1)[0]
        primary = function(smp, "fn bring_up_production(")
        secondary = function(smp, 'extern "C" fn secondary_entry(')
        call = "production::signed_business::register_realtime_wake(gic(), "
        if (call + "0);" in primary[:primary.index("BOOT_READY.store")]
                and call + "slot);" in secondary[:secondary.index("ONLINE.fetch_or")]):
            register = "register_realtime_wake(gic, slot);"
        case = "IrqAck::Active { id, token } if id == production::signed_business::REALTIME_WAKE_IRQ"
        start = smp.index(case)
        irq = smp[start:smp.index("#[cfg", start)]
        start = smp.index(case.replace("REALTIME_WAKE_IRQ", "SETTLEMENT_WAKE_IRQ"))
        irq += smp[start:smp.index("#[cfg", start)]
    return (HARNESS.replace("// DRIVER", gic).replace("// WAKE", wake)
            .replace("ACTUAL_UNIFIED_SLOTS", str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs"))
            .replace("// REGISTER", register).replace("// ACTUAL_IRQ", irq)
            .replace("// ACTIVATE", function(rt, "pub(super) fn activate("))
            .replace("// IDENTITY", function(business, "fn on_signed_cpu(")
                     + function(business, "fn staging_inventory_valid(")
                     + function(business, "pub(super) fn published_recovery_writers("))
            .replace("// STAGED", function(business, "pub(super) fn is_staged_epoch("))
            .replace("// ROOT_READ", function(business, "fn prepared_root("))
            .replace("// ATTRIBUTION", function(business, "pub(super) fn is_root_identity("))
            .replace("// OPEN", function(business, "pub(super) fn open(")))


HARNESS = r'''
#![allow(dead_code, unused_imports, unused_variables)]
use std::sync::{OnceLock,atomic::{AtomicU64,Ordering::*}};
use std::sync::atomic::Ordering;
mod cyxia_driver_gicv2 {
    #[derive(Debug)] pub enum PlatformError { Invalid,Unsupported,Again }
    pub struct PhysAddr(pub u64);
    pub struct GicResource {
        pub distributor: PhysAddr, pub cpu: PhysAddr, pub distributor_len: usize, pub cpu_len: usize
    }
    // DRIVER
    pub fn word(gic:&Gic, cpu:bool, offset:usize)->u32 {
        unsafe { gic.read(if cpu {gic.cpu} else {gic.dist}, offset) }
    }
}
use cyxia_driver_gicv2::{Gic,IrqAck};
const BUSINESS_CORES:usize=3;
const BUSINESS_RECORDS:usize=4;
const BUSINESS_MASK:u64=14;
const REQUIRED_ONLINE:u64=15;
const BUSINESS_FAULT:u64=1;
const CLOSED:u64=u64::MAX;
const TARGETS:[u8;4]=[32,2,128,1]; // unrelated to the logical CPU bits
static ONLINE:AtomicU64=AtomicU64::new(15);
static AFFINITIES:[AtomicU64;4]=[
    AtomicU64::new(7), AtomicU64::new(8), AtomicU64::new(9), AtomicU64::new(10),
];
static EPOCH:AtomicU64=AtomicU64::new(0);
static PUBLISHED:AtomicU64=AtomicU64::new(0);
static STAGED_EPOCH:AtomicU64=AtomicU64::new(47);
static SLOT:AtomicU64=AtomicU64::new(0);
static ADMITTED:AtomicU64=AtomicU64::new(0);
static ACTIVATE:AtomicU64=AtomicU64::new(4);
static SENT:AtomicU64=AtomicU64::new(0);
static OPEN:AtomicU64=AtomicU64::new(0);
static REJECT:AtomicU64=AtomicU64::new(u64::MAX);
static PREPARED:AtomicU64=AtomicU64::new(0b1111);
static BINDINGS_READ:AtomicU64=AtomicU64::new(0);
static CHECKED:AtomicU64=AtomicU64::new(0);
static OPEN_ATTEMPTS:AtomicU64=AtomicU64::new(0);
static ACTIVATIONS:AtomicU64=AtomicU64::new(0);
static MISSING:AtomicU64=AtomicU64::new(u64::MAX);
static RETIRED:AtomicU64=AtomicU64::new(0);
use std::ptr::addr_of;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct ObjectKey {id:u64,generation:u64}
type Identity=ObjectKey;
mod fixed_tables {
    use super::*;
    #[derive(Clone,Copy)] pub struct Root(pub usize);
    impl Root {
        pub fn business_actor(self,slot:usize,epoch:u64)->Option<Identity>{
            BINDINGS_READ.fetch_add(1,Relaxed);
            (self.0 == slot && epoch == 47 && MISSING.load(Acquire)!=slot as u64)
                .then_some(Identity{id:900+slot as u64,generation:epoch})
        }
    }
}
static ROOTS:[Option<fixed_tables::Root>;4]=[Some(fixed_tables::Root(1)),Some(fixed_tables::Root(2)),Some(fixed_tables::Root(3)),Some(fixed_tables::Root(0))];
fn layout(epoch:u64)->u64{epoch}
static CONTROLLER:OnceLock<Gic>=OnceLock::new();
fn gic()->&'static Gic{CONTROLLER.get().unwrap()}
fn on_send(){
    assert_eq!((EPOCH.load(Acquire),PUBLISHED.load(Acquire),OPEN.load(Acquire)),(47,47,4));
    if SENT.load(Acquire) == 0 { assert_eq!(SLOT.load(Acquire),0); }
    else { assert!((1..=3).contains(&SLOT.load(Acquire))); }
    SENT.fetch_add(1,Relaxed);
}
fn fatal(code:u64)->!{ panic!("rejected {code}") }
#[path = "ACTUAL_UNIFIED_SLOTS"]
mod unified_slots;
fn business_record(slot:usize)->usize { unified_slots::record_of(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT)) }
type CpuLayout = u64;
fn cpu0_general_prepublication_layout(epoch:u64)->Option<CpuLayout> { Some(epoch) }
fn business_gates()->[&'static Gate;BUSINESS_RECORDS] { [&GATES[1], &GATES[2], &GATES[3], &GATES[0]] }
fn now_ns()->u64{17}
mod cpu{
    pub fn registered_slot()->Option<usize>{Some(super::SLOT.load(super::Acquire) as usize)}
    pub fn affinity()->u64{7 + super::SLOT.load(super::Acquire)}
    pub fn exception_admission_closed()->bool{false}
}
#[derive(Debug,PartialEq,Eq)] enum Error{Denied, NotReady, Busy, Stale}
struct ConfirmedBootPolicy<'a>(&'a u64);
impl ConfirmedBootPolicy<'_>{fn boot_epoch(&self)->u64{*self.0}}
mod signed_control{
    pub fn native_active()->bool{false}
    pub fn startup_ready(_:u64,_:u64)->Result<Option<()>,super::Error>{Ok(Some(()))}
}
#[derive(Clone,Copy)]enum Plane{Business}
#[derive(Clone,Copy)]struct Token{generation:u64,plane:Plane}
struct Gate;
impl Gate {
    fn open(&self,_:Token)->Result<(),Error>{OPEN_ATTEMPTS.fetch_add(1,Relaxed);OPEN.fetch_add(1,Relaxed);Ok(())}
    fn close(&self,_:Token)->Result<(),Error>{OPEN.fetch_sub(1,Relaxed);Ok(())}
}
static GATES:[Gate;4]=[const {Gate};4];
type ScheduleError=Error;
struct Scheduler;
struct Status{contract:usize}
impl Scheduler{
    fn check_initial_placement(&self,key:ObjectKey,slot:usize,affinity:u64,epoch:u64)->Result<(),Error>{
        assert_eq!((key.id,key.generation,affinity,epoch),(900+slot as u64,47,1<<slot,47));
        assert_eq!(OPEN.load(Acquire),0);
        CHECKED.fetch_or(1<<slot,Relaxed);
        if REJECT.load(Acquire)==slot as u64 {Err(Error::Stale)}else{Ok(())}
    }
    fn activate_staged_realtime(&mut self,epoch:u64,ns:u64)->Result<usize,Error>{
        ACTIVATIONS.fetch_add(1,Relaxed);assert_eq!((epoch,ns),(47,17));
        match ACTIVATE.load(Acquire){0=>Err(Error::Denied),m=>Ok(m.count_ones() as usize)}
    }
    fn realtime_status(&self,key:ObjectKey)->Result<Option<Status>,Error>{
        assert_eq!(key.generation,47);
        let slot=(key.id-900) as usize;
        Ok((ACTIVATE.load(Acquire)&(1<<slot)!=0).then_some(Status{contract:slot}))
    }
}
fn try_scheduler<R>(f:impl FnOnce(&mut Scheduler)->R)->Option<R>{Some(f(&mut Scheduler))}
mod production {
  pub mod signed_business{
    use super::super::*;
    // IDENTITY
    // STAGED
    // ROOT_READ
    // ATTRIBUTION
    pub fn attributed(slot:usize,actor:Identity)->bool{is_root_identity(slot,actor)}
    // WAKE
    pub fn notify() { notify_settlement() }
    mod realtime{
        use super::*;
        fn admitted(slot:usize,_:ObjectKey,_:usize){ADMITTED.fetch_or(1<<slot,Release);}
        fn update_alarm(_:&Scheduler,_:usize){}
        // ACTIVATE
    }
    // OPEN
    pub fn publish()->Result<u64,Error>{open(&ConfirmedBootPolicy(&47))}
    pub fn register(gic:&Gic,slot:usize){ // REGISTER
    }
  }
}
use production::signed_business::{register,publish};
fn receive(gic:&Gic,slot:usize,kind:u64,token:u32){
    let ack=IrqAck::from_token(token);
    match ack{
        // ACTUAL_IRQ
        _=>fatal(10+kind),
    }
}
fn setup(mask:u8)->Vec<Gic>{
    use cyxia_driver_gicv2::*;
    let mut controllers=Vec::new();
    for (slot,target) in TARGETS.into_iter().enumerate(){
        SLOT.store(slot as u64,Release);
        let d=Box::leak(Box::new([0u32;1024]));
        d[1]=7<<5;
        d[0x800/4]=target.into();
        let c=Box::leak(Box::new([0u32;1024]));
        let r=GicResource{distributor:PhysAddr(d.as_mut_ptr() as u64),cpu:PhysAddr(c.as_mut_ptr() as u64),
                          distributor_len:4096,cpu_len:4096};
        let ctl=unsafe{if slot==0{Gic::new(r)}else{Gic::attach_cpu(r)}}.unwrap();
        if mask&(1<<slot)!=0{register(&ctl,slot)}
        if slot==0{assert!(CONTROLLER.set(ctl).is_ok());}else{controllers.push(ctl)}
    }
    SLOT.store(0,Release);
    controllers
}
#[test]
fn wake_only_admitted_hardware_targets_after_publication(){
    let ctls=setup(15);
    assert_eq!(publish(),Ok(14));
    assert_eq!(BINDINGS_READ.load(Acquire),4,"one immutable seal per checked root");
    assert_eq!(SENT.load(Acquire),1,"RT worker still awaits the 100ms startup timer");
    assert_eq!(cyxia_driver_gicv2::word(gic(),false,0xf00),128<<16|12);
    for ctl in &ctls{
        let priority=cyxia_driver_gicv2::word(ctl,false,0x400+12)&0xff;
        assert_eq!(priority,0xa0);
        assert!(priority<cyxia_driver_gicv2::word(ctl,true,4));
        assert!(ctl.enabled(12));
    }
    assert_eq!(publish(),Err(Error::Denied));
    assert_eq!(SENT.load(Acquire),1);
}
#[test]
fn incomplete_route_rejects_before_opening_any_gate(){
    setup(11);
    assert_eq!(publish(),Err(Error::NotReady));
    assert_eq!((EPOCH.load(Acquire),OPEN.load(Acquire),SENT.load(Acquire)),(0,0,0));
}
#[test]
fn cpu0_only_contract_activates_locally_without_a_worker_sgi(){
    setup(15);ACTIVATE.store(1,Release);
    assert_eq!(publish(),Ok(14));
    assert_eq!(ADMITTED.load(Acquire),1);
    assert_eq!(SENT.load(Acquire),0);
}
#[test]
fn mixed_contract_wakes_only_the_selected_secondary(){
    setup(15);ACTIVATE.store(5,Release);
    assert_eq!(publish(),Ok(14));
    assert_eq!(ADMITTED.load(Acquire),5);
    assert_eq!(SENT.load(Acquire),1);
    assert_eq!(cyxia_driver_gicv2::word(gic(),false,0xf00),128<<16|12);
}
#[test]
fn one_notification_for_multiple_admitted_cpus(){
    setup(15);ACTIVATE.store(10,Release);
    assert_eq!(publish(),Ok(14));
    assert_eq!(SENT.load(Acquire),1);
    assert_eq!(cyxia_driver_gicv2::word(gic(),false,0xf00),3<<16|12);
}
#[test]
fn missing_sender_cannot_activate_or_publish(){
    setup(14);
    assert_eq!(publish(),Err(Error::NotReady));
    assert_eq!((EPOCH.load(Acquire),OPEN.load(Acquire),SENT.load(Acquire)),(0,0,0));
}
#[test]
fn stale_general_or_rt_assignment_blocks_the_whole_publication(){
    setup(15);
    for slot in [3,2,1,0] {
        REJECT.store(slot,Release);
        assert_eq!(publish(),Err(Error::Denied));
        assert_eq!((EPOCH.load(Acquire),PUBLISHED.load(Acquire),SENT.load(Acquire)),(0,0,0));
        assert_eq!((OPEN_ATTEMPTS.load(Acquire),ACTIVATIONS.load(Acquire)),(0,0));
    }
    CHECKED.store(0,Release);
    REJECT.store(u64::MAX,Release);
    assert_eq!(publish(),Ok(14));
    assert_eq!(CHECKED.load(Acquire),BUSINESS_MASK | 1);
    assert_eq!((OPEN_ATTEMPTS.load(Acquire),ACTIVATIONS.load(Acquire)),(4,1));
}
#[test]
fn failure_requires_the_published_root_and_an_unretired_writer(){
    use production::signed_business::attributed;
    setup(15);
    let actor=Identity{id:902,generation:47};
    assert!(!attributed(2,actor));
    assert_eq!(publish(),Ok(14));
    assert!(attributed(2,actor));
    for slot in [0,1,3,4,usize::MAX] { assert!(!attributed(slot,actor)); }
    assert!(!attributed(2,Identity{id:258,..actor}));
    assert!(!attributed(2,Identity{generation:46,..actor}));
    EPOCH.store(CLOSED,Release);
    assert!(attributed(2,actor));
    RETIRED.store(4,Release);
    assert!(!attributed(2,actor));
}
#[test]
fn missing_bound_root_cannot_be_reconstructed_from_a_cpu_number(){
    setup(15);
    for slot in [2,1,3,0] {
        MISSING.store(slot,Release);
        assert_eq!(publish(),Err(Error::Denied));
        assert_eq!((OPEN_ATTEMPTS.load(Acquire),ACTIVATIONS.load(Acquire)),(0,0));
        assert_eq!((EPOCH.load(Acquire),PUBLISHED.load(Acquire),SENT.load(Acquire)),(0,0,0));
    }
}
#[test]
fn changed_prepared_set_cannot_publish_even_with_complete_routes(){
    setup(15);
    PREPARED.store(10,Release);
    assert_eq!(publish(),Err(Error::Denied));
    assert_eq!((EPOCH.load(Acquire),PUBLISHED.load(Acquire),SENT.load(Acquire)),(0,0,0));
    assert_eq!((OPEN_ATTEMPTS.load(Acquire),ACTIVATIONS.load(Acquire)),(0,0));
}
#[test]
fn failed_activation_closes_without_wake(){
    setup(15);ACTIVATE.store(0,Release);
    assert_eq!(publish(),Err(Error::Denied));
    assert_eq!((EPOCH.load(Acquire),OPEN.load(Acquire),SENT.load(Acquire)),(0,0,0));
}
#[test]
fn stopped_worker_wakes_only_the_registered_consumer() {
    let ctls=setup(15);
    assert_eq!(publish(),Ok(14));
    assert!(gic().enabled(11));
    for worker in 1..=3 {
        let token=TARGETS[worker].trailing_zeros()<<10|11;
        SLOT.store(worker as u64,Release);
        production::signed_business::notify();
        assert_eq!(cyxia_driver_gicv2::word(gic(),false,0xf00),32<<16|11);
        assert!(std::panic::catch_unwind(||receive(&ctls[worker-1],worker,5,token)).is_err());
        SLOT.store(0,Release);
        for kind in [5,9] {
            receive(gic(),0,kind,token);
            assert_eq!(cyxia_driver_gicv2::word(gic(),true,0x10),token);
        }
    }
    // 4<<10|11 is an unregistered source (5<<10|11 is now CPU0's own target).
    for bad in [4<<10|11, 3<<10|11, 7<<10|12] {
        assert!(std::panic::catch_unwind(||receive(gic(),0,5,bad)).is_err());
    }
    assert_eq!((SENT.load(Acquire),ACTIVATIONS.load(Acquire)),(4,1));
}
#[test]
fn acknowledgement_preserves_sender_bits_and_cannot_publish(){
    let ctls=setup(15);
    let ctl=&ctls[1];
    SLOT.store(2,Release);
    let valid=5<<10|12;
    for slot in [0,1,3]{
        assert!(std::panic::catch_unwind(||receive(ctl,slot,5,valid)).is_err());
    }
    for bad in [12,1<<10|12,7<<10|12,5<<10|13]{
        assert!(std::panic::catch_unwind(||receive(ctl,2,5,bad)).is_err());
        assert_eq!(cyxia_driver_gicv2::word(ctl,true,0x10),0);
    }
    for kind in [5,9]{
        receive(ctl,2,kind,valid);
        assert_eq!(cyxia_driver_gicv2::word(ctl,true,0x10),valid);
    }
    assert_eq!((EPOCH.load(Acquire),OPEN.load(Acquire),SENT.load(Acquire)),(0,0,0));
}
'''


class RealtimePublication(unittest.TestCase):
    def test_publication_and_routing(self):
        with tempfile.TemporaryDirectory(prefix="cyx-rt-publication-") as tmp:
            source, binary = Path(tmp) / "rt.rs", Path(tmp) / "rt"
            source.write_text(program())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                                    "--cfg", "cyxia_business_realtime", "--test", str(source),
                                    "-o", str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr)
            # Each process models exactly one boot and one immutable route map.
            for case in ("wake_only_admitted_hardware_targets_after_publication",
                         "incomplete_route_rejects_before_opening_any_gate",
                         "one_notification_for_multiple_admitted_cpus",
                         "cpu0_only_contract_activates_locally_without_a_worker_sgi",
                         "mixed_contract_wakes_only_the_selected_secondary",
                         "missing_sender_cannot_activate_or_publish",
                         "stale_general_or_rt_assignment_blocks_the_whole_publication",
                         "failure_requires_the_published_root_and_an_unretired_writer",
                         "missing_bound_root_cannot_be_reconstructed_from_a_cpu_number",
                         "changed_prepared_set_cannot_publish_even_with_complete_routes",
                         "failed_activation_closes_without_wake",
                         "stopped_worker_wakes_only_the_registered_consumer",
                         "acknowledgement_preserves_sender_bits_and_cannot_publish"):
                with self.subTest(case=case):
                    ran = subprocess.run([str(binary), "--exact", case], capture_output=True,
                                         text=True, timeout=10)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn("1 passed", ran.stdout)
                    self.assertIn("1 passed; 0 failed", ran.stdout)
                    print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
