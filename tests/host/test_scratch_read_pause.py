"""Run both signed scratch READ callers against a delayed driver and IRQ model.

The timer seam preserves masked boot waits, timer delivery and SGIs. The host
clock is deterministic, not a measurement of QEMU or a device timeout oracle.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import declaration
from tests.host import test_signed_startup_wait as waits
from tests.host import test_scratch_block_metered as block
from tests.host import test_scratch_zero_batch as zero


def source(boot):
    scratch = block.SCRATCH.read_text()
    signed = (block.ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    wait, call = waits.wait_source()
    pause = ("pub(crate) " + block.function(signed, "pause_scratch_read")
             + "\n" + block.item(signed, "fn request_scratch_idle")
             + "\n" + block.function(signed, "scratch_idle_deadline"))
    timer = waits.HARNESS[waits.HARNESS.index("static IRQS:"):]
    timer = timer.replace("// ACTUAL_WAIT", wait + "\n" + pause)
    timer = timer.replace("// ACTUAL_CALL", call)
    timer = timer.replace("// ACTUAL_SECONDARY", waits.secondary_source())
    # READ pauses run on CPU0. The shared worker cases move to CPU1 only
    # after the host has explicitly selected its secondary timer model.
    timer = timer.replace("pub fn slot() -> usize { 1 }",
                          "pub fn slot() -> usize { host::with(|s| usize::from(s.secondary)) }")
    timer = timer.replace("mod cpu {", """use core::sync::atomic::AtomicU64;
    type SvcError = crate::SecurityError;
    struct Sample { wall:u64 }
    impl Sample { fn now() -> Result<Self,Error> { Ok(Self{wall:now_ns()}) } }
    // MARGIN
    // WINDOW
    mod cpu {
    """)
    timer = timer.replace("impl WaitProbe {", """impl WaitProbe {
        pub fn new(_:u64,_:super::Sample,_:u64)->Self {Self}
    """)
    constants = (block.ROOT / "crates/contracts/src/resource.rs").read_text()
    timer = timer.replace("// MARGIN", declaration(signed, "STARTUP_OPERATION_MARGIN_NS"))
    timer = timer.replace("// WINDOW", declaration(constants, "CPU_ACCOUNTING_WINDOW_NS")
                          .replace("CPU_ACCOUNTING_WINDOW_NS", "WINDOW_NS"))
    if boot:
        seam = zero.SEAM.split("struct Disk<'a>")[0]
        funcs = ("drive_metered", "read_zero_batch", "check_zero_blocks_metered")
        seam = seam.replace("if self.empty_polls.contains(&self.polls)", "if cold(self.polls)")
        tests = BOOT
    else:
        seam = block.SEAM + """
extern crate self as cyxia_kernel_core;
mod security { pub(crate) type Error = crate::SecurityError; }
use std::sync::atomic::Ordering;
fn admit_ordinary(_: &ScratchBlock,_:usize)->Result<(),SecurityError>{Ok(())}
"""
        funcs = ("drive_metered", "operation", "transfer", "complete", "sectors_metered",
                 "sectors", "flush", "flush_metered", "issue_flush")
        seam = seam.replace("if self.unpublished != 0 {", "if cold(self.polls) {return Ok(None);} if self.unpublished != 0 {")
        tests = ORDINARY
    # Exercise the real terminal reset guard with the same one-way seal as
    # the boot owner. The device never completes a timed-out request here.
    seam = seam.replace("enum DriverError {", "enum DriverError {Timeout,Busy,")
    if boot:
        seam = seam.replace("if self.fail_poll==self.polls",
                            "if self.fail_poll==usize::MAX {return Err(PollError::Driver(DriverError::Timeout));} if self.fail_poll==self.polls")
        seal = "device.retained=true;"
    else:
        seam = seam.replace("if cold(self.polls)", "if self.unpublished==usize::MAX {return Err(DriverError::Timeout);} if cold(self.polls)")
        seal = "device.sealed.set(true);"
    seam = seam.replace(seal, seal + " TERMINAL_STATE.store(1,Ordering::Release);")
    seam = seam[:seam.index("fn finish_io(")] + TERMINAL + seam[seam.index("fn observe("):]
    timer = timer.replace("pub fn reset(wake: Wake) {", "pub fn reset(wake: Wake) { crate::reset_seal();")
    if "fn seal_timed_out_request(" in scratch:
        funcs += ("seal_timed_out_request",)
    actual = "\n".join(block.function(scratch, name) for name in (*funcs, "finish_io"))
    return seam + CLOCK + timer + block.observer_module(False) + actual + tests


TERMINAL = r"""
const EMPTY:u8 = 0;
static TERMINAL_STATE:std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(EMPTY);
fn reset_seal(){TERMINAL_STATE.store(EMPTY,Ordering::Release);}
fn report(_: &str,_:u64,_:u64,_:u64) {}
impl ScratchBlock {
    fn retained_requests(&self)->(usize,usize){(1,0)}
    fn stop_abandoned_mmio(&mut self,_:&Board,mut check:impl FnMut()->Result<(),DriverError>)
        ->Option<Result<u64,DriverError>> {
        self.stops+=1;
        Some(check().map(|_|1))
    }
}
"""

CLOCK = r"""
use std::sync::atomic::AtomicU64;
static CONFIRMED_EPOCH: AtomicU64=AtomicU64::new(1);
impl Board {fn now_ns(&self)->u64 {host::with(|s| s.now)}}
fn cold(_:usize)->bool{
    host::with(|s| {s.now+=10_000;s.now<2_000_000})
}
"""

BOOT = r"""
#[test] fn zero_scan_timeout_keeps_all_pins_without_a_synchronous_reset(){
    host::reset(host::Wake::Timer);
    let mut d=ScratchBlock{fail_poll:usize::MAX,..ScratchBlock::default()};let mut n=0;
    let r=check_zero_blocks_metered(&mut d,0,4,&mut n,&mut ||Ok(()));
    assert_eq!((r,n,d.acks.len(),d.stops),(Err(SecurityError::Unknown),0,0,0));
    assert!(d.pending.iter().all(|b|*b) && d.retained && d.fenced);
}

#[test] fn a_bad_response_after_a_paid_pause_remains_an_error() {
    host::reset(host::Wake::Timer);
    let mut d=ScratchBlock{fail_poll:9,..ScratchBlock::default()};let mut n=0;
    let r=check_zero_blocks_metered(&mut d,0,4,&mut n,&mut ||Ok(()));
    assert_eq!((r,n,d.acks.len(),d.stops),(Err(SecurityError::Unknown),0,0,1));
    host::with(|s|assert!(s.waits==1 && s.masked && !s.armed));
}

#[test] fn zero_tail_makes_progress_without_early_ack(){
    host::reset(host::Wake::Timer);
    let mut d=ScratchBlock::default();let mut n=0;
    d.dirty=Some((28,2047));d.dirty_byte=0x80;
    let r=check_zero_blocks_metered(&mut d,0,4,&mut n,&mut ||Ok(()));
    assert_eq!((r,n,d.acks.len()),(Ok(false),4,8));
    println!("full polls = {}",d.polls);
    assert!(d.polls<40, "too many empty polls: {}",d.polls);
    host::with(|s|assert!(s.waits>0 && s.masked && !s.armed && s.timer_irqs==0));
}
#[test] fn zero_tail_refusal_after_sleep_keeps_dma_and_no_read_count(){
    host::reset(host::Wake::TimerAndSgi);
    let mut d=ScratchBlock::default();let mut n=0;
    let r=check_zero_blocks_metered(&mut d,0,4,&mut n,&mut ||{
        if host::with(|s|s.waits>0){Err(SecurityError::Budget)}else{Ok(())}
    });
    assert_eq!((r,n,d.acks.len()),(Err(SecurityError::Budget),0,0));
    assert_eq!(d.polls,8);assert!(d.retained&&d.fenced&&d.stops==0);
    host::with(|s|assert!(s.masked&&!s.armed&&s.sgi_irqs==1));
}
"""

ORDINARY = r"""
#[test] fn timed_out_metered_io_seals_before_reset(){
    for (metered,write) in [(true,false),(true,true),(false,false),(false,true)] {
        host::reset(host::Wake::Timer);
        let mut d=ScratchBlock{unpublished:usize::MAX,..ScratchBlock::default()};
        let mut bytes=[0x77;BLOCK_BYTES];
        let src=[0x55;BLOCK_BYTES];
        let input=write.then_some(&src);
        let r=if metered {sectors_metered(&mut d,0,input,&mut bytes,&mut ||Ok(()))}
            else {sectors(&mut d,0,input,&mut bytes)};
        assert_eq!((r,d.acknowledgments),(Err(SecurityError::Unknown),0));
        assert!(d.sealed.get());
        assert_eq!(d.stops,usize::from(!metered));
        assert_eq!(d.fenced,metered);
        assert_eq!(bytes,[0x77;BLOCK_BYTES]);
    }
}

#[test] fn timed_out_flush_never_gains_a_completion_or_a_reset_proof(){
    for metered in [true,false] {
        host::reset(host::Wake::Timer);
        let mut d=ScratchBlock{unpublished:usize::MAX,..ScratchBlock::default()};
        let r=if metered {flush_metered(&mut d,&mut ||Ok(()))} else {flush(&mut d)};
        assert_eq!((r,d.acknowledgments),(Err(SecurityError::Unknown),0));
        assert_eq!(d.operations[0],Some(Operation::Flush));
        assert!(d.sealed.get());
        assert_eq!((d.stops,d.fenced),(usize::from(!metered),metered));
    }
}

#[test] fn pauses_only_before_the_original_cutoff_and_never_extends_it(){
    for boot in [false,true] {
        host::reset(host::Wake::Timer);
        host::with(|s|s.now=99_750_010);
        production::pause_scratch_read(10,boot,&mut||Ok(())).unwrap();
        host::with(|s|{
            assert_eq!(s.now,100_000_010);assert_eq!(s.waits,1);
            assert!(s.masked&&!s.armed);
        });
        production::pause_scratch_read(10,boot,&mut||Ok(())).unwrap();
        production::pause_scratch_read(100_000_011,boot,&mut||Ok(())).unwrap();
        host::with(|s| {
            assert_eq!(s.waits,1);
            s.now=u64::MAX-1;
        });
        production::pause_scratch_read(u64::MAX-3,boot,&mut||Ok(())).unwrap();
        host::with(|s|assert!(s.waits==1 && s.masked && !s.armed));
    }
}

#[test] fn delayed_read_still_requires_two_real_completions(){
    for boot in [false,true] {
        CONFIRMED_EPOCH.store(u64::from(!boot),Ordering::Relaxed);
        host::reset(host::Wake::Timer);
        let mut d=ScratchBlock::default();let mut bytes=[0;BLOCK_BYTES];
        sectors_metered(&mut d,0,None,&mut bytes,&mut ||Ok(())).unwrap();
        assert_eq!(d.acknowledgments,2);
        assert_eq!(bytes, [1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,2]);
        println!("full polls = {}",d.polls);
        assert!(d.polls<40, "too many empty polls: {}",d.polls);
        host::with(|s|{
            assert!(s.waits>0 && !s.armed && s.masked);
            assert_eq!(s.timer_irqs,if boot {0}else{s.waits});
        });
    }
}
#[test] fn refused_renewal_after_wake_never_repolls_or_releases(){
    host::reset(host::Wake::Timer);
    let mut d=ScratchBlock::default();let mut bytes=[0;BLOCK_BYTES];
    let r=sectors_metered(&mut d,0,None,&mut bytes,&mut ||{
        if host::with(|s|s.waits>0){Err(SecurityError::Budget)}else{Ok(())}
    });
    assert_eq!(r,Err(SecurityError::Budget));assert_eq!(d.acknowledgments,0);
    assert_eq!(d.polls,8);assert!(d.fenced&&d.sealed.get()&&d.stops==0);
}
#[test] fn no_timer_loan_for_writes_unmetered_reads_or_fast_reads(){
    for (metered,write,fast) in [(true,true,false),(false,false,false),(true,false,true)] {
        host::reset(host::Wake::Timer);
        if fast {host::with(|s|s.now=3_000_000);}
        let mut d=ScratchBlock::default();let mut bytes=[0;BLOCK_BYTES];
        let data=[0;BLOCK_BYTES];let input=write.then_some(&data);
        if metered {sectors_metered(&mut d,0,input,&mut bytes,&mut ||Ok(())).unwrap();}
        else {sectors(&mut d,0,input,&mut bytes).unwrap();}
        assert_eq!(d.acknowledgments,2);
        host::with(|s|assert!(s.events.is_empty()));
    }
}
"""


class ReadPauseTests(unittest.TestCase):
    def test_delayed_empty_polls(self):
        with tempfile.TemporaryDirectory(prefix="cpu-read-pause-") as tmp:
            root = Path(tmp)
            for boot in (False, True):
                with self.subTest(boot=boot):
                    program = root / "read.rs"
                    program.write_text(source(boot))
                    binary = root / "read"
                    cmd = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                           "--cfg", "cyxia_startup_catalog", "--cfg", "cyxia_file_read_client",
                           "--cfg", "cyxia_business_realtime",
                           "--cfg", 'feature="v0303-dynamic-runtime-trial"',
                           str(program), "-o", str(binary)]
                    built = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                         text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    print(ran.stdout)
