"""Execute the signed EL0 entry, vector routing and stop consumption on four host threads.

The architecture slot, saved TTBR0, mailbox contents and proof verification are
test inputs. GIC, timer hardware and user.S are host seams.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.host.test_chromium_native_vm import block, declaration
from tests.host.test_signed_startup_wait import RESIDENT


def program():
    resident = RESIDENT.read_text()
    vector = (RESIDENT.parent.parent / "smp.rs").read_text()
    authorized = RESIDENT.with_name("authorized.rs").read_text()
    worker = (RESIDENT.parent / "signed_business/role_worker.rs").read_text()
    dispatch = block(vector, "pub fn exception(")
    entry = "\n".join((
        declaration(resident, "CAPTURED"), declaration(resident, "FATAL_ROLE_CONTEXT"),
        declaration(resident, "ROLE_ROOT_MASK"),
        declaration(resident, "ACTIVE_ROLE_TTBR0", "static"),
        re.search(r"(?ms)^static REMOTE_ROLE_TTBR0:.*?\];$", resident)[0],
        *(block(resident, signature) for signature in (
            "pub(super) fn role_entry_pending(", "fn claim_role_entry(",
            "fn remote_role_mailbox(", "fn valid_role_root(", "fn claim_remote_role_entry(",
            "pub(in super::super) fn verify_remote_role_capture(", "fn take_role_capture(",
            "pub(super) fn verify_captured_role(",
        )),
    ))
    return (HARNESS.replace("// ENTRY", entry)
            .replace("// DISPATCH", dispatch)
            .replace("// ROUTE", block(vector, "fn verify_business_trap("))
            .replace("// QUIESCENT", block(worker, "pub(in super::super) fn role_entry_quiescent("))
            .replace("// AUTHORIZED", block(authorized, "pub(crate) fn exception("))
            .replace("// EXPORT", re.search(
                r"pub\(super\) use signed_resident::verify_remote_role_capture;", authorized)[0]))


HARNESS = r"""
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::panic::catch_unwind;
#[derive(Default)]
struct ExceptionFrame { spsr: u64, esr: u64, far: u64, regs: [u64; 31], elr: u64 }
struct IrqArrival { token: u32, entry: u64, before_iar: u64, acknowledged: u64 }
#[derive(Clone, Copy)]
enum IrqAck { Active { id: u32, token: u32 }, Spurious }
impl IrqAck {
    fn from_token(token: u32) -> Self {
        if token == 1023 { Self::Spurious } else { Self::Active { id: token, token } }
    }
}
struct Gic;
impl Gic { fn end(&self, _: IrqAck) { event("eoi"); } }
mod irq_timing {
    pub struct Timing;
    impl Timing {
        pub fn acknowledged(_: usize, _: [u64; 3], _: u64, _: super::IrqAck, _: u32) {}
    }
}
mod virtio_platform { pub mod irq {
    use super::super::*;
    pub fn handle(gic: &Gic, _: usize, ack: IrqAck) -> bool {
        if !matches!(ack, IrqAck::Active { id: 33, .. }) { return false; }
        gic.end(ack);
        true
    }
}}
mod user {
    pub unsafe fn capture(_: &[u64; 31], _: u64, _: u64, _: u64, _: u64, _: u64) -> Option<u64> {
        super::event("capture");
        Some(0x4000)
    }
}
mod timer { pub unsafe fn arm_after(_: u64) { super::event("arm"); } }
thread_local! {
    static SLOT: Cell<Option<usize>> = const { Cell::new(Some(2)) };
    static ROOT: Cell<u64> = const { Cell::new(0) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
    static BUSINESS: Cell<usize> = const { Cell::new(0) };
    static EVENTS: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn event(name: &'static str) { EVENTS.with_borrow_mut(|events| events.push(name)); }
mod cpu {
    pub fn registered_slot() -> Option<usize> { super::SLOT.get() }
    pub fn slot() -> usize { registered_slot().unwrap() }
    pub unsafe fn disable_timer() { super::event("disable"); }
}
mod smp {
    use super::*;
    static TIMER_IRQ: AtomicU64 = AtomicU64::new(30);
    static IRQS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static LAST_ESR: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static LAST_FAR: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    fn gic_for_slot(_: usize) -> &'static Gic { &Gic }
    fn stop_failed(code: u64) -> ! { panic!("stop {code}") }
    fn fatal(code: u64) -> ! { std::panic::panic_any(code) }
    // DISPATCH
    // ROUTE
    mod production {
        use super::*;
        fn fatal(code: u64) -> ! { panic!("fatal {code:x}") }
        fn trapped_ttbr0() -> u64 { ROOT.get() }
        pub(super) fn timer_period_ticks() -> u64 { 100 }
        mod role_loader {
            pub struct HandoffProof(pub usize, pub u64, pub u8);
            impl HandoffProof {
                pub fn target(&self) -> usize { self.0 }
                pub fn root_asid(&self) -> u64 { self.1 }
                pub fn authenticate(&self, epoch: u64) -> Option<()> {
                    (epoch == 7 && self.2 == 3).then_some(())
                }
            }
        }
        pub(super) mod signed_business {
            use super::*;
            pub const BUSINESS_RECORDS: usize = 4;
            pub const SETTLEMENT_WAKE_IRQ: u32 = 11;
            pub const VM_TLB_IRQ: u32 = 12;
            pub fn valid_settlement_wake(_: usize, _: u32) -> bool { true }
            pub fn observe_settlement_wake() {}
            pub fn handle_vm_tlb_irq(_: usize) {}
            pub fn idle_timer_period(_: usize) -> Option<u64> { Some(100) }
            pub static ACTIVE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
            pub static STOPPED_ROOTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
            pub static TRACKED_ACTIVE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
            pub static TRACKED_STOPPED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
            mod unified_slots { pub fn remote(slot: usize) -> bool { (1..=3).contains(&slot) } }
            mod settlement { pub fn slot_occupied(_: usize) -> bool { super::BUSY.get() } }
            pub fn business_record(slot: usize) -> usize { (slot + 3) % 4 }
            // QUIESCENT
            pub fn cpu0_business_entry_active() -> bool { BUSY.get() }
            pub fn cpu0_entry_quiescent() -> bool { !BUSY.get() }
            pub fn cpu0_settlement_busy() -> bool { false }
            pub fn tracked_entry_active(_: usize) -> bool { false }
            pub fn tracked_cpu0_stop_pending() -> bool { false }
            pub fn verify_tracked_capture(_: usize, _: u64, _: u64) -> bool { false }
            pub fn verify_captured_root(slot: usize) {
                assert_eq!(slot, cpu::slot());
                assert!(BUSY.get());
                BUSINESS.set(BUSINESS.get() + 1);
            }
        }
        // EXPORT
        // AUTHORIZED
        mod signed_resident {
            use super::*;
            use super::role_loader::HandoffProof;
            // ENTRY

            fn trap(root: u64, kind: u64, status: u64) {
                ROOT.set(root);
                let irq = matches!(kind, 5 | 9).then_some(30);
                vector(kind, status, irq);
            }

            fn vector(kind: u64, spsr: u64, token: Option<u32>) {
                let irq = token.map(|token| IrqArrival { token, entry: 1, before_iar: 2, acknowledged: 3 });
                super::exception(&mut ExceptionFrame { spsr, ..Default::default() }, kind, irq);
            }

            #[test]
            fn worker_timer_and_spi_finish_the_el0_return() {
                SLOT.set(Some(1));
                let root = 0xb1 << 48 | 0x2000;
                ROOT.set(root);
                vector(5, 5, Some(30));
                assert_eq!(EVENTS.take(), ["arm", "eoi"]);
                for token in [30, 33, 11] {
                    assert!(claim_remote_role_entry(root, &HandoffProof(1, root, 3), 7));
                    vector(9, 0, Some(token));
                    let mut expected = vec!["eoi", "capture"];
                    if token == 30 { expected.insert(0, "disable"); }
                    assert_eq!(EVENTS.take(), expected);
                    assert_eq!(take_role_capture(root, 9), Some(root));
                }
                // A spurious EL1 IRQ is tolerated. An unrecognized EL0
                // interrupt still enters the terminal path with 10 + kind.
                vector(5, 5, Some(1023));
                BUSY.set(true);
                let failure = catch_unwind(|| vector(9, 0, Some(1023))).unwrap_err();
                assert_eq!(failure.downcast_ref::<u64>(), Some(&19));
                assert!(EVENTS.take().is_empty());
            }

            #[test]
            fn proof_and_architectural_checks() {
                let root = 0xb2 << 48 | 0x2000;
                let proof = HandoffProof(2, root, 3);
                assert!(!claim_role_entry(root));
                assert!(!claim_remote_role_entry(root, &proof, 8));
                assert!(!claim_remote_role_entry(root, &HandoffProof(2, root, 2), 7));
                assert!(!claim_remote_role_entry(root, &HandoffProof(1, root, 3), 7));
                assert!(!claim_remote_role_entry(root ^ (1 << 48), &proof, 7));
                for bad in [0, 0x1000, root | 1, root | 8, root | (1 << 56), 1 << 48] {
                    assert!(!claim_remote_role_entry(bad, &HandoffProof(2, bad, 3), 7));
                }
                for slot in [None, Some(0), Some(4)] {
                    SLOT.set(slot);
                    assert!(!claim_remote_role_entry(root, &proof, 7));
                    assert_eq!(take_role_capture(root, 8), None);
                }
                SLOT.set(Some(2));
                BUSY.set(true);
                assert!(!claim_remote_role_entry(root, &proof, 7));
                BUSY.set(false);
                let record = signed_business::business_record(2);
                let blockers = [
                    &signed_business::ACTIVE[record], &signed_business::STOPPED_ROOTS[record],
                    &signed_business::TRACKED_ACTIVE[2], &signed_business::TRACKED_STOPPED[2],
                ];
                for word in blockers {
                    word.store(root, Ordering::Release);
                    assert!(!claim_remote_role_entry(root, &proof, 7));
                    assert_eq!(word.swap(0, Ordering::AcqRel), root);
                }
                assert!(claim_remote_role_entry(root, &proof, 7));
                assert!(!claim_remote_role_entry(root, &proof, 7));
                assert_eq!(take_role_capture(root, 8), None);
                for word in blockers {
                    word.store(root, Ordering::Release);
                    assert!(catch_unwind(|| trap(root, 8, 0)).is_err());
                    assert_eq!(word.swap(0, Ordering::AcqRel), root);
                }
                trap(0, 5, 5); // an EL1 IRQ is not an EL0 stop
                for (actual, status) in [(0, 0), (root ^ (1 << 48), 0), (root ^ 4096, 0),
                                         (root | 8, 0), (root, 5), (root, 16)] {
                    assert!(catch_unwind(|| trap(actual, 8, status)).is_err());
                }
                BUSY.set(true);
                assert!(catch_unwind(|| trap(root, 9, 0)).is_err());
                assert_eq!(BUSINESS.get(), 0);
                BUSY.set(false);
                trap(root, 8, 0);
                assert!(catch_unwind(|| trap(root, 8, 0)).is_err());
                assert!(catch_unwind(|| trap(root | 8, 8, 0)).is_err());
                assert!(!claim_remote_role_entry(root, &proof, 7));
                SLOT.set(Some(1));
                assert_eq!(take_role_capture(root, 8), None);
                SLOT.set(Some(2));
                for kind in [0, 1, 5, 9, 10] {
                    assert_eq!(take_role_capture(root, kind), None);
                }
                assert_eq!(take_role_capture(root ^ (1 << 48), 8), None);
                assert_eq!(take_role_capture(root, 8), Some(root));
                assert_eq!(take_role_capture(root, 8), None);
                assert!(!role_entry_pending());
            }

            #[test]
            fn simultaneous_local_and_remote_stops() {
                let barrier = std::sync::Barrier::new(4);
                std::thread::scope(|threads| {
                    for slot in 0..4 {
                        let barrier = &barrier;
                        threads.spawn(move || {
                            SLOT.set(Some(slot));
                            let root = ((0xa0 + slot as u64) << 48) | ((slot as u64 + 1) << 12);
                            let kind = 8 + (slot as u64 & 1);
                            let claim = if slot == 0 { claim_role_entry(root) }
                                else { claim_remote_role_entry(root, &HandoffProof(slot, root, 3), 7) };
                            barrier.wait();
                            assert!(claim && role_entry_pending());
                            trap(root, kind, 0);
                            assert_eq!(BUSINESS.get(), 0);
                            assert_eq!(take_role_capture(root, kind ^ 1), None);
                            assert_eq!(take_role_capture(root, kind), Some(root));
                            BUSY.set(true);
                            trap(root ^ (1 << 48), kind, 0);
                            assert_eq!(BUSINESS.get(), 1);
                        });
                    }
                });
            }
        }
    }
}
"""


class RoleCaptureHandoffTests(unittest.TestCase):
    def test_vector_and_local_mailboxes(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "capture.rs"
            binary = Path(folder) / "capture"
            source.write_text(program())
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            "--cfg", 'feature="v040-role-handoff"', "--cfg", "cyxia_startup_catalog",
                            "--cfg", 'feature="v020-production"', "--cfg", 'feature="v0302-cdcf-device-irqs"',
                            "--cfg", "cyxia_business_package", "--cfg", "cyxia_business_task_services",
                            source, "-o", binary], check=True, timeout=60)
            subprocess.run([binary, "--test-threads=1"], check=True, timeout=10)

    def test_worker_selection(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "placement.rs"
            binary = Path(folder) / "placement"
            module = (RESIDENT.parent / "signed_resident/role_placement.rs").resolve()
            source.write_text(f'#[path = "{module}"] mod placement;\n')
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            source, "-o", binary], check=True, timeout=60)
            subprocess.run([binary], check=True, timeout=10)

    def test_fixed_roster_stop_margin_and_dispatch_expiry(self):
        """Replay the passive Decision residual and the same-window dispatch gate."""
        resident = RESIDENT.read_text()
        start = resident.index("} else if class == Class::Decision && FIXED_HANDOFF_ROSTER {")
        end = resident.index("\n    } else {", start)
        passive = resident[resident.index("{", start):end] + "\n    }"
        margin = re.search(r"const CONTROL_DECISION_TURN_NS: u64 = [^;]+;", resident)[0]
        code = r"""
use std::sync::atomic::{AtomicU64, Ordering};
const WINDOW_NS: u64 = 100_000_000;
const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;
const FIXED_HANDOFF_ROSTER: bool = true;
static DYNAMIC_DISPATCH_RESUME_NS: AtomicU64 = AtomicU64::new(0);
#[derive(Debug)]
enum Error { Clock }
struct Cpu0BudgetLedger(u64);
impl Cpu0BudgetLedger {
    fn kernel_coordination_spent(&self) -> u64 { self.0 }
    fn aligned_window(&self) -> Option<u64> { Some(1) }
    fn decision_credit(&self, _:u64, _:u64) -> Result<u64,Error> { Ok(self.0) }
}
struct Budget { ledger: Cpu0BudgetLedger }
struct Sample { wall: u64 }
fn admit(credit: u64) -> Result<bool,Error> {
    let budget = Budget { ledger: Cpu0BudgetLedger(credit) };
    let start = Sample { wall: WINDOW_NS };
    let domain = 1;
    let (reserved, fresh) = /*PASSIVE*/;
    assert_eq!(reserved, 400_000);
    assert!(!fresh);
    Ok(true)
}
#[test]
fn stop_tail() {
    assert!(!admit(252_038).unwrap());
    assert!(!admit(399_999).unwrap());
    assert!(admit(400_000).unwrap());
    assert!(admit(500_000).unwrap());
}
#[test]
fn fixed_gate() {
    let now = WINDOW_NS + 1;
    pace_dynamic_dispatch(&Cpu0BudgetLedger(749_999), now).unwrap();
    assert!(!dynamic_dispatch_deferred(now));
    pace_dynamic_dispatch(&Cpu0BudgetLedger(750_000), now).unwrap();
    assert!(dynamic_dispatch_deferred(2 * WINDOW_NS - 1));
    pace_dynamic_dispatch(&Cpu0BudgetLedger(1_990_000), 2 * WINDOW_NS).unwrap();
    assert!(!dynamic_dispatch_deferred(2 * WINDOW_NS));
}
""".replace("/*PASSIVE*/", passive)
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "pacing.rs"
            binary = Path(folder) / "pacing"
            source.write_text("\n".join((code, margin, block(resident, "fn next_boundary("),
                                        block(resident, "fn pace_dynamic_dispatch("),
                                        block(resident, "fn dynamic_dispatch_deferred("))))
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            "--cfg", 'feature="v040-role-handoff"', source, "-o", binary],
                           check=True, timeout=60)
            subprocess.run([binary], check=True, timeout=10)
