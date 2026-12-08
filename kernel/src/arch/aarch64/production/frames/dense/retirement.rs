//! Bounded target evidence for remote user-ASID retirement and the real dense
//! FrameMeta owner. Each participant enters the same immutable root once, then
//! executes its own invalidation/probe before publishing an identity-bound ACK.
//!
//! The foreground mailbox is a diagnostic transport, not a production
//! shootdown service. CPU0 owns the four dynamically allocated frames and all
//! ledger operations. Terminal panic-stop receipts never authorize reclaim.
//! No timeout frees a frame, clears a reference, or manufactures an ACK.

use super::{high_leaf, mapped_page, native_ledger, zero_page};
use crate::machine::table_window as leases;
use core::{
    arch::asm,
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};
use cyxia_arch_aarch64::{cpu, mmu, timer, user};
use cyxia_contracts::{BootInfo, PhysAddr};
use cyxia_kernel_core::{
    frame_meta_v0199::{Handle, Ledger, Owner, PAGE, Reference},
    security::{
        Error,
        memory::asid_retirement::{Binding, Retirement},
    },
};

#[cfg(any(
    cyxia_startup_catalog,
    cyxia_business_package,
    cyxia_file_owner_package,
    feature = "v020-production-signed-resident",
    feature = "v020-el1-kaslr",
    feature = "v0303-window-selftest",
    feature = "v020-panic-stop-selftest",
    feature = "v0302-resident-stop-selftest",
    feature = "v020-production-media-staging",
    feature = "v020-production-authenticated-net"
))]
compile_error!("ASID retirement fixture requires an isolated unsigned diagnostic profile");

const SELECTED: usize = cfg!(feature = "v0303-asid-retire-missing-ack") as usize
    + cfg!(feature = "v0303-asid-retire-stale-request") as usize
    + cfg!(feature = "v0303-asid-retire-stale-generation") as usize
    + cfg!(feature = "v0303-asid-retire-retained-pin") as usize;
const _: () = assert!(SELECTED <= 1, "select one ASID retirement scenario");
const CASE: u64 = if cfg!(feature = "v0303-asid-retire-missing-ack") {
    1
} else if cfg!(feature = "v0303-asid-retire-stale-request") {
    2
} else if cfg!(feature = "v0303-asid-retire-stale-generation") {
    3
} else if cfg!(feature = "v0303-asid-retire-retained-pin") {
    4
} else {
    0
};
const CPUS: usize = 4;
const FRAMES: usize = 4;
const MAGIC: u64 = 0x4359_5841_5349_4401;
const REQUEST: u64 = 0xa510_0001;
const ASID: u16 = 0xd0;
const SEED: u64 = 0x4153_4944_5245_5431;
const CODE_VA: u64 = 0x40_0000;
const DATA_VA: u64 = CODE_VA + PAGE;
const DIRECT_RW: u64 = 0x0060_0000_0000_0703;
const DIRECT_RO: u64 = DIRECT_RW | (1 << 7);
const OWNER: Owner = Owner {
    slot: 0xa510,
    generation: 7,
};

// Schema v1: 64 header words, eight 16-word CPU slots, four 16-word frame
// records, then reserved zeros. The verifier separately reads the real pages,
// actual page descriptors and canonical 40-byte rows; this is not a mirror.
#[repr(C, align(4096))]
struct Evidence([AtomicU64; 512]);
#[used]
#[unsafe(no_mangle)]
// This fixture replaces the normal diagnostic services, so its real evidence
// page supplies the pinned staging arena registered by dense::prepare. It is
// permanent boot storage, distinct from all four reclaimed ordinary frames.
#[unsafe(link_section = ".bss.sec_n.asid_evidence")]
static CYXIA_ASID_RETIRE_EVIDENCE: Evidence = Evidence([const { AtomicU64::new(0) }; 512]);
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cyxia.boot")]
static CYXIA_ASID_RETIRE_PROFILE: [u64; 2] = [1, CASE];
const _: () = assert!(size_of::<Evidence>() == PAGE as usize);
static PHASE: AtomicU64 = AtomicU64::new(0);
static ROOT: AtomicU64 = AtomicU64::new(0);
static LAST: AtomicU64 = AtomicU64::new(0);
core::arch::global_asm!(include_str!("retirement.S"));
unsafe extern "C" {
    fn cyxia_asid_retire_probe(root: u64, operand: u64, va: u64) -> u64;
    static smp_user_start: u8;
    static high_l1: u8;
    static __copy_secondary_l1: u8;
    static empty_l1: u8;
}

fn put(word: usize, value: u64) {
    CYXIA_ASID_RETIRE_EVIDENCE.0[word].store(value, Ordering::Release);
}
fn get(word: usize) -> u64 {
    CYXIA_ASID_RETIRE_EVIDENCE.0[word].load(Ordering::Acquire)
}
fn cpu_word(slot: usize, word: usize) -> usize {
    64 + slot * 16 + word
}
fn frame_word(slot: usize, word: usize) -> usize {
    192 + slot * 16 + word
}
fn empty_root() -> u64 {
    ptr::addr_of!(empty_l1) as u64
}
fn normal_root(slot: usize) -> u64 {
    // Software PAN keeps the CPU0 copy-window root inaccessible to peers,
    // even when no per-secondary copy windows are provisioned in this fixture.
    if slot == 0 {
        ptr::addr_of!(high_l1) as u64
    } else {
        ptr::addr_of!(__copy_secondary_l1) as u64
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Context {
    ttbr0: u64,
    ttbr1: u64,
    daif: u64,
    tcr: u64,
}

fn context() -> Context {
    let (ttbr0, ttbr1, daif, tcr);
    // SAFETY: read-only observations of this registered CPU's context.
    unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, ttbr1_el1", "mrs {}, daif", "mrs {}, tcr_el1",
            out(reg) ttbr0, out(reg) ttbr1, out(reg) daif, out(reg) tcr,
            options(nomem, nostack, preserves_flags));
    }
    Context {
        ttbr0,
        ttbr1,
        daif,
        tcr,
    }
}
pub(super) fn set_metadata(pa: u64) {
    put(13, pa);
}

fn wait(mut ready: impl FnMut() -> bool) {
    let deadline = timer::ticks().saturating_add(10 * timer::frequency());
    while !ready() {
        // Expiry is terminal containment, never retirement completion.
        assert!(
            timer::ticks() < deadline,
            "ASID fixture participant deadline"
        );
        core::hint::spin_loop();
    }
}

pub(in super::super) fn observe(frame: &crate::ExceptionFrame, kind: u64) {
    if kind == 8 && frame.spsr & 15 == 0 && get(0) == MAGIC {
        put(cpu_word(cpu::slot(), 4), user::captured_user_root());
    }
}

fn enter_once(slot: usize) {
    assert!(slot < CPUS);
    assert_eq!(PHASE.load(Ordering::Acquire), 1);
    assert_eq!(get(cpu_word(slot, 15)), 0);
    let root = ROOT.load(Ordering::Acquire);
    let mut context = user::Context::empty();
    context.pc = CODE_VA;
    context.regs[0] = SEED;
    context.regs[1] = DATA_VA;
    context.regs[2] = 1;
    // SAFETY: all four frames remain owned and pinned by CPU0. User leaves
    // are nG and the isolated ASID is boot-unique. Each participant enters
    // exactly once; no descriptors change until all return to their EL1 roots.
    unsafe { user::enter_pinned_until_retired(&mut context, root, ASID as u8) };
    let stopped = self::context();
    // Retain actual observations even if the first return is rejected. Only
    // the final stage publication below constitutes a stopped participant.
    for (word, value) in [
        (0, cpu::affinity()),
        (1, 1),
        (2, context.regs[10]),
        (3, context.esr),
        (5, stopped.ttbr0),
        (6, stopped.ttbr1),
    ] {
        put(cpu_word(slot, word), value);
    }
    if (context.kind, context.esr, context.regs[10]) != (8, 0x5600_0001, SEED) {
        put(44, 1);
        crate::smp::fatal(0x5734_f101);
    }
    if (stopped.ttbr0, stopped.ttbr1) != (empty_root(), normal_root(slot)) {
        put(44, 2);
        crate::smp::fatal(0x5734_f102);
    }
    if get(cpu_word(slot, 4)) != (root | (u64::from(ASID) << 48)) {
        put(44, 3);
        crate::smp::fatal(0x5734_f103);
    }
    put(cpu_word(slot, 15), 1);
}

fn invalidate(slot: usize) {
    assert_eq!(get(cpu_word(slot, 15)), 1);
    let phase = PHASE.load(Ordering::Acquire);
    assert!(phase >= 2 && (slot as u64 != LAST.load(Ordering::Acquire) || phase == 3));
    let saved = context();
    // No interrupt can observe the transient user ASID or low-walk state.
    unsafe { asm!("msr daifset, #15", options(nomem, nostack, preserves_flags)) };
    let masked = context();
    assert_eq!(
        (masked.ttbr0, masked.ttbr1),
        (empty_root(), normal_root(slot))
    );
    assert_eq!(masked.daif & 0x3c0, 0x3c0);
    // This exact software-PAN profile has A1=1 and a zero kernel ASID/CnP.
    assert_eq!(masked.tcr & !0x80, 0x0000_0002_b559_3519);
    assert_eq!(masked.ttbr1 >> 48, 0);
    let operand = u64::from(ASID) << 48;
    let before = timer::ticks();
    // SAFETY: all old EL0 entries have returned and the root link is zero.
    // The exact leaf changes translation registers only while DAIF is masked,
    // never accesses memory under probe state, and restores the entire context.
    let par = unsafe { cyxia_asid_retire_probe(ROOT.load(Ordering::Acquire), operand, DATA_VA) };
    let after = timer::ticks();
    assert_eq!(context(), masked);
    assert_eq!(par & 1, 1);
    assert_eq!((par >> 1) & 0x3f, 5); // Level-1 translation fault after disconnect.
    let last = slot as u64 == LAST.load(Ordering::Acquire);
    for (word, value) in [
        (7, REQUEST),
        (8, operand),
        (9, before),
        (10, after),
        (11, par),
        (
            12,
            if CASE == 2 && last {
                REQUEST - 1
            } else {
                REQUEST
            },
        ),
        (13, if CASE == 3 && last { 2 } else { 1 }),
        (14, 1),
    ] {
        put(cpu_word(slot, word), value);
    }
    put(cpu_word(slot, 15), 3);
    unsafe { asm!("msr daif, {}", in(reg) saved.daif, options(nomem, nostack, preserves_flags)) };
}

pub(in super::super) fn worker(slot: usize) -> ! {
    assert!((1..CPUS).contains(&slot));
    // GIC and terminal-stop registration already happened. Foreground polling
    // keeps SGI15 serviceable; it is not a production IRQ shootdown handler.
    unsafe { timer::enable_irqs() };
    wait(|| PHASE.load(Ordering::Acquire) == 1);
    enter_once(slot);
    loop {
        let phase = PHASE.load(Ordering::Acquire);
        if phase >= 2 && (slot as u64 != LAST.load(Ordering::Acquire) || phase == 3) {
            invalidate(slot);
            break;
        }
        core::hint::spin_loop();
    }
    loop {
        timer::idle();
    }
}

fn invalidate_alias(pa: u64) {
    let operand = ((crate::HIGH + pa) >> 12) & ((1u64 << 44) - 1);
    unsafe {
        asm!("dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb",
        in(reg) operand, options(nostack, preserves_flags));
    }
}

fn set_alias(pa: u64, expected: u64, next: u64) {
    assert_eq!(cpu::registered_slot(), Some(0));
    let entry = high_leaf(pa);
    // SAFETY: CPU0 exclusively owns this dynamic frame and serializes its
    // direct-leaf writer. No user can enter while aliases are changed.
    unsafe {
        assert_eq!(entry.read_volatile(), expected);
        entry.write_volatile(0);
    }
    invalidate_alias(pa);
    unsafe {
        entry.write_volatile(next);
    }
    invalidate_alias(pa);
}

fn finish_page(
    pa: u64,
    gate: &Retirement<CPUS>,
    binding: Binding,
    sealed: u64,
) -> Result<(), Error> {
    gate.ensure_reclaim(REQUEST, binding)?;
    set_alias(pa, sealed, pa | DIRECT_RW);
    zero_page(pa)
}

fn consume_ack(gate: &mut Retirement<CPUS>, binding: Binding, slot: usize) -> Result<(), Error> {
    if get(cpu_word(slot, 15)) != 3
        || get(cpu_word(slot, 7)) != REQUEST
        || get(cpu_word(slot, 8)) != u64::from(binding.asid) << 48
        || get(cpu_word(slot, 14)) != 1
        || get(cpu_word(slot, 4)) != (binding.root_pa | (u64::from(binding.asid) << 48))
        || get(cpu_word(slot, 1)) != 1
        || get(cpu_word(slot, 5)) != empty_root()
        || get(cpu_word(slot, 6)) != normal_root(slot)
    {
        return Err(Error::Conflict);
    }
    gate.ack_invalidated(
        get(cpu_word(slot, 12)),
        binding,
        slot,
        get(cpu_word(slot, 13)),
    )
}

fn preserve_pending(
    ledger: &mut Ledger<'_>,
    handles: [Handle; FRAMES],
    gate: &Retirement<CPUS>,
    binding: Binding,
) {
    assert_eq!(gate.ensure_reclaim(REQUEST, binding), Err(Error::Busy));
    let mut zero_calls = 0;
    for handle in handles {
        ledger.quarantine(handle).unwrap();
        for reference in [Reference::Mapping, Reference::Pin] {
            assert_eq!(
                ledger.release_ref(handle, reference, |_| gate.ensure_reclaim(REQUEST, binding)),
                Err(Error::Busy)
            );
        }
        assert_eq!(
            ledger.reclaim(handle, |_| {
                zero_calls += 1;
                Ok(())
            }),
            Err(Error::Busy)
        );
    }
    assert_eq!(zero_calls, 0);
    put(18, FRAMES as u64);
    put(19, (FRAMES * 2) as u64);
    put(20, zero_calls);
    let pending = ledger.inventory().unwrap();
    put(40, u64::from(pending.quarantined));
    put(41, u64::from(pending.free));
}

pub(in super::super) fn run(info: &BootInfo) -> ! {
    assert_eq!(cpu::registered_slot(), Some(0));
    assert!(matches!(info.cpu_count, 1 | 2 | 4));
    assert_ne!(get(13), 0);
    unsafe { asm!("msr daifset, #15", options(nomem, nostack, preserves_flags)) };
    let count = info.cpu_count;
    let mask = (1u64 << count) - 1;
    let last = count - 1;
    LAST.store(last as u64, Ordering::Release);
    let code = crate::machine::kernel_address::ram_pa(ptr::addr_of!(smp_user_start) as u64, PAGE)
        .expect("isolated static user code");
    assert!(code.is_multiple_of(PAGE));
    let (handles, pages, before) = {
        let mut ledger = native_ledger().expect("canonical FrameMeta owner");
        let before = ledger.inventory().unwrap();
        let handles: [Handle; FRAMES] = core::array::from_fn(|_| {
            let handle = ledger.reserve(OWNER).unwrap();
            ledger.commit(handle, true, zero_page).unwrap();
            handle
        });
        let pages = handles.map(|handle| ledger.address(handle));
        // SAFETY: newly committed private frames have no users. These raw
        // pointers are not retained once the direct aliases are sealed.
        unsafe {
            mapped_page(pages[0]).unwrap().write_volatile(pages[1] | 3);
            mapped_page(pages[1])
                .unwrap()
                .add(2)
                .write_volatile(pages[2] | 3);
            let leaf = mapped_page(pages[2]).unwrap();
            leaf.write_volatile(mmu::encode_user_leaf(PhysAddr(code), false, true).unwrap());
            leaf.add(1)
                .write_volatile(mmu::encode_user_leaf(PhysAddr(pages[3]), true, false).unwrap());
            mapped_page(pages[3]).unwrap().write_volatile(SEED);
        }
        for (i, handle) in handles.iter().copied().enumerate() {
            let pa = pages[i];
            let first = unsafe { mapped_page(pa).unwrap().read_volatile() };
            let sealed = if i == 3 { 0 } else { pa | DIRECT_RO };
            for reference in [Reference::Mapping, Reference::Pin] {
                ledger
                    .retain(handle, reference, |address| {
                        if address == pa {
                            mapped_page(address).map(|_| ())
                        } else {
                            Err(Error::Conflict)
                        }
                    })
                    .unwrap();
            }
            set_alias(pa, pa | DIRECT_RW, sealed);
            for (word, value) in [
                (0, pa),
                (1, u64::from(handle.index())),
                (2, handle.generation()),
                (4, get(13) + u64::from(handle.index()) * 40),
                (5, pa | DIRECT_RW),
                (6, sealed),
                (7, sealed),
                (8, 1),
                (9, 1),
                (11, first),
            ] {
                put(frame_word(i, word), value);
            }
        }
        (handles, pages, before)
    };
    let binding = Binding {
        space_id: u64::from(OWNER.slot),
        space_generation: OWNER.generation,
        root_pa: pages[0],
        asid: ASID,
        asid_generation: 3,
    };
    let mut gate = Retirement::<CPUS>::new(binding).unwrap();
    assert!(gate.permits_entry(binding));
    for (word, value) in [
        (0, MAGIC),
        (1, 1),
        (2, CASE),
        (3, 1),
        (4, count as u64),
        (5, mask),
        (6, REQUEST),
        (7, binding.space_id),
        (8, binding.space_generation),
        (9, binding.root_pa),
        (10, u64::from(ASID)),
        (11, binding.asid_generation),
        (12, 1),
        (14, u64::from(before.free)),
        (15, u64::from(before.allocated)),
        (16, u64::from(before.quarantined)),
        (33, SEED),
        (34, code),
        (35, CODE_VA),
        (36, DATA_VA),
        (43, 1),
        (45, last as u64),
        (48, FRAMES as u64),
        (49, pages[1] | 3),
    ] {
        put(word, value);
    }
    crate::smp::report("V0303_ASID_BEGIN", CASE, count as u64, REQUEST);
    ROOT.store(pages[0], Ordering::Release);
    PHASE.store(1, Ordering::Release);
    enter_once(0);
    wait(|| (0..count).all(|slot| get(cpu_word(slot, 15)) == 1));

    // The only entry sites above have returned exactly once and now wait in
    // EL1. CPU0 owns both this admission transition and the sole root writer.
    // Publishing the request never permits a later call to enter_once.
    let generations = core::array::from_fn(|slot| u64::from(slot < count));
    gate.begin(REQUEST, generations).unwrap();
    assert!(!gate.permits_entry(binding));
    put(31, 1);
    for slot in 0..count {
        assert_eq!(get(cpu_word(slot, 4)), pages[0] | (u64::from(ASID) << 48));
        gate.record_stopped(REQUEST, binding, slot, get(cpu_word(slot, 1)))
            .unwrap();
    }
    put(22, gate.stopped_mask());
    assert!(leases::closed());
    {
        // Hold canonical authority throughout the bounded writable root lease.
        let ledger = native_ledger().unwrap();
        assert_eq!(ledger.address(handles[0]), pages[0]);
        // SAFETY: all four participants stopped and the real root Pin remains
        // held. Only this first word is changed. The raw alias does not escape.
        unsafe {
            leases::with_entry(pages[0], 0, |entry| {
                entry.compare_replace(pages[1] | 3, 0)?;
                asm!("dsb ishst", options(nostack, preserves_flags));
                Ok(())
            })
            .unwrap();
        }
    }
    assert!(leases::closed());
    let disconnected = unsafe {
        ptr::without_provenance::<u64>((crate::HIGH + pages[0]) as usize).read_volatile()
    };
    gate.mark_disconnected(REQUEST, binding, disconnected)
        .unwrap();
    put(frame_word(0, 11), disconnected);
    put(30, 1);

    // Delay the last CPU on purpose. Even a broadcast invalidation by another
    // CPU is insufficient to invent its local synchronization/receipt.
    PHASE.store(2, Ordering::Release);
    if last != 0 {
        invalidate(0);
    }
    wait(|| (0..last).all(|slot| get(cpu_word(slot, 15)) == 3));
    for slot in 0..last {
        consume_ack(&mut gate, binding, slot).unwrap();
    }
    put(17, gate.invalidated_mask());
    {
        let mut ledger = native_ledger().unwrap();
        preserve_pending(&mut ledger, handles, &gate, binding);
    }
    crate::smp::report(
        "V0303_ASID_PENDING",
        gate.invalidated_mask(),
        FRAMES as u64,
        0,
    );
    if CASE != 1 {
        PHASE.store(3, Ordering::Release);
        if last == 0 {
            invalidate(0);
        }
        wait(|| get(cpu_word(last, 15)) == 3);
        let result = consume_ack(&mut gate, binding, last);
        if matches!(CASE, 2 | 3) {
            assert_eq!(result, Err(Error::Stale));
            put(32, 1);
        } else {
            result.unwrap();
        }
    }
    put(21, gate.invalidated_mask());
    if matches!(CASE, 0 | 4) {
        gate.ensure_reclaim(REQUEST, binding).unwrap();
        let mut ledger = native_ledger().unwrap();
        for (i, handle) in handles.iter().copied().enumerate() {
            ledger
                .release_ref(handle, Reference::Mapping, |_| {
                    gate.ensure_reclaim(REQUEST, binding)
                })
                .unwrap();
            if CASE != 4 || i != 3 {
                ledger
                    .release_ref(handle, Reference::Pin, |_| {
                        gate.ensure_reclaim(REQUEST, binding)
                    })
                    .unwrap();
            }
        }
        if CASE == 4 {
            let mut zero_calls = 0;
            assert_eq!(
                ledger.reclaim(handles[3], |_| {
                    zero_calls += 1;
                    Ok(())
                }),
                Err(Error::Busy)
            );
            assert_eq!(zero_calls, 0);
            put(39, 1);
        } else {
            let mut successors = [None; FRAMES];
            for (i, handle) in handles.iter().copied().enumerate() {
                ledger
                    .reclaim(handle, |pa| {
                        finish_page(pa, &gate, binding, get(frame_word(i, 6)))
                    })
                    .unwrap();
                put(frame_word(i, 7), pages[i] | DIRECT_RW);
                put(frame_word(i, 12), 1);
                let successor = ledger
                    .reserve(Owner {
                        slot: OWNER.slot + 1,
                        generation: OWNER.generation + 1,
                    })
                    .unwrap();
                assert_eq!(ledger.address(successor), pages[i]);
                assert_eq!(successor.generation(), handle.generation() + 1);
                assert_eq!(
                    ledger.retain(handle, Reference::Pin, |_| panic!(
                        "stale handle reached verifier"
                    )),
                    Err(Error::Stale)
                );
                let page = mapped_page(pages[i]).unwrap();
                // Verify the retired contents are already zero before a new
                // owner's commit can clear them a second time.
                for word in 0..PAGE as usize / 8 {
                    assert_eq!(unsafe { page.add(word).read_volatile() }, 0);
                }
                put(frame_word(i, 3), successor.generation());
                put(frame_word(i, 13), 1);
                put(frame_word(i, 14), 1);
                ledger.commit(successor, true, zero_page).unwrap();
                successors[i] = Some(successor);
            }
            // Keep earlier successor slots occupied until all four same-PA
            // reissues have been observed with the existing first-fit API.
            for successor in successors.into_iter().flatten() {
                ledger.quarantine(successor).unwrap();
                ledger.reclaim(successor, zero_page).unwrap();
            }
            for word in 23..=26 {
                put(word, FRAMES as u64);
            }
            assert_eq!(ledger.inventory().unwrap(), before);
        }
    } else {
        assert_eq!(gate.ensure_reclaim(REQUEST, binding), Err(Error::Busy));
    }
    let after = native_ledger().unwrap().inventory().unwrap();
    put(27, u64::from(after.free));
    put(28, u64::from(after.allocated));
    put(29, u64::from(after.quarantined));
    assert!(leases::closed());
    put(42, 1);
    put(47, context().ttbr0);
    put(3, 10);
    // In the missing-ACK case the withheld worker stays in phase 2, with
    // interrupts enabled for terminal stop. It cannot accidentally invalidate.
    if CASE != 1 {
        PHASE.store(4, Ordering::Release);
    }
    crate::smp::report("V0303_ASID_DONE", gate.invalidated_mask(), get(23), CASE);
    crate::smp::fatal(0x5734_0000 + CASE)
}
