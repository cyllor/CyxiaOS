//! Per-CPU EL0 transitions. All memory management and policy belongs to the caller.
//!
//! Ordinary EL0 contexts own the complete Advanced SIMD/FP register bank while
//! entered. Audited integer-only fault probes instead execute immutable code with
//! no FP/SIMD opcodes and never touch that bank or its feature controls. Kernel
//! Rust, exception handlers and every routine they call must use the soft-float
//! ABI and must not access FP/SIMD registers. Only `user.S` may touch them. This
//! permits the lower-EL dispatcher to capture integer registers before the return
//! assembly conditionally saves FP/SIMD, without corrupting process values.
//!
//! Reference: Arm Cortex-A53 TRM, CPACR_EL1 and AArch64 thread registers:
//! <https://documentation-service.arm.com/static/6040c321ee937942ba301626>.
//! FPEN must be 0b11 to allow EL0 FP/SIMD; there is no mode allowing EL0 while
//! trapping only EL1. SVE/SME state is deliberately unsupported and must stay trapped.
use core::arch::asm;
use core::sync::atomic::{AtomicPtr, Ordering};
core::arch::global_asm!(
    include_str!("user.S"),
    software_pan = const cfg!(feature = "software-pan") as u8,
    diagnostic_decision_timer = const cfg!(feature = "diagnostic-decision-timer") as u8,
);
#[repr(C, align(16))]
#[derive(Default)]
pub struct Context {
    pub regs: [u64; 31],
    pub pc: u64,
    pub status: u64,
    pub sp: u64,
    pub esr: u64,
    pub far: u64,
    pub kind: u64,
    pub tpidr_el0: u64,
    /// All 128 bits of Q0-Q31, including the halves not preserved by the C ABI.
    pub simd: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}
impl Context {
    /// Fresh process state, including all otherwise user-observable FP/TLS bits.
    pub const fn empty() -> Self {
        Self {
            regs: [0; 31],
            pc: 0,
            status: 0,
            sp: 0,
            esr: 0,
            far: 0,
            kind: 0,
            tpidr_el0: 0,
            simd: [[0; 2]; 32],
            fpcr: 0,
            fpsr: 0,
        }
    }
}
// These are an ABI with user.S. Keep every assembly-accessed field checked rather
// than relying on the total size alone; fresh Default contexts initialize all
// user-observable FP and TLS state to zero before the first execution.
const _: () = {
    assert!(core::mem::offset_of!(Context, regs) == 0);
    assert!(core::mem::offset_of!(Context, pc) == 248);
    assert!(core::mem::offset_of!(Context, status) == 256);
    assert!(core::mem::offset_of!(Context, sp) == 264);
    assert!(core::mem::offset_of!(Context, esr) == 272);
    assert!(core::mem::offset_of!(Context, far) == 280);
    assert!(core::mem::offset_of!(Context, kind) == 288);
    assert!(core::mem::offset_of!(Context, tpidr_el0) == 296);
    assert!(core::mem::offset_of!(Context, simd) == 304);
    assert!(core::mem::offset_of!(Context, fpcr) == 816);
    assert!(core::mem::offset_of!(Context, fpsr) == 824);
    assert!(core::mem::size_of::<Context>() == 832);
    assert!(core::mem::align_of::<Context>() == 16);
};
static ACTIVE: [AtomicPtr<Context>; super::cpu::MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; super::cpu::MAX_CPUS];
static INTEGER_ONLY: [core::sync::atomic::AtomicBool; super::cpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; super::cpu::MAX_CPUS];
unsafe extern "C" {
    // The last word is the packed user root/ASID under software PAN, or the
    // historical invalidate flag when the bounded legacy transition is built.
    #[cfg(not(feature = "diagnostic-decision-timer"))]
    fn cyxia_enter_user(context: *mut Context, restore_fp: u64, translation: u64);
    #[cfg(feature = "diagnostic-decision-timer")]
    fn cyxia_enter_user(
        context: *mut Context,
        restore_fp: u64,
        translation: u64,
        wall_ceiling_ticks: u64,
        cpu_floor: u64,
        cpu_ceiling: u64,
        slice_ns: u64,
    );
    fn cyxia_user_return();
    #[cfg(feature = "software-pan")]
    fn cyxia_captured_user_root() -> u64;
}

#[cfg(feature = "software-pan")]
const FIRST_DYNAMIC_ASID: u8 = 252;

/// ASIDs 252–255 are private to the dynamic loader on each registered CPU.
#[cfg(feature = "software-pan")]
pub fn dynamic_asid() -> u8 {
    FIRST_DYNAMIC_ASID
        .checked_add(super::cpu::slot() as u8)
        .expect("CPU slot outside the software PAN ASID reservation")
}

/// The active first-level EL0 trap's captured root and ASID, or zero.
#[cfg(feature = "software-pan")]
pub fn captured_user_root() -> u64 {
    // SAFETY: the assembly leaf validates the current roots and exception
    // depth and reads only this registered CPU's protected scratch metadata.
    unsafe { cyxia_captured_user_root() }
}

#[cfg(feature = "software-pan")]
unsafe fn invalidate_dynamic_asid(translation: u64) {
    let asid = translation & 0xffff_0000_0000_0000;
    // SAFETY: only this CPU uses its private dynamic ASID. The inner-shareable
    // invalidation is complete before the caller may reuse the ASID or frames.
    unsafe {
        asm!("dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb", in(reg) asid,
             options(nostack, preserves_flags));
    }
}
#[cfg(feature = "diagnostic-decision-timer")]
#[derive(Clone, Copy)]
struct LateTimer {
    wall_ceiling_ticks: u64,
    cpu_floor: u64,
    cpu_ceiling: u64,
    slice_ns: u64,
}
#[cfg(feature = "diagnostic-decision-timer")]
type EntryTimer = Option<LateTimer>;
#[cfg(not(feature = "diagnostic-decision-timer"))]
type EntryTimer = ();
#[cfg(feature = "diagnostic-decision-timer")]
const NO_ENTRY_TIMER: EntryTimer = None;
#[cfg(not(feature = "diagnostic-decision-timer"))]
const NO_ENTRY_TIMER: EntryTimer = ();

#[inline(always)]
unsafe fn enter_asm(
    context: *mut Context,
    restore_fp: u64,
    translation: u64,
    entry_timer: EntryTimer,
) {
    #[cfg(feature = "diagnostic-decision-timer")]
    {
        let t = entry_timer.unwrap_or(LateTimer {
            wall_ceiling_ticks: 0,
            cpu_floor: 0,
            cpu_ceiling: 0,
            slice_ns: 0,
        });
        unsafe {
            cyxia_enter_user(
                context,
                restore_fp,
                translation,
                t.wall_ceiling_ticks,
                t.cpu_floor,
                t.cpu_ceiling,
                t.slice_ns,
            )
        };
    }
    #[cfg(not(feature = "diagnostic-decision-timer"))]
    {
        let () = entry_timer;
        unsafe { cyxia_enter_user(context, restore_fp, translation) };
    }
}

/// # Safety
/// A registered CPU with a private pinned EL1 stack, no nested entry. Context and EL1 stack remain pinned until return. The
/// supplied TTBR0 must map only this process's validated non-global user
/// pages. IRQs must work.
/// All EL1 code, including interrupt handlers and memory intrinsics, must be built
/// for the soft-float ABI with no FP/SIMD instructions outside user.S. Higher ELs
/// must allow basic Advanced SIMD/FP. The transition traps SVE/SME while the user
/// runs because their additional register state is not saved. A context must be
/// initialized or reset before reuse by a different process so its full
/// integer, FP/SIMD and TLS state belongs exclusively to the entered process.
unsafe fn enter_inner(
    context: &mut Context,
    root: u64,
    restore_fp: bool,
    invalidate: bool,
    entry_timer: EntryTimer,
) {
    let saved_daif: u64;
    // Do not expose a half-installed ACTIVE/TTBR0 pair to an IRQ.
    unsafe {
        asm!("mrs {}, daif", "msr daifset, #15", out(reg) saved_daif, options(nostack));
    }
    let slot = super::cpu::slot();
    let active = &ACTIVE[slot];
    assert!(active.load(Ordering::Relaxed).is_null());
    context.status &= 0xf0000000; // NZCV only; always EL0t, IRQ enabled, no privileged PSTATE.
    INTEGER_ONLY[slot].store(!restore_fp, Ordering::Relaxed);
    active.store(core::ptr::from_mut(context), Ordering::Relaxed);
    #[cfg(feature = "software-pan")]
    unsafe {
        let translation = if invalidate {
            let translation = root | (u64::from(dynamic_asid()) << 48);
            invalidate_dynamic_asid(translation);
            translation
        } else {
            root
        };
        // Publish new table writes before the final, masked assembly return.
        asm!("dsb ishst", options(nostack, preserves_flags));
        enter_asm(
            core::ptr::from_mut(context),
            u64::from(restore_fp),
            translation,
            entry_timer,
        );
        if invalidate {
            invalidate_dynamic_asid(translation);
        }
    }
    #[cfg(not(feature = "software-pan"))]
    unsafe {
        if invalidate {
            asm!("dsb ishst","msr ttbr0_el1, {root}","mrs x9, tcr_el1","bic x9, x9, #0x80","msr tcr_el1, x9","isb","tlbi vmalle1is","dsb ish","isb",root=in(reg)root,out("x9")_);
        } else {
            // The caller supplies a boot-unique ASID for an immutable root.
            // EPD0 still gates low walks before and after this entry; no
            // mapping can be reclaimed before the later ordinary TLBI.
            asm!("dsb ishst","msr ttbr0_el1, {root}","mrs x9, tcr_el1","bic x9, x9, #0x80","msr tcr_el1, x9","isb",root=in(reg)root,out("x9")_);
        }
        enter_asm(
            core::ptr::from_mut(context),
            u64::from(restore_fp),
            u64::from(invalidate),
            entry_timer,
        );
        // user.S has disabled low walks, completed TLBI, saved all enabled user
        // state, and restored the original EL1 CPACR/TLS before returning.
    }
    active.store(core::ptr::null_mut(), Ordering::Relaxed);
    INTEGER_ONLY[slot].store(false, Ordering::Relaxed);
    unsafe {
        asm!("msr daif, {}", in(reg) saved_daif, options(nostack, preserves_flags));
    }
}
/// Enter a complete user context, including its private Advanced SIMD/FP bank.
///
/// # Safety
/// The caller must provide a pinned private context and validated address-space
/// root, on a registered CPU with no nested entry.
pub unsafe fn enter(context: &mut Context, root: u64) {
    #[cfg(feature = "software-pan")]
    assert!(root != 0 && root >> 48 == 0 && root.is_multiple_of(4096));
    unsafe { enter_inner(context, root, true, true, NO_ENTRY_TIMER) };
}
/// Enter a complete user context whose page-table descriptors remain unchanged
/// and whose mapped frames remain pinned for the boot lifetime. A private ASID
/// avoids redundant global invalidation while retaining the full integer,
/// FP/SIMD and TLS bank. Mapped writable data may still change normally.
///
/// # Safety
/// In addition to [`enter`]'s contract, every page-table descriptor reachable
/// from `root` must remain unchanged, mapped frames must not be reclaimed, and
/// `asid` must be boot-unique for this root.
pub unsafe fn enter_immutable(context: &mut Context, root: u64, asid: u8) {
    #[cfg(feature = "software-pan")]
    assert!(
        (1..FIRST_DYNAMIC_ASID).contains(&asid)
            && root != 0
            && root >> 48 == 0
            && root.is_multiple_of(4096)
    );
    debug_assert!(root >> 48 == 0);
    unsafe {
        enter_inner(
            context,
            root | (u64::from(asid) << 48),
            true,
            false,
            NO_ENTRY_TIMER,
        )
    };
}
/// Enter a pinned private root with a one-shot ASID. Unlike
/// `enter_immutable`, this root may be retired, but never entered again.
///
/// # Safety
/// The caller owns the stopped context, all reachable tables and all mapped
/// frames. Every user leaf must be non-global; descriptors and frame ownership
/// must remain immutable throughout the live instance. The ASID must be
/// boot-unique, including retired roots. Before any reuse of frames or writes
/// to a retired mapping, stop all users of the root, disconnect the root,
/// complete an architectural inner-shareable TLBI with DSB/ISB, then scrub.
/// This call does not itself prove retirement or DMA quiescence.
pub unsafe fn enter_pinned_until_retired(context: &mut Context, root: u64, asid: u8) {
    assert!(asid != 0 && root >> 48 == 0 && root.is_multiple_of(4096));
    #[cfg(feature = "software-pan")]
    assert!(asid < FIRST_DYNAMIC_ASID && root != 0);
    unsafe {
        enter_inner(
            context,
            root | (u64::from(asid) << 48),
            true,
            false,
            NO_ENTRY_TIMER,
        )
    };
}

/// Enter a pinned diagnostic role with late, bounded timer programming.
/// # Safety
/// Same root, ASID and custody contract as `enter_pinned_until_retired`.
/// The CPU0 diagnostic owner must own the masked physical timer, have the
/// pinned QEMU ns PMU configured, and already hold the grant from which all
/// four bounds are derived. No new grant is created here. Settlement must
/// include the entire entry/exit/dispatch path and reject an overrun.
#[cfg(feature = "diagnostic-decision-timer")]
pub unsafe fn enter_pinned_until_retired_timed(
    context: &mut Context,
    root: u64,
    asid: u8,
    wall_ceiling_ticks: u64,
    cpu_floor: u64,
    cpu_ceiling: u64,
    slice_ns: u64,
) {
    assert!(asid != 0 && root >> 48 == 0 && root.is_multiple_of(4096));
    #[cfg(feature = "software-pan")]
    assert!(asid < FIRST_DYNAMIC_ASID && root != 0);
    assert!(wall_ceiling_ticks != 0 && cpu_floor < cpu_ceiling);
    // CNTFRQ is 32 bits. This bound also prevents overflow in the assembly
    // floor conversion even if the caller passes an invalidly large slice.
    assert!(slice_ns != 0 && slice_ns <= u32::MAX as u64);
    unsafe {
        enter_inner(
            context,
            root | (u64::from(asid) << 48),
            true,
            false,
            Some(LateTimer {
                wall_ceiling_ticks,
                cpu_floor,
                cpu_ceiling,
                slice_ns,
            }),
        )
    };
}

/// Enter a protection probe that must fault before executing any FP/SIMD
/// instruction. Its verified immutable code contains no such opcode. The
/// transition leaves both feature controls and the initialized FP/SIMD bank
/// untouched, avoiding architectural access to another context's state.
///
/// # Safety
/// In addition to [`enter`]'s contract, the entered code must be an audited
/// integer-only fault probe whose executable range was checked for FP/SIMD.
pub unsafe fn enter_integer_probe(context: &mut Context, root: u64) {
    // AS=0 in this platform profile. 0x80..0x83 are reserved for the four
    // immutable per-CPU mapping-probe roots and never used by ordinary contexts.
    let asid = 0x80u64 + super::cpu::slot() as u64;
    #[cfg(feature = "software-pan")]
    assert!(root != 0 && root >> 48 == 0 && root.is_multiple_of(4096));
    debug_assert!(asid <= 0xff && root >> 48 == 0);
    unsafe { enter_inner(context, root | (asid << 48), false, false, NO_ENTRY_TIMER) };
}
/// # Safety
/// Called only from a synchronous/IRQ AArch64 lower-EL vector, while enter() is
/// suspended. No Rust reference into the context is live in the user program.
/// Neither this function nor the exception/IRQ path may use FP/SIMD or modify
/// TPIDR_EL0. Enabled live hardware values are saved by user.S after capture returns;
/// integer-only probes do not execute FP/SIMD and leave their context bank untouched.
pub unsafe fn capture(
    regs: &[u64; 31],
    pc: u64,
    status: u64,
    esr: u64,
    far: u64,
    kind: u64,
) -> Option<u64> {
    let slot = super::cpu::slot();
    let p = ACTIVE[slot].load(Ordering::Relaxed);
    if p.is_null() || status & 15 != 0 {
        return None;
    }
    let sp: u64;
    unsafe {
        let context = &mut *p;
        if !INTEGER_ONLY[slot].load(Ordering::Relaxed) {
            asm!("mrs {}, sp_el0",out(reg)sp);
            context.regs.copy_from_slice(regs);
            context.sp = sp;
        }
        context.pc = pc;
        context.status = status;
        context.esr = esr;
        context.far = far;
        context.kind = kind;
    }
    Some(cyxia_user_return as *const () as u64)
}
