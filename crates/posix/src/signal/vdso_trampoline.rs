//! AArch64 signal-return instruction and mapping validation (LAC LA-T04).
//!
//! The native AArch64 root owner maps `vdso_image::IMAGE` and uses
//! `SigreturnVdso`, `validate_action` and `handler_return_address`. Mapping,
//! alias/ownership proofs and publication remain in that owner. The legacy
//! `HandlerState` model below is still an isolated candidate; the real native
//! path uses user signal frames, with no private frame chain or nesting cap.
//! Host helper tests alone do not close a native/runtime or Linux L2 gate.
//!
//! Frozen ABI sources (layouts referenced, not copied implementation):
//! - Linux v6.12 arch/arm64/kernel/vdso/sigreturn.S [W21]: when the application
//!   does not supply SA_RESTORER, the handler return address (x30) is the
//!   read-only executable `__kernel_rt_sigreturn` trampoline, exactly
//!   `mov x8, #__NR_rt_sigreturn` followed by `svc #0`. GDB/libgcc/libunwind
//!   recognize signal frames by this exact instruction sequence, so the bytes
//!   are ABI, not an implementation detail.
//! - Linux v6.12 arch/arm64/kernel/vdso/vdso.lds.S: version node LINUX_2.6.39.
//! - `__NR_rt_sigreturn` = 139, matching linux_abi::decode for AArch64.
//!
//! A time-call vDSO fast path may be deferred with a legal syscall fallback;
//! that never removes the need for this signal-return code (LAC §8.2). The
//! minimal image exports only the mandatory sigreturn symbol; no development
//! configuration may substitute a forged vDSO address.
//!
//! EL1 is soft-float/no NEON: FP state moves only as validated frame bytes.
//! The ucontext carries no TLS field; sigreturn preserves the thread's
//! protected TLS base, including legitimate handler updates. This candidate
//! is AArch64-only; x86-64 keeps its existing SA_RESTORER-required frame path.
use super::{
    Action, AltStack, FRAME_BYTES, FrameState, SA_RESTART, SA_RESTORER, SUPPORTED_FLAGS,
    UCONTEXT_OFFSET, decode_frame, frame_stack,
};
use crate::{Errno, ImageAbi};

/// arm64 `__NR_rt_sigreturn` (pinned musl 1.2.6 arch/aarch64/bits/syscall.h.in).
pub const NR_RT_SIGRETURN: u64 = 139;
/// `mov x8, #139` — MOVZ X8, #0x8b, LSL #0.
pub const MOV_X8_SIGRETURN: u32 = 0xd280_1168;
/// `svc #0`.
pub const SVC_ZERO: u32 = 0xd400_0001;
/// The frozen two-instruction sequence, little-endian as mapped.
pub const TRAMPOLINE_BYTES: [u8; 8] = {
    let mov = MOV_X8_SIGRETURN.to_le_bytes();
    let svc = SVC_ZERO.to_le_bytes();
    [
        mov[0], mov[1], mov[2], mov[3], svc[0], svc[1], svc[2], svc[3],
    ]
};
/// The only symbol the minimal signal-return vDSO must export.
pub const SYMBOL_NAME: &str = "__kernel_rt_sigreturn";
/// arm64 vDSO version node (vdso.lds.S).
pub const VERSION_NAME: &str = "LINUX_2.6.39";
/// Symbol offset within the minimal candidate image.
pub const SYMBOL_OFFSET: u64 = 0;

pub const PAGE_BYTES: u64 = 4096;
/// Bounded minimal image; the loader may map more, never less than one page.
pub const MAX_VDSO_PAGES: u64 = 4;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
const USER_LIMIT: u64 = 1 << 48;

/// Resolve a symbol in the original raw-instruction helper model (offset 0).
/// Production ELF consumers resolve the dynamic symbol in vdso_image::IMAGE,
/// whose CODE_OFFSET is deliberately distinct. Unknown names/versions fail.
pub fn symbol_offset(name: &str, version: &str) -> Result<u64, Errno> {
    if name == SYMBOL_NAME && version == VERSION_NAME {
        Ok(SYMBOL_OFFSET)
    } else {
        Err(Errno::Noent)
    }
}

/// Verify the exact frozen instruction sequence. Any other bytes (including a
/// same-length rewrite) are not the ABI trampoline and must not be used as a
/// handler return address or recognized as a signal frame.
pub fn verify_instructions(bytes: &[u8]) -> Result<(), Errno> {
    if bytes == TRAMPOLINE_BYTES {
        Ok(())
    } else {
        Err(Errno::Inval)
    }
}

/// A validated read-only executable mapping holding the sigreturn trampoline.
/// The image bytes are supplied by the trusted loader; this type only admits
/// them when protection, bounds and the frozen sequence all agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigreturnVdso {
    base: u64,
    offset: u64,
}
impl SigreturnVdso {
    pub fn new(base: u64, len: u64, prot: u32, offset: u64, image: &[u8]) -> Result<Self, Errno> {
        let end = base.checked_add(len).ok_or(Errno::Inval)?;
        let code_end = offset
            .checked_add(TRAMPOLINE_BYTES.len() as u64)
            .ok_or(Errno::Inval)?;
        if base == 0
            || !base.is_multiple_of(PAGE_BYTES)
            || end > USER_LIMIT
            || len == 0
            || !len.is_multiple_of(PAGE_BYTES)
            || len > MAX_VDSO_PAGES * PAGE_BYTES
            || prot != PROT_READ | PROT_EXEC
            || !offset.is_multiple_of(4)
            || code_end > len
            || image.len() < code_end as usize
        {
            return Err(Errno::Inval);
        }
        verify_instructions(&image[offset as usize..code_end as usize])?;
        Ok(Self { base, offset })
    }
    /// The handler return address when SA_RESTORER is absent.
    pub fn address(&self) -> u64 {
        self.base + self.offset
    }
    /// Unwind signal-frame recognition: the return PC lies inside the frozen
    /// two-instruction sequence. The frame-pointer record (x29/x30) sits
    /// immediately above rt_sigframe, and the unwinder reads registers from
    /// the ucontext (.cfi_signal_frame), not from ordinary CFA rules.
    pub fn is_signal_frame(&self, pc: u64) -> bool {
        let start = self.address();
        pc >= start && pc < start + TRAMPOLINE_BYTES.len() as u64 && pc.is_multiple_of(4)
    }
}

/// Disposition validation admitting the mapped arm64 SA_RESTORER-less path.
/// The default `Action::validate` is unchanged and still requires SA_RESTORER;
/// only a caller that has actually mapped a validated vDSO may use this form.
/// x86-64 keeps requiring SA_RESTORER, and a missing vDSO is never papered over.
pub fn validate_action(
    action: &Action,
    abi: ImageAbi,
    vdso: Option<&SigreturnVdso>,
) -> Result<(), Errno> {
    if action.flags & !(SUPPORTED_FLAGS | SA_RESTART) != 0 {
        return Err(Errno::Inval);
    }
    if action.handler > 1 {
        if !super::user_pc_for(action.handler, abi) {
            return Err(Errno::Inval);
        }
        if action.flags & SA_RESTORER != 0 {
            if !super::user_pc_for(action.restorer, abi) {
                return Err(Errno::Inval);
            }
        } else if abi != ImageAbi::Aarch64 || vdso.is_none() {
            return Err(Errno::Inval);
        }
    }
    Ok(())
}

/// The address the handler returns to: the validated SA_RESTORER when present,
/// otherwise the frozen vDSO trampoline. SIG_DFL/SIG_IGN have no return address.
pub fn handler_return_address(
    action: &Action,
    abi: ImageAbi,
    vdso: Option<&SigreturnVdso>,
) -> Result<u64, Errno> {
    validate_action(action, abi, vdso)?;
    if action.handler <= 1 {
        return Err(Errno::Inval);
    }
    if action.flags & SA_RESTORER != 0 {
        Ok(action.restorer)
    } else {
        Ok(vdso.ok_or(Errno::Inval)?.address())
    }
}

/// Bounded nesting record. User stack capacity already bounds real nesting;
/// this second bound fails closed instead of growing a private allocation.
pub const MAX_SIGNAL_DEPTH: usize = 16;

/// Everything rt_sigreturn may restore, validated before any commit. TLS is
/// the thread's protected value, never a frame field; FP state is the bounded
/// FPSIMD record already checked by decode_frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestorePlan {
    pub state: FrameState,
    pub mask: u64,
    pub altstack: AltStack,
    pub tls: u64,
}

/// Per-thread signal-frame bookkeeping for the candidate sigreturn path.
/// AArch64-only: frames are 16-byte aligned and FRAME_BYTES long. The kernel
/// delivery path records each published frame here; rt_sigreturn must return
/// from exactly the innermost one, so a forged or skipped frame fails closed.
pub struct HandlerState {
    tls: u64,
    altstack: AltStack,
    frames: [u64; MAX_SIGNAL_DEPTH],
    depth: usize,
}
impl HandlerState {
    pub fn new(tls: u64) -> Self {
        Self {
            tls,
            altstack: AltStack::DISABLED,
            frames: [0; MAX_SIGNAL_DEPTH],
            depth: 0,
        }
    }
    pub fn tls(&self) -> u64 {
        self.tls
    }
    /// A legitimate handler TLS update (arch_prctl-style); sigreturn keeps it.
    pub fn set_tls(&mut self, tls: u64) {
        self.tls = tls;
    }
    pub fn altstack(&self) -> AltStack {
        self.altstack
    }
    pub fn depth(&self) -> usize {
        self.depth
    }
    /// Installing a different descriptor while executing on the current
    /// alternate stack is rejected, matching do_sigaltstack's on-stack rule.
    pub fn set_altstack(&mut self, stack: AltStack, sp: u64) -> Result<(), Errno> {
        if self.altstack.contains(sp) && stack != self.altstack {
            return Err(Errno::Perm);
        }
        self.altstack = stack;
        Ok(())
    }
    /// Record a fully published frame. Alignment, user bounds and the bounded
    /// depth are checked before the record grows; nothing is pushed on error.
    pub fn enter(&mut self, frame_addr: u64) -> Result<(), Errno> {
        if frame_addr == 0
            || !frame_addr.is_multiple_of(16)
            || frame_addr >= USER_LIMIT
            || frame_addr
                .checked_add(FRAME_BYTES as u64)
                .is_none_or(|end| end > USER_LIMIT)
        {
            return Err(Errno::Inval);
        }
        if self.depth == MAX_SIGNAL_DEPTH {
            return Err(Errno::Fault);
        }
        self.frames[self.depth] = frame_addr;
        self.depth += 1;
        Ok(())
    }
    /// rt_sigreturn candidate: validate the whole frame and its consistency
    /// with the innermost recorded frame before committing anything. On any
    /// error the depth, alternate stack and TLS are untouched (fail closed).
    pub fn sigreturn(
        &mut self,
        bytes: &[u8; FRAME_BYTES],
        frame_addr: u64,
    ) -> Result<RestorePlan, Errno> {
        if self.depth == 0 || self.frames[self.depth - 1] != frame_addr {
            return Err(Errno::Inval);
        }
        let (state, mask) = decode_frame(bytes)?;
        let altstack = frame_stack(bytes)?;
        let ss_flags = u32::from_le_bytes(
            bytes[UCONTEXT_OFFSET + 24..UCONTEXT_OFFSET + 28]
                .try_into()
                .unwrap(),
        );
        // A forged SS_ONSTACK claim (interrupted SP outside the descriptor)
        // and disabling/switching the stack the restored SP stands on are
        // both rejected. SS_ONSTACK is otherwise recomputed from the SP.
        if (ss_flags == 1 && !altstack.contains(state.sp))
            || (self.altstack.contains(state.sp) && altstack != self.altstack)
        {
            return Err(Errno::Inval);
        }
        let plan = RestorePlan {
            state,
            mask,
            altstack,
            tls: self.tls,
        };
        self.depth -= 1;
        self.altstack = altstack;
        Ok(plan)
    }
}

/// Deferred pthread cancellation, unwind and thread-exit contract. Async
/// cancellation is not modeled; a cancellation point is the only place a
/// pending request may start unwinding. TLS stays valid through the whole
/// unwind and destructor pass; it is released only after both complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Running,
    Unwinding,
    Unwound,
    Exited,
}

/// How the forced unwinder must treat a frame it is about to pop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindFrame {
    /// Return PC is the frozen trampoline: registers come from the ucontext.
    Signal,
    /// Ordinary frame with its own CFI (including libc SA_RESTORER stubs,
    /// which carry their own unwind info outside this minimal candidate).
    Normal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitPlan {
    /// TLS base, valid until the destructor pass completes.
    pub tls: u64,
    pub destructors_after_unwind: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cancellation {
    enabled: bool,
    pending: bool,
    phase: Phase,
}
impl Default for Cancellation {
    fn default() -> Self {
        Self::new()
    }
}
impl Cancellation {
    /// pthread default: cancellation enabled, nothing pending.
    pub fn new() -> Self {
        Self {
            enabled: true,
            pending: false,
            phase: Phase::Running,
        }
    }
    /// pthread_cancel: record the request; delivery waits for a point.
    pub fn request(&mut self) {
        self.pending = true;
    }
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }
    pub fn pending(&self) -> bool {
        self.pending
    }
    pub fn unwinding(&self) -> bool {
        self.phase == Phase::Unwinding
    }
    /// A cancellation point starts the forced unwind only when a request is
    /// pending and enabled. Re-entering a point mid-unwind or after exit is
    /// rejected instead of restarting or duplicating the unwind.
    pub fn cancellation_point(&mut self) -> Result<bool, Errno> {
        if self.phase != Phase::Running {
            return Err(Errno::Inval);
        }
        if self.pending && self.enabled {
            self.phase = Phase::Unwinding;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    /// Classify one frame during the forced unwind. A return PC that is not a
    /// valid user instruction address (kernel address, zero, misaligned) is a
    /// forged frame: the unwind aborts fail closed instead of guessing.
    pub fn unwind_frame(
        &mut self,
        return_pc: u64,
        vdso: Option<&SigreturnVdso>,
    ) -> Result<UnwindFrame, Errno> {
        if self.phase != Phase::Unwinding {
            return Err(Errno::Inval);
        }
        if !super::user_pc_for(return_pc, ImageAbi::Aarch64) {
            return Err(Errno::Inval);
        }
        Ok(if vdso.is_some_and(|v| v.is_signal_frame(return_pc)) {
            UnwindFrame::Signal
        } else {
            UnwindFrame::Normal
        })
    }
    pub fn finish_unwind(&mut self) -> Result<(), Errno> {
        if self.phase != Phase::Unwinding {
            return Err(Errno::Inval);
        }
        self.phase = Phase::Unwound;
        Ok(())
    }
    /// Thread exit. Exiting mid-unwind or twice is rejected; active signal
    /// frames do not block exit because they die with the thread's stack.
    pub fn exit(&mut self, tls: u64) -> Result<ExitPlan, Errno> {
        let destructors_after_unwind = match self.phase {
            Phase::Running => false,
            Phase::Unwound => true,
            Phase::Unwinding | Phase::Exited => return Err(Errno::Inval),
        };
        self.phase = Phase::Exited;
        Ok(ExitPlan {
            tls,
            destructors_after_unwind,
        })
    }
}

const _: () = {
    assert!(NR_RT_SIGRETURN == 139);
    assert!(TRAMPOLINE_BYTES.len() == 8);
    assert!(SYMBOL_OFFSET == 0);
    assert!(MAX_SIGNAL_DEPTH > 0);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_abi;
    use crate::signal::{Actions, Info, MINSIGSTKSZ, Signals, encode_frame, set_frame_stack};

    const VDSO_BASE: u64 = 0x0200_0000;
    const FRAME: u64 = 0x0300_6000;
    const TLS: u64 = 0x0500_1000;
    const NORMAL_SP: u64 = 0x0300_8000;

    fn vdso() -> SigreturnVdso {
        SigreturnVdso::new(
            VDSO_BASE,
            PAGE_BYTES,
            PROT_READ | PROT_EXEC,
            SYMBOL_OFFSET,
            &TRAMPOLINE_BYTES,
        )
        .unwrap()
    }
    fn action(flags: u64) -> Action {
        Action {
            handler: 0x0100_1000,
            restorer: 0x0100_2000,
            flags: flags | SA_RESTORER,
            mask: 0,
        }
    }
    fn state() -> FrameState {
        let mut state = FrameState {
            pc: 0x0100_3000,
            sp: NORMAL_SP,
            pstate: 0xa000_0000,
            fpcr: 0x40_0000,
            fpsr: 0x800_0001,
            fault_address: 0x12345,
            ..FrameState::EMPTY
        };
        for (i, reg) in state.regs.iter_mut().enumerate() {
            *reg = 0x100 + i as u64;
        }
        for (i, reg) in state.simd.iter_mut().enumerate() {
            *reg = [i as u64, !(i as u64)];
        }
        state
    }
    fn frame_with(sp: u64, mask: u64, stack: AltStack) -> [u8; FRAME_BYTES] {
        let mut interrupted = state();
        interrupted.sp = sp;
        let mut bytes = [0; FRAME_BYTES];
        encode_frame(&mut bytes, &interrupted, mask, 11, Info::EMPTY).unwrap();
        set_frame_stack(&mut bytes, stack, sp);
        bytes
    }
    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn altstack() -> AltStack {
        AltStack {
            base: 0x0400_0000,
            size: 32768,
        }
    }

    #[test]
    fn trampoline_is_the_frozen_instruction_sequence_and_syscall_number() {
        assert_eq!(
            TRAMPOLINE_BYTES,
            [0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4]
        );
        assert_eq!(verify_instructions(&TRAMPOLINE_BYTES), Ok(()));
        for i in 0..8 {
            let mut forged = TRAMPOLINE_BYTES;
            forged[i] ^= 0xff;
            assert_eq!(verify_instructions(&forged), Err(Errno::Inval));
        }
        assert_eq!(
            verify_instructions(&TRAMPOLINE_BYTES[..7]),
            Err(Errno::Inval)
        );
        assert_eq!(verify_instructions(&[]), Err(Errno::Inval));
        assert_eq!(
            linux_abi::decode(ImageAbi::Aarch64, NR_RT_SIGRETURN, [0; 6])
                .unwrap()
                .call,
            linux_abi::Call::RtSigreturn
        );
        assert_eq!(
            linux_abi::decode(ImageAbi::X86_64, 15, [0; 6])
                .unwrap()
                .call,
            linux_abi::Call::RtSigreturn
        );
    }

    #[test]
    fn minimal_vdso_exports_only_the_frozen_symbol_and_version() {
        assert_eq!(symbol_offset(SYMBOL_NAME, VERSION_NAME), Ok(SYMBOL_OFFSET));
        for (name, version) in [
            ("__kernel_sigreturn", VERSION_NAME),
            (SYMBOL_NAME, "LINUX_2.6"),
            (SYMBOL_NAME, ""),
            ("", VERSION_NAME),
            ("__kernel_clock_gettime", VERSION_NAME),
        ] {
            assert_eq!(symbol_offset(name, version), Err(Errno::Noent));
        }
    }

    #[test]
    fn vdso_mapping_must_be_read_only_executable_bounded_and_genuine() {
        let image = TRAMPOLINE_BYTES;
        assert_eq!(vdso().address(), VDSO_BASE + SYMBOL_OFFSET);
        for prot in [0, PROT_READ, PROT_READ | PROT_WRITE, PROT_EXEC, 7] {
            assert_eq!(
                SigreturnVdso::new(VDSO_BASE, PAGE_BYTES, prot, 0, &image),
                Err(Errno::Inval),
                "prot={prot}"
            );
        }
        for (base, len) in [
            (0, PAGE_BYTES),
            (VDSO_BASE + 4, PAGE_BYTES),
            (1 << 48, PAGE_BYTES),
            (VDSO_BASE, 0),
            (VDSO_BASE, PAGE_BYTES + 1),
            (VDSO_BASE, (MAX_VDSO_PAGES + 1) * PAGE_BYTES),
            ((1 << 48) - PAGE_BYTES, 2 * PAGE_BYTES),
        ] {
            assert_eq!(
                SigreturnVdso::new(base, len, PROT_READ | PROT_EXEC, 0, &image),
                Err(Errno::Inval),
                "base={base} len={len}"
            );
        }
        for offset in [2, PAGE_BYTES, u64::MAX] {
            assert_eq!(
                SigreturnVdso::new(VDSO_BASE, PAGE_BYTES, PROT_READ | PROT_EXEC, offset, &image),
                Err(Errno::Inval),
                "offset={offset}"
            );
        }
        assert_eq!(
            SigreturnVdso::new(VDSO_BASE, PAGE_BYTES, PROT_READ | PROT_EXEC, 0, &image[..7]),
            Err(Errno::Inval)
        );
        let mut forged = image;
        forged[4..].copy_from_slice(&0xd503_201fu32.to_le_bytes()); // nop instead of svc
        assert_eq!(
            SigreturnVdso::new(VDSO_BASE, PAGE_BYTES, PROT_READ | PROT_EXEC, 0, &forged),
            Err(Errno::Inval)
        );
        let mut shifted = [0u8; 12];
        shifted[4..].copy_from_slice(&image);
        let v =
            SigreturnVdso::new(VDSO_BASE, PAGE_BYTES, PROT_READ | PROT_EXEC, 4, &shifted).unwrap();
        assert_eq!(v.address(), VDSO_BASE + 4);
    }

    #[test]
    fn sa_restorer_less_arm64_action_returns_to_the_vdso_trampoline() {
        let v = vdso();
        let mut restorer_less = action(0);
        restorer_less.flags &= !SA_RESTORER;
        assert_eq!(
            validate_action(&restorer_less, ImageAbi::Aarch64, Some(&v)),
            Ok(())
        );
        assert_eq!(
            handler_return_address(&restorer_less, ImageAbi::Aarch64, Some(&v)),
            Ok(v.address())
        );
        // No mapped vDSO: fail closed, never a fabricated return address.
        assert_eq!(
            validate_action(&restorer_less, ImageAbi::Aarch64, None),
            Err(Errno::Inval)
        );
        assert_eq!(
            handler_return_address(&restorer_less, ImageAbi::Aarch64, None),
            Err(Errno::Inval)
        );
        // x86-64 keeps requiring SA_RESTORER even with a vDSO present.
        assert_eq!(
            validate_action(&restorer_less, ImageAbi::X86_64, Some(&v)),
            Err(Errno::Inval)
        );
        // A supplied restorer still wins and is still validated.
        assert_eq!(
            handler_return_address(&action(0), ImageAbi::Aarch64, Some(&v)),
            Ok(0x0100_2000)
        );
        for handler in [0, 1] {
            let disposition = Action {
                handler,
                ..Action::DEFAULT
            };
            assert_eq!(
                handler_return_address(&disposition, ImageAbi::Aarch64, Some(&v)),
                Err(Errno::Inval)
            );
        }
        // Default closure regression: the shipped validator is unchanged.
        assert_eq!(restorer_less.validate(), Err(Errno::Inval));
        assert_eq!(action(0).validate(), Ok(()));
    }

    #[test]
    fn forged_restorers_and_unsupported_flags_are_rejected() {
        let v = vdso();
        for restorer in [0, 3, 1 << 48, 0xffff_0000_0000_0000] {
            let a = Action {
                restorer,
                ..action(0)
            };
            assert_eq!(
                validate_action(&a, ImageAbi::Aarch64, Some(&v)),
                Err(Errno::Inval),
                "restorer={restorer}"
            );
            assert_eq!(
                handler_return_address(&a, ImageAbi::Aarch64, Some(&v)),
                Err(Errno::Inval)
            );
        }
        for restorer in [0, 4095, 0x0000_8000_0000_0000] {
            let a = Action {
                restorer,
                ..action(0)
            };
            assert_eq!(
                validate_action(&a, ImageAbi::X86_64, None),
                Err(Errno::Inval)
            );
        }
        for flags in [2, 1u64 << 63] {
            assert_eq!(
                validate_action(&action(flags), ImageAbi::Aarch64, Some(&v)),
                Err(Errno::Inval)
            );
        }
    }

    #[test]
    fn sigreturn_restores_the_validated_frame_mask_fp_and_protected_tls() {
        let stack = altstack();
        let mut h = HandlerState::new(TLS);
        let bytes = frame_with(NORMAL_SP, (1 << 10) | (1 << 8) | (1 << 18), stack);
        h.enter(FRAME).unwrap();
        let plan = h.sigreturn(&bytes, FRAME).unwrap();
        assert_eq!(plan.state, state());
        assert_eq!(plan.mask, 1 << 10);
        assert_eq!(plan.altstack, stack);
        assert_eq!(plan.tls, TLS);
        assert_eq!(h.depth(), 0);
        assert_eq!(h.altstack(), stack);
        // FP state is the bounded FPSIMD record, moved as bytes only.
        assert_eq!(plan.state.simd, state().simd);
        assert_eq!((plan.state.fpsr, plan.state.fpcr), (0x800_0001, 0x40_0000));
    }

    #[test]
    fn sigreturn_requires_the_innermost_recorded_frame_and_never_mutates_on_error() {
        let bytes = frame_with(NORMAL_SP, 0, AltStack::DISABLED);
        let mut h = HandlerState::new(TLS);
        // rt_sigreturn outside any handler is a forged return.
        assert_eq!(h.sigreturn(&bytes, FRAME), Err(Errno::Inval));
        h.enter(FRAME).unwrap();
        assert_eq!(h.sigreturn(&bytes, FRAME + 16), Err(Errno::Inval));
        assert_eq!(h.sigreturn(&bytes, 0), Err(Errno::Inval));
        assert_eq!(h.depth(), 1);
        assert_eq!(h.altstack(), AltStack::DISABLED);
        assert_eq!(h.tls(), TLS);
        assert!(h.sigreturn(&bytes, FRAME).is_ok());
        assert_eq!(h.sigreturn(&bytes, FRAME), Err(Errno::Inval));
    }

    #[test]
    fn nested_sigreturn_restores_each_saved_mask_in_order() {
        let stack = altstack();
        let mut h = HandlerState::new(TLS);
        h.set_altstack(stack, NORMAL_SP).unwrap();
        let outer = frame_with(NORMAL_SP, 1 << 10, stack);
        let outer_frame = stack.frame_address(NORMAL_SP, true).unwrap();
        h.enter(outer_frame).unwrap();
        // The inner signal interrupts the outer handler running on the
        // alternate stack; its frame saves the outer handler's mask.
        let inner_sp = outer_frame;
        let inner = frame_with(inner_sp, (1 << 10) | (1 << 11), stack);
        let inner_frame = stack.frame_address(inner_sp, true).unwrap();
        h.enter(inner_frame).unwrap();
        // Skipping the inner frame to return straight to the outer one is
        // rejected; the LIFO order is enforced, not guessed.
        assert_eq!(h.sigreturn(&outer, outer_frame), Err(Errno::Inval));
        assert_eq!(h.depth(), 2);
        let first = h.sigreturn(&inner, inner_frame).unwrap();
        assert_eq!(first.mask, (1 << 10) | (1 << 11));
        assert_eq!(first.altstack, stack);
        assert_eq!(h.depth(), 1);
        let second = h.sigreturn(&outer, outer_frame).unwrap();
        assert_eq!(second.mask, 1 << 10);
        assert_eq!(h.depth(), 0);
    }

    #[test]
    fn altstack_return_consistency_errors_fail_closed() {
        let stack = altstack();
        let on_stack = stack.base + 16 * 1024;
        let mut h = HandlerState::new(TLS);
        h.set_altstack(stack, NORMAL_SP).unwrap();
        h.enter(FRAME).unwrap();
        // Forged SS_ONSTACK: the interrupted SP is outside the descriptor.
        let mut forged = frame_with(NORMAL_SP, 0, stack);
        put32(&mut forged, UCONTEXT_OFFSET + 24, 1);
        assert_eq!(h.sigreturn(&forged, FRAME), Err(Errno::Inval));
        // Disabling or switching the stack the restored SP stands on.
        let disabled = frame_with(on_stack, 0, AltStack::DISABLED);
        assert_eq!(h.sigreturn(&disabled, FRAME), Err(Errno::Inval));
        let other = AltStack {
            base: 0x0500_0000,
            size: 32768,
        };
        let switched = frame_with(on_stack, 0, other);
        assert_eq!(h.sigreturn(&switched, FRAME), Err(Errno::Inval));
        assert_eq!(h.depth(), 1);
        assert_eq!(h.altstack(), stack);
        // Returning onto the same alternate stack is the legitimate case.
        let consistent = frame_with(on_stack, 0, stack);
        assert!(h.sigreturn(&consistent, FRAME).is_ok());
        // Changing the descriptor while executing on it is rejected.
        h.set_altstack(stack, NORMAL_SP).unwrap();
        assert_eq!(
            h.set_altstack(AltStack::DISABLED, on_stack),
            Err(Errno::Perm)
        );
        assert_eq!(h.set_altstack(other, on_stack), Err(Errno::Perm));
        assert_eq!(h.set_altstack(other, NORMAL_SP), Ok(()));
    }

    #[test]
    fn frame_bounds_nesting_depth_and_altstack_overflow_fail_closed() {
        for sp in [0, FRAME_BYTES as u64 - 1, u64::MAX] {
            assert_eq!(crate::signal::frame_address(sp), Err(Errno::Fault));
        }
        let small = AltStack {
            base: 0x0400_0000,
            size: MINSIGSTKSZ,
        };
        let first = small.frame_address(NORMAL_SP, true).unwrap();
        // A second nested frame no longer fits the bounded alternate stack.
        assert_eq!(small.frame_address(first, true), Err(Errno::Fault));
        let mut h = HandlerState::new(TLS);
        for i in 0..MAX_SIGNAL_DEPTH {
            h.enter(FRAME + i as u64 * 16).unwrap();
        }
        assert_eq!(
            h.enter(FRAME + MAX_SIGNAL_DEPTH as u64 * 16),
            Err(Errno::Fault)
        );
        assert_eq!(h.depth(), MAX_SIGNAL_DEPTH);
        for bad in [0, FRAME + 8, 1 << 48, u64::MAX - 16] {
            assert_eq!(HandlerState::new(TLS).enter(bad), Err(Errno::Inval));
        }
    }

    #[test]
    fn bad_signal_frames_are_rejected_without_committing_any_state() {
        let original = frame_with(NORMAL_SP, 0, AltStack::DISABLED);
        let mut h = HandlerState::new(TLS);
        h.enter(FRAME).unwrap();
        for (offset, value) in [
            (592, 0u64),                  // FPSIMD magic
            (1120, 1),                    // reserved extension bytes
            (576, 0x80),                  // privileged PSTATE bit
            (568, 0xffff_0000_0000_0000), // kernel PC
            (560, 1),                     // misaligned SP
            (128, 1),                     // ucontext flags
        ] {
            let mut bytes = original;
            put64(&mut bytes, offset, value);
            assert_eq!(
                h.sigreturn(&bytes, FRAME),
                Err(Errno::Inval),
                "offset={offset}"
            );
            assert_eq!(h.depth(), 1);
            assert_eq!(h.altstack(), AltStack::DISABLED);
            assert_eq!(h.tls(), TLS);
        }
    }

    #[test]
    fn unblockable_signals_stay_unblockable_through_sigreturn() {
        let bytes = frame_with(NORMAL_SP, u64::MAX, AltStack::DISABLED);
        let mut h = HandlerState::new(TLS);
        h.enter(FRAME).unwrap();
        let plan = h.sigreturn(&bytes, FRAME).unwrap();
        assert_eq!(plan.mask, !super::super::UNBLOCKABLE);
    }

    #[test]
    fn tls_is_preserved_including_legitimate_handler_updates() {
        let bytes = frame_with(NORMAL_SP, 0, AltStack::DISABLED);
        let mut h = HandlerState::new(TLS);
        h.enter(FRAME).unwrap();
        h.set_tls(TLS + 0x100);
        let plan = h.sigreturn(&bytes, FRAME).unwrap();
        assert_eq!(plan.tls, TLS + 0x100);
        assert_eq!(h.tls(), TLS + 0x100);
        // The frame bytes carry no TLS authority: a different interrupted
        // register bank restores the same protected TLS base.
        let mut other = state();
        other.regs = [0xfeed; 31];
        let mut bytes2 = [0; FRAME_BYTES];
        encode_frame(&mut bytes2, &other, 0, 11, Info::EMPTY).unwrap();
        let mut h2 = HandlerState::new(0x0600_0000);
        h2.enter(FRAME).unwrap();
        assert_eq!(h2.sigreturn(&bytes2, FRAME).unwrap().tls, 0x0600_0000);
    }

    #[test]
    fn unwind_recognizes_only_pcs_inside_the_frozen_trampoline() {
        let v = vdso();
        let start = v.address();
        assert!(v.is_signal_frame(start));
        assert!(v.is_signal_frame(start + 4));
        for pc in [0, start - 4, start + 1, start + 8, start + 4096] {
            assert!(!v.is_signal_frame(pc), "pc={pc}");
        }
    }

    #[test]
    fn cancellation_unwinds_through_signal_frames_and_exits_in_order() {
        let v = vdso();
        let mut c = Cancellation::new();
        assert!(!c.cancellation_point().unwrap());
        c.request();
        assert!(c.pending());
        c.set_enabled(false);
        assert!(!c.cancellation_point().unwrap());
        c.set_enabled(true);
        assert!(c.cancellation_point().unwrap());
        assert!(c.unwinding());
        // Re-entering a cancellation point mid-unwind is rejected.
        assert_eq!(c.cancellation_point(), Err(Errno::Inval));
        assert_eq!(
            c.unwind_frame(v.address(), Some(&v)),
            Ok(UnwindFrame::Signal)
        );
        assert_eq!(
            c.unwind_frame(v.address() + 4, Some(&v)),
            Ok(UnwindFrame::Signal)
        );
        assert_eq!(
            c.unwind_frame(0x0100_1000, Some(&v)),
            Ok(UnwindFrame::Normal)
        );
        assert_eq!(c.unwind_frame(0x0100_1000, None), Ok(UnwindFrame::Normal));
        for forged in [0, 3, 0xffff_0000_0000_0000] {
            assert_eq!(c.unwind_frame(forged, Some(&v)), Err(Errno::Inval));
        }
        // Exiting mid-unwind is rejected; TLS must survive the whole unwind.
        assert_eq!(c.exit(TLS), Err(Errno::Inval));
        c.finish_unwind().unwrap();
        assert_eq!(c.finish_unwind(), Err(Errno::Inval));
        let plan = c.exit(TLS).unwrap();
        assert_eq!(plan.tls, TLS);
        assert!(plan.destructors_after_unwind);
        assert_eq!(c.exit(TLS), Err(Errno::Inval));
        assert_eq!(c.unwind_frame(v.address(), Some(&v)), Err(Errno::Inval));
    }

    #[test]
    fn thread_exit_keeps_tls_valid_and_discards_active_signal_frames() {
        let mut c = Cancellation::new();
        let mut h = HandlerState::new(TLS);
        h.enter(FRAME).unwrap();
        assert_eq!(h.depth(), 1);
        // Active frames die with the thread; exit does not wait for sigreturn.
        let plan = c.exit(h.tls()).unwrap();
        assert_eq!(plan.tls, TLS);
        assert!(!plan.destructors_after_unwind);
        assert_eq!(c.exit(TLS), Err(Errno::Inval));
    }

    #[test]
    fn encode_sigpending_rejects_noncanonical_sizes_and_keeps_existing_behavior() {
        let actions = Actions::new();
        let mut thread = Signals::new();
        let mut process = Signals::new();
        thread.set_mask((1 << 12) | (1 << 13));
        thread.raise(&actions, 13, Info::EMPTY, false).unwrap();
        thread.raise(&actions, 15, Info::EMPTY, false).unwrap();
        process.raise(&actions, 14, Info::EMPTY, false).unwrap();
        for size in [0, 1, 4, 7, 9, 16, 64, u64::MAX] {
            assert_eq!(
                linux_abi::encode_sigpending(&thread, &process, size),
                Err(Errno::Inval),
                "size={size}"
            );
        }
        // Blocked thread pending (13) plus blocked shared pending (14);
        // unblocked 15 is excluded and neither queue is consumed.
        assert_eq!(
            linux_abi::encode_sigpending(&thread, &process, 8),
            Ok(((1u64 << 12) | (1u64 << 13)).to_le_bytes())
        );
        assert_eq!(thread.pending(), (1 << 12) | (1 << 14));
        assert_eq!(process.pending(), 1 << 13);
    }
}
