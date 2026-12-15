//! A bounded restart receipt after the original wait has ended with no effect.
//!
//! This is saved register data, not another request/lease or replay owner. It
//! is created only by runtime_complete_wait after cancellation has released
//! the original wait and any pipe lease. Unknown/committed/partial I/O never
//! reaches that transition with EINTR. Once the user frame is published, the
//! receipt is removed; nesting and siglongjmp have no private frame chain.
use cyxia_posix::{ImageAbi, signal};

#[derive(Clone, Copy)]
pub(super) struct InterruptedSyscall {
    pc: u64,
    sp: u64,
    number: u64,
    args: [u64; 6],
}
impl InterruptedSyscall {
    pub(super) fn after_no_effect_wait(
        regs: &[u64; 31],
        pc: u64,
        sp: u64,
        esr: u64,
    ) -> Option<Self> {
        let args = regs[..6].try_into().ok()?;
        // Only these native adapters have the cancel/no-effect proof. Other
        // Linux-restartable calls must acquire their own actual completion
        // proof before opting in. In particular no FILE/IPC UNKNOWN is replayed.
        if esr != 0x5600_0000
            || pc < 4
            || !pc.is_multiple_of(4)
            || !matches!(regs[8], 63 | 64 | 98 | 260)
            || !signal::restartable_syscall(ImageAbi::Aarch64, regs[8], args)
        {
            return None;
        }
        Some(Self {
            pc,
            sp,
            number: regs[8],
            args,
        })
    }
    /// Rewrite only the matching interrupted snapshot. Called on the local
    /// frame before copy-out, so a busy copy leaves the stopped context and
    /// receipt intact. A successful frame commit consumes the receipt once.
    pub(super) fn apply(self, regs: &mut [u64; 31], pc: &mut u64, sp: u64) -> bool {
        if *pc != self.pc
            || sp != self.sp
            || regs[8] != self.number
            || regs[0] as i64 != -4
            || regs[1..6] != self.args[1..]
        {
            return false;
        }
        *pc = self.pc - 4;
        regs[..6].copy_from_slice(&self.args);
        true
    }
}
