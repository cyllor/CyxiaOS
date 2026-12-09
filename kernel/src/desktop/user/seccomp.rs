//! Protected Linux syscall-entry seccomp and its bounded control interface.
//!
//! Caller first selects the process's protected Linux personality. Filtering
//! then sees the original number and all six original registers, before ABI
//! rewrites, FD retry validation, filesystem observations or syscall effects.
//! This module implements no native syscall and grants no native capability.
use super::{Errno, FileSystem, GrantLedger, LocalIpc, Runner, UserState};
use crate::process_arch;
use cyxia_posix::{
    ImageAbi, dumpability,
    seccomp::{self, Data, Decision, Instruction},
};

// Linux 6.18 UAPI linux/prctl.h, linux/seccomp.h and the selected ISA's
// asm/unistd*.h. These do not extend or renumber CyxiaOS's native ABI.
const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const SECCOMP_MODE_STRICT: u64 = 1;
const SECCOMP_MODE_FILTER: u64 = 2;
const SECCOMP_SET_MODE_STRICT: u64 = 0;
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_KNOWN_FILTER_FLAGS: u64 = 0x3f;
const SIGSYS: u32 = 31; // Linux AArch64 and x86-64.

fn error(error: seccomp::Error) -> Errno {
    match error {
        seccomp::Error::InvalidProgram => Errno::Inval,
        seccomp::Error::Unsupported => Errno::Opnotsupp,
        seccomp::Error::NoNewPrivileges => Errno::Access,
        seccomp::Error::Capacity => Errno::Nomem,
    }
}

impl Runner {
    fn seccomp_live_threads(&self) -> usize {
        core::iter::once(&self.thread)
            .chain(self.threads.parked.iter())
            .filter(|thread| thread.active)
            .count()
    }

    fn seccomp_single_thread(&self) -> Result<(), Errno> {
        // Linux seccomp is per-thread. This initial Process-owned profile is
        // sound only with one live caller; it does not pretend to perform TSYNC.
        if !self.thread.active || self.seccomp_live_threads() != 1 {
            return Err(Errno::Opnotsupp);
        }
        Ok(())
    }

    /// None authorizes the ordinary Linux dispatch; Some is a terminal result
    /// for this invocation, including ERRNO(0), which skips execution entirely.
    pub(super) fn seccomp_entry(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
    ) -> Option<Result<u64, Errno>> {
        let arch = match process_arch::IMAGE_ABI {
            ImageAbi::Aarch64 => seccomp::AUDIT_ARCH_AARCH64,
            ImageAbi::X86_64 => seccomp::AUDIT_ARCH_X86_64,
        };
        let data = Data {
            nr: self.thread.context.syscall_number() as i32,
            arch,
            instruction_pointer: self.thread.context.pc(),
            args: self.thread.context.arguments(),
        };
        let decision = self.process.seccomp().evaluate(&data);
        if decision == Decision::Allow {
            return None;
        }
        // A denied replay must not leave a stale weak OFD binding on the next
        // unrelated syscall. This local cancellation happens only *after* the
        // policy decision; it neither validates nor touches the denied object.
        self.thread.retry_syscall = false;
        self.thread.retry_descriptor = None;
        match decision {
            Decision::Errno(value) => Some(Ok((-(i64::from(value))) as u64)),
            Decision::KillProcess => {
                // SECCOMP_RET_KILL cannot be caught or blocked as a normal
                // signal. Record SIGSYS for wait, then use the real process
                // termination path that retires roots and releases all owners.
                self.status.exit_signal = SIGSYS;
                self.finish(fs, ledger, ipc, UserState::Exited, 128 + SIGSYS);
                Some(Ok(0))
            }
            Decision::KillThread => {
                // The admitted profile has one thread. Preserve proper thread
                // teardown even if another future profile admits this action.
                if self.seccomp_live_threads() == 1 {
                    self.status.exit_signal = SIGSYS;
                }
                self.thread_exit(fs, ledger, ipc, 128 + SIGSYS);
                Some(Ok(0))
            }
            Decision::Allow => None,
        }
    }

    /// Apply permanent memory-export denial and recognize the protected ABI's
    /// prctl/seccomp controls. Installed filters have already seen the original
    /// invocation; their KILL/ERRNO results take precedence over this dispatch.
    pub(super) fn seccomp_control(&mut self) -> Option<Result<u64, Errno>> {
        let (prctl, seccomp) = match process_arch::IMAGE_ABI {
            ImageAbi::X86_64 => (157, 317),
            ImageAbi::Aarch64 => (167, 277),
        };
        let number = self.thread.context.syscall_number();
        let args = self.thread.context.arguments();
        if dumpability::denied_memory_syscall(process_arch::IMAGE_ABI, number) {
            // No PID lookup, user-pointer access or target observation occurs.
            Some(Err(Errno::Perm))
        } else if number == prctl {
            Some(self.linux_prctl_security(args))
        } else if number == seccomp {
            Some(self.linux_seccomp_control(args))
        } else {
            None
        }
    }

    fn linux_prctl_security(&mut self, [option, a, b, c, d, _]: [u64; 6]) -> Result<u64, Errno> {
        if let Some(result) = dumpability::prctl([option, a, b, c, d, 0]) {
            return result;
        }
        match option {
            PR_SET_NO_NEW_PRIVS => {
                if a != 1 || b != 0 || c != 0 || d != 0 {
                    return Err(Errno::Inval);
                }
                self.seccomp_single_thread()?;
                self.process
                    .seccomp_mut()
                    .set_no_new_privs(a)
                    .map_err(error)?;
                Ok(0)
            }
            PR_GET_NO_NEW_PRIVS => {
                if a != 0 || b != 0 || c != 0 || d != 0 {
                    return Err(Errno::Inval);
                }
                Ok(u64::from(self.process.seccomp().no_new_privs()))
            }
            PR_GET_SECCOMP => Ok(u64::from(self.process.seccomp().mode())),
            PR_SET_SECCOMP => match a {
                SECCOMP_MODE_FILTER => self.install_seccomp_filter(b),
                SECCOMP_MODE_STRICT => Err(Errno::Opnotsupp),
                _ => Err(Errno::Inval),
            },
            // Do not claim process names, capabilities, speculation controls
            // or other unrelated prctl features are implemented.
            _ => Err(Errno::Nosys),
        }
    }

    fn linux_seccomp_control(
        &mut self,
        [operation, flags, program, _, _, _]: [u64; 6],
    ) -> Result<u64, Errno> {
        match operation {
            SECCOMP_SET_MODE_FILTER => {
                if flags & !SECCOMP_KNOWN_FILTER_FLAGS != 0 {
                    return Err(Errno::Inval);
                }
                if flags != 0 {
                    // Includes TSYNC, logging and notification listener flags.
                    return Err(Errno::Opnotsupp);
                }
                self.install_seccomp_filter(program)
            }
            SECCOMP_SET_MODE_STRICT => Err(if flags == 0 {
                Errno::Opnotsupp
            } else {
                Errno::Inval
            }),
            2 | 3 => Err(Errno::Opnotsupp), // ACTION_AVAIL/NOTIF_SIZES not advertised.
            _ => Err(Errno::Inval),
        }
    }

    // Keep 4 KiB staging off the hot syscall dispatch frame. User instructions
    // are copied once, validated as a complete private array, then published.
    #[inline(never)]
    fn install_seccomp_filter(&mut self, address: u64) -> Result<u64, Errno> {
        self.seccomp_single_thread()?;
        if !self.process.seccomp().no_new_privs() {
            return Err(Errno::Access);
        }
        let mut descriptor = [0u8; 16];
        self.copy_from(address, &mut descriptor)?;
        let count = usize::from(u16::from_le_bytes([descriptor[0], descriptor[1]]));
        if count == 0 {
            return Err(Errno::Inval);
        }
        let state = self.process.seccomp();
        if state.filter_count() >= seccomp::MAX_FILTERS
            || count > seccomp::MAX_INSTRUCTIONS - state.instruction_count()
        {
            return Err(Errno::Nomem);
        }
        let pointer = u64::from_le_bytes(descriptor[8..16].try_into().unwrap());
        self.validate(pointer, count * 8, false)?;
        let mut instructions = [Instruction::new(0, 0, 0, 0); seccomp::MAX_INSTRUCTIONS];
        for (index, instruction) in instructions[..count].iter_mut().enumerate() {
            let at = pointer
                .checked_add((index * 8) as u64)
                .ok_or(Errno::Fault)?;
            let mut bytes = [0u8; 8];
            self.copy_from(at, &mut bytes)?;
            *instruction = Instruction::from_le_bytes(bytes);
        }
        self.process
            .seccomp_mut()
            .install(&instructions[..count])
            .map_err(error)?;
        Ok(0)
    }
}
