//! Bounded Linux seccomp state. The syscall owner supplies protected ABI data.
//!
//! This is a restricted, explicit cBPF profile: aligned seccomp-data word loads,
//! scalar/scratch operations, forward branches, and constant returns of ALLOW,
//! ERRNO, KILL_THREAD or KILL_PROCESS. Packet loads, dynamic returns, and actions
//! requiring unimplemented tracing/notification/signal-delivery contracts are
//! rejected at installation. The pinned OpenSSH 10.6p2 filters fit this profile.
//!
//! Installation validates every instruction, both sides of every branch, and
//! definite scratch initialization before publishing a private copy. Filters
//! only accumulate; latest equal-precedence data wins, but a later ALLOW never
//! overrides an older denial. Fork copies this state; exec must retain it.
//!
//! The owner must require one live thread when installing NNP/filter and must
//! reject subsequent thread clones while this process-scoped profile is active.
//! This does not pretend to implement per-thread filters or TSYNC. Filter data
//! must come from protected syscall-entry registers *before* ABI translation.
//! No raw pointer, native privilege, resource owner, allocation or time source
//! belongs to this module. MAX_INSTRUCTIONS is a finite prototype capacity, not
//! a new global kernel resource policy or a claim of Linux's 4096-insn maximum.

pub const MAX_FILTERS: usize = 4;
pub const MAX_INSTRUCTIONS: usize = 512;
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const RET_KILL_THREAD: u32 = 0;
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const RET_ALLOW: u32 = 0x7fff_0000;
const DATA_BYTES: u32 = 64;
const SCRATCH_WORDS: usize = 16;
const EMPTY_INSTRUCTION: Instruction = Instruction::new(0, 0, 0, 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed program or invalid no-new-privileges value: EINVAL.
    InvalidProgram,
    /// Valid wire operation outside this explicit profile: EOPNOTSUPP.
    Unsupported,
    /// No native capability can be inferred from a Linux UID: EACCES.
    NoNewPrivileges,
    /// Per-state finite instruction/filter admission exhausted: ENOMEM.
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    KillProcess,
    KillThread,
    Errno(u16),
    Allow,
}

impl Decision {
    fn from_return(value: u32) -> Self {
        match value & 0xffff_0000 {
            RET_KILL_PROCESS => Self::KillProcess,
            RET_KILL_THREAD => Self::KillThread,
            RET_ERRNO => Self::Errno((value as u16).min(4095)),
            RET_ALLOW => Self::Allow,
            // Unreachable for installed RET K programs. A damaged/unrecognized
            // result must never authorize execution of the pending syscall.
            _ => Self::KillProcess,
        }
    }

    fn precedence(self) -> u8 {
        match self {
            Self::KillProcess => 0,
            Self::KillThread => 1,
            Self::Errno(_) => 2,
            Self::Allow => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Instruction {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl Instruction {
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    pub fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self::new(
            u16::from_le_bytes([bytes[0], bytes[1]]),
            bytes[2],
            bytes[3],
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Data {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl Data {
    fn word(&self, offset: u32) -> Option<u32> {
        if offset & 3 != 0 || offset >= DATA_BYTES {
            return None;
        }
        Some(match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.instruction_pointer as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            _ => {
                let relative = offset - 16;
                (self.args[(relative / 8) as usize] >> ((relative & 4) * 8)) as u32
            }
        })
    }
}

#[derive(Clone)]
pub struct State {
    no_new_privs: bool,
    filters: u8,
    used: u16,
    ends: [u16; MAX_FILTERS],
    instructions: [Instruction; MAX_INSTRUCTIONS],
}

impl State {
    pub const fn new() -> Self {
        Self {
            no_new_privs: false,
            filters: 0,
            used: 0,
            ends: [0; MAX_FILTERS],
            instructions: [EMPTY_INSTRUCTION; MAX_INSTRUCTIONS],
        }
    }

    pub const fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    pub fn set_no_new_privs(&mut self, value: u64) -> Result<(), Error> {
        if value != 1 {
            return Err(Error::InvalidProgram);
        }
        self.no_new_privs = true;
        Ok(())
    }

    pub const fn mode(&self) -> u32 {
        if self.filters == 0 { 0 } else { 2 }
    }

    pub const fn filter_count(&self) -> usize {
        self.filters as usize
    }
    pub const fn instruction_count(&self) -> usize {
        self.used as usize
    }

    /// Caller copies/validates the entire userspace fprog and instruction array
    /// before this call. No reference into user memory survives publication.
    pub fn install(&mut self, program: &[Instruction]) -> Result<(), Error> {
        if !self.no_new_privs {
            return Err(Error::NoNewPrivileges);
        }
        if program.is_empty() {
            return Err(Error::InvalidProgram);
        }
        let count = self.filter_count();
        let start = self.instruction_count();
        if count == MAX_FILTERS || program.len() > MAX_INSTRUCTIONS - start {
            return Err(Error::Capacity);
        }
        validate(program)?;
        let end = start + program.len();
        // Everything fallible precedes this non-interleaved commit. Counts are
        // published after the immutable copy; an error never deletes old policy.
        self.instructions[start..end].copy_from_slice(program);
        self.ends[count] = end as u16;
        self.used = end as u16;
        self.filters += 1;
        Ok(())
    }

    pub fn evaluate(&self, data: &Data) -> Decision {
        let mut decision = Decision::Allow;
        // Newest first: equal-precedence results retain newest filter's data.
        for index in (0..self.filter_count()).rev() {
            let start = if index == 0 {
                0
            } else {
                self.ends[index - 1] as usize
            };
            let end = self.ends[index] as usize;
            let candidate = Decision::from_return(execute(&self.instructions[start..end], data));
            if candidate.precedence() < decision.precedence() {
                decision = candidate;
            }
        }
        decision
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

fn jump_target(pc: usize, offset: u32, length: usize) -> Result<usize, Error> {
    let target = pc
        .checked_add(1)
        .and_then(|n| n.checked_add(offset as usize))
        .filter(|n| *n < length)
        .ok_or(Error::InvalidProgram)?;
    Ok(target)
}

/// This exact opcode set comes from Linux 6.18 UAPI bpf_common.h/filter.h.
/// Word ABS loads address seccomp_data, not networking packet memory. The
/// classic validator's scalar operations have 32-bit wrapping arithmetic.
fn validate(program: &[Instruction]) -> Result<(), Error> {
    let length = program.len();
    if length == 0 || length > MAX_INSTRUCTIONS {
        return Err(Error::InvalidProgram);
    }
    for (pc, instruction) in program.iter().enumerate() {
        let Instruction { code, jt, jf, k } = *instruction;
        match code {
            // LD W IMM, LDX W IMM, LD W LEN, LDX W LEN; TAX, TXA.
            0x00 | 0x01 | 0x80 | 0x81 | 0x07 | 0x87 => {}
            0x20 => {
                // LD W ABS
                if k & 3 != 0 || k >= DATA_BYTES {
                    return Err(Error::InvalidProgram);
                }
            }
            0x60 | 0x61 | 0x02 | 0x03 => {
                // LD/LDX MEM, ST/STX
                if k as usize >= SCRATCH_WORDS {
                    return Err(Error::InvalidProgram);
                }
            }
            // ADD, SUB, MUL, OR, AND, XOR; K and X variants. NEG has no source.
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x44 | 0x4c | 0x54 | 0x5c | 0xa4 | 0xac
            | 0x84 => {}
            0x34 | 0x94 => {
                // DIV/MOD K
                if k == 0 {
                    return Err(Error::InvalidProgram);
                }
            }
            0x3c | 0x9c => {} // DIV/MOD X: zero aborts evaluation with cBPF return 0.
            0x64 | 0x74 => {
                // LSH/RSH K
                if k >= 32 {
                    return Err(Error::InvalidProgram);
                }
            }
            0x6c | 0x7c => {} // LSH/RSH X: 32-bit shift masks the register amount.
            0x05 => {
                jump_target(pc, k, length)?;
            } // JA
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                jump_target(pc, u32::from(jt), length)?;
                jump_target(pc, u32::from(jf), length)?;
            }
            0x06 => {
                // RET K; do not silently accept unsupported signal/tracer actions.
                match k & 0xffff_0000 {
                    RET_KILL_PROCESS | RET_KILL_THREAD | RET_ERRNO | RET_ALLOW => {}
                    _ => return Err(Error::Unsupported),
                }
            }
            _ => return Err(Error::Unsupported),
        }
    }
    if program[length - 1].code != 0x06 {
        return Err(Error::InvalidProgram);
    }

    // Every edge is forward. The program order is a topological order, so one
    // pass computes the intersection of initialized cells on all incoming
    // paths. Separate reachability prevents an unreachable block authorizing
    // an uninitialized load on a reachable path.
    let mut initialized = [u16::MAX; MAX_INSTRUCTIONS];
    let mut reachable = [false; MAX_INSTRUCTIONS];
    initialized[0] = 0;
    reachable[0] = true;
    for (pc, instruction) in program.iter().enumerate() {
        if !reachable[pc] {
            continue;
        }
        let mut mask = initialized[pc];
        match instruction.code {
            0x60 | 0x61 => {
                if mask & (1 << instruction.k) == 0 {
                    return Err(Error::InvalidProgram);
                }
            }
            0x02 | 0x03 => mask |= 1 << instruction.k,
            _ => {}
        }
        let mut edge = |target: usize| {
            initialized[target] &= mask;
            reachable[target] = true;
        };
        match instruction.code {
            0x06 => {}
            0x05 => edge(jump_target(pc, instruction.k, length)?),
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                edge(jump_target(pc, u32::from(instruction.jt), length)?);
                edge(jump_target(pc, u32::from(instruction.jf), length)?);
            }
            _ => edge(jump_target(pc, 0, length)?),
        }
    }
    Ok(())
}

/// At most program.len() instructions execute: validation admits only forward
/// branches. The explicit loop bound also fails closed if an invariant breaks.
fn execute(program: &[Instruction], data: &Data) -> u32 {
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
    let mut scratch = [0u32; SCRATCH_WORDS];
    for _ in 0..program.len() {
        let Some(&instruction) = program.get(pc) else {
            return RET_KILL_PROCESS;
        };
        let k = instruction.k;
        let operand = if instruction.code & 8 != 0 { x } else { k };
        pc += 1;
        match instruction.code {
            0x00 => a = k,
            0x01 => x = k,
            0x80 => a = DATA_BYTES,
            0x81 => x = DATA_BYTES,
            0x20 => {
                let Some(word) = data.word(k) else {
                    return RET_KILL_PROCESS;
                };
                a = word;
            }
            0x60 => a = scratch[k as usize],
            0x61 => x = scratch[k as usize],
            0x02 => scratch[k as usize] = a,
            0x03 => scratch[k as usize] = x,
            0x07 => x = a,
            0x87 => a = x,
            0x04 | 0x0c => a = a.wrapping_add(operand),
            0x14 | 0x1c => a = a.wrapping_sub(operand),
            0x24 | 0x2c => a = a.wrapping_mul(operand),
            0x34 | 0x3c => {
                if operand == 0 {
                    return RET_KILL_THREAD;
                }
                a /= operand;
            }
            0x94 | 0x9c => {
                if operand == 0 {
                    return RET_KILL_THREAD;
                }
                a %= operand;
            }
            0x44 | 0x4c => a |= operand,
            0x54 | 0x5c => a &= operand,
            0xa4 | 0xac => a ^= operand,
            0x64 | 0x6c => a = a.wrapping_shl(operand),
            0x74 | 0x7c => a = a.wrapping_shr(operand),
            0x84 => a = a.wrapping_neg(),
            0x05 => pc += k as usize,
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                let yes = match instruction.code & 0xf0 {
                    0x10 => a == operand,
                    0x20 => a > operand,
                    0x30 => a >= operand,
                    0x40 => a & operand != 0,
                    _ => return RET_KILL_PROCESS,
                };
                pc += usize::from(if yes { instruction.jt } else { instruction.jf });
            }
            0x06 => return k,
            _ => return RET_KILL_PROCESS,
        }
    }
    RET_KILL_PROCESS
}

#[cfg(feature = "lac-gap3-candidate")]
pub mod capability_view;
#[cfg(feature = "lac-gap3-candidate")]
pub mod cold_off;
#[cfg(feature = "lac-gap3-candidate")]
pub mod exhaustion;
#[cfg(all(test, feature = "lac-gap3-candidate"))]
mod negative_controls;

#[cfg(test)]
#[path = "seccomp/openssh_fixture.rs"]
mod openssh_fixture;
#[cfg(test)]
#[path = "seccomp/tests.rs"]
mod tests;
