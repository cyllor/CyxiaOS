use super::*;

// gap3 L10 CANDIDATE modules (LA-T10/T11/T12). Mounted test-only so the default
// build closure is unchanged. Promotion to production (opt-in feature-gated
// `pub mod` under seccomp) is a declared serial point in the lane report.
#[path = "capability_view.rs"]
mod capability_view;
#[path = "cold_off.rs"]
mod cold_off;
#[path = "exhaustion.rs"]
mod exhaustion;
#[path = "negative_controls.rs"]
mod negative_controls;

const LD_ABS: u16 = 0x20;
const LD_IMM: u16 = 0;
const LDX_IMM: u16 = 1;
const LD_MEM: u16 = 0x60;
const LDX_MEM: u16 = 0x61;
const ST: u16 = 2;
const STX: u16 = 3;
const JEQ: u16 = 0x15;
const JA: u16 = 5;
const RET: u16 = 6;

fn data(nr: i32) -> Data {
    Data {
        nr,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0x1020_3040_5060_7080,
        args: [0; 6],
    }
}

fn state(program: &[Instruction]) -> State {
    let mut state = State::new();
    state.set_no_new_privs(1).unwrap();
    state.install(program).unwrap();
    state
}

fn deny(nr: u32, error: u32) -> [Instruction; 4] {
    [
        Instruction::new(LD_ABS, 0, 0, 0),
        Instruction::new(JEQ, 0, 1, nr),
        Instruction::new(RET, 0, 0, RET_ERRNO | error),
        Instruction::new(RET, 0, 0, RET_ALLOW),
    ]
}

#[test]
fn nnp_is_irreversible_and_install_requires_authorization() {
    let mut s = State::new();
    assert_eq!(s.evaluate(&data(110)), Decision::Allow);
    assert_eq!(s.install(&deny(110, 1)), Err(Error::NoNewPrivileges));
    assert!(!s.no_new_privs());
    assert_eq!(s.set_no_new_privs(0), Err(Error::InvalidProgram));
    assert_eq!(s.set_no_new_privs(2), Err(Error::InvalidProgram));
    s.set_no_new_privs(1).unwrap();
    s.set_no_new_privs(1).unwrap();
    assert_eq!(s.set_no_new_privs(0), Err(Error::InvalidProgram));
    assert!(s.no_new_privs());
    s.install(&deny(110, 1)).unwrap();
    assert_eq!(s.mode(), 2);
    assert_eq!(s.filter_count(), 1);
    assert_eq!(s.instruction_count(), 4);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
    assert_eq!(s.evaluate(&data(39)), Decision::Allow);
}

#[test]
fn copied_state_retains_filters_without_mutating_the_parent() {
    let parent = state(&deny(110, 1));
    let mut child = parent.clone();
    child.install(&deny(39, 13)).unwrap();
    assert_eq!(parent.evaluate(&data(39)), Decision::Allow);
    assert_eq!(child.evaluate(&data(39)), Decision::Errno(13));
    assert_eq!(parent.evaluate(&data(110)), Decision::Errno(1));
    assert_eq!(child.evaluate(&data(110)), Decision::Errno(1));
    assert!(child.no_new_privs());
}

#[test]
fn stacking_cannot_weaken_prior_denials_and_newest_same_rank_data_wins() {
    let mut s = state(&deny(110, 1));
    s.install(&[Instruction::new(RET, 0, 0, RET_ALLOW)])
        .unwrap();
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
    s.install(&deny(110, 13)).unwrap();
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(13));
    s.install(&[Instruction::new(RET, 0, 0, RET_KILL_THREAD)])
        .unwrap();
    assert_eq!(s.evaluate(&data(110)), Decision::KillThread);
}

#[test]
fn kill_process_dominates_thread_kill_errno_and_allow_in_either_order() {
    for values in [
        [RET_KILL_PROCESS, RET_KILL_THREAD, RET_ERRNO | 1, RET_ALLOW],
        [RET_ALLOW, RET_ERRNO | 1, RET_KILL_THREAD, RET_KILL_PROCESS],
    ] {
        let mut s = State::new();
        s.set_no_new_privs(1).unwrap();
        for value in values {
            s.install(&[Instruction::new(RET, 0, 0, value)]).unwrap();
        }
        assert_eq!(s.evaluate(&data(39)), Decision::KillProcess);
    }
}

#[test]
fn errno_preserves_zero_and_clamps_to_the_linux_maximum() {
    for (raw, expected) in [(0, 0), (1, 1), (1234, 1234), (4095, 4095), (65535, 4095)] {
        let s = state(&[Instruction::new(RET, 0, 0, RET_ERRNO | raw)]);
        assert_eq!(s.evaluate(&data(39)), Decision::Errno(expected));
    }
}

#[test]
fn unsupported_return_actions_and_dynamic_return_are_rejected_atomically() {
    let mut s = state(&deny(110, 1));
    for value in [
        0x0003_0000,
        0x7fc0_0000,
        0x7ff0_0000,
        0x7ffc_0000,
        0x1234_0000,
    ] {
        assert_eq!(
            s.install(&[Instruction::new(RET, 0, 0, value)]),
            Err(Error::Unsupported)
        );
    }
    assert_eq!(
        s.install(&[Instruction::new(0x16, 0, 0, 0)]),
        Err(Error::Unsupported)
    );
    assert_eq!(s.filter_count(), 1);
    assert_eq!(s.instruction_count(), 4);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
}

#[test]
fn input_copy_is_immutable_and_wire_layout_is_exact() {
    assert_eq!(core::mem::size_of::<Instruction>(), 8);
    assert_eq!(core::mem::size_of::<Data>(), 64);
    assert_eq!(
        Instruction::from_le_bytes([0x15, 0, 2, 3, 0x78, 0x56, 0x34, 0x12]),
        Instruction::new(0x15, 2, 3, 0x1234_5678)
    );
    let mut program = deny(110, 1);
    let s = state(&program);
    program[2].k = RET_ALLOW;
    assert_eq!(program[2].k, RET_ALLOW);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
}

#[test]
fn malformed_jumps_and_missing_return_never_publish() {
    let mut s = state(&deny(110, 1));
    let programs: &[&[Instruction]] = &[
        &[],
        &[Instruction::new(LD_IMM, 0, 0, 1)],
        &[
            Instruction::new(JA, 0, 0, 1),
            Instruction::new(RET, 0, 0, RET_ALLOW),
        ],
        &[
            Instruction::new(JA, 0, 0, u32::MAX),
            Instruction::new(RET, 0, 0, RET_ALLOW),
        ],
        &[
            Instruction::new(JEQ, 1, 0, 0),
            Instruction::new(RET, 0, 0, RET_ALLOW),
        ],
        &[
            Instruction::new(JEQ, 0, 1, 0),
            Instruction::new(RET, 0, 0, RET_ALLOW),
        ],
    ];
    for program in programs {
        assert_eq!(s.install(program), Err(Error::InvalidProgram));
    }
    assert_eq!(s.filter_count(), 1);
    assert_eq!(s.instruction_count(), 4);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
}

#[test]
fn data_loads_require_aligned_in_bounds_words_and_packet_opcodes_fail() {
    let mut s = State::new();
    s.set_no_new_privs(1).unwrap();
    for offset in [1, 2, 3, 61, 64, u32::MAX] {
        assert_eq!(
            s.install(&[
                Instruction::new(LD_ABS, 0, 0, offset),
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(Error::InvalidProgram)
        );
    }
    for opcode in [0x28, 0x30, 0x40, 0xb1, 0xffff] {
        assert_eq!(
            s.install(&[
                Instruction::new(opcode, 0, 0, 0),
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(Error::Unsupported)
        );
    }
    assert_eq!(s.mode(), 0);
}

#[test]
fn every_data_word_uses_the_protected_raw_number_arch_pc_and_full_width_args() {
    let d = Data {
        nr: -1,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0x1122_3344_5566_7788,
        args: [
            0x0000_0001_0000_0002,
            0x0000_0003_0000_0004,
            0x0000_0005_0000_0006,
            0x0000_0007_0000_0008,
            0x0000_0009_0000_000a,
            0x0000_000b_0000_000c,
        ],
    };
    let expected = [
        u32::MAX,
        AUDIT_ARCH_X86_64,
        0x5566_7788,
        0x1122_3344,
        2,
        1,
        4,
        3,
        6,
        5,
        8,
        7,
        10,
        9,
        12,
        11,
    ];
    for (word, expected) in expected.into_iter().enumerate() {
        let s = state(&[
            Instruction::new(LD_ABS, 0, 0, (word * 4) as u32),
            Instruction::new(JEQ, 0, 1, expected),
            Instruction::new(RET, 0, 0, RET_ALLOW),
            Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
        ]);
        assert_eq!(s.evaluate(&d), Decision::Allow);
    }
}

#[test]
fn scratch_bounds_and_definite_assignment_are_checked_on_both_paths() {
    let mut s = State::new();
    s.set_no_new_privs(1).unwrap();
    for code in [LD_MEM, LDX_MEM, ST, STX] {
        assert_eq!(
            s.install(&[
                Instruction::new(code, 0, 0, 16),
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(Error::InvalidProgram)
        );
    }
    for code in [LD_MEM, LDX_MEM] {
        assert_eq!(
            s.install(&[
                Instruction::new(code, 0, 0, 0),
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(Error::InvalidProgram)
        );
    }
    // One path skips M[0]'s only store. A verifier following just one branch
    // would let a later load read kernel scratch that was never initialized.
    let conditional = [
        Instruction::new(LD_ABS, 0, 0, 0),
        Instruction::new(JEQ, 1, 0, 39),
        Instruction::new(ST, 0, 0, 0),
        Instruction::new(LD_MEM, 0, 0, 0),
        Instruction::new(RET, 0, 0, RET_ALLOW),
    ];
    assert_eq!(s.install(&conditional), Err(Error::InvalidProgram));
    assert_eq!(s.mode(), 0);
}

#[test]
fn scratch_merge_with_both_stores_executes_both_branches() {
    let s = state(&[
        Instruction::new(LD_ABS, 0, 0, 0),
        Instruction::new(JEQ, 0, 2, 39),
        Instruction::new(ST, 0, 0, 0),
        Instruction::new(JA, 0, 0, 1),
        Instruction::new(ST, 0, 0, 0),
        Instruction::new(LDX_MEM, 0, 0, 0),
        Instruction::new(0x87, 0, 0, 0),
        Instruction::new(JEQ, 0, 1, 39),
        Instruction::new(RET, 0, 0, RET_ALLOW),
        Instruction::new(RET, 0, 0, RET_ERRNO | 13),
    ]);
    assert_eq!(s.evaluate(&data(39)), Decision::Allow);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(13));
}

#[test]
fn immediate_division_modulo_zero_and_invalid_shifts_are_rejected() {
    let mut s = State::new();
    s.set_no_new_privs(1).unwrap();
    for (code, operand) in [(0x34, 0), (0x94, 0), (0x64, 32), (0x74, u32::MAX)] {
        assert_eq!(
            s.install(&[
                Instruction::new(code, 0, 0, operand),
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(Error::InvalidProgram)
        );
    }
}

#[test]
fn runtime_zero_divisor_returns_cbpf_zero_and_cannot_reach_allow() {
    for code in [0x3c, 0x9c] {
        let s = state(&[
            Instruction::new(LD_IMM, 0, 0, 99),
            Instruction::new(LDX_IMM, 0, 0, 0),
            Instruction::new(code, 0, 0, 0),
            Instruction::new(RET, 0, 0, RET_ALLOW),
        ]);
        assert_eq!(s.evaluate(&data(39)), Decision::KillThread);
    }
}

#[test]
fn all_admitted_alu_operators_have_32bit_results_and_test_both_operand_sources() {
    // Overflow, underflow, unsigned division, bit operations, and shifts.
    let operations = [
        (0x04, u32::MAX, 2, 1),
        (0x14, 1, 2, u32::MAX),
        (0x24, 0x8000_0001, 2, 2),
        (0x34, u32::MAX, 2, 0x7fff_ffff),
        (0x94, 100, 7, 2),
        (0x44, 0xa0, 0x0a, 0xaa),
        (0x54, 0xa5, 0xf0, 0xa0),
        (0xa4, 0xaa, 0xff, 0x55),
        (0x64, 0x8000_0001, 1, 2),
        (0x74, 0x8000_0001, 1, 0x4000_0000),
    ];
    for (operation, initial, operand, expected) in operations {
        for source in [0, 8] {
            let s = state(&[
                Instruction::new(LD_IMM, 0, 0, initial),
                Instruction::new(LDX_IMM, 0, 0, operand),
                Instruction::new(operation | source, 0, 0, operand),
                Instruction::new(JEQ, 0, 1, expected),
                Instruction::new(RET, 0, 0, RET_ALLOW),
                Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
            ]);
            assert_eq!(
                s.evaluate(&data(39)),
                Decision::Allow,
                "opcode {operation:#x}/{source}"
            );
        }
    }
    let negative = state(&[
        Instruction::new(LD_IMM, 0, 0, 1),
        Instruction::new(0x84, 0, 0, 0),
        Instruction::new(JEQ, 0, 1, u32::MAX),
        Instruction::new(RET, 0, 0, RET_ALLOW),
        Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
    ]);
    assert_eq!(negative.evaluate(&data(39)), Decision::Allow);
}

#[test]
fn conditional_comparisons_take_each_edge_with_immediate_and_index_sources() {
    for (opcode, operand, yes, no) in [
        (0x15, 5, 5, 6),
        (0x25, 5, 6, 5),
        (0x35, 5, 5, 4),
        (0x45, 0x10, 0x11, 0x20),
        // Comparisons are unsigned, even though seccomp_data.nr is signed.
        (0x25, 0x7fff_ffff, -1, 0),
    ] {
        for source in [0, 8] {
            let s = state(&[
                Instruction::new(LD_ABS, 0, 0, 0),
                Instruction::new(LDX_IMM, 0, 0, operand),
                Instruction::new(opcode | source, 0, 1, operand),
                Instruction::new(RET, 0, 0, RET_ALLOW),
                Instruction::new(RET, 0, 0, RET_ERRNO | 13),
            ]);
            assert_eq!(s.evaluate(&data(yes)), Decision::Allow);
            assert_eq!(s.evaluate(&data(no)), Decision::Errno(13));
        }
    }
}

#[test]
fn variable_shifts_mask_to_five_bits_like_linux_cbpf() {
    // Also checked in an isolated, non-root Linux process by installing the
    // equivalent real filter and denying raw getppid iff this result matched.
    for shift in [0, 1, 31, 32, 33, 63, 64, u32::MAX] {
        for (opcode, initial, expected) in [
            (0x6c, 1, 1u32.wrapping_shl(shift)),
            (0x7c, 0x8000_0000, 0x8000_0000u32.wrapping_shr(shift)),
        ] {
            let s = state(&[
                Instruction::new(LD_IMM, 0, 0, initial),
                Instruction::new(LDX_IMM, 0, 0, shift),
                Instruction::new(opcode, 0, 0, 0),
                Instruction::new(JEQ, 0, 1, expected),
                Instruction::new(RET, 0, 0, RET_ALLOW),
                Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
            ]);
            assert_eq!(s.evaluate(&data(39)), Decision::Allow);
        }
    }
}

#[test]
fn length_register_transfers_and_last_scratch_cell_are_real_operations() {
    let s = state(&[
        Instruction::new(0x80, 0, 0, 0), // LD LEN -> A=64
        Instruction::new(0x07, 0, 0, 0), // TAX
        Instruction::new(STX, 0, 0, 15),
        Instruction::new(LD_IMM, 0, 0, 0),
        Instruction::new(LD_MEM, 0, 0, 15),
        Instruction::new(0x81, 0, 0, 0), // LDX LEN
        Instruction::new(0x1d, 0, 1, 0), // JEQ X
        Instruction::new(RET, 0, 0, RET_ALLOW),
        Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
    ]);
    assert_eq!(s.evaluate(&data(39)), Decision::Allow);
}

#[test]
fn even_unreachable_invalid_instructions_are_not_silently_admitted() {
    let mut s = State::new();
    s.set_no_new_privs(1).unwrap();
    for (bad, error) in [
        (Instruction::new(0xffff, 0, 0, 0), Error::Unsupported),
        (Instruction::new(LD_ABS, 0, 0, 64), Error::InvalidProgram),
        (Instruction::new(0x34, 0, 0, 0), Error::InvalidProgram),
    ] {
        assert_eq!(
            s.install(&[
                Instruction::new(RET, 0, 0, RET_ALLOW),
                bad,
                Instruction::new(RET, 0, 0, RET_ALLOW)
            ]),
            Err(error)
        );
    }
}

#[test]
fn instruction_and_filter_capacity_fail_without_losing_existing_policy() {
    let mut s = state(&deny(110, 1));
    for _ in 1..MAX_FILTERS {
        s.install(&[Instruction::new(RET, 0, 0, RET_ALLOW)])
            .unwrap();
    }
    assert_eq!(
        s.install(&[Instruction::new(RET, 0, 0, RET_ALLOW)]),
        Err(Error::Capacity)
    );
    assert_eq!(s.filter_count(), MAX_FILTERS);
    assert_eq!(s.evaluate(&data(110)), Decision::Errno(1));
    let long = [Instruction::new(RET, 0, 0, RET_ALLOW); MAX_INSTRUCTIONS];
    let mut full = state(&long);
    assert_eq!(full.instruction_count(), MAX_INSTRUCTIONS);
    assert_eq!(full.install(&deny(110, 1)), Err(Error::Capacity));
    assert_eq!(full.filter_count(), 1);
    assert_eq!(full.evaluate(&data(110)), Decision::Allow);
    let too_long = [Instruction::new(RET, 0, 0, RET_ALLOW); MAX_INSTRUCTIONS + 1];
    let mut empty = State::new();
    empty.set_no_new_privs(1).unwrap();
    assert_eq!(empty.install(&too_long), Err(Error::Capacity));
    assert_eq!(empty.mode(), 0);
}

fn upstream_policy(
    program: &[Instruction],
    arch: u32,
    read: i32,
    getpid: i32,
    openat: i32,
    socket: i32,
    mprotect: i32,
    mmap: i32,
    futex: i32,
) {
    let s = state(program);
    let mut d = data(read);
    d.arch = arch;
    assert_eq!(s.evaluate(&d), Decision::Allow);
    d.nr = getpid;
    assert_eq!(s.evaluate(&d), Decision::Allow);
    d.nr = openat;
    assert_eq!(s.evaluate(&d), Decision::Errno(13));
    d.nr = socket;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.nr = read;
    d.arch ^= 1;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.arch = arch;
    d.nr = -1;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.nr = mprotect;
    d.args[2] = 3;
    assert_eq!(s.evaluate(&d), Decision::Allow);
    d.args[2] = 4;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.args[2] = (1 << 32) | 3;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.nr = mmap;
    d.args[2] = 3;
    d.args[3] = 0x22;
    assert_eq!(s.evaluate(&d), Decision::Allow);
    d.args[3] |= 1;
    assert_eq!(s.evaluate(&d), Decision::Errno(22));
    d.args[3] = (1 << 32) | 0x22;
    assert_eq!(s.evaluate(&d), Decision::Errno(22));
    d.args = [0; 6];
    d.nr = futex;
    for op in [0, 1, 3, 4, 9, 10] {
        d.args[1] = op | 128 | 256;
        assert_eq!(s.evaluate(&d), Decision::Allow);
    }
    d.args[1] = 5;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
    d.args[1] = 1 << 32;
    assert_eq!(s.evaluate(&d), Decision::KillThread);
}

#[test]
fn actual_pinned_x86_openssh_filter_enforces_arch_syscalls_and_64bit_arguments() {
    assert_eq!(openssh_fixture::X86_64.len(), 248);
    upstream_policy(
        openssh_fixture::X86_64,
        AUDIT_ARCH_X86_64,
        0,
        39,
        257,
        41,
        10,
        9,
        202,
    );
    let s = state(openssh_fixture::X86_64);
    assert_eq!(s.evaluate(&data(0x4000_0000)), Decision::KillThread); // Linux x32 read
}

#[test]
fn actual_pinned_aarch64_openssh_filter_enforces_arch_syscalls_and_64bit_arguments() {
    assert_eq!(openssh_fixture::AARCH64.len(), 236);
    upstream_policy(
        openssh_fixture::AARCH64,
        AUDIT_ARCH_AARCH64,
        63,
        172,
        56,
        198,
        226,
        222,
        98,
    );
}

#[test]
fn two_complete_upstream_filters_fit_and_an_added_allow_cannot_weaken_them() {
    let mut s = state(openssh_fixture::X86_64);
    s.install(openssh_fixture::X86_64).unwrap();
    assert_eq!(s.instruction_count(), 496);
    s.install(&[Instruction::new(RET, 0, 0, RET_ALLOW)])
        .unwrap();
    assert_eq!(s.evaluate(&data(257)), Decision::Errno(13));
    assert_eq!(s.evaluate(&data(41)), Decision::KillThread);
    assert_eq!(s.evaluate(&data(39)), Decision::Allow);
}
