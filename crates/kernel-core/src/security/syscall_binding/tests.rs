use super::*;
use crate::control_plane::Identity;
use crate::security::syscall::{Syscall, decode_syscall};
use crate::security::syscall_v3::{ABI_VERSION, decode_aarch64_authorized_svc_v3, preflight_errno};

const SVC: u64 = 0x5600_0000;
const HOLDER: Identity = Identity {
    id: 6,
    generation: 19,
};
const ROOT_ASID: u64 = (0xa0u64 << 48) | 0x0010_0000;
const NUMBERS: [u64; 19] = [
    0x01, 0x02, 0x03, 0x04, 0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x30, 0x31, 0x32, 0x40, 0x41,
    0x42, 0x43, 0x50,
];

fn native() -> AbiBinding {
    AbiBinding::native_from_registry(HOLDER, ROOT_ASID, ABI_VERSION).unwrap()
}

// There is intentionally no public or production Linux package constructor.
// Exercise the reserved internal branch without enrolling a Linux task.
fn linux() -> AbiBinding {
    AbiBinding {
        holder: HOLDER,
        root_asid: ROOT_ASID,
        personality: Personality::LinuxAarch64,
    }
}

fn regs(number: u64, args: [u64; 6]) -> [u64; 31] {
    let mut registers = [0; 31];
    registers[..6].copy_from_slice(&args);
    registers[8] = number;
    registers
}

#[test]
fn linux_collision_numbers_never_enter_native_or_legacy_authorization() {
    let binding = linux();
    for number in [0x40, 0x50, 0x4359_5810, 0, 1, u64::MAX] {
        // The native table recognizes 0x40 and 0x50, while legacy desktop
        // recognizes 0x43595810. None may be attempted by the Linux branch.
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(number, [u64::MAX; 6]), |_, _| panic!(
                "wrong ABI table"
            )),
            Ok(Dispatch::Return(-38)),
        );
    }
}

#[test]
fn a_linux_number_cannot_change_the_installed_native_personality() {
    let binding = native();
    for number in [0x40, 0x50] {
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(number, [u64::MAX; 6]), |op, _| {
                assert_eq!(op, decode_syscall(number).unwrap());
                false
            }),
            Ok(Dispatch::Return(preflight_errno(Error::Unauthorized))),
        );
    }
}

#[test]
fn all_nineteen_native_calls_preserve_preflight_and_authorization() {
    let binding = native();
    for number in NUMBERS {
        for args in [[0; 6], [u64::MAX; 6], [42, 0x1000, 16, 0x2000, 16, 0]] {
            for allowed in [false, true] {
                let registers = regs(number, args);
                let expected =
                    match decode_aarch64_authorized_svc_v3(ABI_VERSION, SVC, &registers, |_, _| {
                        allowed
                    }) {
                        Ok(call) => Dispatch::Native(call),
                        Err(error) => Dispatch::Return(preflight_errno(error)),
                    };
                assert_eq!(
                    binding.dispatch_aarch64(binding, SVC, &registers, |_, _| allowed),
                    Ok(expected)
                );
            }
        }
    }
    for (number, operation) in [
        (1, Syscall::Exit),
        (2, Syscall::Yield),
        (3, Syscall::Sleep),
        (4, Syscall::Clock),
    ] {
        let Dispatch::Native(call) = binding
            .dispatch_aarch64(binding, SVC, &regs(number, [0; 6]), |_, _| true)
            .unwrap()
        else {
            panic!("native lifecycle call was not dispatched");
        };
        assert_eq!(call.operation, operation);
    }
}

#[test]
fn every_frozen_native_call_keeps_a_successful_preflight_path() {
    let binding = native();
    let cases = [
        (0x01, Syscall::Exit, [7, 0, 0, 0, 0, 0]),
        (0x02, Syscall::Yield, [0; 6]),
        (0x03, Syscall::Sleep, [1234, 0, 0, 0, 0, 0]),
        (0x04, Syscall::Clock, [0; 6]),
        (0x10, Syscall::Spawn, [1, 0x1000, 32, 0x2000, 48, 0]),
        (0x11, Syscall::QueryTask, [1, 1, 0x1000, 48, 0, 0]),
        (0x12, Syscall::RevokeCap, [1, 1, 1, 0, 0, 0]),
        (0x13, Syscall::Join, [1, 1, 0, 0x1000, 48, 0]),
        (0x20, Syscall::ReserveVm, [0, 4096, 0, 0, 0x1000, 32]),
        (0x21, Syscall::MapOwned, [1, 1, 4096, 1, 1, 0]),
        (0x22, Syscall::Unmap, [1, 0, 4096, 1, 0, 0]),
        (0x30, Syscall::IpcSend, [1, 0x1000, 1, 1, 1, 0]),
        (0x31, Syscall::IpcRecv, [1, 0x1000, 552, 1, 0, 1]),
        (
            0x32,
            Syscall::SubmitReadVector,
            [0x1000, 44, 0x2000, 80, 1, 0],
        ),
        (0x40, Syscall::ReadSnapshot, [1, 1, 0, 0x1000, 264, 0]),
        (0x41, Syscall::SubmitPlan, [0x1000, 64, 0x2000, 1, 0, 0]),
        (0x42, Syscall::QueryPlan, [0x1000, 24, 0x2000, 64, 0, 0]),
        (0x43, Syscall::ReportResult, [1, 0x1000, 96, 0, 0, 0]),
        (0x50, Syscall::ServiceCall, [1, 0x1000, 1, 0, 0x2000, 1]),
    ];
    assert_eq!(cases.len(), 19);
    for (number, operation, args) in cases {
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(number, args), |_, _| true),
            Ok(Dispatch::Native(ValidatedCall { operation, args })),
        );
    }
}

#[test]
fn native_unknown_numbers_reserved_arguments_and_wrong_svc_stay_rejected() {
    let binding = native();
    for number in [
        0,
        5,
        0x14,
        0x23,
        0x33,
        0x44,
        0x51,
        222,
        0x4359_5810,
        u64::MAX,
    ] {
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(number, [0; 6]), |_, _| panic!(
                "reserved number reached authority"
            )),
            Ok(Dispatch::Return(-2))
        );
    }
    let mut registers = regs(4, [0; 6]);
    registers[5] = 1;
    assert_eq!(
        binding.dispatch_aarch64(binding, SVC, &registers, |_, _| true),
        Ok(Dispatch::Return(-2))
    );
    registers[5] = 0;
    for esr in [SVC | 1, 0, SVC ^ (1 << 25)] {
        assert_eq!(
            binding.dispatch_aarch64(binding, esr, &registers, |_, _| panic!(
                "invalid trap reached authority"
            )),
            Ok(Dispatch::Return(-2))
        );
    }
}

#[test]
fn unknown_package_abi_and_invalid_registration_are_not_admitted() {
    for version in [0, 1, 2, 4, u16::MAX] {
        assert_eq!(
            AbiBinding::native_from_registry(HOLDER, ROOT_ASID, version),
            Err(Error::Invalid)
        );
    }
    for holder in [
        Identity { id: 0, ..HOLDER },
        Identity {
            generation: 0,
            ..HOLDER
        },
    ] {
        assert_eq!(
            AbiBinding::native_from_registry(holder, ROOT_ASID, ABI_VERSION),
            Err(Error::Invalid)
        );
    }
    for root in [0, 0x0010_0000, ROOT_ASID | 1, 0xa0u64 << 48] {
        assert_eq!(
            AbiBinding::native_from_registry(HOLDER, root, ABI_VERSION),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn stale_holder_generation_root_asid_and_personality_fail_before_decode() {
    let installed = native();
    let current = [
        AbiBinding {
            holder: Identity {
                id: HOLDER.id + 1,
                ..HOLDER
            },
            ..installed
        },
        AbiBinding {
            holder: Identity {
                generation: HOLDER.generation + 1,
                ..HOLDER
            },
            ..installed
        },
        AbiBinding {
            root_asid: ROOT_ASID ^ (1 << 48),
            ..installed
        },
        AbiBinding {
            root_asid: ROOT_ASID + 4096,
            ..installed
        },
        linux(),
    ];
    for live in current {
        assert_eq!(
            installed.dispatch_aarch64(live, SVC, &regs(0x50, [u64::MAX; 6]), |_, _| panic!(
                "stale registration reached decode"
            )),
            Err(Error::Unauthorized)
        );
    }
}

#[test]
fn captured_context_is_rechecked_without_cpu_number_as_abi_authority() {
    let binding = native();
    assert_eq!(binding.authenticate(HOLDER, ROOT_ASID), Some(binding));
    assert_eq!(
        binding.authenticate(
            Identity {
                generation: HOLDER.generation + 1,
                ..HOLDER
            },
            ROOT_ASID
        ),
        None
    );
    assert_eq!(binding.authenticate(HOLDER, ROOT_ASID ^ (1 << 48)), None);
    assert_eq!(binding.authenticate(HOLDER, ROOT_ASID + 4096), None);
    // ABI authentication has no CPU argument. Scheduling/owner checks stay in
    // the existing native owner; a placement change cannot choose another ABI.
    assert_eq!(binding.native_version(), Some(ABI_VERSION));
    assert_eq!(linux().native_version(), None);
}
