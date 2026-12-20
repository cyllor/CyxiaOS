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

// Exercise the selector without enrolling a task. The feature's public loader
// path is separately tested using actual catalog/package signatures.
fn linux() -> AbiBinding {
    AbiBinding {
        holder: HOLDER,
        root_asid: ROOT_ASID,
        #[cfg(feature = "v0303-linux-process-trial")]
        personality: Personality::LinuxAarch64,
        #[cfg(not(feature = "v0303-linux-process-trial"))]
        personality: Personality::LinuxCandidateAarch64,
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

#[cfg(not(feature = "v0303-linux-process-trial"))]
#[test]
fn disabled_linux_trial_refuses_vm_and_exit_calls_before_decode() {
    // No Linux registration can be installed in this build. Even an internal
    // selector fixture must not reach the opt-in VM decoder or process exit.
    let binding = linux();
    for (number, args) in [
        (222, [0, 4096, 3, 0x22, u64::MAX, 0]),
        (222, [0; 6]),
        (226, [0x2000, 4096, 1, 0, 0, 0]),
        (215, [0x2000, 4096, 0, 0, 0, 0]),
        (93, [0; 6]),
        (94, [0; 6]),
        (96, [0x2000, 0, 0, 0, 0, 0]),
        (172, [0; 6]),
        (178, [0; 6]),
    ] {
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(number, args), |_, _| panic!(
                "disabled Linux trial reached native authority"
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

#[cfg(feature = "v0302-candidate")]
mod wp07_cross_checks {
    use super::*;
    use crate::security::abi_bridge_matrix::{self, AbiKind, BridgeRequest, EntryClass};
    use crate::security::inheritance_matrix::{
        self, CapabilityView, DisplayView, FdView, Generations, InheritanceView, MappingView,
        MojoView, QuotaView, RuntimeView,
    };
    use crate::security::process_templates::{InstallStep, Role, SandboxInstall};

    fn bridge_request(class: EntryClass) -> BridgeRequest {
        let entry = abi_bridge_matrix::entry(class).unwrap();
        BridgeRequest {
            class,
            claimed_abi: entry.caller_abi,
            claimed_role: entry.caller_roles[0],
            request_version: entry.request_version,
            request_bytes: 64,
            attachments: 1,
            raw_syscall_number: None,
        }
    }

    fn clean_inheritance_view() -> InheritanceView {
        InheritanceView {
            fd: FdView {
                in_template: true,
                generation_matches: true,
                access_preserved: true,
                fork_without_exec: true,
                cloexec: false,
                removed_from_fork_table: false,
            },
            mojo: MojoView {
                present: true,
                interface_allowed: true,
                peer_session_matches: true,
                admin_endpoint: false,
                endpoint_live: true,
            },
            mapping: MappingView {
                in_template: true,
                owner_matches: true,
                permissions_within_grant: true,
                fd_closed: false,
                truly_invalidated: false,
            },
            capability: CapabilityView {
                requested: 0b010,
                current_authorization: 0b110,
                parent_delegable: 0b110,
                package_ceiling: 0b110,
                template_mask: 0b110,
                revocation_generation_matches: true,
            },
            display: DisplayView {
                credential_requested: false,
                child_role: Role::Renderer,
                registered_window_owner: false,
                session_allowed: false,
                buffer_transfer_only: false,
            },
            runtime: RuntimeView {
                parent_generation: 7,
                child_generation: 7,
                closure_matches: true,
                executable_mappings_approved: true,
            },
            quota: QuotaView {
                child_reservation: 8,
                ledger_available: 16,
                shared_pages_double_counted: false,
                resets_cumulative_budget: false,
                clears_accepted_obligations: false,
            },
        }
    }

    fn commit_generations() -> Generations {
        Generations {
            process: 1,
            package: 2,
            policy: 3,
            revocation: 4,
        }
    }

    #[test]
    fn abi_kind_reports_the_installed_personality_without_changing_it() {
        assert_eq!(native().abi_kind(), AbiKind::NativeV3);
        assert_eq!(linux().abi_kind(), AbiKind::LinuxAarch64);
        // The accessor is pure: dispatch behavior is unchanged afterwards.
        let binding = native();
        let _ = binding.abi_kind();
        assert_eq!(
            binding.dispatch_aarch64(binding, SVC, &regs(0x02, [0; 6]), |_, _| true),
            Ok(Dispatch::Native(ValidatedCall {
                operation: Syscall::Yield,
                args: [0; 6]
            }))
        );
        assert_eq!(
            linux().dispatch_aarch64(linux(), SVC, &regs(0x40, [0; 6]), |_, _| panic!(
                "linux reached native authority"
            )),
            Ok(Dispatch::Return(-38))
        );
    }

    #[test]
    fn bridge_matrix_never_reinterprets_collision_or_reserved_numbers() {
        for class in EntryClass::ALL {
            for number in [0x40, 0x50, 0x4359_5810, 0, 5, 0x14, 0x51, 222, u64::MAX] {
                let mut request = bridge_request(class);
                request.raw_syscall_number = Some(number);
                assert_eq!(
                    abi_bridge_matrix::validate_request(request),
                    Err(Error::Unauthorized)
                );
            }
        }
        // The native binding still interprets 0x40/0x50 only through native v3
        // authorization, and the Linux branch still refuses them with ENOSYS.
        let binding = native();
        for number in [0x40, 0x50] {
            assert_eq!(
                binding.dispatch_aarch64(binding, SVC, &regs(number, [0; 6]), |_, _| false),
                Ok(Dispatch::Return(preflight_errno(Error::Unauthorized)))
            );
            assert_eq!(
                linux().dispatch_aarch64(linux(), SVC, &regs(number, [0; 6]), |_, _| panic!(
                    "linux collision reached authority"
                )),
                Ok(Dispatch::Return(-38))
            );
        }
    }

    #[test]
    fn forged_role_and_abi_claims_cannot_select_an_entry_or_change_the_binding() {
        // A native installation cannot satisfy the Linux-ABI session-launch entry.
        let mut request = bridge_request(EntryClass::SessionLaunch);
        request.claimed_abi = native().abi_kind();
        assert_eq!(
            abi_bridge_matrix::validate_request(request),
            Err(Error::Unauthorized)
        );
        // A renderer cannot derive a child or launch a session.
        for class in [EntryClass::ChildDerivation, EntryClass::SessionLaunch] {
            let mut request = bridge_request(class);
            request.claimed_role = Role::Renderer;
            assert_eq!(
                abi_bridge_matrix::validate_request(request),
                Err(Error::Unauthorized)
            );
        }
        // The installed native binding is unchanged by any forged claim.
        let binding = native();
        assert_eq!(binding.abi_kind(), AbiKind::NativeV3);
        assert_eq!(binding.authenticate(HOLDER, ROOT_ASID), Some(binding));
        // The matching native entry still passes structural validation.
        let mut request = bridge_request(EntryClass::ChildDerivation);
        request.claimed_abi = binding.abi_kind();
        assert!(abi_bridge_matrix::validate_request(request).is_ok());
    }

    #[test]
    fn unenrolled_linux_bridge_entries_and_unknown_calls_refuse_without_fallback() {
        // Bridge classes have no syscall encoding. mmap (222) is a separate
        // supported VM call in the signed process trial, not an absent bridge.
        let binding = linux();
        for number in [0x40, 0x50, 0x4359_5810, u64::MAX] {
            assert_eq!(
                binding.dispatch_aarch64(binding, SVC, &regs(number, [0; 6]), |_, _| panic!(
                    "unknown Linux call reached native authority"
                )),
                Ok(Dispatch::Return(-38)),
            );
        }
        for entry in abi_bridge_matrix::MATRIX.iter() {
            if entry.caller_abi == AbiKind::LinuxAarch64 {
                assert!(!entry.linux_backend_enrolled);
                assert_eq!(abi_bridge_matrix::linux_missing_result(entry), Some(-38));
            }
        }
    }

    #[test]
    fn failed_sandbox_install_never_reaches_untrusted_dispatch() {
        let binding = native();
        let allowed = inheritance_matrix::derivation_classes(Role::Zygote, Role::Renderer).unwrap();
        let retained = inheritance_matrix::sanitize_view(&clean_inheritance_view()).unwrap();
        let generations = commit_generations();
        let steps = [
            InstallStep::PolicyValidated,
            InstallStep::SupplyReserved,
            InstallStep::ChildRestricted,
            InstallStep::InheritanceSanitized,
        ];

        // Mid-install failure: the commit point refuses, so the owner never
        // dispatches untrusted work. The panic closure proves dispatch is not
        // reached on the failure path.
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        install.advance(steps[0]).unwrap();
        install.advance(steps[1]).unwrap();
        install.fail();
        let commit = inheritance_matrix::commit_release(
            install.may_release(),
            binding.authenticate(HOLDER, ROOT_ASID).is_some(),
            retained,
            allowed,
            generations,
            generations,
        );
        assert_eq!(commit, Err(Error::Unauthorized));
        if commit.is_ok() {
            let _ = binding.dispatch_aarch64(binding, SVC, &regs(0x50, [0; 6]), |_, _| {
                panic!("untrusted dispatch after install failure")
            });
            panic!("failed install released untrusted execution");
        }

        // Positive control: a completed install at the matching policy version
        // releases, and the native dispatch path is unchanged.
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        for step in steps {
            install.advance(step).unwrap();
        }
        assert_eq!(install.complete(1), Ok(()));
        assert_eq!(
            inheritance_matrix::commit_release(
                install.may_release(),
                true,
                retained,
                allowed,
                generations,
                generations
            ),
            Ok(())
        );
        assert!(matches!(
            binding.dispatch_aarch64(binding, SVC, &regs(0x02, [0; 6]), |_, _| true),
            Ok(Dispatch::Native(_))
        ));
    }

    #[test]
    fn out_of_whitelist_retention_and_stale_generation_block_the_commit_point() {
        let allowed = inheritance_matrix::derivation_classes(Role::Zygote, Role::Renderer).unwrap();
        let retained = inheritance_matrix::sanitize_view(&clean_inheritance_view()).unwrap();
        let generations = commit_generations();
        // A renderer retaining a display credential is outside the whitelist.
        assert_eq!(
            inheritance_matrix::commit_release(
                true,
                true,
                retained | inheritance_matrix::InheritanceClass::DisplayCredential.bit(),
                allowed,
                generations,
                generations
            ),
            Err(Error::Unauthorized)
        );
        // A revocation between check and publish blocks the release.
        let mut publish = generations;
        publish.revocation += 1;
        assert_eq!(
            inheritance_matrix::commit_release(true, true, retained, allowed, generations, publish),
            Err(Error::Stale)
        );
    }
}

// LA-T01 candidate Linux admission: owner-installed constructor + negative
// controls. CANDIDATE/NOT_RUN — the Linux branch still refuses every call with
// ENOSYS; no backend is enrolled and default production admission is unchanged.
#[cfg(feature = "v0302-candidate")]
mod linux_candidate_admission {
    use super::*;
    use crate::security::abi_bridge_matrix::AbiKind;
    use sha2::{Digest, Sha256};

    const MANIFEST: &[u8] = b"CyxiaOS-L1-runtime-bundle-candidate-manifest-v0";
    const IMAGE: &[u8] = b"linux-application-image-bytes";
    const LOADER: &[u8] = b"linux-dynamic-loader-bytes";
    const LIBC: &[u8] = b"linux-libc-bytes";

    fn digest(bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().into()
    }

    fn frozen() -> RuntimeBundleCandidate {
        RuntimeBundleCandidate {
            manifest_digest: digest(MANIFEST),
            loader_digest: digest(LOADER),
            libc_digest: digest(LIBC),
            image_digest: digest(IMAGE),
        }
    }

    fn input() -> LinuxPackageInput<'static> {
        LinuxPackageInput {
            manifest_bytes: MANIFEST,
            image_bytes: IMAGE,
            loader_bytes: LOADER,
            libc_bytes: LIBC,
        }
    }

    fn verified() -> VerifiedLinuxRuntime {
        VerifiedLinuxRuntime::verify(&frozen(), &input()).unwrap()
    }

    fn linux_binding() -> AbiBinding {
        AbiBinding::linux_candidate_from_registry(HOLDER, ROOT_ASID, &verified()).unwrap()
    }

    #[test]
    #[cfg(feature = "v0303-linux-process-trial")]
    fn runtime_candidate_does_not_inherit_signed_process_trial_dispatch() {
        let candidate = linux_binding();
        // Only the private selector fixture can bypass catalog construction here.
        // The signed catalog tests exercise the real package-bound constructor.
        let process = linux();
        let mapping = regs(222, [0, 4096, 3, 0x22, u64::MAX, 0]);
        assert_ne!(
            candidate, process,
            "content proof is not process registration"
        );
        for call in [
            mapping,
            regs(93, [0; 6]),
            regs(96, [0; 6]),
            regs(172, [0; 6]),
            regs(178, [0; 6]),
        ] {
            assert_eq!(
                candidate.dispatch_aarch64(candidate, SVC, &call, |_, _| {
                    panic!("candidate must not invoke native authorization")
                }),
                Ok(Dispatch::Return(-38))
            );
        }
        assert_eq!(
            candidate.dispatch_aarch64(process, SVC, &mapping, |_, _| {
                panic!("a different current registration must be rejected first")
            }),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            process.dispatch_aarch64(candidate, SVC, &mapping, |_, _| {
                panic!("candidate cannot stand in for the current process registration")
            }),
            Err(Error::Unauthorized)
        );
        assert!(matches!(
            process.dispatch_aarch64(process, SVC, &mapping, |_, _| {
                panic!("Linux process VM is not a Native v3 syscall")
            }),
            Ok(Dispatch::LinuxVm(_))
        ));
    }

    #[test]
    fn candidate_constructor_installs_linux_only_after_authentication() {
        let binding = linux_binding();
        assert_eq!(binding.abi_kind(), AbiKind::LinuxAarch64);
        assert_eq!(binding.native_version(), None);
        assert_eq!(binding.authenticate(HOLDER, ROOT_ASID), Some(binding));
        // The proof is minted only by authenticating the frozen candidate.
        assert!(VerifiedLinuxRuntime::verify(&frozen(), &input()).is_ok());
        // Every call refuses with Linux ENOSYS; native authority is never tried.
        for number in [0x40, 0x50, 1, 2, 3, 4, 0x4359_5810, 0, u64::MAX] {
            assert_eq!(
                binding.dispatch_aarch64(
                    binding,
                    SVC,
                    &regs(number, [u64::MAX; 6]),
                    |_, _| panic!("linux candidate reached native authority")
                ),
                Ok(Dispatch::Return(-38)),
            );
        }
    }

    #[test]
    fn collision_numbers_never_misdispatch_across_protected_bindings() {
        // The SAME number under different protected bindings selects different
        // tables. Linux 0x40 (write) / 0x50 (fstat) must never enter native
        // read_snapshot / service_call, and native must never enter Linux.
        let linux = linux_binding();
        let native = native();
        // Valid native arguments per the frozen preflight path, so the native
        // positive control reaches a real native operation (not an arg refusal).
        for (number, args) in [
            (0x40u64, [1, 1, 0, 0x1000, 264, 0]),
            (0x50, [1, 0x1000, 1, 0, 0x2000, 1]),
        ] {
            assert_eq!(
                linux.dispatch_aarch64(linux, SVC, &regs(number, [0; 6]), |_, _| panic!(
                    "linux collision reached native authority"
                )),
                Ok(Dispatch::Return(-38)),
            );
            // Native still interprets the number only through native v3: a denied
            // authorization yields the native preflight errno, never ENOSYS.
            assert_eq!(
                native.dispatch_aarch64(native, SVC, &regs(number, args), |_, _| false),
                Ok(Dispatch::Return(preflight_errno(Error::Unauthorized))),
            );
            let op = decode_syscall(number).unwrap();
            assert!(matches!(
                native.dispatch_aarch64(native, SVC, &regs(number, args), |_, _| true),
                Ok(Dispatch::Native(call)) if call.operation == op,
            ));
        }
        // A personality mismatch is rejected before any decode.
        assert_eq!(
            linux.dispatch_aarch64(native, SVC, &regs(0x40, [0; 6]), |_, _| panic!(
                "mismatched current reached decode"
            )),
            Err(Error::Unauthorized),
        );
    }

    #[test]
    fn unbound_or_mismatched_package_never_mints_a_proof() {
        // UNBOUND (zero) frozen digests fail closed, field by field.
        for field in 0..4 {
            let mut bad = frozen();
            match field {
                0 => bad.manifest_digest = [0; 32],
                1 => bad.loader_digest = [0; 32],
                2 => bad.libc_digest = [0; 32],
                _ => bad.image_digest = [0; 32],
            }
            assert_eq!(
                VerifiedLinuxRuntime::verify(&bad, &input()),
                Err(Error::Invalid),
            );
        }
        // Any mutated component byte breaks the hash match: no proof. A trailing
        // zero byte is appended on the stack (no allocation, no_std friendly).
        for (field, component) in [(0, MANIFEST), (1, IMAGE), (2, LOADER), (3, LIBC)] {
            let mut buf = [0u8; 64];
            buf[..component.len()].copy_from_slice(component);
            let mutated = &buf[..component.len() + 1];
            let bad = LinuxPackageInput {
                manifest_bytes: if field == 0 { mutated } else { MANIFEST },
                image_bytes: if field == 1 { mutated } else { IMAGE },
                loader_bytes: if field == 2 { mutated } else { LOADER },
                libc_bytes: if field == 3 { mutated } else { LIBC },
            };
            assert_eq!(
                VerifiedLinuxRuntime::verify(&frozen(), &bad),
                Err(Error::Unauthorized),
            );
        }
        // Empty manifest and empty image are invalid; oversize manifest fails.
        let mut empty = input();
        empty.manifest_bytes = &[];
        assert_eq!(
            VerifiedLinuxRuntime::verify(&frozen(), &empty),
            Err(Error::Invalid),
        );
        let mut empty_image = input();
        empty_image.image_bytes = &[];
        assert_eq!(
            VerifiedLinuxRuntime::verify(&frozen(), &empty_image),
            Err(Error::Invalid),
        );
    }

    #[test]
    fn forged_registration_and_forged_proof_are_not_admitted() {
        let proof = verified();
        for holder in [
            Identity { id: 0, ..HOLDER },
            Identity {
                generation: 0,
                ..HOLDER
            },
        ] {
            assert_eq!(
                AbiBinding::linux_candidate_from_registry(holder, ROOT_ASID, &proof),
                Err(Error::Invalid),
            );
        }
        for root in [0, 0x0010_0000, ROOT_ASID | 1, 0xa0u64 << 48] {
            assert_eq!(
                AbiBinding::linux_candidate_from_registry(HOLDER, root, &proof),
                Err(Error::Invalid),
            );
        }
        // A forged proof with UNBOUND digests cannot install a binding. Tests
        // can reach the private fields; an external crate cannot mint one at all.
        let forged = VerifiedLinuxRuntime {
            bundle_digest: [0; 32],
            image_digest: [0; 32],
        };
        assert_eq!(
            AbiBinding::linux_candidate_from_registry(HOLDER, ROOT_ASID, &forged),
            Err(Error::Invalid),
        );
    }

    #[test]
    fn personality_is_fixed_and_never_falls_back_to_native_or_legacy() {
        let linux = linux_binding();
        // The constructor fixes Linux regardless of holder/root equality with a
        // native registration; there is no ABI-version field to select it.
        let native = native();
        assert_eq!(linux.abi_kind(), AbiKind::LinuxAarch64);
        assert_eq!(native.abi_kind(), AbiKind::NativeV3);
        assert_ne!(linux, native);
        // No native v3 / historical NativeOs fallback for any number.
        for number in NUMBERS.iter().copied().chain([0x4359_5810, 222, u64::MAX]) {
            assert_eq!(
                linux.dispatch_aarch64(linux, SVC, &regs(number, [0; 6]), |_, _| panic!(
                    "linux fell back to native/legacy authority"
                )),
                Ok(Dispatch::Return(-38)),
            );
        }
        // Dispatch never mutates the installed personality.
        assert_eq!(linux.abi_kind(), AbiKind::LinuxAarch64);
        assert_eq!(native.abi_kind(), AbiKind::NativeV3);
    }

    #[test]
    fn retired_or_replaced_task_cannot_supply_current() {
        let installed = linux_binding();
        let replaced = [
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
            native(),
        ];
        for current in replaced {
            assert_eq!(
                installed.dispatch_aarch64(
                    current,
                    SVC,
                    &regs(0x50, [u64::MAX; 6]),
                    |_, _| panic!("stale/replaced registration reached decode")
                ),
                Err(Error::Unauthorized),
            );
        }
    }
}
