//! Candidate ABI→native secure-entry matrix (BA-03; port plan §6.1,
//! BR-18/BP-T18, BR-21/BP-T21).
//!
//! CANDIDATE contract only. The five entries mirror the §6.1 request table row
//! for row. The channels are logical interface selections: this matrix claims
//! no callable ABI, assigns no syscall number, and never uses number gaps,
//! reserved numbers or a user-writable ABI switch to connect an entry. The
//! protected `AbiBinding` still precedes any syscall-number interpretation;
//! the native 19 numbers, the old wire and reserved semantics keep their
//! existing meaning. Unenrolled browser bridge entries keep returning ENOSYS;
//! the isolated signed Linux-process trial's VM/exit syscalls do not enroll
//! these logical entries or assign them a syscall encoding.
//!
//! Encoding caps and versions below are bounded candidate proposals for the
//! B0 freeze, not frozen bindings. Failure semantics are fail-closed per row:
//! a failed install releases no session, a failed derivation executes no
//! untrusted entry, a failed broker op never widens the object view, a failed
//! publication publishes no new code, and revocation/completion keeps old
//! obligations separate from new admission.

use super::Error;
use super::process_templates::Role;

/// Candidate per-call Linux syscall dispatch bridge (LA-T01). It consumes the
/// protected `AbiBinding` before interpreting any number and routes Linux
/// numbers to the posix backend namespace, never into native reserved. Opt-in
/// with the candidate matrix; the default closure is unchanged. The cfg gate
/// also keeps the standalone WP-07 host harness (which compiles this file
/// without the real `syscall_binding` module) able to build the matrix alone.
#[cfg(feature = "v0302-candidate")]
pub mod dispatch_bridge;

/// The five §6.1 request classes, in table order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryClass {
    SessionLaunch,
    ChildDerivation,
    BrokerOperation,
    JitPublication,
    RevocationCompletion,
}

impl EntryClass {
    pub const ALL: [Self; 5] = [
        Self::SessionLaunch,
        Self::ChildDerivation,
        Self::BrokerOperation,
        Self::JitPublication,
        Self::RevocationCompletion,
    ];
}

/// Logical caller ABI. This is a classification for the matrix cross-check,
/// not a new personality selector: only the protected registry installs an
/// `AbiBinding`, and no request field can change it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiKind {
    NativeV3,
    LinuxAarch64,
}

/// Logical transport/owner selection per §6.1. These name responsibilities,
/// not wire endpoints; the actual transport, entry symbols and service
/// identities are B0 freeze inputs and remain UNBOUND.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    /// Native load/launch owner prepares process binding, package closure and
    /// initial endpoints.
    ProtectedLoader,
    /// Trusted launcher/native process owner selected by the current slice;
    /// an argv-specified role cannot call it.
    AuthorizedLauncher,
    /// Authorized endpoint under the frozen transport/server contract;
    /// endpoint/object identity and generation are protected.
    TrustedBroker,
    /// Native VM/HAL publication owner through an explicit authorized channel.
    NativeVmOwner,
    /// Native authorization/lifecycle owner; new admission and completion
    /// paths are separate.
    LifecycleOwner,
}

/// Per-row fail-closed failure semantics (§6.1 authorization/failure column).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureSemantics {
    /// Failure releases no browser session.
    NoSessionOnFailure,
    /// Failure executes no untrusted entry.
    NoUntrustedEntryOnFailure,
    /// Failure never widens the object view.
    NoViewExpansion,
    /// Unknown or failed publication publishes no new code.
    NoNewCodeOnFailure,
    /// Revoked new operations are refused; necessary old obligations keep
    /// their completion, receipt and recovery supply.
    PreserveOldObligations,
}

/// One machine-readable matrix entry. `linux_backend_enrolled` is false for
/// every Linux-ABI entry in this browser slice: the entry is a recorded
/// contract, not a callable browser path. The separate signed process trial
/// does not install browser sessions or broker entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BridgeEntry {
    pub class: EntryClass,
    pub caller_abi: AbiKind,
    pub caller_roles: &'static [Role],
    pub transport: Transport,
    pub request_version: u16,
    pub response_version: u16,
    pub max_request_bytes: u32,
    pub max_attachments: u8,
    pub failure: FailureSemantics,
    pub linux_backend_enrolled: bool,
}

/// §6.1 entry matrix. Candidate versions/caps are bounded proposals; the
/// protected installer/owner and the authorization intersection are the
/// authority, never the caller's self-reported role or ABI.
pub const MATRIX: [BridgeEntry; 5] = [
    BridgeEntry {
        class: EntryClass::SessionLaunch,
        caller_abi: AbiKind::LinuxAarch64,
        caller_roles: &[Role::Browser],
        transport: Transport::ProtectedLoader,
        request_version: 1,
        response_version: 1,
        max_request_bytes: 4096,
        max_attachments: 8,
        failure: FailureSemantics::NoSessionOnFailure,
        linux_backend_enrolled: false,
    },
    BridgeEntry {
        class: EntryClass::ChildDerivation,
        caller_abi: AbiKind::NativeV3,
        caller_roles: &[Role::Browser, Role::Zygote],
        transport: Transport::AuthorizedLauncher,
        request_version: 1,
        response_version: 1,
        max_request_bytes: 4096,
        max_attachments: 8,
        failure: FailureSemantics::NoUntrustedEntryOnFailure,
        linux_backend_enrolled: false,
    },
    BridgeEntry {
        class: EntryClass::BrokerOperation,
        caller_abi: AbiKind::LinuxAarch64,
        caller_roles: &[Role::Renderer],
        transport: Transport::TrustedBroker,
        request_version: 1,
        response_version: 1,
        max_request_bytes: 4096,
        max_attachments: 4,
        failure: FailureSemantics::NoViewExpansion,
        linux_backend_enrolled: false,
    },
    BridgeEntry {
        class: EntryClass::JitPublication,
        caller_abi: AbiKind::NativeV3,
        caller_roles: &[Role::Renderer, Role::Graphics],
        transport: Transport::NativeVmOwner,
        request_version: 1,
        response_version: 1,
        max_request_bytes: 4096,
        max_attachments: 2,
        failure: FailureSemantics::NoNewCodeOnFailure,
        linux_backend_enrolled: false,
    },
    BridgeEntry {
        class: EntryClass::RevocationCompletion,
        caller_abi: AbiKind::NativeV3,
        caller_roles: &[
            Role::Browser,
            Role::Zygote,
            Role::Renderer,
            Role::Network,
            Role::Graphics,
        ],
        transport: Transport::LifecycleOwner,
        request_version: 1,
        response_version: 1,
        max_request_bytes: 4096,
        max_attachments: 2,
        failure: FailureSemantics::PreserveOldObligations,
        linux_backend_enrolled: false,
    },
];

/// Look up one entry by class. The table is total over `EntryClass`; the
/// `Option` keeps a future extension fail-closed instead of panicking.
pub fn entry(class: EntryClass) -> Option<&'static BridgeEntry> {
    MATRIX.iter().find(|entry| entry.class == class)
}

/// A stable request view presented to a bridge entry. `raw_syscall_number`
/// models a misdispatch attempt: a bridge entry is never selected by a syscall
/// number, so any present number (native 0x40/0x50 collisions, reserved
/// numbers, legacy desktop numbers) is rejected before interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BridgeRequest {
    pub class: EntryClass,
    pub claimed_abi: AbiKind,
    pub claimed_role: Role,
    pub request_version: u16,
    pub request_bytes: u32,
    pub attachments: u8,
    pub raw_syscall_number: Option<u64>,
}

/// Validate the stable request view against the matrix entry: forged ABI,
/// forged role, syscall-number misdispatch, version mismatch and bounded
/// encoding limits all fail closed. A successful check grants no authority;
/// the protected installer still rechecks current authorization, object
/// identity/generation and the permission intersection at the admission point.
pub fn validate_request(request: BridgeRequest) -> Result<&'static BridgeEntry, Error> {
    let entry = entry(request.class).ok_or(Error::Unknown)?;
    // No number gaps, reserved numbers or user-writable ABI switch connect an
    // entry; a raw syscall number never selects a bridge operation.
    if request.raw_syscall_number.is_some() {
        return Err(Error::Unauthorized);
    }
    if request.claimed_abi != entry.caller_abi {
        return Err(Error::Unauthorized);
    }
    if !entry.caller_roles.contains(&request.claimed_role) {
        return Err(Error::Unauthorized);
    }
    if request.request_version != entry.request_version {
        return Err(Error::Stale);
    }
    if request.request_bytes > entry.max_request_bytes
        || request.attachments > entry.max_attachments
    {
        return Err(Error::Capacity);
    }
    Ok(entry)
}

/// The real missing-result for an unenrolled Linux-ABI bridge entry (ENOSYS).
/// This does not override the signed process trial's supported VM/exit syscall
/// results. The entry never falls back to native v3 or the historical desktop
/// table, and a supported syscall does not implicitly enroll a bridge entry.
pub fn linux_missing_result(entry: &BridgeEntry) -> Option<i64> {
    if entry.caller_abi == AbiKind::LinuxAarch64 && !entry.linux_backend_enrolled {
        Some(-38) // ENOSYS for this missing bridge entry.
    } else {
        None
    }
}

/// Whether any Linux-ABI entry has an enrolled backend. The per-call dispatch
/// bridge consumes this as its enrollment authority in the current slice; a
/// request field, register, ELF tag or role string cannot change it. Today no
/// Linux backend is enrolled (no verified package loader), so this is false
/// and the bridge keeps refusing with ENOSYS.
pub fn linux_backend_enrolled() -> bool {
    MATRIX
        .iter()
        .any(|entry| entry.caller_abi == AbiKind::LinuxAarch64 && entry.linux_backend_enrolled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(class: EntryClass) -> BridgeRequest {
        let entry = entry(class).unwrap();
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

    #[test]
    fn matrix_is_total_unique_and_assigns_no_syscall_number() {
        assert_eq!(MATRIX.len(), EntryClass::ALL.len());
        for class in EntryClass::ALL {
            let found = entry(class).unwrap();
            assert_eq!(found.class, class);
            // Each class appears exactly once.
            assert_eq!(
                MATRIX.iter().filter(|entry| entry.class == class).count(),
                1
            );
            // Bounded candidate encoding, never zero/unlimited.
            assert!(found.max_request_bytes > 0);
            assert!(found.request_version > 0);
            assert_eq!(found.request_version, found.response_version);
        }
        // No Linux backend is enrolled in the current slice.
        assert!(MATRIX.iter().all(|entry| !entry.linux_backend_enrolled));
    }

    #[test]
    fn legitimate_restricted_paths_pass_structural_validation() {
        for class in EntryClass::ALL {
            assert!(validate_request(request(class)).is_ok());
        }
        // Every allowed caller role of each entry passes.
        for entry in MATRIX.iter() {
            for role in entry.caller_roles {
                let mut req = request(entry.class);
                req.claimed_role = *role;
                assert!(validate_request(req).is_ok());
            }
        }
    }

    #[test]
    fn collision_and_reserved_numbers_never_select_a_bridge_entry() {
        for class in EntryClass::ALL {
            // 0x40/0x50 collide with native ReadSnapshot/ServiceCall; 0x43595810
            // is the legacy desktop number; the rest are reserved/unknown.
            for number in [0x40, 0x50, 0x4359_5810, 0, 5, 0x14, 0x51, 222, u64::MAX] {
                let mut req = request(class);
                req.raw_syscall_number = Some(number);
                assert_eq!(validate_request(req), Err(Error::Unauthorized));
            }
        }
    }

    #[test]
    fn forged_abi_and_role_claims_are_rejected() {
        // Session launch expects the Linux ABI bound by the verified package;
        // a native-ABI claim is a forged ABI.
        let mut req = request(EntryClass::SessionLaunch);
        req.claimed_abi = AbiKind::NativeV3;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
        // Child derivation expects native; a Linux claim is forged.
        let mut req = request(EntryClass::ChildDerivation);
        req.claimed_abi = AbiKind::LinuxAarch64;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
        // A renderer cannot launch a browser session or derive a child.
        let mut req = request(EntryClass::SessionLaunch);
        req.claimed_role = Role::Renderer;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
        let mut req = request(EntryClass::ChildDerivation);
        req.claimed_role = Role::Renderer;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
        // A network process cannot publish JIT code.
        let mut req = request(EntryClass::JitPublication);
        req.claimed_role = Role::Network;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
        // A renderer cannot call the broker as the browser.
        let mut req = request(EntryClass::BrokerOperation);
        req.claimed_role = Role::Browser;
        assert_eq!(validate_request(req), Err(Error::Unauthorized));
    }

    #[test]
    fn version_mismatch_and_encoding_overflow_fail_closed() {
        for class in EntryClass::ALL {
            let entry = entry(class).unwrap();
            let mut req = request(class);
            req.request_version = entry.request_version + 1;
            assert_eq!(validate_request(req), Err(Error::Stale));
            let mut req = request(class);
            req.request_version = 0;
            assert_eq!(validate_request(req), Err(Error::Stale));
            let mut req = request(class);
            req.request_bytes = entry.max_request_bytes + 1;
            assert_eq!(validate_request(req), Err(Error::Capacity));
            let mut req = request(class);
            req.attachments = entry.max_attachments + 1;
            assert_eq!(validate_request(req), Err(Error::Capacity));
            // Exact caps are admitted structurally.
            let mut req = request(class);
            req.request_bytes = entry.max_request_bytes;
            req.attachments = entry.max_attachments;
            assert!(validate_request(req).is_ok());
        }
    }

    #[test]
    fn unenrolled_linux_entries_refuse_with_enosys_not_fallback() {
        for entry in MATRIX.iter() {
            match entry.caller_abi {
                AbiKind::LinuxAarch64 => {
                    assert_eq!(linux_missing_result(entry), Some(-38));
                }
                AbiKind::NativeV3 => {
                    assert_eq!(linux_missing_result(entry), None);
                }
            }
        }
        // The failure semantics stay fail-closed per row.
        assert_eq!(
            entry(EntryClass::SessionLaunch).unwrap().failure,
            FailureSemantics::NoSessionOnFailure
        );
        assert_eq!(
            entry(EntryClass::ChildDerivation).unwrap().failure,
            FailureSemantics::NoUntrustedEntryOnFailure
        );
        assert_eq!(
            entry(EntryClass::BrokerOperation).unwrap().failure,
            FailureSemantics::NoViewExpansion
        );
        assert_eq!(
            entry(EntryClass::JitPublication).unwrap().failure,
            FailureSemantics::NoNewCodeOnFailure
        );
        assert_eq!(
            entry(EntryClass::RevocationCompletion).unwrap().failure,
            FailureSemantics::PreserveOldObligations
        );
    }

    #[test]
    #[cfg(feature = "v0302-candidate")]
    fn no_linux_backend_is_enrolled_in_the_current_slice() {
        assert!(!linux_backend_enrolled());
        // The per-call dispatch bridge derives its enrollment from this state.
        assert!(!dispatch_bridge::Enrollment::current_slice().is_enrolled());
    }

    #[test]
    #[cfg(feature = "v0302-candidate")]
    fn dispatch_bridge_refusal_equals_the_matrix_linux_missing_result() {
        // Every Linux-ABI entry's recorded missing-result is the same ENOSYS
        // the per-call bridge places in the result register when unenrolled.
        for entry in MATRIX.iter() {
            if let Some(missing) = linux_missing_result(entry) {
                assert_eq!(missing, dispatch_bridge::LINUX_ENOSYS);
            }
        }
        let refused = dispatch_bridge::Outcome::Refused {
            installed_abi: AbiKind::LinuxAarch64,
            reason: dispatch_bridge::RefusalReason::NotEnrolled,
        };
        assert_eq!(
            refused.result_register(),
            linux_missing_result(entry(EntryClass::SessionLaunch).unwrap()).unwrap()
        );
    }
}
