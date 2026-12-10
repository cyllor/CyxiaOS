//! Linux dispatch return/errno semantics candidates (LA-T01; LAC §6.2).
//!
//! CANDIDATE/NOT_RUN. Pure semantics with no production caller: the protected
//! kernel-core dispatch bridge (`security::abi_bridge_matrix::dispatch_bridge`)
//! is the only intended consumer, and it stays ENOSYS until a verified Linux
//! package loader exists. These helpers encode the special return contracts
//! that a naive "negative errno everywhere" or "unknown bit => EPERM" policy
//! would break:
//!
//! * kernel `brk` returns the actual program break, not the libc wrapper's
//!   0/-1 convention;
//! * `mmap` unknown-bit rules differ between `MAP_SHARED` (legally ignorable)
//!   and `MAP_SHARED_VALIDATE` (must reject with `EOPNOTSUPP`), never a uniform
//!   `EPERM`;
//! * `clone3`/`rseq` report a real `ENOSYS` and their frozen-runtime fallback
//!   is a registered NOT_RUN measurement, not an assumed success;
//! * Linux errno is derived from a protected typed VFS lookup result, never a
//!   1:1 translation of the native public `E_AUTH` merge code.

use crate::{Errno, FileInfo};

// ---------------------------------------------------------------------------
// brk: the kernel returns the actual program break.
// ---------------------------------------------------------------------------

/// The VM owner's decision on a brk request. Admission is the owner's; this
/// module only models the kernel ABI return contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrkDecision {
    /// The break moved to this page-aligned value.
    Admitted(u64),
    /// The request was refused (e.g. budget); the break does not move.
    Rejected,
}

/// Kernel `brk` return value: the actual program break after the call. On
/// refusal it returns the *current* break, never a negative errno and never
/// the libc wrapper's 0/-1 success/failure convention. The libc wrapper is a
/// user-space concern and must not be modeled as the kernel ABI.
pub const fn brk_kernel_result(current_break: u64, decision: BrkDecision) -> u64 {
    match decision {
        BrkDecision::Admitted(new_break) => new_break,
        BrkDecision::Rejected => current_break,
    }
}

// ---------------------------------------------------------------------------
// mmap: MAP_SHARED vs MAP_SHARED_VALIDATE unknown-bit rules.
// ---------------------------------------------------------------------------

pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_SHARED_VALIDATE: u64 = 0x03;
pub const MAP_TYPE: u64 = 0x03;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

/// Candidate known-bit mask for the current slice. This is a bounded proposal
/// pending the CI-2 differential against the frozen kernel/UAPI, not a frozen
/// binding. Bits outside it are "unknown" for classification below; the slice
/// may still decline a mapping for its own bounded reasons (see the native VM
/// owner), which is distinct from the generic unknown-bit rule.
pub const MAP_KNOWN_BITS: u64 = MAP_TYPE | MAP_FIXED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;

/// Outcome of classifying the unknown flag bits of an mmap request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmapUnknownBits {
    /// No unknown bits.
    None,
    /// Unknown bits are legally ignorable for this mapping type; the caller
    /// masks them out. Never an error.
    Ignored(u64),
    /// Unknown bits must be rejected with this errno (never a blanket EPERM).
    Reject(Errno),
}

/// Classify mmap unknown bits per the documented Linux rule (LAC §6.2 W06/W07):
/// `MAP_SHARED_VALIDATE` requires every flag to be known and rejects unknown
/// bits with `EOPNOTSUPP`; plain `MAP_SHARED`/`MAP_PRIVATE` silently ignore
/// unknown bits for backward compatibility. A type field of zero (neither
/// shared nor private) is `EINVAL`. Uniformly returning `EPERM` or uniformly
/// rejecting unknown bits would break working programs.
pub const fn mmap_unknown_bits(flags: u64) -> MmapUnknownBits {
    let unknown = flags & !MAP_KNOWN_BITS;
    match flags & MAP_TYPE {
        MAP_SHARED_VALIDATE => {
            if unknown != 0 {
                MmapUnknownBits::Reject(Errno::Opnotsupp)
            } else {
                MmapUnknownBits::None
            }
        }
        MAP_SHARED | MAP_PRIVATE => {
            if unknown != 0 {
                MmapUnknownBits::Ignored(unknown)
            } else {
                MmapUnknownBits::None
            }
        }
        // Neither MAP_SHARED nor MAP_PRIVATE: not a valid mapping type.
        _ => MmapUnknownBits::Reject(Errno::Inval),
    }
}

// ---------------------------------------------------------------------------
// New-interface fallback probes: real ENOSYS, frozen-build measurement NOT_RUN.
// ---------------------------------------------------------------------------

/// Execution status of a frozen-runtime fallback measurement. The candidate
/// slice has not run the frozen loader/libc, so every probe is `NotRun`; a
/// PASS may never be inferred from the presence of this registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeasurementStatus {
    NotRun,
}

/// A new interface that is genuinely missing in this slice. The kernel must
/// return a real `ENOSYS`; whether the frozen runtime legitimately falls back
/// (e.g. glibc `clone3` -> `clone`) must be measured against that exact build,
/// not generalized to all callers (LAC §6.2 / §8.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FallbackProbe {
    pub name: &'static str,
    pub aarch64_number: u64,
    pub x86_64_number: u64,
    pub missing_result: Errno,
    pub fallback: &'static str,
    pub frozen_build_measurement: MeasurementStatus,
}

/// Registered missing-interface probes. These numbers are NOT admitted by
/// `decode`/`decode_linux` (they still return `Nosys`); the registry only
/// records the honest missing result and the NOT_RUN fallback obligation.
pub const FALLBACK_PROBES: [FallbackProbe; 2] = [
    FallbackProbe {
        name: "clone3",
        aarch64_number: 435,
        x86_64_number: 435,
        missing_result: Errno::Nosys,
        fallback: "clone (aarch64 220 / x86_64 56), only if the frozen build retains the path",
        frozen_build_measurement: MeasurementStatus::NotRun,
    },
    FallbackProbe {
        name: "rseq",
        aarch64_number: 293,
        x86_64_number: 334,
        missing_result: Errno::Nosys,
        fallback: "consistent unsupported path; no main-thread fake success",
        frozen_build_measurement: MeasurementStatus::NotRun,
    },
];

// ---------------------------------------------------------------------------
// Protected typed VFS lookup result -> Linux errno (not 1:1 from E_AUTH).
// ---------------------------------------------------------------------------

/// The operation class a lookup failure is being mapped for. Permission
/// refusals use the errno this operation specifies (`EACCES` vs `EPERM`),
/// never "function does not exist".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupOperation {
    /// Traversal/access/read-style operations: permission refusal is EACCES.
    Access,
    /// Modification operations: permission refusal is EACCES.
    Modify,
    /// Ownership/privilege operations: permission refusal is EPERM.
    Ownership,
}

/// A protected typed lookup result produced by the native VFS authority AFTER
/// it completes permission, object-generation and path checks within the
/// application's authorized root view. The compatibility front-end consumes
/// this typed result; it must not derive Linux errno from the native public
/// `E_AUTH` merge code, which collapses unauthorized and absent objects and
/// cannot distinguish missing/permission/type. Objects outside the authorized
/// view are indistinguishable from missing, so no extra-privilege existence
/// probe can recover the difference (LAC §6.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TypedLookup {
    /// The object exists and the caller may observe it.
    Found(FileInfo),
    /// The object is absent within the authorized view.
    Missing,
    /// The object exists but the caller lacks the required permission.
    Permission,
    /// A path component is not a directory.
    NotDirectory,
    /// The target is a directory where a non-directory is required.
    IsDirectory,
    /// The object is outside the authorized root view. Externally identical
    /// to `Missing`; the distinction is internal and never leaks.
    OutsideView,
}

/// Map a typed lookup failure to the Linux errno for the operation. `Found`
/// is not a failure (`None`). `OutsideView` maps exactly like `Missing` so the
/// authorized view leaks no existence information. There is intentionally no
/// entry point that accepts a raw native error code: the typed result is the
/// only input, so a 1:1 `E_AUTH` translation cannot be expressed.
pub const fn lookup_failure_errno(result: TypedLookup, op: LookupOperation) -> Option<Errno> {
    match result {
        TypedLookup::Found(_) => None,
        TypedLookup::Missing | TypedLookup::OutsideView => Some(Errno::Noent),
        TypedLookup::Permission => Some(match op {
            LookupOperation::Ownership => Errno::Perm,
            LookupOperation::Access | LookupOperation::Modify => Errno::Access,
        }),
        TypedLookup::NotDirectory => Some(Errno::Notdir),
        TypedLookup::IsDirectory => Some(Errno::Isdir),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ImageAbi;
    use crate::linux_abi::{Call, decode_linux};

    #[test]
    fn brk_returns_the_actual_break_not_the_libc_wrapper_convention() {
        let current = 0x2000;
        // Admitted: the new break is returned.
        assert_eq!(
            brk_kernel_result(current, BrkDecision::Admitted(0x3000)),
            0x3000
        );
        // Rejected: the current break is returned, not -ENOMEM, not 0/-1.
        assert_eq!(brk_kernel_result(current, BrkDecision::Rejected), current);
        // A zero request still returns a break value, never a libc success code.
        assert_eq!(brk_kernel_result(0, BrkDecision::Rejected), 0);
    }

    #[test]
    fn mmap_shared_ignores_unknown_bits_but_shared_validate_rejects_them() {
        let unknown_bit = 0x8000_0000;
        // MAP_SHARED: unknown bits are legally ignorable, never EPERM.
        assert_eq!(
            mmap_unknown_bits(MAP_SHARED | MAP_ANONYMOUS | unknown_bit),
            MmapUnknownBits::Ignored(unknown_bit)
        );
        // MAP_PRIVATE: same historical ignore rule.
        assert_eq!(
            mmap_unknown_bits(MAP_PRIVATE | MAP_ANONYMOUS | unknown_bit),
            MmapUnknownBits::Ignored(unknown_bit)
        );
        // MAP_SHARED_VALIDATE: unknown bits must be rejected with EOPNOTSUPP.
        assert_eq!(
            mmap_unknown_bits(MAP_SHARED_VALIDATE | MAP_ANONYMOUS | unknown_bit),
            MmapUnknownBits::Reject(Errno::Opnotsupp)
        );
        // Known bits alone produce no unknown-bit outcome on either type.
        assert_eq!(
            mmap_unknown_bits(MAP_SHARED | MAP_ANONYMOUS),
            MmapUnknownBits::None
        );
        assert_eq!(
            mmap_unknown_bits(MAP_SHARED_VALIDATE | MAP_ANONYMOUS),
            MmapUnknownBits::None
        );
    }

    #[test]
    fn mmap_unknown_bit_rule_never_returns_eperm_and_zero_type_is_einval() {
        for flags in [0u64, MAP_SHARED, MAP_PRIVATE, MAP_SHARED_VALIDATE, u64::MAX] {
            if let MmapUnknownBits::Reject(errno) = mmap_unknown_bits(flags) {
                assert_ne!(errno, Errno::Perm);
            }
        }
        // Type field zero (neither shared nor private) is EINVAL.
        assert_eq!(
            mmap_unknown_bits(MAP_ANONYMOUS),
            MmapUnknownBits::Reject(Errno::Inval)
        );
    }

    #[test]
    fn missing_interfaces_report_real_enosys_and_fallback_is_not_run() {
        for probe in FALLBACK_PROBES {
            assert_eq!(probe.missing_result, Errno::Nosys);
            assert_eq!(probe.frozen_build_measurement, MeasurementStatus::NotRun);
            for (abi, number) in [
                (ImageAbi::Aarch64, probe.aarch64_number),
                (ImageAbi::X86_64, probe.x86_64_number),
            ] {
                assert_eq!(decode_linux(abi, number, [0; 6]), Err(Errno::Nosys));
            }
        }
        // clone3 falls back to clone, which IS admitted on both ISAs.
        assert_eq!(
            decode_linux(ImageAbi::Aarch64, 220, [0; 6]).unwrap().call,
            Call::Clone
        );
        assert_eq!(
            decode_linux(ImageAbi::X86_64, 56, [0; 6]).unwrap().call,
            Call::Clone
        );
    }

    #[test]
    fn outside_view_is_indistinguishable_from_missing() {
        let info = FileInfo {
            inode: 1,
            size: 0,
            mode: 0o100444,
            links: 1,
            uid: 0,
            gid: 0,
        };
        for op in [
            LookupOperation::Access,
            LookupOperation::Modify,
            LookupOperation::Ownership,
        ] {
            assert_eq!(
                lookup_failure_errno(TypedLookup::OutsideView, op),
                lookup_failure_errno(TypedLookup::Missing, op)
            );
            assert_eq!(lookup_failure_errno(TypedLookup::Found(info), op), None);
        }
    }

    #[test]
    fn permission_refusal_uses_the_operation_errno_not_missing() {
        assert_eq!(
            lookup_failure_errno(TypedLookup::Permission, LookupOperation::Access),
            Some(Errno::Access)
        );
        assert_eq!(
            lookup_failure_errno(TypedLookup::Permission, LookupOperation::Modify),
            Some(Errno::Access)
        );
        assert_eq!(
            lookup_failure_errno(TypedLookup::Permission, LookupOperation::Ownership),
            Some(Errno::Perm)
        );
        // A permission refusal never impersonates a missing function/object.
        for op in [
            LookupOperation::Access,
            LookupOperation::Modify,
            LookupOperation::Ownership,
        ] {
            let errno = lookup_failure_errno(TypedLookup::Permission, op).unwrap();
            assert_ne!(errno, Errno::Nosys);
            assert_ne!(errno, Errno::Noent);
        }
    }

    #[test]
    fn type_errors_map_to_the_specific_linux_errno() {
        assert_eq!(
            lookup_failure_errno(TypedLookup::NotDirectory, LookupOperation::Access),
            Some(Errno::Notdir)
        );
        assert_eq!(
            lookup_failure_errno(TypedLookup::IsDirectory, LookupOperation::Modify),
            Some(Errno::Isdir)
        );
    }
}
