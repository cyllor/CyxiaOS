//! Candidate per-call Linux syscall dispatch bridge (LA-T01; LAC §6.1/§6.2).
//!
//! CANDIDATE/NOT_RUN. This bridge consumes the protected [`AbiBinding`] BEFORE
//! interpreting any syscall number, then routes Linux numbers to the posix
//! backend semantics in a separate namespace. It never feeds a Linux number to
//! the native F04 table or the historical NativeOs/desktop table, and a native
//! binding never enters the Linux table. The native 19 numbers, the old wire
//! and reserved semantics keep their existing meaning.
//!
//! No verified Linux package loader exists, so the production Linux branch
//! stays ENOSYS: [`Enrollment::current_slice`] derives from the candidate
//! matrix (all Linux entries unenrolled) and the bridge refuses with the same
//! `-38` the protected `AbiBinding` Linux branch returns. The routing mechanism
//! below is exercised only by candidate tests; it grants no authority and is
//! not wired into the default closure.
//!
//! Fail-closed invariants:
//! * binding authentication/freshness precedes number interpretation;
//! * a forged ABI (native binding presented to the Linux bridge) is refused;
//! * an unimplemented operation returns a real ENOSYS, never a fake success;
//! * decode/backend results live in the Linux errno space; malformed values
//!   fail closed to ENOSYS rather than leaking a native code;
//! * every refusal record binds the real installed ABI, not a caller claim.

use super::{AbiKind, linux_backend_enrolled};
use crate::control_plane::Identity;
use crate::security::syscall_binding::AbiBinding;

/// Linux ENOSYS, identical to the protected `AbiBinding` Linux dispatch refusal
/// and the matrix's recorded Linux missing-result.
pub const LINUX_ENOSYS: i64 = -38;
/// Largest Linux errno magnitude (`MAX_ERRNO`). A result below `-4095` is not a
/// legal Linux errno/success value and fails closed.
const MAX_LINUX_ERRNO: i64 = 4095;

/// Why the bridge refused before/without interpreting a number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// The expected binding failed owner authentication or is not the owner's
    /// fresh current snapshot (retired/replaced/stale registration).
    StaleRegistration,
    /// The installed personality is not Linux AArch64; a native binding must
    /// never be interpreted through the Linux table.
    ForgedAbi,
    /// No verified Linux package loader/backend is enrolled.
    NotEnrolled,
}

/// The bridge outcome. `Result` is placed in the stopped context's result
/// register; `Refused` is an authority/enrollment refusal recorded against the
/// real installed ABI (LA-T01: refusal records bind the real ABI).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Result(i64),
    Refused {
        installed_abi: AbiKind,
        reason: RefusalReason,
    },
}

impl Outcome {
    /// Value for the result register (x0). Authority/enrollment refusals fail
    /// closed to ENOSYS; they never leak a native public code and never fall
    /// back to the native table.
    pub const fn result_register(self) -> i64 {
        match self {
            Self::Result(value) => value,
            Self::Refused { .. } => LINUX_ENOSYS,
        }
    }
}

/// A backend's Linux-space result. `Completed` carries the Linux ABI result
/// (e.g. brk's actual program break, a read byte count, or a negative Linux
/// errno the backend computed from a protected typed lookup). `Unimplemented`
/// is the honest missing-operation report; the bridge turns it into ENOSYS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendResult {
    Completed(i64),
    Unimplemented,
}

/// The posix backend namespace. Operations are typed keys, never raw syscall
/// numbers: a number cannot select a backend operation, and the bridge passes
/// only the decoded operation plus the argument registers. The real adapter
/// (kernel integration) implements this over the posix `Process`/object
/// backend with `Operation = linux_abi::Call`.
pub trait LinuxBackend {
    type Operation;
    fn execute(&mut self, operation: Self::Operation, args: [u64; 6]) -> BackendResult;
}

/// Enrollment authority. The private field keeps a request/register/role from
/// asserting enrollment; only the protected owner's matrix-derived state (or a
/// candidate test) constructs it.
#[derive(Clone, Copy, Debug)]
pub struct Enrollment {
    enrolled: bool,
}

impl Enrollment {
    /// The current slice's real enrollment state, derived from the candidate
    /// matrix. Today this is unenrolled, so the bridge keeps refusing ENOSYS.
    pub fn current_slice() -> Self {
        Self {
            enrolled: linux_backend_enrolled(),
        }
    }

    /// Whether a backend is enrolled. Read-only; grants no authority.
    pub const fn is_enrolled(self) -> bool {
        self.enrolled
    }

    /// Candidate mechanism test only: exercises the routing path without
    /// enrolling a production backend. Never available outside tests.
    #[cfg(test)]
    fn mechanism_candidate() -> Self {
        Self { enrolled: true }
    }
}

/// Proof that the protected binding was authenticated and selected Linux
/// AArch64. The private constructor means only [`admit`] (or a candidate test)
/// produces it; a caller claim cannot forge it.
#[derive(Clone, Copy, Debug)]
pub struct AdmittedLinux {
    _private: (),
}

impl AdmittedLinux {
    #[cfg(test)]
    fn mechanism_candidate() -> Self {
        Self { _private: () }
    }
}

/// Authenticate the expected binding against the owner's fresh snapshot and
/// confirm the installed personality is Linux AArch64 — all before any number
/// is read. The owner authenticates its full task record before this check.
fn admit(
    expected: AbiBinding,
    current: AbiBinding,
    holder: Identity,
    captured_root_asid: u64,
) -> Result<AdmittedLinux, RefusalReason> {
    let authenticated = expected
        .authenticate(holder, captured_root_asid)
        .ok_or(RefusalReason::StaleRegistration)?;
    if authenticated != current {
        return Err(RefusalReason::StaleRegistration);
    }
    if authenticated.abi_kind() != AbiKind::LinuxAarch64 {
        return Err(RefusalReason::ForgedAbi);
    }
    Ok(AdmittedLinux { _private: () })
}

/// Protected Linux dispatch entry point. Authenticates the binding first, then
/// routes the number through the Linux namespace. `decode` is the Linux-only
/// decoder (the posix adapter supplies `linux_abi::decode_linux` mapped to
/// negative Linux errno); it is never the native decoder.
pub fn dispatch_linux_aarch64<B: LinuxBackend>(
    expected: AbiBinding,
    current: AbiBinding,
    holder: Identity,
    captured_root_asid: u64,
    enrollment: Enrollment,
    number: u64,
    args: [u64; 6],
    decode: impl FnOnce(u64, [u64; 6]) -> Result<B::Operation, i64>,
    backend: &mut B,
) -> Outcome {
    let admitted = match admit(expected, current, holder, captured_root_asid) {
        Ok(admitted) => admitted,
        Err(reason) => {
            return Outcome::Refused {
                installed_abi: expected.abi_kind(),
                reason,
            };
        }
    };
    route(admitted, enrollment, number, args, decode, backend)
}

/// Route an already-admitted Linux call. Separated from binding admission so
/// the mechanism is testable without a production Linux constructor; the
/// `AdmittedLinux` token cannot be forged by a caller. An unenrolled backend
/// refuses with the matrix's ENOSYS before the number is interpreted.
pub fn route<B: LinuxBackend>(
    _admitted: AdmittedLinux,
    enrollment: Enrollment,
    number: u64,
    args: [u64; 6],
    decode: impl FnOnce(u64, [u64; 6]) -> Result<B::Operation, i64>,
    backend: &mut B,
) -> Outcome {
    if !enrollment.enrolled {
        return Outcome::Refused {
            installed_abi: AbiKind::LinuxAarch64,
            reason: RefusalReason::NotEnrolled,
        };
    }
    let operation = match decode(number, args) {
        Ok(operation) => operation,
        // A decode refusal is already a negative Linux errno (e.g. ENOSYS for
        // an unknown/legacy number). A non-negative "error" is malformed and
        // fails closed rather than being placed in the result register.
        Err(errno) if errno < 0 => return Outcome::Result(errno),
        Err(_) => return Outcome::Result(LINUX_ENOSYS),
    };
    match backend.execute(operation, args) {
        BackendResult::Unimplemented => Outcome::Result(LINUX_ENOSYS),
        BackendResult::Completed(value) if value >= -MAX_LINUX_ERRNO => Outcome::Result(value),
        BackendResult::Completed(_) => Outcome::Result(LINUX_ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::abi_bridge_matrix::{EntryClass, entry, linux_missing_result};
    use crate::security::syscall::Syscall;
    use crate::security::syscall::decode_syscall;
    use crate::security::syscall_v3::ABI_VERSION;

    const HOLDER: Identity = Identity {
        id: 6,
        generation: 19,
    };
    const ROOT_ASID: u64 = (0xa0u64 << 48) | 0x0010_0000;

    fn native() -> AbiBinding {
        AbiBinding::native_from_registry(HOLDER, ROOT_ASID, ABI_VERSION).unwrap()
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TestOp {
        Write,
        Fstat,
        Read,
        Brk,
    }

    struct TestBackend {
        executed: Option<(TestOp, [u64; 6])>,
        result: BackendResult,
    }

    impl TestBackend {
        fn new(result: BackendResult) -> Self {
            Self {
                executed: None,
                result,
            }
        }
    }

    impl LinuxBackend for TestBackend {
        type Operation = TestOp;
        fn execute(&mut self, operation: TestOp, args: [u64; 6]) -> BackendResult {
            self.executed = Some((operation, args));
            self.result
        }
    }

    fn decode(number: u64, _args: [u64; 6]) -> Result<TestOp, i64> {
        match number {
            0x40 => Ok(TestOp::Write),
            0x50 => Ok(TestOp::Fstat),
            63 => Ok(TestOp::Read),
            214 => Ok(TestOp::Brk),
            // The legacy desktop block and unknown numbers are ENOSYS in the
            // Linux namespace (the real posix decode_linux refuses the block).
            _ => Err(LINUX_ENOSYS),
        }
    }

    fn wrong_table(_number: u64, _args: [u64; 6]) -> Result<TestOp, i64> {
        panic!("wrong ABI table: a number was interpreted before admission");
    }

    #[test]
    fn native_binding_is_refused_before_any_number_interpretation() {
        let binding = native();
        for number in [0x40, 0x50, 222, 64, 80, 0x4359_5810, 0, 1, u64::MAX] {
            let mut backend = TestBackend::new(BackendResult::Completed(0));
            let outcome = dispatch_linux_aarch64(
                binding,
                binding,
                HOLDER,
                ROOT_ASID,
                Enrollment::mechanism_candidate(),
                number,
                [u64::MAX; 6],
                wrong_table,
                &mut backend,
            );
            assert_eq!(
                outcome,
                Outcome::Refused {
                    installed_abi: AbiKind::NativeV3,
                    reason: RefusalReason::ForgedAbi
                }
            );
            assert_eq!(outcome.result_register(), LINUX_ENOSYS);
            assert_eq!(backend.executed, None);
        }
    }

    #[test]
    fn stale_or_forged_registration_fails_closed_before_decode() {
        let binding = native();
        let mut backend = TestBackend::new(BackendResult::Completed(0));
        // Wrong holder generation.
        let wrong_holder = Identity {
            id: 6,
            generation: 20,
        };
        assert_eq!(
            dispatch_linux_aarch64(
                binding,
                binding,
                wrong_holder,
                ROOT_ASID,
                Enrollment::mechanism_candidate(),
                0x40,
                [0; 6],
                wrong_table,
                &mut backend
            ),
            Outcome::Refused {
                installed_abi: AbiKind::NativeV3,
                reason: RefusalReason::StaleRegistration
            }
        );
        // Wrong captured root ASID.
        assert_eq!(
            dispatch_linux_aarch64(
                binding,
                binding,
                HOLDER,
                ROOT_ASID ^ 0x1000,
                Enrollment::mechanism_candidate(),
                0x40,
                [0; 6],
                wrong_table,
                &mut backend
            )
            .result_register(),
            LINUX_ENOSYS
        );
        // Expected != current (retired/replaced snapshot).
        let other = AbiBinding::native_from_registry(
            Identity {
                id: 7,
                generation: 1,
            },
            ROOT_ASID,
            ABI_VERSION,
        )
        .unwrap();
        assert_eq!(
            dispatch_linux_aarch64(
                binding,
                other,
                HOLDER,
                ROOT_ASID,
                Enrollment::mechanism_candidate(),
                0x40,
                [0; 6],
                wrong_table,
                &mut backend
            ),
            Outcome::Refused {
                installed_abi: AbiKind::NativeV3,
                reason: RefusalReason::StaleRegistration
            }
        );
        assert_eq!(backend.executed, None);
    }

    #[test]
    fn unenrolled_linux_refusal_matches_the_matrix_missing_result() {
        // The current slice has no enrolled Linux backend.
        assert!(!linux_backend_enrolled());
        assert!(!Enrollment::current_slice().enrolled);
        let mut backend = TestBackend::new(BackendResult::Completed(0));
        let outcome = route(
            AdmittedLinux::mechanism_candidate(),
            Enrollment::current_slice(),
            0x40,
            [0; 6],
            wrong_table,
            &mut backend,
        );
        assert_eq!(
            outcome,
            Outcome::Refused {
                installed_abi: AbiKind::LinuxAarch64,
                reason: RefusalReason::NotEnrolled
            }
        );
        // Identical to the matrix's recorded Linux missing-result and the
        // protected AbiBinding Linux branch (-38).
        let entry = entry(EntryClass::SessionLaunch).unwrap();
        assert_eq!(
            outcome.result_register(),
            linux_missing_result(entry).unwrap()
        );
        assert_eq!(outcome.result_register(), LINUX_ENOSYS);
        assert_eq!(backend.executed, None);
    }

    #[test]
    fn collision_numbers_route_to_linux_semantics_not_native() {
        // Same numbers, different protected binding: under Linux, 0x40 is
        // write and 0x50 is fstat. The native meanings are preserved and never
        // consulted by this bridge.
        assert_eq!(decode_syscall(0x40), Ok(Syscall::ReadSnapshot));
        assert_eq!(decode_syscall(0x50), Ok(Syscall::ServiceCall));
        for (number, op) in [(0x40, TestOp::Write), (0x50, TestOp::Fstat)] {
            let mut backend = TestBackend::new(BackendResult::Completed(7));
            let args = [1, 0x1000, 8, 0, 0, 0];
            let outcome = route(
                AdmittedLinux::mechanism_candidate(),
                Enrollment::mechanism_candidate(),
                number,
                args,
                decode,
                &mut backend,
            );
            assert_eq!(outcome, Outcome::Result(7));
            assert_eq!(backend.executed, Some((op, args)));
        }
    }

    #[test]
    fn unimplemented_operation_returns_enosys_without_native_fallback() {
        let mut backend = TestBackend::new(BackendResult::Unimplemented);
        let outcome = route(
            AdmittedLinux::mechanism_candidate(),
            Enrollment::mechanism_candidate(),
            63,
            [0; 6],
            decode,
            &mut backend,
        );
        assert_eq!(outcome, Outcome::Result(LINUX_ENOSYS));
        assert_eq!(backend.executed, Some((TestOp::Read, [0; 6])));
    }

    #[test]
    fn decode_refusal_is_linux_errno_and_malformed_fails_closed() {
        let mut backend = TestBackend::new(BackendResult::Completed(0));
        // Unknown/legacy number: decode returns ENOSYS, backend never runs.
        assert_eq!(
            route(
                AdmittedLinux::mechanism_candidate(),
                Enrollment::mechanism_candidate(),
                0x4359_5810,
                [0; 6],
                decode,
                &mut backend
            ),
            Outcome::Result(LINUX_ENOSYS)
        );
        assert_eq!(backend.executed, None);
        // A specific Linux errno passes through unchanged.
        assert_eq!(
            route(
                AdmittedLinux::mechanism_candidate(),
                Enrollment::mechanism_candidate(),
                0,
                [0; 6],
                |_, _| Err(-22),
                &mut backend
            ),
            Outcome::Result(-22)
        );
        // A non-negative "error" is malformed and fails closed to ENOSYS.
        for bad in [0i64, 5, 38] {
            assert_eq!(
                route(
                    AdmittedLinux::mechanism_candidate(),
                    Enrollment::mechanism_candidate(),
                    0,
                    [0; 6],
                    |_, _| Err(bad),
                    &mut backend
                ),
                Outcome::Result(LINUX_ENOSYS)
            );
        }
    }

    #[test]
    fn backend_results_stay_in_the_linux_value_space() {
        for (value, expected) in [
            (0i64, 0i64),
            (0x1000, 0x1000), // brk-style actual program break
            (-1, -1),
            (-4095, -4095),
            (-4096, LINUX_ENOSYS), // malformed: below -MAX_ERRNO
            (i64::MIN, LINUX_ENOSYS),
        ] {
            let mut backend = TestBackend::new(BackendResult::Completed(value));
            assert_eq!(
                route(
                    AdmittedLinux::mechanism_candidate(),
                    Enrollment::mechanism_candidate(),
                    214,
                    [0; 6],
                    decode,
                    &mut backend
                ),
                Outcome::Result(expected)
            );
        }
    }

    #[test]
    fn raw_number_never_selects_a_backend_operation() {
        // The backend receives a typed operation and the argument registers,
        // never the raw number. Changing the number only changes what decode
        // produces; the backend cannot be called with a number directly.
        let mut backend = TestBackend::new(BackendResult::Completed(3));
        let args = [9, 8, 7, 6, 5, 4];
        route(
            AdmittedLinux::mechanism_candidate(),
            Enrollment::mechanism_candidate(),
            214,
            args,
            decode,
            &mut backend,
        );
        assert_eq!(backend.executed, Some((TestOp::Brk, args)));
        // The recorded operation is the decoded key, not the number 214.
        let (op, recorded_args) = backend.executed.unwrap();
        assert_eq!(op, TestOp::Brk);
        assert_eq!(recorded_args, args);
    }

    #[test]
    fn refusal_record_binds_the_real_installed_abi() {
        // A caller reaching the Linux bridge with a native binding is a forged
        // ABI; the record names the real installed native ABI, not a claim.
        let binding = native();
        let mut backend = TestBackend::new(BackendResult::Completed(0));
        let outcome = dispatch_linux_aarch64(
            binding,
            binding,
            HOLDER,
            ROOT_ASID,
            Enrollment::mechanism_candidate(),
            0x40,
            [0; 6],
            wrong_table,
            &mut backend,
        );
        match outcome {
            Outcome::Refused { installed_abi, .. } => {
                assert_eq!(installed_abi, AbiKind::NativeV3);
                assert_eq!(installed_abi, binding.abi_kind());
            }
            _ => panic!("expected a refusal bound to the real ABI"),
        }
    }
}
