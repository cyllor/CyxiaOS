//! Protected syscall-personality selection before interpreting an AArch64 number.
//!
//! This is an internal selector, not a package/wire ABI or a second authority
//! registry. The existing loader owns admission, identity generations, roots and
//! retirement. It installs a binding only after authenticating the package and
//! publishing its protected task registration. A consumer must obtain a fresh
//! binding from that same owner after each captured return or blocked phase.
//!
//! Standard builds support native ABI v3 and the signed Linux personality.
//! Only a separately authenticated package with a live owner registration can
//! reach the bounded Linux thread/VM/exit decoder. A minimal build cannot
//! construct that personality. No syscall number, register, ELF label, role
//! string or CPU number can install/change the personality.
//!
//! The separate v0302 RuntimeBundle candidate has its own private personality.
//! Candidate registration never enables the process-trial backend, even when
//! both features are built together; all candidate calls remain ENOSYS.

#[cfg(feature = "v0302-candidate")]
use super::abi_bridge_matrix::AbiKind;
use super::{
    Error,
    syscall::Syscall,
    syscall_v3::{ABI_VERSION, ValidatedCall, decode_aarch64_authorized_svc_v3, preflight_errno},
};
use crate::control_plane::Identity;

// The in-kernel binding already occupies four words on AArch64. A
// word-sized tag avoids fragmented, unaligned copies of a padded enum
// when comparing the entry and trap registrations on strict-align builds.
#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Personality {
    NativeV3,
    // A minimal build cannot represent a qualified Linux process.
    #[cfg(feature = "v0303-linux-process-trial")]
    LinuxAarch64,
    // Content-authenticated candidate only; not a qualified process package.
    #[cfg(any(
        feature = "v0302-candidate",
        all(test, not(feature = "v0303-linux-process-trial"))
    ))]
    LinuxCandidateAarch64,
}

/// Snapshot of an already authenticated native registration. Private fields and
/// crate-private construction keep the external kernel consumer on the existing
/// loader's authentication path. This value grants no object/capability rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbiBinding {
    holder: Identity,
    root_asid: u64,
    personality: Personality,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dispatch {
    /// Native preflight succeeded; the caller still owns actual capability,
    /// user-copy, object-generation, budget and publication checks.
    Native(ValidatedCall),
    /// Normalized Linux request; the existing native VM owner still checks its
    /// live space, permission, request custody and resource budgets.
    #[cfg(feature = "v0303-linux-process-trial")]
    LinuxVm(super::linux_vm::Call),
    /// Applies only to the signed single-context process. A richer owner
    /// must resolve the actual thread and process separately.
    #[cfg(feature = "v0303-linux-process-trial")]
    LinuxThread(LinuxThreadCall),
    /// exit/exit_group in the bounded single-thread process slice.
    #[cfg(feature = "v0303-linux-process-trial")]
    LinuxExit(i32),
    /// An ABI-specific refusal to place in the stopped context's result register.
    Return(i64),
}

/// Register values are arguments, never the returned identity or a pin.
#[cfg(feature = "v0303-linux-process-trial")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxThreadCall {
    GetPid,
    GetTid,
    SetTidAddress(u64),
}

// ---- Candidate Linux package admission (LA-T01; opt-in, CANDIDATE/NOT_RUN) ----
//
// The two enrollment proofs remain separate. `native_from_registry` still
// admits native ABI v3 only, `LifecycleBinding::new` still rejects every other
// ABI, and the candidate dispatch branch refuses every call with ENOSYS. These
// gated items let the protected owner install a Linux binding ONLY after
// authenticating a frozen L1 RuntimeBundle candidate and publishing the protected
// task registration. No syscall number, register, ELF tag, role string or CPU
// number can reach the constructor or choose the personality. Only the signed
// package registration below enrolls the bounded Linux backend.

/// Draft frozen RuntimeBundle candidate interface (LAC §5.2). L1 owns the
/// immutable manifest artifact; the integrator rebinds these digests to the
/// frozen `runtime_bundle_candidate.json` at serial integration. Every field is
/// a SHA-256 digest; a zero digest is UNBOUND and fails admission closed. This
/// is a protected boot record, not a wire schema or a package self-claim.
#[cfg(feature = "v0302-candidate")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeBundleCandidate {
    /// SHA-256 of the immutable RuntimeBundle manifest bytes.
    pub manifest_digest: [u8; 32],
    /// SHA-256 of the approved dynamic loader (PT_INTERP) image.
    pub loader_digest: [u8; 32],
    /// SHA-256 of the frozen libc image.
    pub libc_digest: [u8; 32],
    /// SHA-256 of the application image.
    pub image_digest: [u8; 32],
}

/// The owner's exclusive, immutable package copy presented for authentication.
/// Mirrors the native `RolePackageInput` discipline: the loader hashes these
/// bytes against the frozen candidate; no live EL0 byte is read here.
#[cfg(feature = "v0302-candidate")]
#[derive(Clone, Copy)]
pub struct LinuxPackageInput<'a> {
    pub manifest_bytes: &'a [u8],
    pub image_bytes: &'a [u8],
    pub loader_bytes: &'a [u8],
    pub libc_bytes: &'a [u8],
}

/// Authenticated Linux runtime proof. Private fields and a single constructor
/// keep it owner-installed: only `VerifiedLinuxRuntime::verify` can mint it, and
/// only after every frozen digest is bound and every presented byte hashes to
/// the frozen candidate. It grants no object/capability rights. The personality
/// constructor (`AbiBinding::linux_candidate_from_registry`) stays crate-private, so no
/// external crate can install a Linux binding without this authenticated proof.
#[cfg(feature = "v0302-candidate")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedLinuxRuntime {
    bundle_digest: [u8; 32],
    image_digest: [u8; 32],
}

#[cfg(feature = "v0302-candidate")]
impl VerifiedLinuxRuntime {
    /// Bounded authentication of a candidate Linux package against the frozen L1
    /// RuntimeBundle candidate. Fail-closed: UNBOUND digests, empty/oversize
    /// inputs or any hash mismatch deny admission and mint no proof. This
    /// authenticates immutable content only; it is not a trusted-launch proof and
    /// enrolls no syscall backend (the candidate dispatch branch still returns
    /// ENOSYS). Mirrors the native `VerifiedRolePackage::verify` owner discipline.
    pub fn verify(
        frozen: &RuntimeBundleCandidate,
        input: &LinuxPackageInput<'_>,
    ) -> Result<Self, Error> {
        use sha2::{Digest, Sha256};
        const MAX_MANIFEST_BYTES: usize = 64 * 1024;
        const MAX_COMPONENT_BYTES: usize = 8 * 1024 * 1024;
        let manifest = input.manifest_bytes;
        if manifest.is_empty()
            || manifest.len() > MAX_MANIFEST_BYTES
            || input.image_bytes.is_empty()
            || input.image_bytes.len() > MAX_COMPONENT_BYTES
            || input.loader_bytes.len() > MAX_COMPONENT_BYTES
            || input.libc_bytes.len() > MAX_COMPONENT_BYTES
        {
            return Err(Error::Invalid);
        }
        // UNBOUND fields fail closed; an empty digest is never "approved".
        if frozen.manifest_digest == [0; 32]
            || frozen.loader_digest == [0; 32]
            || frozen.libc_digest == [0; 32]
            || frozen.image_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        let hash = |bytes: &[u8]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(bytes);
            h.finalize().into()
        };
        if hash(manifest) != frozen.manifest_digest
            || hash(input.image_bytes) != frozen.image_digest
            || hash(input.loader_bytes) != frozen.loader_digest
            || hash(input.libc_bytes) != frozen.libc_digest
        {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            bundle_digest: frozen.manifest_digest,
            image_digest: frozen.image_digest,
        })
    }
}

impl AbiBinding {
    fn valid_registration(holder: Identity, root_asid: u64) -> bool {
        let root = root_asid & ((1u64 << 48) - 1);
        holder.valid() && root != 0 && root.is_multiple_of(4096) && root_asid >> 48 != 0
    }

    /// Called by the existing protected registry, never by an ELF/tag decoder.
    /// The caller already verified the native package and owns its live identity.
    pub(crate) fn native_from_registry(
        holder: Identity,
        root_asid: u64,
        verified_package_abi: u16,
    ) -> Result<Self, Error> {
        if verified_package_abi != ABI_VERSION || !Self::valid_registration(holder, root_asid) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            holder,
            root_asid,
            personality: Personality::NativeV3,
        })
    }

    /// Gated candidate Linux content-registration constructor (LA-T01; opt-in, NOT_RUN).
    /// Called by the protected registry owner ONLY after it authenticated the
    /// frozen RuntimeBundle candidate (`verify_runtime_bundle_candidate`) and
    /// owns the live protected task registration. The personality is fixed here;
    /// no ABI version field, ELF tag, register, role string or CPU number is
    /// accepted or can select it. This constructor is unreachable without the
    /// candidate feature and its proof, and never installs a syscall backend.
    #[cfg(feature = "v0302-candidate")]
    pub(crate) fn linux_candidate_from_registry(
        holder: Identity,
        root_asid: u64,
        verified: &VerifiedLinuxRuntime,
    ) -> Result<Self, Error> {
        let root = root_asid & ((1u64 << 48) - 1);
        if !holder.valid()
            || verified.bundle_digest == [0; 32]
            || verified.image_digest == [0; 32]
            || root == 0
            || !root.is_multiple_of(4096)
            || root_asid >> 48 == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            holder,
            root_asid,
            personality: Personality::LinuxCandidateAarch64,
        })
    }

    /// Only the qualified-package registration owner selects this personality.
    #[cfg(feature = "v0303-linux-process-trial")]
    pub(crate) fn linux_from_registry(
        _package: &super::startup_catalog_v0199::VerifiedLinuxPackage,
        holder: Identity,
        root_asid: u64,
    ) -> Result<Self, Error> {
        if !Self::valid_registration(holder, root_asid) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            holder,
            root_asid,
            personality: Personality::LinuxAarch64,
        })
    }

    /// The existing owner authenticates its full task record before this check.
    /// Scheduling placement/ownership remains that owner's responsibility and
    /// cannot choose a personality here.
    pub(crate) fn authenticate(self, holder: Identity, captured_root_asid: u64) -> Option<Self> {
        (self.holder == holder && self.root_asid == captured_root_asid).then_some(self)
    }

    /// Compatibility accessor for existing native-only consumers and evidence.
    pub const fn native_version(self) -> Option<u16> {
        match self.personality {
            Personality::NativeV3 => Some(ABI_VERSION),
            #[cfg(feature = "v0303-linux-process-trial")]
            Personality::LinuxAarch64 => None,
            #[cfg(any(
                feature = "v0302-candidate",
                all(test, not(feature = "v0303-linux-process-trial"))
            ))]
            Personality::LinuxCandidateAarch64 => None,
        }
    }

    /// The installed personality as a logical ABI kind for the candidate
    /// bridge-matrix cross-check (`security::abi_bridge_matrix`). This grants
    /// no entry authority and selects no operation: the matrix still requires
    /// the protected installer identity, current authorization and encoding
    /// checks, and no request field can change the installed personality.
    /// Opt-in with the candidate bridge matrix; the default closure is unchanged.
    #[cfg(feature = "v0302-candidate")]
    pub const fn abi_kind(self) -> AbiKind {
        match self.personality {
            Personality::NativeV3 => AbiKind::NativeV3,
            #[cfg(feature = "v0303-linux-process-trial")]
            Personality::LinuxAarch64 => AbiKind::LinuxAarch64,
            Personality::LinuxCandidateAarch64 => AbiKind::LinuxAarch64,
        }
    }

    /// Compare the expected registration with the owner's fresh authenticated
    /// snapshot before reading/interpreting any syscall number or argument.
    /// Retired/replaced tasks must not supply `current`; the owner rejects them.
    pub fn dispatch_aarch64(
        self,
        current: Self,
        esr: u64,
        registers: &[u64; 31],
        permits_native: impl FnOnce(Syscall, u64) -> bool,
    ) -> Result<Dispatch, Error> {
        if self != current {
            return Err(Error::Unauthorized);
        }
        match self.personality {
            Personality::NativeV3 => Ok(
                match decode_aarch64_authorized_svc_v3(ABI_VERSION, esr, registers, permits_native)
                {
                    Ok(call) => Dispatch::Native(call),
                    Err(error) => Dispatch::Return(preflight_errno(error)),
                },
            ),
            // A RuntimeBundle content proof is never process-trial authority.
            #[cfg(any(
                feature = "v0302-candidate",
                all(test, not(feature = "v0303-linux-process-trial"))
            ))]
            Personality::LinuxCandidateAarch64 => Ok(Dispatch::Return(-38)),
            #[cfg(feature = "v0303-linux-process-trial")]
            Personality::LinuxAarch64 => Ok(Self::dispatch_linux(esr, registers)),
        }
    }

    #[cfg(feature = "v0303-linux-process-trial")]
    fn dispatch_linux(esr: u64, registers: &[u64; 31]) -> Dispatch {
        if esr != 0x5600_0000 {
            return Dispatch::Return(super::linux_vm::Error::Invalid as i64);
        }
        match registers[8] {
            93 | 94 => Dispatch::LinuxExit((registers[0] & 0xff) as i32),
            96 => Dispatch::LinuxThread(LinuxThreadCall::SetTidAddress(registers[0])),
            172 => Dispatch::LinuxThread(LinuxThreadCall::GetPid),
            178 => Dispatch::LinuxThread(LinuxThreadCall::GetTid),
            _ => match super::linux_vm::decode_aarch64(esr, registers) {
                Ok(call) => Dispatch::LinuxVm(call),
                Err(error) => Dispatch::Return(error as i64),
            },
        }
    }
}

#[cfg(test)]
mod tests;
