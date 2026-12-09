//! Protected syscall-personality selection before interpreting an AArch64 number.
//!
//! This is an internal selector, not a package/wire ABI or a second authority
//! registry. The existing loader owns admission, identity generations, roots and
//! retirement. It installs a binding only after authenticating the package and
//! publishing its protected task registration. A consumer must obtain a fresh
//! binding from that same owner after each captured return or blocked phase.
//!
//! Native ABI v3 remains the default. The explicitly enabled Linux-process
//! trial uses a separately authenticated package and an owner-held registration
//! before reaching its bounded VM/exit decoder. Without that feature its Linux
//! branch refuses every call. No syscall number, register, ELF label, role
//! string or CPU number can install/change the personality.

#[cfg(feature = "v0302-candidate")]
use super::abi_bridge_matrix::AbiKind;
use super::{
    Error,
    syscall::Syscall,
    syscall_v3::{ABI_VERSION, ValidatedCall, decode_aarch64_authorized_svc_v3, preflight_errno},
};
use crate::control_plane::Identity;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Personality {
    NativeV3,
    // Installed only through the feature-gated, qualified-package registry.
    #[allow(dead_code)]
    LinuxAarch64,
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
    /// exit/exit_group in the bounded single-thread process slice.
    #[cfg(feature = "v0303-linux-process-trial")]
    LinuxExit(i32),
    /// An ABI-specific refusal to place in the stopped context's result register.
    Return(i64),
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

    /// Only the qualified-package registration owner selects this personality.
    #[cfg(feature = "v0303-linux-process-trial")]
    pub(crate) fn linux_from_registry(holder: Identity, root_asid: u64) -> Result<Self, Error> {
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
            Personality::LinuxAarch64 => None,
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
            Personality::LinuxAarch64 => AbiKind::LinuxAarch64,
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
            #[cfg(feature = "v0303-linux-process-trial")]
            Personality::LinuxAarch64 => Ok(Self::dispatch_linux(esr, registers)),
            // A default build cannot enroll Linux or reach its VM backend.
            #[cfg(not(feature = "v0303-linux-process-trial"))]
            Personality::LinuxAarch64 => Ok(Dispatch::Return(-38)), // ENOSYS
        }
    }

    #[cfg(feature = "v0303-linux-process-trial")]
    fn dispatch_linux(esr: u64, registers: &[u64; 31]) -> Dispatch {
        if esr != 0x5600_0000 {
            return Dispatch::Return(super::linux_vm::Error::Invalid as i64);
        }
        match registers[8] {
            93 | 94 => Dispatch::LinuxExit((registers[0] & 0xff) as i32),
            _ => match super::linux_vm::decode_aarch64(esr, registers) {
                Ok(call) => Dispatch::LinuxVm(call),
                Err(error) => Dispatch::Return(error as i64),
            },
        }
    }
}

#[cfg(test)]
mod tests;
