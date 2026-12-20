//! Per-task Linux ABI registration held by the existing native process owner.
//!
//! This record has no global registry, scheduler, page ledger or capability
//! authority. The owner installs it after qualified-package staging, reads it
//! again for each stopped context, and closes it before retiring that task.

use super::{Error, startup_catalog_v0199::VerifiedLinuxPackage, syscall_binding::AbiBinding};
use crate::control_plane::Identity;

/// Non-copyable live registration for one holder generation and root/ASID.
pub struct Registration {
    package: VerifiedLinuxPackage,
    binding: Option<AbiBinding>,
}

impl Registration {
    /// The native owner supplies the actual staged root and holder, never ELF
    /// tags or user registers. This checks identity geometry; staging/page
    /// ownership and scheduler publication remain that owner's obligations.
    pub fn new(
        package: VerifiedLinuxPackage,
        holder: Identity,
        root_asid: u64,
    ) -> Result<Self, Error> {
        let binding = AbiBinding::linux_from_registry(&package, holder, root_asid)?;
        Ok(Self {
            package,
            binding: Some(binding),
        })
    }

    /// Reuse the original catalog proof while the native owner stages a child.
    /// This token does not install a root, scheduler record or sandbox.
    #[cfg(feature = "v0303-native-owner-trial")]
    pub const fn qualified_package(&self) -> VerifiedLinuxPackage {
        self.package
    }

    pub const fn package_digest(&self) -> [u8; 32] {
        self.package.digest()
    }

    pub const fn config_digest(&self) -> [u8; 32] {
        self.package.config_digest()
    }

    /// Return a fresh protected binding only for this live task's captured
    /// root. The owner separately proves the context is stopped and exclusively
    /// held; a CPU index is neither an ABI selector nor a substitute for that.
    pub fn authenticate(&self, holder: Identity, captured_root_asid: u64) -> Option<AbiBinding> {
        self.binding?.authenticate(holder, captured_root_asid)
    }

    /// Close new ABI dispatch. This does not claim physical stop, TLB drain,
    /// obligation completion or permission to recycle a page/root/ASID.
    pub fn retire(&mut self) {
        self.binding = None;
    }
}
