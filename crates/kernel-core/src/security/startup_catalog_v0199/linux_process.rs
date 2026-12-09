//! Explicit Linux-process trial admission, independent of native ABI3 signing.
//!
//! The build must opt into the bounded trial and supply a distinct package and
//! signature. Neither an ELF OSABI tag nor a native business-package signature
//! can select the Linux personality. This domain does not revise an existing
//! package ABI number, wire format, permission bit or reserved field.

use super::{Error, PinnedStartupCatalog, VerifiedOfflineConfig, verify_startup_signature};

/// Candidate signature domain for the single-thread AArch64 Linux VM slice.
/// The signed message is this label followed by the offline-policy digest and
/// the immutable ELF's SHA-256, each exactly 32 bytes.
pub const LINUX_PROCESS_SIGNATURE_LABEL: &[u8] = b"CYX/STARTUP-LINUX-PROCESS-TRIAL/v1";

/// Evidence of catalog qualification, not an executable mapping or capability.
/// Only the catalog verifier constructs this token. The loader must still
/// validate the exact bytes/layout, stage its private root, and install a live
/// registration before publishing a runnable task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedLinuxPackage {
    config: [u8; 32],
    digest: [u8; 32],
}

impl VerifiedLinuxPackage {
    pub const fn digest(self) -> [u8; 32] {
        self.digest
    }

    pub const fn config_digest(self) -> [u8; 32] {
        self.config
    }
}

impl PinnedStartupCatalog<'_> {
    /// Qualify a separately signed Linux package under the current pinned
    /// offline policy. Existing task-service grants remain separately checked
    /// against this same package digest by their native owner.
    pub fn qualify_linux_business_package(
        &self,
        policy: &VerifiedOfflineConfig<'_>,
        package_digest: [u8; 32],
        signature: &[u8; 64],
    ) -> Result<VerifiedLinuxPackage, Error> {
        if policy.wire() != self.offline_config {
            return Err(Error::Conflict);
        }
        if package_digest == [0; 32] {
            return Err(Error::Invalid);
        }
        let mut message = [0; LINUX_PROCESS_SIGNATURE_LABEL.len() + 64];
        let (label, body) = message.split_at_mut(LINUX_PROCESS_SIGNATURE_LABEL.len());
        let (config, package) = body.split_at_mut(32);
        label.copy_from_slice(LINUX_PROCESS_SIGNATURE_LABEL);
        config.copy_from_slice(&policy.digest());
        package.copy_from_slice(&package_digest);
        verify_startup_signature(self.boot_public_key, signature, &message)?;
        Ok(VerifiedLinuxPackage {
            config: policy.digest(),
            digest: package_digest,
        })
    }
}
