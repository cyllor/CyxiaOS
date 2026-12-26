//! Separately signed runtime identity for the isolated native-owner trial.
//!
//! A runtime manifest is an actual immutable catalog object. Its digest is
//! never synthesized from the policy or executable digest. This candidate
//! format has its own domain and does not reinterpret an existing syscall,
//! package ABI, permission bit, reserved field, or production approval.
//! Only self-contained static AArch64 PIE models are supported. Model 2 adds
//! bounded local-exec TLS and signed in-image RELATIVE relocations; dynamic
//! loaders, libraries, symbol lookup and dynamic TLS remain unsupported.
//!
//! The exact 128-byte little-endian manifest layout is: magic [0,8), version
//! u16 at 8, length u16 at 10, execution model u32 at 12, runtime generation
//! u64 at 16, initial role u32 at 24, direct-child template mask u32 at 28,
//! process/thread/FD/IPC maxima u16 at 32/34/36/38, template generation u64 at
//! 40, ELF SHA-256 [48,80), total context maximum u16 at 80, and required-zero
//! bytes [82,128). The signature covers its own domain, policy digest, qualified
//! ELF digest and SHA-256 of all 128 manifest bytes, in that order.
//!
//! CYXOWNR2 has its own signature domain. Word 28 is exclusively the Linux
//! same-role derivation mask (bit 0 fork, bit 1 vfork). There is no launcher
//! edge in this profile. Both versions require the entire zero tail.

use super::{
    Error, PinnedStartupCatalog, VerifiedLinuxPackage, VerifiedOfflineConfig,
    verify_startup_signature,
};
use crate::control_plane::pie_image_v0199::PieImage;
use sha2::{Digest, Sha256};

#[cfg(feature = "v0303-group-arena-trial")]
pub mod group_policy;

pub const NATIVE_OWNER_RUNTIME_BYTES: usize = 128;
pub const NATIVE_OWNER_SIGNATURE_LABEL: &[u8] = b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v1";
const LINUX_DERIVATION_LABEL: &[u8] = b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v2";
const LINUX_FORK: u32 = 1;
const LINUX_VFORK: u32 = 2;
pub const STATIC_SELF_CONTAINED: u32 = 1;
pub const STATIC_TLS_RELATIVE: u32 =
    crate::control_plane::pie_image_v0199::native_static::EXECUTION_MODEL;
pub const DYNAMIC_RELATIVE: u32 =
    crate::control_plane::pie_image_v0199::native_dynamic::EXECUTION_MODEL;
pub const MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const MAX_PROCESSES: u16 = 2;
pub const MAX_THREADS_PER_PROCESS: u16 = 2;
pub const MAX_CONTEXTS: u16 = 2;
pub const MAX_FDS: u16 = 16;
pub const MAX_IPC_ENDPOINTS: u16 = 8;

/// Cumulative limits of the existing native-owner trial profile. They are
/// separate from max_processes/max_contexts, which describe live capacity.
/// CYXOWNR1 and CYXGRP01 retain their exact signed wire formats; this names
/// their existing implementation horizon and does not reinterpret padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleLimits {
    pub profile_revision: u16,
    pub child_identities_per_group_boot: u64,
    pub constructor_receipts_per_owner: usize,
    pub reuse_retired_identity: bool,
    /// Automatic eviction of terminal but unconfirmed history is unsupported.
    pub evict_terminal_receipt: bool,
    /// Protected same-root thread recipient after complete physical retirement.
    pub retire_acknowledged_thread_receipt: bool,
    /// Arena wait-result commit or fully retired-parent supervisor, followed
    /// by exact Context/root retirement under the original D02 owner.
    pub retire_acknowledged_arena_receipt: bool,
    pub history_callers_per_owner: usize,
    pub retired_task_summaries_per_owner: usize,
}

/// Fully acknowledged serial same-root threads use the consecutive IDs
/// below the reserved network worker. Actual grants may end earlier.
pub const SAME_ROOT_THREAD_LIFETIMES: u64 = 224;

/// Base limits for the independent process and arena paths. Only verified
/// two-thread profiles select the serial thread horizon below.
pub const NATIVE_LIFECYCLE_LIMITS: LifecycleLimits = LifecycleLimits {
    profile_revision: 4,
    child_identities_per_group_boot: 32,
    constructor_receipts_per_owner: crate::control_plane::d02_owner_v0199::MAX_RETAINED_RECEIPTS,
    reuse_retired_identity: false,
    evict_terminal_receipt: false,
    retire_acknowledged_thread_receipt: true,
    retire_acknowledged_arena_receipt: false,
    history_callers_per_owner: crate::control_plane::d02_owner_v0199::MAX_HISTORY_CALLERS,
    retired_task_summaries_per_owner:
        crate::control_plane::d02_owner_v0199::MAX_RETIRED_TASK_IDENTITIES,
};

/// Catalog qualification only. This is not a runnable process, installed
/// sandbox, resource reservation or completed JIT publication. The native
/// owner must install and check those mechanisms before releasing execution.
/// Private fields prevent callers from inventing a RuntimeIdentity token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedNativeOwnerRuntime {
    config: [u8; 32],
    package: [u8; 32],
    manifest: [u8; 32],
    generation: u64,
    execution_model: u32,
    role: u8,
    child_roles: u32,
    linux_derivations: u32,
    template_generation: u64,
    processes: u16,
    threads: u16,
    contexts: u16,
    fds: u16,
    ipc: u16,
    #[cfg(feature = "v0303-group-arena-trial")]
    group: Option<group_policy::VerifiedGroupPolicy>,
}

impl VerifiedNativeOwnerRuntime {
    /// Authenticated runtime kind plus its implementation's finite horizon.
    /// This describes supported service capacity, not an additional grant.
    pub const fn lifecycle_limits(self) -> LifecycleLimits {
        let mut limits = NATIVE_LIFECYCLE_LIMITS;
        limits.retire_acknowledged_thread_receipt = self.threads >= 2 && self.contexts >= 2;
        #[cfg(feature = "v0303-group-arena-trial")]
        if self.group.is_some() {
            limits.retire_acknowledged_thread_receipt = false;
            limits.retire_acknowledged_arena_receipt = self.processes >= 2 && self.contexts >= 2;
            // Arena retirements can be out of order. Budget one identity
            // fence per birth even if none can be coalesced. The two
            // constructors are mutually exclusive for a verified runtime.
            let fences = limits.retired_task_summaries_per_owner as u64;
            limits.child_identities_per_group_boot = if !limits.retire_acknowledged_arena_receipt {
                0
            } else if fences < SAME_ROOT_THREAD_LIFETIMES {
                fences
            } else {
                SAME_ROOT_THREAD_LIFETIMES
            };
        }
        if limits.retire_acknowledged_thread_receipt {
            limits.child_identities_per_group_boot = SAME_ROOT_THREAD_LIFETIMES;
        }
        limits
    }

    /// Check the identity to be issued, then return its exclusive successor.
    /// The successor can equal a reserved ID, but must never be issued itself.
    /// This does not grant a process, role, scheduler slot or VM reservation.
    #[cfg(feature = "v0303-group-arena-trial")]
    pub fn next_arena_cursor(self, first: u64, id: u64, group: u64) -> Option<u64> {
        let limits = self.lifecycle_limits();
        if !limits.retire_acknowledged_arena_receipt
            || id.checked_sub(first)? >= limits.child_identities_per_group_boot
            || id >= group
            || id >= crate::control_plane::cpu0_v0199::NETWORK_WORKER_THREAD_ID
        {
            return None;
        }
        id.checked_add(1)
    }

    pub const fn execution_model(self) -> u32 {
        self.execution_model
    }

    pub const fn config_digest(self) -> [u8; 32] {
        self.config
    }

    pub const fn package_digest(self) -> [u8; 32] {
        self.package
    }

    pub const fn manifest_digest(self) -> [u8; 32] {
        self.manifest
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn initial_role(self) -> u8 {
        self.role
    }

    pub const fn role(self) -> u8 {
        self.role
    }

    pub const fn allowed_child_roles(self) -> u32 {
        self.child_roles
    }

    pub const fn allows_linux_fork(&self) -> bool {
        self.linux_derivations & LINUX_FORK != 0
    }

    pub const fn allows_linux_vfork(&self) -> bool {
        self.linux_derivations & LINUX_VFORK != 0
    }

    pub const fn template_generation(self) -> u64 {
        self.template_generation
    }

    pub const fn max_processes(self) -> u16 {
        self.processes
    }

    pub const fn max_threads_per_process(self) -> u16 {
        self.threads
    }

    pub const fn max_contexts(self) -> u16 {
        self.contexts
    }

    pub const fn max_fds(self) -> u16 {
        self.fds
    }

    pub const fn max_ipc(self) -> u16 {
        self.ipc
    }

    pub const fn max_ipc_endpoints(self) -> u16 {
        self.ipc
    }

    #[cfg(feature = "v0303-group-arena-trial")]
    pub const fn group_policy(self) -> Option<group_policy::VerifiedGroupPolicy> {
        self.group
    }
}

fn u16_at(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([raw[offset], raw[offset + 1]])
}

fn u32_at(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap())
}

fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap())
}

impl PinnedStartupCatalog<'_> {
    /// Authenticate the exact static image and exact runtime manifest under
    /// the current policy and separately qualified Linux package. Bounds are
    /// implementation limits of this isolated slice, not browser capacities.
    /// `elf` and `manifest` must be the loader's immutable catalog inputs.
    pub fn qualify_native_owner_runtime(
        &self,
        policy: &VerifiedOfflineConfig<'_>,
        package: VerifiedLinuxPackage,
        elf: &[u8],
        manifest: &[u8],
        signature: &[u8; 64],
    ) -> Result<VerifiedNativeOwnerRuntime, Error> {
        if policy.wire() != self.offline_config || package.config_digest() != policy.digest() {
            return Err(Error::Conflict);
        }
        if manifest.len() != NATIVE_OWNER_RUNTIME_BYTES
            || elf.len() > MAX_IMAGE_BYTES
            || usize::from(u16_at(manifest, 10)) != NATIVE_OWNER_RUNTIME_BYTES
            || !matches!(
                u32_at(manifest, 12),
                STATIC_SELF_CONTAINED | STATIC_TLS_RELATIVE | DYNAMIC_RELATIVE
            )
            || manifest[82..].iter().any(|byte| *byte != 0)
        {
            return Err(Error::Invalid);
        }
        let generation = u64_at(manifest, 16);
        let role = u32_at(manifest, 24);
        let rights = u32_at(manifest, 28);
        let processes = u16_at(manifest, 32);
        let threads = u16_at(manifest, 34);
        let fds = u16_at(manifest, 36);
        let ipc = u16_at(manifest, 38);
        let template_generation = u64_at(manifest, 40);
        let contexts = u16_at(manifest, 80);
        let (domain, child_roles, linux_derivations) = match (&manifest[..8], u16_at(manifest, 8)) {
            (b"CYXOWNR1", 1) => (NATIVE_OWNER_SIGNATURE_LABEL, rights, 0),
            (b"CYXOWNR2", 2)
                if rights != 0
                    && rights & !(LINUX_FORK | LINUX_VFORK) == 0
                    && u32_at(manifest, 12) == STATIC_SELF_CONTAINED
                    && (processes, threads, contexts) == (2, 1, 2) =>
            {
                (LINUX_DERIVATION_LABEL, 0, rights)
            }
            _ => return Err(Error::Invalid),
        };
        // Only the already declared direct derivation edges are admitted:
        // Browser -> Zygote/Network/Graphics; Zygote -> Renderer. A role tag
        // remains signed request data, never a grant by itself.
        let permitted_children = match role {
            0 => (1 << 1) | (1 << 3) | (1 << 4),
            1 => 1 << 2,
            2..=4 => 0,
            _ => return Err(Error::Invalid),
        };
        if generation == 0
            || template_generation == 0
            || !(1..=MAX_PROCESSES).contains(&processes)
            || !(1..=MAX_THREADS_PER_PROCESS).contains(&threads)
            || !(1..=MAX_CONTEXTS).contains(&contexts)
            // The actual POSIX OpenDescriptions profile reserves three boot
            // slots; a smaller signed maximum cannot be installed.
            || !(3..=MAX_FDS).contains(&fds)
            || !(1..=MAX_IPC_ENDPOINTS).contains(&ipc)
            || processes > contexts
            || threads > contexts
            || (child_roles != 0 && processes < 2)
            || child_roles & !permitted_children != 0
        {
            return Err(Error::Invalid);
        }
        if manifest[48..80] != package.digest() {
            return Err(Error::Conflict);
        }
        let manifest_digest: [u8; 32] = Sha256::digest(manifest).into();
        let mut message = [0; NATIVE_OWNER_SIGNATURE_LABEL.len() + 96];
        let (label, body) = message.split_at_mut(NATIVE_OWNER_SIGNATURE_LABEL.len());
        label.copy_from_slice(domain);
        body[..32].copy_from_slice(&policy.digest());
        body[32..64].copy_from_slice(&package.digest());
        body[64..].copy_from_slice(&manifest_digest);
        verify_startup_signature(self.boot_public_key, signature, &message)?;
        // Model 1 keeps its historical TLS refusal. The separately selected
        // model 2 consumes actual signed TLS/RELA bytes with finite bounds.
        // Model 3 consumes bounded PT_DYNAMIC/DT_RELA program headers.
        // All reject PT_INTERP/DT_NEEDED and cannot resolve external symbols.
        let execution_model = u32_at(manifest, 12);
        PieImage::parse_verified_native_owner(elf, package.digest(), execution_model)
            .map_err(|_| Error::Invalid)?;
        Ok(VerifiedNativeOwnerRuntime {
            config: policy.digest(),
            package: package.digest(),
            manifest: manifest_digest,
            generation,
            execution_model,
            role: role as u8,
            child_roles,
            linux_derivations,
            template_generation,
            processes,
            threads,
            contexts,
            fds,
            ipc,
            #[cfg(feature = "v0303-group-arena-trial")]
            group: None,
        })
    }
}
