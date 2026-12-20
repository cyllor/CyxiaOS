//! Separately signed policy for the three-address-space arena candidate.
//!
//! This format never extends CYXOWNR1's reserved bytes or its two-slot limit.
//! All enabled roles use the exact qualified ELF digest in this policy. Role
//! edges and templates are protected input; their presence is not a runnable
//! process, a resource reservation, or proof of installed native authority.
//!
//! CYXGRP01 is 256 little-endian bytes. The common identity fields occupy
//! [0,82), with role count at 28. Group-wide limits follow: regions/sparse
//! rows/VM receipts/JIT receipts/table pages/completion receipts at
//! 82/84/86/88/90/92, virtual pages/committed pages/VM metadata bytes at
//! 96/104/112, and VM profile revision at 120. Bytes 30..32, 94..96 and
//! 124..128 are zero. Five ordered 24-byte role records start at 128:
//! role/enabled/memory-owner/launch-modes at 0/1/2/3, direct-child mask at 4,
//! template generation at 8, process/context/FD maxima at 16/18/20, then two
//! zero bytes. The tail [248,256) is zero. Every limit is shared by the Group;
//! it is never multiplied by the number of live processes.
use super::*;

pub const GROUP_RUNTIME_BYTES: usize = 256;
pub const GROUP_SIGNATURE_LABEL: &[u8] = b"CYX/STARTUP-NATIVE-GROUP-TRIAL/v1";
pub const GROUP_VM_PROFILE_REVISION: u32 = 3;
pub const GROUP_PROCESS_SLOTS: u16 = 3;
pub const GROUP_CONTEXT_SLOTS: u16 = 3;
pub const FORK_MODE: u8 = 1;
pub const EXEC_MODE: u8 = 2;
const ROLE_COUNT: usize = 5;
const MAX_GROUP_VIRTUAL_PAGES: u64 = 3 * ((256u64 << 30) / 4096);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRole {
    role: u8,
    enabled: bool,
    memory_owner: bool,
    modes: u8,
    children: u32,
    template_generation: u64,
    processes: u16,
    contexts: u16,
    fds: u16,
}

impl VerifiedRole {
    const EMPTY: Self = Self {
        role: 0,
        enabled: false,
        memory_owner: false,
        modes: 0,
        children: 0,
        template_generation: 0,
        processes: 0,
        contexts: 0,
        fds: 0,
    };
    pub const fn role(self) -> u8 {
        self.role
    }
    pub const fn memory_owner(self) -> bool {
        self.memory_owner
    }
    pub const fn template_generation(self) -> u64 {
        self.template_generation
    }
    pub const fn max_processes(self) -> u16 {
        self.processes
    }
    pub const fn max_contexts(self) -> u16 {
        self.contexts
    }
    pub const fn max_fds(self) -> u16 {
        self.fds
    }
    pub const fn child_roles(self) -> u32 {
        self.children
    }
    pub const fn may_derive(self) -> bool {
        self.children != 0 && self.modes != 0
    }
    pub const fn allows_child(self, role: u8, fork: bool) -> bool {
        role < ROLE_COUNT as u8
            && self.children & (1 << role) != 0
            && self.modes & if fork { FORK_MODE } else { EXEC_MODE } != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedGroupVmQuota {
    regions: u16,
    sparse_pages: u16,
    receipts: u16,
    jit_receipts: u16,
    tables: u16,
    completion_receipts: u16,
    virtual_pages: u64,
    committed_pages: u64,
    metadata_bytes: u64,
    revision: u32,
}

impl VerifiedGroupVmQuota {
    pub const fn regions(self) -> u16 {
        self.regions
    }
    pub const fn sparse_pages(self) -> u16 {
        self.sparse_pages
    }
    pub const fn receipts(self) -> u16 {
        self.receipts
    }
    pub const fn jit_receipts(self) -> u16 {
        self.jit_receipts
    }
    /// Includes every permanently provisioned root, including vacant slots.
    pub const fn table_pages(self) -> u16 {
        self.tables
    }
    pub const fn completion_receipts(self) -> u16 {
        self.completion_receipts
    }
    pub const fn virtual_pages(self) -> u64 {
        self.virtual_pages
    }
    /// Includes canonical image/stack data as well as anonymous/owned pages.
    pub const fn committed_pages(self) -> u64 {
        self.committed_pages
    }
    pub const fn metadata_bytes(self) -> u64 {
        self.metadata_bytes
    }
    pub const fn revision(self) -> u32 {
        self.revision
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedGroupPolicy {
    roles: [VerifiedRole; ROLE_COUNT],
    vm: VerifiedGroupVmQuota,
}

impl VerifiedGroupPolicy {
    pub fn role(self, role: u8) -> Option<VerifiedRole> {
        self.roles
            .get(usize::from(role))
            .copied()
            .filter(|value| value.enabled)
    }
    pub const fn vm_quota(self) -> VerifiedGroupVmQuota {
        self.vm
    }
}

fn group_fields(manifest: &[u8]) -> Result<VerifiedGroupPolicy, Error> {
    let processes = u16_at(manifest, 32);
    let contexts = u16_at(manifest, 80);
    let fds = u16_at(manifest, 36);
    let vm = VerifiedGroupVmQuota {
        regions: u16_at(manifest, 82),
        sparse_pages: u16_at(manifest, 84),
        receipts: u16_at(manifest, 86),
        jit_receipts: u16_at(manifest, 88),
        tables: u16_at(manifest, 90),
        completion_receipts: u16_at(manifest, 92),
        virtual_pages: u64_at(manifest, 96),
        committed_pages: u64_at(manifest, 104),
        metadata_bytes: u64_at(manifest, 112),
        revision: u32_at(manifest, 120),
    };
    if !(1..=64).contains(&vm.regions)
        || !(1..=2048).contains(&vm.sparse_pages)
        || !(9..=128).contains(&vm.receipts)
        || !(1..=64).contains(&vm.jit_receipts)
        || !(15..=128).contains(&vm.tables)
        || vm.completion_receipts < 8
        || vm.completion_receipts >= vm.receipts
        || !(1..=MAX_GROUP_VIRTUAL_PAGES).contains(&vm.virtual_pages)
        || !(1..=2056).contains(&vm.committed_pages)
        || !(1..=448 * 1024).contains(&vm.metadata_bytes)
        || vm.revision != GROUP_VM_PROFILE_REVISION
    {
        return Err(Error::Invalid);
    }
    let mut roles = [VerifiedRole::EMPTY; ROLE_COUNT];
    for (index, slot) in roles.iter_mut().enumerate() {
        let raw = &manifest[128 + index * 24..128 + (index + 1) * 24];
        if usize::from(raw[0]) != index
            || raw[1] > 1
            || raw[2] > 1
            || raw[3] & !(FORK_MODE | EXEC_MODE) != 0
            || raw[22..].iter().any(|&b| b != 0)
        {
            return Err(Error::Invalid);
        }
        let children = u32_at(raw, 4);
        let permitted = match index {
            0 => (1 << 1) | (1 << 3) | (1 << 4),
            1 => 1 << 2,
            _ => 0,
        };
        let role = VerifiedRole {
            role: index as u8,
            enabled: raw[1] != 0,
            memory_owner: raw[2] != 0,
            modes: raw[3],
            children,
            template_generation: u64_at(raw, 8),
            processes: u16_at(raw, 16),
            contexts: u16_at(raw, 18),
            fds: u16_at(raw, 20),
        };
        if !role.enabled {
            if raw[2..].iter().any(|&byte| byte != 0) {
                return Err(Error::Invalid);
            }
        } else if role.template_generation == 0 || children & !permitted != 0
            || !(1..=processes).contains(&role.processes)
            || !(1..=contexts).contains(&role.contexts) || role.processes > role.contexts
            || !(3..=fds).contains(&role.fds)
            || (children == 0) != (role.modes == 0)
            || children != 0 && processes < 2
            // This candidate only clones the Zygote's sanitized image.
            || role.modes & FORK_MODE != 0 && index != 1
        {
            return Err(Error::Invalid);
        }
        *slot = role;
    }
    for role in roles {
        if role.enabled
            && roles
                .iter()
                .any(|target| role.children & (1 << target.role) != 0 && !target.enabled)
        {
            return Err(Error::Invalid);
        }
    }
    Ok(VerifiedGroupPolicy { roles, vm })
}

impl PinnedStartupCatalog<'_> {
    /// Authenticate a distinct group policy. No legacy token can obtain these
    /// limits through its role number, reserved bytes, or an old signature.
    pub fn qualify_native_group_runtime(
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
        if manifest.len() != GROUP_RUNTIME_BYTES
            || elf.len() > MAX_IMAGE_BYTES
            || manifest[..8] != *b"CYXGRP01"
            || u16_at(manifest, 8) != 1
            || usize::from(u16_at(manifest, 10)) != GROUP_RUNTIME_BYTES
            || !matches!(
                u32_at(manifest, 12),
                STATIC_SELF_CONTAINED | STATIC_TLS_RELATIVE | DYNAMIC_RELATIVE
            )
            || u16_at(manifest, 28) != ROLE_COUNT as u16
            || manifest[30..32]
                .iter()
                .chain(&manifest[94..96])
                .chain(&manifest[124..128])
                .chain(&manifest[248..])
                .any(|&byte| byte != 0)
        {
            return Err(Error::Invalid);
        }
        let generation = u64_at(manifest, 16);
        let role = u32_at(manifest, 24);
        let processes = u16_at(manifest, 32);
        let threads = u16_at(manifest, 34);
        let fds = u16_at(manifest, 36);
        let ipc = u16_at(manifest, 38);
        let template_generation = u64_at(manifest, 40);
        let contexts = u16_at(manifest, 80);
        if generation == 0
            || template_generation == 0
            || role >= ROLE_COUNT as u32
            || !(1..=GROUP_PROCESS_SLOTS).contains(&processes)
            || threads != 1
            || !(1..=GROUP_CONTEXT_SLOTS).contains(&contexts)
            || processes > contexts
            || !(3..=MAX_FDS).contains(&fds)
            || !(1..=MAX_IPC_ENDPOINTS).contains(&ipc)
        {
            return Err(Error::Invalid);
        }
        let group = group_fields(manifest)?;
        let initial = group.role(role as u8).ok_or(Error::Invalid)?;
        if manifest[48..80] != package.digest() {
            return Err(Error::Conflict);
        }
        let manifest_digest: [u8; 32] = Sha256::digest(manifest).into();
        let mut message = [0; GROUP_SIGNATURE_LABEL.len() + 96];
        let (label, body) = message.split_at_mut(GROUP_SIGNATURE_LABEL.len());
        label.copy_from_slice(GROUP_SIGNATURE_LABEL);
        body[..32].copy_from_slice(&policy.digest());
        body[32..64].copy_from_slice(&package.digest());
        body[64..].copy_from_slice(&manifest_digest);
        verify_startup_signature(self.boot_public_key, signature, &message)?;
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
            child_roles: initial.child_roles(),
            linux_derivations: 0,
            template_generation,
            processes,
            threads,
            contexts,
            fds,
            ipc,
            group: Some(group),
        })
    }
}
