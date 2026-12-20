//! Detached boot permission for the ABI3 FILE_SERVICE package.

use super::{Error, PinnedStartupCatalog, VerifiedOfflineConfig, verify_startup_signature};
use crate::security::{
    file_auth_v3::FILE_SERVICE_ROLE,
    file_media_unified_v1::BUSINESS_INODES,
    offline_config_v1::{ConfigHeader, HEADER, Principal, SIGNATURE},
    syscall_v3::ABI_VERSION,
};

const MAGIC: &[u8; 8] = b"CYXFSV01";
const DOMAIN: &[u8] = b"CYX/STARTUP-FILE-OWNER/v1";
pub const BYTES: usize = 24;
pub const CPU: usize = 3;
pub const CLIENT_BYTES: usize = 64;
const CLIENT_DOMAIN: &[u8] = b"CYX/STARTUP-FILE-CLIENT/v1";
const CREATION_BYTES: usize = 64;
const CREATION_LIST_BYTES: usize = 16 * CREATION_BYTES;
const LIST_LENGTHS: usize = 3 * 4;
const FILE_RIGHTS: u32 = (1 << 8) | (1 << 9) | (1 << 13);
const DIR_RIGHTS: u32 = (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationRights {
    pub object_types: u32,
    pub file_rights: u32,
    pub dir_rights: u32,
}

impl CreationRights {
    pub fn initial_acl(self, opcode: u16, requested: u32) -> Result<u32, Error> {
        let (kind, rights) = match opcode {
            1 => (1, self.file_rights),
            7 => (2, self.dir_rights),
            _ => return Err(Error::Invalid),
        };
        if self.object_types & kind == 0 || requested & !rights != 0 {
            return Err(Error::Unauthorized);
        }
        Ok(rights)
    }
}

/// The existing three length-prefixed lists allow an optional typed third
/// list. The resident profile still accepts only empty service and trial
/// lists. Every creation row is bound to its permanent group and rule.
pub fn creation_policies(
    header: &ConfigHeader,
    principals: &[Principal; 16],
    lists: &[u8],
) -> Result<Option<[CreationRights; 16]>, Error> {
    if lists == [0; LIST_LENGTHS] {
        return Ok(None);
    }
    let word = |raw: &[u8], at| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let wide = |raw: &[u8], at| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
    if lists.len() != LIST_LENGTHS + CREATION_LIST_BYTES
        || lists[..8] != [0; 8]
        || word(lists, 8) != CREATION_LIST_BYTES as u32
    {
        return Err(Error::Unauthorized);
    }
    let mut policies = [CreationRights {
        object_types: 0,
        file_rights: 0,
        dir_rights: 0,
    }; 16];
    for (i, raw) in lists[LIST_LENGTHS..]
        .chunks_exact(CREATION_BYTES)
        .enumerate()
    {
        let rights = CreationRights {
            object_types: word(raw, 16),
            file_rights: word(raw, 20),
            dir_rights: word(raw, 24),
        };
        if word(raw, 0) != 0x4359_4f43
            || raw[4..8] != [1, 0, 64, 0]
            || wide(raw, 8) != principals[i].id
            || rights.object_types & !3 != 0
            || rights.file_rights & !FILE_RIGHTS != 0
            || rights.dir_rights & !DIR_RIGHTS != 0
            || rights.object_types & 1 == 0 && rights.file_rights != 0
            || rights.object_types & 2 == 0 && rights.dir_rights != 0
            || word(raw, 28) != 0
            || wide(raw, 32) != header.rule_generation
            || raw[40..56] != header.rule_hash[..16]
            || raw[56..] != [0; 8]
        {
            return Err(Error::Unauthorized);
        }
        policies[i] = rights;
    }
    Ok(Some(policies))
}

pub fn creation_policy(
    policy: &VerifiedOfflineConfig<'_>,
    principal: Principal,
) -> Result<CreationRights, Error> {
    let slot = policy
        .principals()
        .iter()
        .position(|candidate| *candidate == principal)
        .ok_or(Error::Unauthorized)?;
    let wire = policy.wire();
    let lists = &wire[HEADER + 16 * 16..wire.len() - SIGNATURE];
    let records = creation_policies(&policy.header(), policy.principals(), lists)?
        .ok_or(Error::Unauthorized)?;
    Ok(records[slot])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOwnerGrant {
    pub budget_ns: u64,
}

impl FileOwnerGrant {
    pub fn verify(
        catalog: &PinnedStartupCatalog<'_>,
        policy: &VerifiedOfflineConfig<'_>,
        package: [u8; 32],
        wire: &[u8; BYTES],
        signature: &[u8; 64],
    ) -> Result<Self, Error> {
        if policy.wire() != catalog.offline_config {
            return Err(Error::Conflict);
        }
        let budget_ns = u64::from_le_bytes(wire[16..].try_into().unwrap());
        if &wire[..8] != MAGIC
            || wire[8..10] != (FILE_SERVICE_ROLE as u16).to_le_bytes()
            || wire[10..12] != ABI_VERSION.to_le_bytes()
            || wire[12..14] != (CPU as u16).to_le_bytes()
            || wire[14..16] != [0; 2]
            || budget_ns == 0
            || package == [0; 32]
        {
            return Err(Error::Invalid);
        }
        let mut message = [0; DOMAIN.len() + 64 + BYTES];
        let (prefix, body) = message.split_at_mut(DOMAIN.len());
        let (config, asset) = body.split_at_mut(32);
        let (image, grant) = asset.split_at_mut(32);
        prefix.copy_from_slice(DOMAIN);
        config.copy_from_slice(&policy.digest());
        image.copy_from_slice(&package);
        grant.copy_from_slice(wire);
        verify_startup_signature(catalog.boot_public_key, signature, &message)?;
        Ok(Self { budget_ns })
    }
}

/// Offline grant for one signed CPU3 business client. The native mount must
/// still verify the ordinary inode, exact ACL owner and generations.
/// Wire offsets are magic 0, UUID 8, inode (u32) 24, principal slot 28,
/// CPU 29, ABI (u16) 30, inode generation 32, ACL generation 40, principal
/// ID 48 and principal generation 56. All integer fields are little-endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileClientGrant {
    pub fs_uuid: [u8; 16],
    pub inode: u32,
    pub inode_generation: u64,
    pub acl_generation: u64,
    pub principal: Principal,
    /// `CYXFCL02` and `CYXFCL03` opt in to durable work on their own object type.
    pub writable: bool,
    pub directory: bool,
    pub creation: Option<CreationRights>,
}

impl FileClientGrant {
    /// A separate signature domain and wire identity for the CPU2 Linux SDK
    /// runtime. The service still executes on CPU3; the signed client is
    /// explicitly CPU2/AArch64 and receives only ordinary-file READ authority.
    /// This is never accepted by the older ABI3 `verify` entry point.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub fn verify_dynamic_sdk(
        catalog: &PinnedStartupCatalog<'_>,
        policy: &VerifiedOfflineConfig<'_>,
        bootstrap: [u8; 32],
        owner: [u8; 32],
        wire: &[u8; CLIENT_BYTES],
        signature: &[u8; 64],
    ) -> Result<Self, Error> {
        Self::verify_dynamic_sdk_for_slot(catalog, policy, bootstrap, owner, wire, signature, 2)
    }

    /// The caller must supply the worker selected by the task-services
    /// grant for this boot. The client signature independently covers its
    /// declared worker. A match does not admit a CPU or authorize dispatch.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub fn verify_dynamic_sdk_for_slot(
        catalog: &PinnedStartupCatalog<'_>,
        policy: &VerifiedOfflineConfig<'_>,
        bootstrap: [u8; 32],
        owner: [u8; 32],
        wire: &[u8; CLIENT_BYTES],
        signature: &[u8; 64],
        slot: usize,
    ) -> Result<Self, Error> {
        const DOMAIN: &[u8] = b"CYX/DYNAMIC-SDK-FILE-CLIENT/v1";
        if policy.wire() != catalog.offline_config {
            return Err(Error::Conflict);
        }
        let word = |offset| u64::from_le_bytes(wire[offset..offset + 8].try_into().unwrap());
        let grant = Self {
            fs_uuid: wire[8..24].try_into().unwrap(),
            inode: u32::from_le_bytes(wire[24..28].try_into().unwrap()),
            inode_generation: word(32),
            acl_generation: word(40),
            principal: Principal {
                id: word(48),
                generation: word(56),
            },
            writable: false,
            directory: false,
            creation: None,
        };
        if wire[..8] != *b"CYXFCL04"
            || slot == 0
            || slot == CPU
            || slot >= cyxia_contracts::CPU_CAPACITY
            || usize::from(wire[29]) != slot
            || wire[30..32] != cyxia_contracts::ImageAbi::Aarch64.machine().to_le_bytes()
            || grant.fs_uuid != policy.header().fs_uuid
            || grant.inode == 0
            || grant.inode >= BUSINESS_INODES
            || grant.inode_generation == 0
            || grant.acl_generation == 0
            || policy.principals().get(usize::from(wire[28])) != Some(&grant.principal)
            || bootstrap == [0; 32]
            || owner == [0; 32]
        {
            return Err(Error::Invalid);
        }
        let mut message = [0; DOMAIN.len() + 96 + CLIENT_BYTES];
        let (domain, rest) = message.split_at_mut(DOMAIN.len());
        let (config, rest) = rest.split_at_mut(32);
        let (client_image, rest) = rest.split_at_mut(32);
        let (owner_image, grant_bytes) = rest.split_at_mut(32);
        domain.copy_from_slice(DOMAIN);
        config.copy_from_slice(&policy.digest());
        client_image.copy_from_slice(&bootstrap);
        owner_image.copy_from_slice(&owner);
        grant_bytes.copy_from_slice(wire);
        verify_startup_signature(catalog.boot_public_key, signature, &message)?;
        Ok(grant)
    }

    pub fn verify(
        catalog: &PinnedStartupCatalog<'_>,
        policy: &VerifiedOfflineConfig<'_>,
        business: [u8; 32],
        owner: [u8; 32],
        wire: &[u8; CLIENT_BYTES],
        signature: &[u8; 64],
    ) -> Result<Self, Error> {
        if policy.wire() != catalog.offline_config {
            return Err(Error::Conflict);
        }
        let word = |offset| u64::from_le_bytes(wire[offset..offset + 8].try_into().unwrap());
        let (writable, directory) = match &wire[..8] {
            b"CYXFCL01" => (false, false),
            b"CYXFCL02" => (true, false),
            b"CYXFCL03" => (true, true),
            _ => return Err(Error::Invalid),
        };
        let mut grant = Self {
            fs_uuid: wire[8..24].try_into().unwrap(),
            inode: u32::from_le_bytes(wire[24..28].try_into().unwrap()),
            inode_generation: word(32),
            acl_generation: word(40),
            principal: Principal {
                id: word(48),
                generation: word(56),
            },
            writable,
            directory,
            creation: None,
        };
        if wire[29] as usize != CPU
            || wire[30..32] != ABI_VERSION.to_le_bytes()
            || grant.fs_uuid != policy.header().fs_uuid
            || grant.inode >= BUSINESS_INODES
            || grant.inode == 0 && !directory
            || grant.inode_generation == 0
            || grant.acl_generation == 0
            || policy.principals().get(usize::from(wire[28])) != Some(&grant.principal)
            || business == [0; 32]
            || owner == [0; 32]
        {
            return Err(Error::Invalid);
        }
        let mut message = [0; CLIENT_DOMAIN.len() + 96 + CLIENT_BYTES];
        let (domain, rest) = message.split_at_mut(CLIENT_DOMAIN.len());
        let (config, rest) = rest.split_at_mut(32);
        let (client_image, rest) = rest.split_at_mut(32);
        let (owner_image, grant_bytes) = rest.split_at_mut(32);
        domain.copy_from_slice(CLIENT_DOMAIN);
        config.copy_from_slice(&policy.digest());
        client_image.copy_from_slice(&business);
        owner_image.copy_from_slice(&owner);
        grant_bytes.copy_from_slice(wire);
        verify_startup_signature(catalog.boot_public_key, signature, &message)?;
        if directory {
            grant.creation = Some(creation_policy(policy, grant.principal)?);
        }
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    mod dynamic_sdk {
        use super::super::super::linux_process_tests::with_catalog;
        use super::*;
        use ed25519_dalek::{Signer, SigningKey};

        const DOMAIN: &[u8] = b"CYX/DYNAMIC-SDK-FILE-CLIENT/v1";
        const BOOTSTRAP: [u8; 32] = [21; 32];
        const OWNER: [u8; 32] = [26; 32];

        fn wire(policy: &VerifiedOfflineConfig<'_>) -> [u8; CLIENT_BYTES] {
            let mut wire = [0; CLIENT_BYTES];
            wire[..8].copy_from_slice(b"CYXFCL04");
            wire[8..24].copy_from_slice(&policy.header().fs_uuid);
            wire[24..28].copy_from_slice(&1_u32.to_le_bytes());
            wire[28] = 0;
            wire[29] = 2;
            wire[30..32]
                .copy_from_slice(&cyxia_contracts::ImageAbi::Aarch64.machine().to_le_bytes());
            for (out, value) in wire[32..].chunks_exact_mut(8).zip([5_u64, 7, 1, 1]) {
                out.copy_from_slice(&value.to_le_bytes());
            }
            wire
        }

        fn sign(
            signer: &SigningKey,
            policy: &VerifiedOfflineConfig<'_>,
            domain: &[u8],
            wire: &[u8; CLIENT_BYTES],
        ) -> [u8; 64] {
            signer
                .sign(&[domain, &policy.digest(), &BOOTSTRAP, &OWNER, wire].concat())
                .to_bytes()
        }

        #[test]
        fn cpu2_readonly_grant_requires_its_own_signature_and_exact_identities() {
            with_catalog(|catalog, policy, signer| {
                let raw = wire(policy);
                let signed = sign(signer, policy, DOMAIN, &raw);
                let grant = FileClientGrant::verify_dynamic_sdk(
                    catalog, policy, BOOTSTRAP, OWNER, &raw, &signed,
                )
                .unwrap();
                assert_eq!(
                    (grant.inode, grant.inode_generation, grant.acl_generation),
                    (1, 5, 7)
                );
                assert!(!grant.writable && !grant.directory && grant.creation.is_none());
                for (bootstrap, owner) in [([22; 32], OWNER), (BOOTSTRAP, [27; 32])] {
                    assert_eq!(
                        FileClientGrant::verify_dynamic_sdk(
                            catalog, policy, bootstrap, owner, &raw, &signed
                        ),
                        Err(Error::Unauthorized)
                    );
                }
                for offset in 0..64 {
                    let mut bad = signed;
                    bad[offset] ^= 1;
                    assert_eq!(
                        FileClientGrant::verify_dynamic_sdk(
                            catalog, policy, BOOTSTRAP, OWNER, &raw, &bad
                        ),
                        Err(Error::Unauthorized)
                    );
                }
                let old_domain = sign(signer, policy, CLIENT_DOMAIN, &raw);
                assert_eq!(
                    FileClientGrant::verify_dynamic_sdk(
                        catalog,
                        policy,
                        BOOTSTRAP,
                        OWNER,
                        &raw,
                        &old_domain
                    ),
                    Err(Error::Unauthorized)
                );
            });
        }

        #[test]
        fn dynamic_slot_must_match_the_signed_group_and_not_alias_the_file_service() {
            with_catalog(|catalog, policy, signer| {
                let mut raw = wire(policy);
                let old = sign(signer, policy, DOMAIN, &raw);
                raw[29] = 1;
                let verify = |slot, raw: &[u8; CLIENT_BYTES], signed: &[u8; 64]| {
                    FileClientGrant::verify_dynamic_sdk_for_slot(
                        catalog, policy, BOOTSTRAP, OWNER, raw, signed, slot,
                    )
                };
                assert!(verify(1, &raw, &old).is_err());
                let signed = sign(signer, policy, DOMAIN, &raw);
                assert!(verify(1, &raw, &signed).is_ok());
                assert!(verify(2, &raw, &signed).is_err());
                assert!(
                    FileClientGrant::verify_dynamic_sdk(
                        catalog, policy, BOOTSTRAP, OWNER, &raw, &signed,
                    )
                    .is_err()
                );
                for bad in [0, CPU, cyxia_contracts::CPU_CAPACITY, 257] {
                    raw[29] = bad as u8;
                    assert!(verify(bad, &raw, &sign(signer, policy, DOMAIN, &raw)).is_err());
                }
            });
        }

        #[test]
        fn cpu2_and_abi3_grants_are_not_interchangeable() {
            with_catalog(|catalog, policy, signer| {
                let raw = wire(policy);
                let signed = sign(signer, policy, DOMAIN, &raw);
                assert_eq!(
                    FileClientGrant::verify(catalog, policy, BOOTSTRAP, OWNER, &raw, &signed),
                    Err(Error::Invalid)
                );
                let mut old = raw;
                old[..8].copy_from_slice(b"CYXFCL01");
                old[29] = 3;
                old[30..32].copy_from_slice(&ABI_VERSION.to_le_bytes());
                let old_signed = sign(signer, policy, CLIENT_DOMAIN, &old);
                assert!(
                    FileClientGrant::verify(catalog, policy, BOOTSTRAP, OWNER, &old, &old_signed)
                        .is_ok()
                );
                assert_eq!(
                    FileClientGrant::verify_dynamic_sdk(
                        catalog,
                        policy,
                        BOOTSTRAP,
                        OWNER,
                        &old,
                        &old_signed
                    ),
                    Err(Error::Invalid)
                );
            });
        }

        #[test]
        fn signed_cpu_architecture_generations_acl_and_principal_cannot_drift() {
            with_catalog(|catalog, policy, signer| {
                let raw = wire(policy);
                let signed = sign(signer, policy, DOMAIN, &raw);
                for offset in [0, 8, 24, 28, 29, 30, 32, 40, 48, 56] {
                    let mut changed = raw;
                    changed[offset] ^= 1;
                    assert!(
                        FileClientGrant::verify_dynamic_sdk(
                            catalog, policy, BOOTSTRAP, OWNER, &changed, &signed
                        )
                        .is_err(),
                        "wire byte {offset}"
                    );
                }
                for offset in [32, 40] {
                    let mut zero_generation = raw;
                    zero_generation[offset..offset + 8].fill(0);
                    let signed = sign(signer, policy, DOMAIN, &zero_generation);
                    assert_eq!(
                        FileClientGrant::verify_dynamic_sdk(
                            catalog,
                            policy,
                            BOOTSTRAP,
                            OWNER,
                            &zero_generation,
                            &signed
                        ),
                        Err(Error::Invalid)
                    );
                }
                let other_wire = [0; 1];
                let other_catalog = PinnedStartupCatalog {
                    offline_config: &other_wire,
                    ..*catalog
                };
                assert_eq!(
                    FileClientGrant::verify_dynamic_sdk(
                        &other_catalog,
                        policy,
                        BOOTSTRAP,
                        OWNER,
                        &raw,
                        &signed
                    ),
                    Err(Error::Conflict)
                );
            });
        }
    }

    #[test]
    fn object_creation_list_binds_every_group_and_type_to_the_rule() {
        let header = ConfigHeader {
            fs_uuid: [1; 16],
            generation: 9,
            rule_generation: 8,
            security_generation: 7,
            key_generation: 6,
            rule_hash: [1; 32],
            security_hash: [2; 32],
            key_manifest_hash: [3; 32],
            payload_hash: [4; 32],
            clear_isolation_bitmap: 0,
            mode: 0,
        };
        let principals = core::array::from_fn(|i| Principal {
            id: i as u64 + 31,
            generation: 4,
        });
        let mut lists = [0; LIST_LENGTHS + CREATION_LIST_BYTES];
        lists[8..12].copy_from_slice(&1024u32.to_le_bytes());
        for (i, row) in lists[12..].chunks_exact_mut(64).enumerate() {
            row[..8].copy_from_slice(b"COYC\x01\x00\x40\x00");
            row[8..16].copy_from_slice(&(i as u64 + 31).to_le_bytes());
            row[32..40].copy_from_slice(&8u64.to_le_bytes());
            row[40..56].fill(1);
        }
        lists[28..32].copy_from_slice(&3u32.to_le_bytes());
        lists[32..36].copy_from_slice(&((1u32 << 8) | (1 << 13)).to_le_bytes());
        lists[36..40].copy_from_slice(&(1u32 << 14).to_le_bytes());
        let policies = creation_policies(&header, &principals, &lists)
            .unwrap()
            .unwrap();
        assert_eq!(policies[0].initial_acl(1, 1 << 8), Ok((1 << 8) | (1 << 13)));
        assert_eq!(
            policies[0].initial_acl(1, 1 << 14),
            Err(Error::Unauthorized)
        );
        assert_eq!(policies[0].initial_acl(7, 1 << 14), Ok(1 << 14));
        assert_eq!(policies[1].initial_acl(1, 0), Err(Error::Unauthorized));
        assert_eq!(creation_policies(&header, &principals, &[0; 12]), Ok(None));

        for offset in [0, 8, 20, 37, 40, 44, 52, 68] {
            let mut changed = lists;
            changed[offset] ^= 1;
            assert_eq!(
                creation_policies(&header, &principals, &changed),
                Err(Error::Unauthorized)
            );
        }
    }
}
