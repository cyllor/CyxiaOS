//! Detached deployment limits for opt-in CPU0 group publication.
//!
//! All integers are little-endian. The 24-byte header is `CYXGRP01`,
//! row count (u16), maximum group actions (u16), four zero bytes, then
//! the inclusive last authorized BootEpoch (u64). Each 48-byte row is
//! domain, action kind, controller and publisher role (four u16s),
//! target ID, owner ID, maximum reference units and family ID (four u64s),
//! allowed owner shards (u8, root is bit 0), unit kind (u8, 1 is a native
//! publication reference), and six zero bytes. Rows are strictly sorted
//! by (domain, target ID). Each target permits one publication reference.
//!
//! The signature covers the group domain separator, SHA-256 of the complete
//! lifecycle signing message, and all grant bytes. Runtime acquisition and
//! revocation belong to the native owners of the family, reference, and
//! target. The grant defines their offline scope and limits.

use super::{
    Error, LifecyclePackageDigest, PinnedStartupCatalog, VerifiedOfflineConfig,
    lifecycle_package_message, role_services::RoleServices, verify_startup_signature,
};
use crate::control_plane::{
    Identity,
    plan_wire_v2::MAX_ACTIONS,
    role_manifest_v0199::{DECISION_REGISTER, PUBLISH_PLAN, ROLE_COUNT, ROLES, Role},
    snapshot_store_v3::Target,
};
use crate::security::durable_role_epoch_v0199::ConfirmedBootPolicy;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"CYXGRP01";
const LABEL: &[u8] = b"CYX/STARTUP-GROUP-GRANTS/v1";
const MESSAGE_PREFIX: usize = LABEL.len() + 32;
const ACTION_KIND: u16 = 1;
const PUBLICATION_REFERENCE: u8 = 1;
const MAX_REFERENCE_UNITS: u64 = 1;
const SHARD_COUNT: u16 = 4;
const SHARD_MASK: u8 = (1 << SHARD_COUNT) - 1;
pub const HEADER_BYTES: usize = 24;
pub const ROW_BYTES: usize = 48;
pub const MAX_BYTES: usize = HEADER_BYTES + MAX_ACTIONS * ROW_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GrantRow {
    domain: u16,
    shard_mask: u8,
    target: u64,
    owner: u64,
    family: u64,
}

impl GrantRow {
    const EMPTY: Self = Self {
        domain: 0,
        shard_mask: 0,
        target: 0,
        owner: 0,
        family: 0,
    };

    fn key(self) -> (u16, u64) {
        (self.domain, self.target)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let row = Self {
            domain: half(bytes, 0),
            target: word(bytes, 8),
            owner: word(bytes, 16),
            family: word(bytes, 32),
            shard_mask: bytes[40],
        };
        if !(1..=15).contains(&row.domain)
            || half(bytes, 2) != ACTION_KIND
            || half(bytes, 4) != Role::DeterministicController.id()
            || half(bytes, 6) != Role::Publisher.id()
            || row.target == 0
            || row.owner == 0
            || word(bytes, 24) != MAX_REFERENCE_UNITS
            || row.family == 0
            || row.shard_mask == 0
            || row.shard_mask & !SHARD_MASK != 0
            || bytes[41] != PUBLICATION_REFERENCE
            || bytes[42..] != [0; 6]
        {
            return Err(Error::Invalid);
        }
        Ok(row)
    }
}

fn half(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Offline limits authenticated against a pinned deployment and roster.
/// Consult only the boot-bound form for live request eligibility.
#[derive(Debug)]
pub struct VerifiedGroupGrants {
    config_digest: [u8; 32],
    last_boot_epoch: u64,
    len: usize,
    max_actions: usize,
    rows: [GrantRow; MAX_ACTIONS],
}

/// Source identities read from the actual authenticated CPU0 custody. The
/// plan, its sidecars and the grant file do not provide these values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupGrantScope {
    pub boot_epoch: u64,
    pub config_digest: [u8; 32],
    pub controller_epoch: u64,
    pub controller: Identity,
    pub publisher: Identity,
}

/// Installed limits for one live controller and publisher in a confirmed
/// boot. The native owner retains this alongside its real family gates.
#[derive(Debug)]
pub struct BoundGroupGrants {
    scope: GroupGrantScope,
    len: usize,
    max_actions: usize,
    rows: [GrantRow; MAX_ACTIONS],
}

/// Policy selection for a target resolved by its live owner. Its identity
/// includes the observed generations for later comparison by that owner.
/// Actual reference admission and reservation remain separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedGroupGrant {
    target: Target,
    family: u64,
    shard: u16,
}

impl VerifiedGroupGrant {
    pub fn target(&self) -> Target {
        self.target
    }
    pub fn family_id(&self) -> u64 {
        self.family
    }
    pub fn shard(&self) -> u16 {
        self.shard
    }
    pub fn max_units(&self) -> u64 {
        MAX_REFERENCE_UNITS
    }
}

impl VerifiedGroupGrants {
    /// `services` comes from the current catalog's verified RoleServices.
    /// The controller and publisher must already have their own rights.
    pub fn verify(
        catalog: &PinnedStartupCatalog<'_>,
        config: &VerifiedOfflineConfig<'_>,
        roster: [LifecyclePackageDigest; ROLE_COUNT],
        services: RoleServices,
        wire: &[u8],
        signature: &[u8; 64],
    ) -> Result<Self, Error> {
        if config.wire() != catalog.offline_config
            || roster
                .iter()
                .zip(ROLES)
                .any(|(package, role)| package.role != role.id())
        {
            return Err(Error::Conflict);
        }
        for (role, right) in [
            (Role::DeterministicController, DECISION_REGISTER),
            (Role::Publisher, PUBLISH_PLAN),
        ] {
            let index = ROLES
                .iter()
                .position(|registered| *registered == role)
                .ok_or(Error::Conflict)?;
            if services.control_caps(index) & right == 0 {
                return Err(Error::Unauthorized);
            }
        }
        if wire.len() < HEADER_BYTES || &wire[..8] != MAGIC || wire[12..16] != [0; 4] {
            return Err(Error::Invalid);
        }
        let len = usize::from(half(wire, 8));
        let max_actions = usize::from(half(wire, 10));
        let last_boot_epoch = word(wire, 16);
        if !(1..=MAX_ACTIONS).contains(&len)
            || !(1..=len).contains(&max_actions)
            || !(1..u64::MAX).contains(&last_boot_epoch)
            || wire.len() != HEADER_BYTES + len * ROW_BYTES
        {
            return Err(Error::Invalid);
        }

        let config_digest = config.digest();
        let mut message = [0; MESSAGE_PREFIX + MAX_BYTES];
        message[..LABEL.len()].copy_from_slice(LABEL);
        message[LABEL.len()..MESSAGE_PREFIX].copy_from_slice(&Sha256::digest(
            lifecycle_package_message(config_digest, roster),
        ));
        let end = MESSAGE_PREFIX + wire.len();
        message[MESSAGE_PREFIX..end].copy_from_slice(wire);
        verify_startup_signature(catalog.boot_public_key, signature, &message[..end])?;

        let mut rows = [GrantRow::EMPTY; MAX_ACTIONS];
        let mut previous = None;
        for (row, bytes) in rows
            .iter_mut()
            .zip(wire[HEADER_BYTES..].chunks_exact(ROW_BYTES))
        {
            *row = GrantRow::decode(bytes)?;
            if previous.is_some_and(|key| key >= row.key()) {
                return Err(Error::Invalid);
            }
            previous = Some(row.key());
        }
        Ok(Self {
            config_digest,
            last_boot_epoch,
            len,
            max_actions,
            rows,
        })
    }

    /// Bind against the actual durable epoch and the two stopped-role
    /// identities. A group grant can never allocate those generations.
    pub fn bind(
        self,
        policy: &ConfirmedBootPolicy<'_>,
        controller_epoch: u64,
        controller: Identity,
        publisher: Identity,
    ) -> Result<BoundGroupGrants, Error> {
        if !policy.matches_config_digest(self.config_digest) {
            return Err(Error::Stale);
        }
        self.bind_current(
            GroupGrantScope {
                boot_epoch: policy.boot_epoch(),
                config_digest: self.config_digest,
                controller_epoch,
                controller,
                publisher,
            },
            policy.service_generation(Role::DeterministicController)?,
            policy.service_generation(Role::Publisher)?,
        )
    }

    fn bind_current(
        &self,
        scope: GroupGrantScope,
        controller_generation: u64,
        publisher_generation: u64,
    ) -> Result<BoundGroupGrants, Error> {
        if scope.controller.id != u64::from(Role::DeterministicController.id())
            || scope.publisher.id != u64::from(Role::Publisher.id())
        {
            return Err(Error::Unauthorized);
        }
        if !(1..=self.last_boot_epoch).contains(&scope.boot_epoch)
            || scope.config_digest != self.config_digest
            || scope.controller_epoch == 0
            || !scope.controller.valid()
            || !scope.publisher.valid()
            || scope.controller.generation != controller_generation
            || scope.publisher.generation != publisher_generation
        {
            return Err(Error::Stale);
        }
        Ok(BoundGroupGrants {
            scope,
            len: self.len,
            max_actions: self.max_actions,
            rows: self.rows,
        })
    }
}

impl BoundGroupGrants {
    /// Compare the live CPU0 custody and the owner's resolved target, shard
    /// and required reference units against the signed policy limits.
    pub fn lookup(
        &self,
        live: GroupGrantScope,
        target: Target,
        action_kind: u16,
        shard: u16,
        requested_units: u64,
        action_count: usize,
    ) -> Result<VerifiedGroupGrant, Error> {
        if live.controller.id != self.scope.controller.id
            || live.publisher.id != self.scope.publisher.id
        {
            return Err(Error::Unauthorized);
        }
        if live != self.scope {
            return Err(Error::Stale);
        }
        if !target.object.valid()
            || !target.owner.valid()
            || requested_units == 0
            || action_count == 0
        {
            return Err(Error::Invalid);
        }
        if action_count > self.max_actions || requested_units > MAX_REFERENCE_UNITS {
            return Err(Error::Capacity);
        }
        if action_kind != ACTION_KIND || shard >= SHARD_COUNT {
            return Err(Error::Unauthorized);
        }
        let key = (target.domain, target.object.id);
        let index = self.rows[..self.len]
            .binary_search_by_key(&key, |row| row.key())
            .map_err(|_| Error::Unauthorized)?;
        let row = self.rows[index];
        if row.owner != target.owner.id || row.shard_mask & (1 << shard) == 0 {
            return Err(Error::Unauthorized);
        }
        Ok(VerifiedGroupGrant {
            target,
            family: row.family,
            shard,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::security::offline_config_v1::CatalogBindings;
    use ed25519_dalek::{Signer, SigningKey};

    const CONFIG: &[u8] =
        include_bytes!("../../../../../tests/fixtures/v020-signed-scratch/config.bin");
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];

    fn verify_config<'a>(wire: &'a [u8], key: &[u8; 32]) -> VerifiedOfflineConfig<'a> {
        let assets = CatalogBindings {
            rule_generation: 1,
            security_generation: 1,
            key_generation: 1,
            rule_hash: Sha256::digest(b"scratch/test/rules/1").into(),
            security_hash: Sha256::digest(b"scratch/test/security/1").into(),
            key_manifest_hash: Sha256::digest(b"scratch/test/keys/1").into(),
        };
        VerifiedOfflineConfig::verify(wire, key, assets, &mut [0; 1024], |_, _, lists| {
            if lists == [0; 12] {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        })
        .unwrap()
    }

    fn group_wire() -> [u8; 72] {
        let mut wire = [0; 72];
        wire[..8].copy_from_slice(b"CYXGRP01");
        wire[8..12].copy_from_slice(&[1, 0, 1, 0]);
        wire[16..24].copy_from_slice(&9u64.to_le_bytes());
        wire[24..32].copy_from_slice(&[1, 0, 1, 0, 2, 0, 8, 0]);
        wire[32..40].copy_from_slice(&0x100u64.to_le_bytes());
        wire[40..48].copy_from_slice(&1u64.to_le_bytes());
        wire[48..56].copy_from_slice(&1u64.to_le_bytes());
        wire[56..64].copy_from_slice(&0xfee0u64.to_le_bytes());
        wire[64..66].copy_from_slice(&[1, 1]);
        wire
    }

    fn literal_roster_message(
        config_digest: [u8; 32],
        roster: [LifecyclePackageDigest; ROLE_COUNT],
    ) -> std::vec::Vec<u8> {
        let mut input = b"CYX/STARTUP-LIFECYCLE-PACKAGES/v1".to_vec();
        input.extend(config_digest);
        for entry in roster {
            input.extend(entry.role.to_le_bytes());
            input.extend(entry.image);
            input.extend(entry.relocations);
        }
        input
    }

    fn role_services(
        config: &VerifiedOfflineConfig<'_>,
        roster: [LifecyclePackageDigest; ROLE_COUNT],
        key: &SigningKey,
        publisher: bool,
    ) -> RoleServices {
        let mut services = [0; 88];
        services[..8].copy_from_slice(b"CYXSVC01");
        services[24..32].copy_from_slice(&DECISION_REGISTER.to_le_bytes());
        if publisher {
            services[32..40].copy_from_slice(&PUBLISH_PLAN.to_le_bytes());
        }
        let mut message = b"CYX/STARTUP-ROLE-SERVICES/v1".to_vec();
        message.extend(Sha256::digest(literal_roster_message(
            config.digest(),
            roster,
        )));
        message.extend(services);
        RoleServices::verify(
            &services,
            &key.sign(&message).to_bytes(),
            &key.verifying_key().to_bytes(),
            config.digest(),
            roster,
        )
        .unwrap()
    }

    #[test]
    fn startup_group_grant_requires_exact_signature_roster_and_canonical_scope() {
        let key = SigningKey::from_bytes(&SEED);
        let public = key.verifying_key().to_bytes();
        let config = verify_config(CONFIG, &public);
        let catalog = PinnedStartupCatalog {
            boot_public_key: &public,
            offline_config: CONFIG,
            rules: &[],
            security_profile: &[0; 256],
            key_manifest: &[],
            key_generation: 1,
        };
        let roster = ROLES.map(|role| LifecyclePackageDigest {
            role: role.id(),
            image: [role.id() as u8; 32],
            relocations: [role.id() as u8 + 16; 32],
        });
        let services = role_services(&config, roster, &key, true);
        let sign = |wire: &[u8]| {
            let mut message = b"CYX/STARTUP-GROUP-GRANTS/v1".to_vec();
            message.extend(Sha256::digest(literal_roster_message(
                config.digest(),
                roster,
            )));
            message.extend(wire);
            key.sign(&message).to_bytes()
        };
        let wire = group_wire();
        let signature = sign(&wire);
        // Independently encoded and signed by the Python deployment packager test.
        assert_eq!(
            signature,
            [
                0x93, 0x74, 0x38, 0xd6, 0x0a, 0x19, 0xee, 0x9f, 0xcf, 0xde, 0x6f, 0x89, 0x75, 0x01,
                0x8c, 0xa6, 0x1c, 0x5b, 0x06, 0xe8, 0xd2, 0xc6, 0xbc, 0x1f, 0xb4, 0x5a, 0xfe, 0xf8,
                0xf6, 0x2c, 0xd6, 0x42, 0xe1, 0x47, 0xfb, 0xa4, 0xb9, 0xbd, 0x98, 0x4e, 0xdc, 0xd0,
                0xb5, 0xa3, 0x4d, 0x0b, 0x77, 0x27, 0x48, 0xb5, 0x3d, 0xd9, 0x9a, 0xc1, 0x18, 0xae,
                0x50, 0xbd, 0xe6, 0x6f, 0x35, 0xdf, 0x2f, 0x08,
            ]
        );
        let verify = |wire: &[u8], signature: &[u8; 64]| {
            VerifiedGroupGrants::verify(&catalog, &config, roster, services, wire, signature)
        };
        let grants = verify(&wire, &signature).unwrap();

        let mut other_roster = roster;
        other_roster[3].relocations[0] ^= 1;
        assert!(matches!(
            VerifiedGroupGrants::verify(
                &catalog,
                &config,
                other_roster,
                services,
                &wire,
                &signature
            ),
            Err(Error::Unauthorized)
        ));
        let wrong_catalog = PinnedStartupCatalog {
            offline_config: &[],
            ..catalog
        };
        assert!(matches!(
            VerifiedGroupGrants::verify(
                &wrong_catalog,
                &config,
                roster,
                services,
                &wire,
                &signature
            ),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            VerifiedGroupGrants::verify(
                &catalog,
                &config,
                roster,
                role_services(&config, roster, &key, false),
                &wire,
                &signature
            ),
            Err(Error::Unauthorized)
        ));
        let mut bad_signature = signature;
        bad_signature[0] ^= 1;
        assert!(matches!(
            verify(&wire, &bad_signature),
            Err(Error::Unauthorized)
        ));
        let mut forged_family = wire;
        forged_family[56] ^= 1;
        assert!(matches!(
            verify(&forged_family, &signature),
            Err(Error::Unauthorized)
        ));

        for (offset, replacement) in [
            (8, 17),
            (10, 2),
            (12, 1),
            (16, 0),
            (24, 16),
            (26, 2),
            (28, 8),
            (30, 2),
            (33, 0),
            (40, 0),
            (48, 2),
            (64, 0),
            (64, 16),
            (65, 2),
            (66, 1),
        ] {
            let mut invalid = wire;
            invalid[offset] = replacement;
            assert!(
                matches!(verify(&invalid, &sign(&invalid)), Err(Error::Invalid)),
                "{offset}"
            );
        }
        let mut duplicate = wire.to_vec();
        duplicate[8] = 2;
        duplicate.extend(&wire[24..]);
        assert!(matches!(
            verify(&duplicate, &sign(&duplicate)),
            Err(Error::Invalid)
        ));
        duplicate[24 + 48 + 8] = 1;
        verify(&duplicate, &sign(&duplicate)).unwrap(); // A shared family is legal.
        duplicate[24 + 48 + 9] = 0; // Reorder the two target keys.
        assert!(matches!(
            verify(&duplicate, &sign(&duplicate)),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            verify(&wire[..71], &sign(&wire[..71])),
            Err(Error::Invalid)
        ));

        let scope = GroupGrantScope {
            boot_epoch: 9,
            config_digest: config.digest(),
            controller_epoch: 1,
            controller: Identity {
                id: 2,
                generation: 4,
            },
            publisher: Identity {
                id: 8,
                generation: 3,
            },
        };
        let target = Target {
            domain: 1,
            object: Identity {
                id: 0x100,
                generation: 9,
            },
            owner: Identity {
                id: 1,
                generation: 9,
            },
        };
        assert!(matches!(
            grants.bind_current(
                GroupGrantScope {
                    boot_epoch: 10,
                    ..scope
                },
                4,
                3
            ),
            Err(Error::Stale)
        ));
        assert!(matches!(
            grants.bind_current(scope, 5, 3),
            Err(Error::Stale)
        ));
        assert!(matches!(
            grants.bind_current(scope, 4, 4),
            Err(Error::Stale)
        ));
        let bound = grants.bind_current(scope, 4, 3).unwrap();
        let grant = bound.lookup(scope, target, 1, 0, 1, 1).unwrap();
        assert_eq!(
            (
                grant.target(),
                grant.family_id(),
                grant.shard(),
                grant.max_units()
            ),
            (target, 0xfee0, 0, 1)
        );
        assert!(matches!(
            bound.lookup(scope, target, 1, 1, 1, 1),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            bound.lookup(scope, target, 1, 0, 2, 1),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            bound.lookup(scope, target, 1, 0, 1, 2),
            Err(Error::Capacity)
        ));
        let different_owner = Target {
            owner: Identity {
                id: 99,
                generation: 9,
            },
            ..target
        };
        assert!(matches!(
            bound.lookup(scope, different_owner, 1, 0, 1, 1),
            Err(Error::Unauthorized)
        ));
        for current in [
            GroupGrantScope {
                boot_epoch: 10,
                ..scope
            },
            GroupGrantScope {
                controller_epoch: 2,
                ..scope
            },
            GroupGrantScope {
                publisher: Identity {
                    generation: 4,
                    ..scope.publisher
                },
                ..scope
            },
            GroupGrantScope {
                config_digest: [99; 32],
                ..scope
            },
        ] {
            assert!(matches!(
                bound.lookup(current, target, 1, 0, 1, 1),
                Err(Error::Stale)
            ));
        }
    }
}
