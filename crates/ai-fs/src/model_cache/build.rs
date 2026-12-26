//! Publication leases for an existing external builder. A waiter never owns
//! staging. Invalidation fences publication immediately. The reserved slot
//! remains occupied until its owner confirms the old writer stopped.

use super::{
    CacheLease, ModelCache, ModelCacheError, ModelCacheKey, ModelState, PublishEvidence,
    PublishOutcome,
};
use crate::{
    FileSystem,
    versions::{FileAccess, FileRoot, SealedFile, Source},
};
use sha2::{Digest, Sha256};

/// The approved service supplies the canonical configuration digest,
/// including backend options, producer, target layout and input versions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildRequest {
    pub key: ModelCacheKey,
    pub weight_digest: u64,
    pub configuration_digest: [u8; 32],
    pub artifact_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Origin {
    request: BuildRequest,
    source: Source,
}

impl Origin {
    pub(super) fn matches(&self, data: &[u8]) -> bool {
        !data.is_empty() && <[u8; 32]>::from(Sha256::digest(data)) == self.request.artifact_digest
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Claim {
    id: u64,
    builder: u64,
    pub(super) origin: Origin,
}

/// A private, non-cloneable handle to a specific reserved cache slot.
#[derive(Debug)]
pub struct BuildLease(Claim);

impl BuildLease {
    /// Correlates the staging seal with this particular builder attempt.
    /// The key carries no independent authority to publish.
    pub fn staging_key(&self) -> u64 {
        self.0.id
    }
}

#[derive(Debug)]
pub enum BuildRole {
    Hit(CacheLease),
    Waiter,
    Builder(BuildLease),
}

impl ModelCache {
    pub fn pending_builds(&self) -> usize {
        self.pending.iter().flatten().count()
    }

    fn origin(&self, root: FileRoot<'_>, request: BuildRequest) -> Result<Origin, ModelCacheError> {
        let key = request.key;
        if request.configuration_digest == [0; 32]
            || request.artifact_digest == [0; 32]
            || key.model_key == 0
            || key.build_generation == 0
            || request.weight_digest == 0
        {
            return Err(ModelCacheError::Unproven);
        }
        if key.source_revision != root.revision()
            || key.reader_generation != self.current_reader_generation
            || key.reader_generation != root.access().generation
            || key.auth_domain != root.access().principal
            || self.models.iter().flatten().any(|state| {
                state.model_key == key.model_key && state.build_generation != key.build_generation
            })
        {
            return Err(ModelCacheError::Stale);
        }
        Ok(Origin {
            request,
            source: root.source(),
        })
    }

    /// Resolve a hit against the actual pinned file. A miss reserves a
    /// publication slot and model generation before assigning a builder.
    /// Re-querying a pending key cannot take over after a local timeout.
    pub fn lookup_or_build(
        &mut self,
        root: FileRoot<'_>,
        request: BuildRequest,
        builder: u64,
    ) -> Result<BuildRole, ModelCacheError> {
        let origin = self.origin(root, request)?;
        let key = request.key;
        if let Some(index) = self.entry_index(&key) {
            let entry = self.entries[index]
                .as_ref()
                .ok_or(ModelCacheError::UnknownVersion)?;
            if entry.origin != Some(origin) {
                return Err(ModelCacheError::Conflict);
            }
            if !origin.matches(&entry.data[..entry.length]) {
                return Err(ModelCacheError::Unproven);
            }
            let version = entry.reference();
            return self
                .retain_verified(&version, Some(origin))
                .map(BuildRole::Hit);
        }
        if let Some(claim) = self
            .pending
            .iter()
            .flatten()
            .find(|c| c.origin.request.key == key)
        {
            return if claim.origin == origin {
                Ok(BuildRole::Waiter)
            } else {
                Err(ModelCacheError::Conflict)
            };
        }
        if builder == 0 {
            return Err(ModelCacheError::Unproven);
        }
        let slot = self.free_entry()?;
        let model = self
            .model_index(key.model_key)
            .or_else(|| self.models.iter().position(Option::is_none))
            .ok_or(ModelCacheError::Capacity)?;
        let id = self.next_claim;
        let next = id.checked_add(1).ok_or(ModelCacheError::Capacity)?;
        let claim = Claim {
            id,
            builder,
            origin,
        };
        self.models[model] = Some(ModelState {
            model_key: key.model_key,
            build_generation: key.build_generation,
            managed: true,
        });
        self.next_claim = next;
        self.pending[slot] = Some(claim);
        Ok(BuildRole::Builder(BuildLease(claim)))
    }

    fn claim_slot(&self, lease: &BuildLease) -> Result<usize, ModelCacheError> {
        self.pending
            .iter()
            .position(|claim| *claim == Some(lease.0))
            .ok_or(ModelCacheError::Stale)
    }

    /// Consume the current sealed output of a separately pinned staging
    /// workspace. An incomplete write or a recycled staging inode cannot
    /// supply a build. Failed publication retains the original reservation.
    pub fn publish_staged_build(
        &mut self,
        lease: &BuildLease,
        root: FileRoot<'_>,
        evidence: PublishEvidence,
        staging: &FileSystem,
        access: FileAccess,
        sealed: &SealedFile,
    ) -> Result<PublishOutcome, ModelCacheError> {
        self.claim_slot(lease)?;
        if !sealed.complete()
            || sealed.source_key() != lease.staging_key()
            || access.principal != lease.0.builder
            || sealed.digest() != lease.0.origin.request.artifact_digest
        {
            return Err(ModelCacheError::Unproven);
        }
        let data = staging
            .sealed_head(sealed, access)
            .map_err(|_| ModelCacheError::Stale)?;
        self.publish_build(lease, root, evidence, data)
    }

    /// Verify the current source, publication token, producer and entire
    /// staged artifact at the same exclusive publication point. Failures
    /// keep the reservation intact. No execution or durable right is issued.
    pub fn publish_build(
        &mut self,
        lease: &BuildLease,
        root: FileRoot<'_>,
        evidence: PublishEvidence,
        data: &[u8],
    ) -> Result<PublishOutcome, ModelCacheError> {
        let slot = self.claim_slot(lease)?;
        let request = lease.0.origin.request;
        if self.origin(root, request)? != lease.0.origin {
            return Err(ModelCacheError::Stale);
        }
        if data.len() > super::MAX_ARTIFACT_BYTES {
            return Err(ModelCacheError::TooLarge);
        }
        if !matches!(evidence, PublishEvidence::BuildProvenance { builder, .. } if builder == lease.0.builder)
            || !lease.0.origin.matches(data)
        {
            return Err(ModelCacheError::Unproven);
        }
        let published = self.publish_inner(
            request.key,
            request.weight_digest,
            evidence,
            data,
            Some((slot, lease.0.origin)),
        )?;
        self.pending[slot] = None;
        Ok(published)
    }

    /// The owner calls this only after stopping its staging writer. A stale
    /// builder can still return custody after losing publication rights.
    pub fn release_stopped_build(&mut self, lease: BuildLease) -> Result<(), ModelCacheError> {
        let slot = self.claim_slot(&lease)?;
        self.pending[slot] = None;
        Ok(())
    }
}
