//! Bounded model artifacts and publication leases for a pinned file.
//!
//! This is a bounded, no-heap, fixed-capacity state machine for the immutable
//! model-artifact cache subset of F05-D3 (F05_Workspace_FS.md lines 56-57 and
//! 129-134). It models:
//!
//! * an exact lookup/publish key binding `model_key`, `source_revision`,
//!   `build_generation`, `weight_format`, `backend`, `auth_domain` and the
//!   `reader_generation` authorization stamp;
//! * lookup with the caller's expected weight digest: a never-published key
//!   is `Miss`, a superseded generation is `Stale` and a digest mismatch is
//!   `DigestMismatch` (never a hit);
//! * immutable publication: the same key and digest is an idempotent replay,
//!   the same key with a different digest is `Conflict`, never an overwrite;
//! * a publish requires structured build provenance or a non-zero source
//!   digest. An empty record, a cache slot or a version id is not proof. This
//!   pure model only checks the supplied evidence shape; it does not verify
//!   signatures, manifests or content;
//! * bounded cache entries and model-generation records, explicit `evict`
//!   only while a zero reader count holds, and reader leases that keep an old
//!   version readable after a build-generation advance; `reclaim_stale`
//!   releases zero-reader entries whose reader or build generation has been
//!   superseded (the model-generation record stays as the stale watermark);
//! * a monotonic reader generation: a lookup, publish or existing lease that
//!   carries an old reader generation is `Stale`.
//!
//! `reader_generation`, `auth_domain`, `backend`, `source_revision` and
//! `weight_format` are opaque caller values. The generation comparison is a
//! model fact, not an F13 authorization decision; real owners supply and
//! revoke them.
//!
//! [`ModelCache::lookup_or_build`] uses a pinned RAM inode and a reserved
//! slot. The outer owner authenticates the builder and verifies provenance.
//! No compiler, executable authority or durable storage is provided here.

mod build;
pub use build::{BuildLease, BuildRequest, BuildRole};
use build::{Claim, Origin};

/// Maximum cache entries (index records) in this bounded model.
pub const MAX_CACHE_ENTRIES: usize = 4;
/// Maximum per-model build-generation records in this bounded model.
pub const MAX_MODELS: usize = 4;
/// Maximum concurrent reader leases for one cache entry.
pub const MAX_READERS_PER_ENTRY: u16 = 4;
/// Maximum artifact bytes retained per cache entry.
pub const MAX_ARTIFACT_BYTES: usize = crate::FILE_BYTES;

/// Exact model-cache lookup/publish key.
///
/// The weight digest is deliberately not a field: the interface takes the
/// expected digest separately, so the same key with a different digest is a
/// detectable `Conflict` (publish) or `DigestMismatch` (lookup) instead of a
/// different cache key. `reader_generation` is the current F13-style reader
/// authorization stamp; including it in the key means a generation change
/// never resurrects an old hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelCacheKey {
    /// Opaque model identity.
    pub model_key: u64,
    /// Trusted source/manifest revision.
    pub source_revision: u64,
    /// Current build/invalidation generation for `model_key`.
    pub build_generation: u64,
    /// Weight/tokenizer format or schema identity.
    pub weight_format: u32,
    /// Compile backend identity.
    pub backend: u32,
    /// Authorization domain identity supplied by the F13 owner.
    pub auth_domain: u64,
    /// Reader authorization generation supplied by the F13 owner.
    pub reader_generation: u64,
}

/// Reference to one immutable published artifact version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelVersionRef {
    pub key: ModelCacheKey,
    /// Model-local allocation, never reused by this store.
    pub version_id: u64,
    /// The published artifact's weight digest.
    pub weight_digest: u64,
}

/// Caller-supplied evidence shape for publication.
///
/// F05 is assumed to have verified real build provenance or a real source
/// digest before calling; this model cannot and does not verify them. Every
/// field must be non-zero: zero is the empty value and is rejected before any
/// index entry exists. The cache never synthesises evidence from its own
/// index, slot or version id (there is no "index only" or "self" variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishEvidence {
    /// A verified build provenance record for the artifact.
    BuildProvenance {
        /// Opaque identity of the builder that produced the artifact.
        builder: u64,
        /// Digest of the verified provenance statement.
        provenance_digest: u64,
        /// Digest of the build input set.
        input_digest: u64,
    },
    /// A verified source digest for the exact source revision.
    SourceDigest { source_digest: u64 },
}

impl PublishEvidence {
    fn is_proven(&self) -> bool {
        match *self {
            Self::BuildProvenance {
                builder,
                provenance_digest,
                input_digest,
            } => builder != 0 && provenance_digest != 0 && input_digest != 0,
            Self::SourceDigest { source_digest } => source_digest != 0,
        }
    }
}

/// Result of a lookup. Only `Hit` returns a version reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupOutcome {
    Hit(ModelVersionRef),
    /// No entry was published for this exact key and current generation.
    Miss,
    /// The reader generation or build generation is no longer current.
    Stale,
    /// An artifact is published for this exact key, but its weight digest
    /// differs from the caller's expected digest.
    DigestMismatch,
}

/// Result of a publish. `reused` is true only for an idempotent replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishOutcome {
    pub version: ModelVersionRef,
    pub reused: bool,
}

/// One reader's retained reference to an immutable artifact version.
///
/// Not `Copy`/`Clone`: ending retention requires [`ModelCache::release`].
#[derive(Debug, PartialEq, Eq)]
pub struct CacheLease {
    version: ModelVersionRef,
}

impl CacheLease {
    pub fn version(&self) -> ModelVersionRef {
        self.version
    }
}

/// Bounded model facts for tests and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheCounts {
    pub entries: usize,
    pub models: usize,
    pub readers: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelCacheError {
    /// No free cache entry or model-generation record.
    Capacity,
    /// Artifact bytes exceed [`MAX_ARTIFACT_BYTES`].
    TooLarge,
    /// A generation advance must be strictly greater than the current one.
    InvalidGeneration,
    /// The caller's reader generation or build generation is not current.
    Stale,
    /// The exact key already has a different published weight digest.
    Conflict,
    /// Publish evidence is missing or has an empty (zero) field.
    Unproven,
    /// `evict` was called while reader leases still retain the entry.
    StillReferenced,
    /// No live entry matches this version reference.
    UnknownVersion,
    /// The output buffer is smaller than the retained artifact.
    BufferTooSmall,
}

struct Entry {
    key: ModelCacheKey,
    origin: Option<Origin>,
    version_id: u64,
    weight_digest: u64,
    evidence: PublishEvidence,
    readers: u16,
    length: usize,
    data: [u8; MAX_ARTIFACT_BYTES],
}

impl Entry {
    fn reference(&self) -> ModelVersionRef {
        ModelVersionRef {
            key: self.key,
            version_id: self.version_id,
            weight_digest: self.weight_digest,
        }
    }
}

#[derive(Clone, Copy)]
struct ModelState {
    model_key: u64,
    build_generation: u64,
    managed: bool,
}

/// Bounded model-artifact cache. Every operation validates before its single
/// state transition; rejected calls leave all tables unchanged.
pub struct ModelCache {
    entries: [Option<Entry>; MAX_CACHE_ENTRIES],
    pending: [Option<Claim>; MAX_CACHE_ENTRIES],
    next_claim: u64,
    models: [Option<ModelState>; MAX_MODELS],
    next_version_id: u64,
    current_reader_generation: u64,
}

impl Default for ModelCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelCache {
    pub fn new() -> Self {
        Self {
            entries: [const { None }; MAX_CACHE_ENTRIES],
            pending: [None; MAX_CACHE_ENTRIES],
            next_claim: 1,
            models: [None; MAX_MODELS],
            next_version_id: 1,
            current_reader_generation: 1,
        }
    }

    pub fn reader_generation(&self) -> u64 {
        self.current_reader_generation
    }

    pub fn counts(&self) -> CacheCounts {
        CacheCounts {
            entries: self.entries.iter().filter(|entry| entry.is_some()).count(),
            models: self.models.iter().filter(|state| state.is_some()).count(),
            readers: self
                .entries
                .iter()
                .flatten()
                .map(|entry| usize::from(entry.readers))
                .sum(),
        }
    }

    fn entry_index(&self, key: &ModelCacheKey) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.key == *key))
    }

    fn entry_index_by_id(&self, version_id: u64) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|entry| entry.version_id == version_id)
        })
    }

    fn model_index(&self, model_key: u64) -> Option<usize> {
        self.models
            .iter()
            .position(|state| state.is_some_and(|state| state.model_key == model_key))
    }

    fn free_entry(&self) -> Result<usize, ModelCacheError> {
        self.entries
            .iter()
            .zip(&self.pending)
            .position(|(entry, claim)| entry.is_none() && claim.is_none())
            .ok_or(ModelCacheError::Capacity)
    }

    /// F05.ModelCacheLookup: exact key plus the expected weight digest.
    ///
    /// A stale reader/build generation is reported before an entry lookup.
    /// The key includes `source_revision`, `weight_format`, `backend` and
    /// `auth_domain`, so any mismatch is a `Miss` (or `Stale` for a
    /// superseded build generation, never a hit).
    pub fn lookup(&self, key: &ModelCacheKey, expected_digest: u64) -> LookupOutcome {
        if key.reader_generation != self.current_reader_generation {
            return LookupOutcome::Stale;
        }
        let Some(model_index) = self.model_index(key.model_key) else {
            return LookupOutcome::Miss;
        };
        let state = self.models[model_index].expect("model_index returns an occupied slot");
        if key.build_generation != state.build_generation {
            return LookupOutcome::Stale;
        }
        let Some(entry_index) = self.entry_index(key) else {
            return LookupOutcome::Miss;
        };
        let entry = self.entries[entry_index]
            .as_ref()
            .expect("entry_index returns an occupied slot");
        if !entry.evidence.is_proven() || entry.origin.is_some() {
            return LookupOutcome::Miss;
        }
        if entry.weight_digest != expected_digest {
            return LookupOutcome::DigestMismatch;
        }
        LookupOutcome::Hit(entry.reference())
    }

    /// F05.ModelCachePublish: insert one immutable artifact under `key`.
    ///
    /// A replay with the same key and digest returns the earlier version
    /// (`reused = true`); a different digest returns `Conflict`. Evidence is
    /// required before any slot is allocated. The store never overwrites a
    /// live entry: callers reclaim capacity only through [`Self::evict`].
    pub fn publish(
        &mut self,
        key: ModelCacheKey,
        weight_digest: u64,
        evidence: PublishEvidence,
        data: &[u8],
    ) -> Result<PublishOutcome, ModelCacheError> {
        self.publish_inner(key, weight_digest, evidence, data, None)
    }

    fn publish_inner(
        &mut self,
        key: ModelCacheKey,
        weight_digest: u64,
        evidence: PublishEvidence,
        data: &[u8],
        reserved: Option<(usize, Origin)>,
    ) -> Result<PublishOutcome, ModelCacheError> {
        if !evidence.is_proven() {
            return Err(ModelCacheError::Unproven);
        }
        if data.len() > MAX_ARTIFACT_BYTES {
            return Err(ModelCacheError::TooLarge);
        }
        if key.reader_generation != self.current_reader_generation {
            return Err(ModelCacheError::Stale);
        }

        let existing_model = self.model_index(key.model_key);
        if let Some(index) = existing_model {
            let state = self.models[index].expect("model_index returns an occupied slot");
            if key.build_generation != state.build_generation {
                return Err(ModelCacheError::Stale);
            }
            if state.managed && reserved.is_none() {
                return Err(ModelCacheError::Conflict);
            }
        }
        if let Some(index) = self.entry_index(&key) {
            let entry = self.entries[index]
                .as_ref()
                .expect("entry_index returns an occupied slot");
            if entry.weight_digest != weight_digest {
                return Err(ModelCacheError::Conflict);
            }
            return Ok(PublishOutcome {
                version: entry.reference(),
                reused: true,
            });
        }

        let version_id = self.next_version_id;
        let next_version_id = version_id.checked_add(1).ok_or(ModelCacheError::Capacity)?;
        let entry_slot = match reserved {
            Some((slot, _)) => slot,
            None => self.free_entry()?,
        };
        let new_model_slot = match existing_model {
            Some(_) => None,
            None => Some(
                self.models
                    .iter()
                    .position(|state| state.is_none())
                    .ok_or(ModelCacheError::Capacity)?,
            ),
        };

        let mut stored = [0u8; MAX_ARTIFACT_BYTES];
        stored[..data.len()].copy_from_slice(data);
        let entry = Entry {
            key,
            origin: reserved.map(|(_, origin)| origin),
            version_id,
            weight_digest,
            evidence,
            readers: 0,
            length: data.len(),
            data: stored,
        };
        let version = entry.reference();
        self.next_version_id = next_version_id;
        if let Some(slot) = new_model_slot {
            self.models[slot] = Some(ModelState {
                model_key: key.model_key,
                build_generation: key.build_generation,
                managed: false,
            });
        }
        self.entries[entry_slot] = Some(entry);
        Ok(PublishOutcome {
            version,
            reused: false,
        })
    }

    /// Retain one published immutable version and return its reader lease.
    ///
    /// The version must still be current; an old build generation cannot gain
    /// a new reference. A lease made before a build-generation advance stays
    /// readable (see [`Self::read`]).
    pub fn retain(&mut self, version: &ModelVersionRef) -> Result<CacheLease, ModelCacheError> {
        self.retain_verified(version, None)
    }

    fn retain_verified(
        &mut self,
        version: &ModelVersionRef,
        origin: Option<Origin>,
    ) -> Result<CacheLease, ModelCacheError> {
        let index = self
            .entry_index_by_id(version.version_id)
            .ok_or(ModelCacheError::UnknownVersion)?;
        let entry = self.entries[index]
            .as_ref()
            .expect("entry_index_by_id returns an occupied slot");
        if entry.key != version.key
            || entry.weight_digest != version.weight_digest
            || entry.origin != origin
        {
            return Err(ModelCacheError::UnknownVersion);
        }
        if version.key.reader_generation != self.current_reader_generation {
            return Err(ModelCacheError::Stale);
        }
        let state_index = self
            .model_index(version.key.model_key)
            .ok_or(ModelCacheError::Stale)?;
        let state = self.models[state_index].expect("model_index returns an occupied slot");
        if state.build_generation != version.key.build_generation {
            return Err(ModelCacheError::Stale);
        }
        if entry.readers >= MAX_READERS_PER_ENTRY {
            return Err(ModelCacheError::Capacity);
        }
        self.entries[index]
            .as_mut()
            .expect("entry_index_by_id returns an occupied slot")
            .readers += 1;
        Ok(CacheLease { version: *version })
    }

    /// Read a retained immutable artifact into `out`. The buffer is untouched
    /// on error. An old reader generation is refused; an old build
    /// generation is not re-checked here so retained leases keep the old
    /// version's bytes.
    pub fn read(&self, lease: &CacheLease, out: &mut [u8]) -> Result<usize, ModelCacheError> {
        if lease.version.key.reader_generation != self.current_reader_generation {
            return Err(ModelCacheError::Stale);
        }
        let index = self
            .entry_index_by_id(lease.version.version_id)
            .ok_or(ModelCacheError::UnknownVersion)?;
        let entry = self.entries[index]
            .as_ref()
            .expect("entry_index_by_id returns an occupied slot");
        if entry.key != lease.version.key || entry.weight_digest != lease.version.weight_digest {
            return Err(ModelCacheError::UnknownVersion);
        }
        let length = entry.length;
        if out.len() < length {
            return Err(ModelCacheError::BufferTooSmall);
        }
        if entry
            .origin
            .is_some_and(|origin| !origin.matches(&entry.data[..length]))
        {
            return Err(ModelCacheError::Unproven);
        }
        out[..length].copy_from_slice(&entry.data[..length]);
        Ok(length)
    }

    /// Drop one reader lease. Releasing is allowed even after the reader
    /// generation advanced: revocation must not trap an existing retention.
    pub fn release(&mut self, lease: CacheLease) -> Result<(), ModelCacheError> {
        let index = self
            .entry_index_by_id(lease.version.version_id)
            .ok_or(ModelCacheError::UnknownVersion)?;
        let entry = self.entries[index]
            .as_ref()
            .expect("entry_index_by_id returns an occupied slot");
        if entry.key != lease.version.key || entry.weight_digest != lease.version.weight_digest {
            return Err(ModelCacheError::UnknownVersion);
        }
        if entry.readers == 0 {
            return Err(ModelCacheError::UnknownVersion);
        }
        self.entries[index]
            .as_mut()
            .expect("entry_index_by_id returns an occupied slot")
            .readers -= 1;
        Ok(())
    }

    /// Evict one entry only when zero reader leases hold it. Eviction frees a
    /// cache entry slot; a model-generation record is retained as the stale
    /// watermark.
    pub fn evict(&mut self, version: &ModelVersionRef) -> Result<(), ModelCacheError> {
        let index = self
            .entry_index_by_id(version.version_id)
            .ok_or(ModelCacheError::UnknownVersion)?;
        let entry = self.entries[index]
            .as_ref()
            .expect("entry_index_by_id returns an occupied slot");
        if entry.key != version.key || entry.weight_digest != version.weight_digest {
            return Err(ModelCacheError::UnknownVersion);
        }
        if entry.readers != 0 {
            return Err(ModelCacheError::StillReferenced);
        }
        self.entries[index] = None;
        Ok(())
    }

    /// Reclaim zero-reader entries whose reader or build generation has been
    /// superseded, returning how many slots were freed.
    ///
    /// `advance_reader_generation` and `advance_build_generation` leave every
    /// old entry in place, so a cache that has advanced generations can stay
    /// full of entries that `lookup` and `retain` can never use again. This
    /// call removes only entries that are already unreachable for a new
    /// lookup or retention; an entry with a live reader is left for its
    /// leases to release. The model-generation record is never removed, so
    /// an old key still reports `Stale` (not `Miss`) and an old publisher
    /// still fails `Stale`.
    pub fn reclaim_stale(&mut self) -> usize {
        let mut reclaimed = 0;
        for index in 0..self.entries.len() {
            let Some(entry) = self.entries[index].as_ref() else {
                continue;
            };
            if entry.readers != 0 {
                continue;
            }
            let reader_superseded = entry.key.reader_generation != self.current_reader_generation;
            let build_superseded = self
                .models
                .iter()
                .flatten()
                .find(|state| state.model_key == entry.key.model_key)
                .is_none_or(|state| state.build_generation != entry.key.build_generation);
            if reader_superseded || build_superseded {
                self.entries[index] = None;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Advance the reader authorization generation monotonically. Old keys,
    /// old publications and old leases become `Stale`; nothing is evicted.
    /// Use [`Self::reclaim_stale`] to free the zero-reader entries left
    /// behind.
    pub fn advance_reader_generation(
        &mut self,
        new_generation: u64,
    ) -> Result<(), ModelCacheError> {
        if new_generation <= self.current_reader_generation {
            return Err(ModelCacheError::InvalidGeneration);
        }
        self.current_reader_generation = new_generation;
        Ok(())
    }

    /// Advance the current build/invalidation generation for one model.
    ///
    /// This model does not infer source freshness: the caller must advance
    /// `build_generation` when `source_revision` or its trusted inputs change.
    /// Old entries stay in their slots (and under their readers) until
    /// explicitly evicted or reclaimed by [`Self::reclaim_stale`].
    pub fn advance_build_generation(
        &mut self,
        model_key: u64,
        new_generation: u64,
    ) -> Result<(), ModelCacheError> {
        if let Some(index) = self.model_index(model_key) {
            let state = self.models[index].expect("model_index returns an occupied slot");
            if new_generation <= state.build_generation {
                return Err(ModelCacheError::InvalidGeneration);
            }
            self.models[index] = Some(ModelState {
                build_generation: new_generation,
                ..state
            });
            return Ok(());
        }
        let slot = self
            .models
            .iter()
            .position(|state| state.is_none())
            .ok_or(ModelCacheError::Capacity)?;
        self.models[slot] = Some(ModelState {
            model_key,
            build_generation: new_generation,
            managed: false,
        });
        Ok(())
    }
}
