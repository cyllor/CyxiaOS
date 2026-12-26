//! Candidate F05-D2 sealed output-object model: a pure in-memory state machine.
//!
//! It models immutable output versions with a sealed length/digest/partial
//! flag, bounded range reads, reader retention, and generation / authorization
//! stamp checks. It is **not** wired to the default F05 owner entry: there is
//! no file or OFD, no F12 capacity ledger, no F13 authorization, no F04 async
//! wait, and no persistence. The design stays Proposed / UNBOUND / NOT_RUN and
//! this candidate is not a formal gate result.
//!
//! The digest below is a deterministic model value only, not a cryptographic
//! digest and not a security boundary. A real owner would compute it in the
//! trusted sealing path; here it only lets tests distinguish equal content
//! from different content for the same seal request key.

/// Maximum simultaneously tracked output objects in this bounded model.
pub const MAX_OUTPUT_OBJECTS: usize = 4;
/// Maximum retained versions per output object, including pinned old ones.
pub const MAX_OUTPUT_VERSIONS: usize = 4;
/// Maximum bytes in one sealed output version (bounded model storage).
pub const MAX_OUTPUT_BYTES: usize = 64;

/// Opaque logical output key, standing for the source request key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputKey(pub u64);

/// Deterministic model digest, not cryptographic and not an authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputDigest(pub u64);

/// Handle identifying one immutable sealed version.
///
/// `generation` is both the object root version and the version of this
/// object; it is never reused. `length`, `digest` and `partial` are the sealed
/// object facts and are re-checked on every pin and range read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputVersionRef {
    pub key: OutputKey,
    pub object_id: u64,
    pub generation: u64,
    pub digest: OutputDigest,
    pub length: u32,
    pub partial: bool,
}

/// Reader reference retaining one immutable version. Not `Copy`/`Clone`:
/// dropping it must call [`OutputObjects::release`] to end the retention.
#[derive(Debug, PartialEq, Eq)]
pub struct OutputReaderRef {
    version: OutputVersionRef,
    auth_generation: u64,
}

impl OutputReaderRef {
    pub fn version(&self) -> OutputVersionRef {
        self.version
    }

    pub fn auth_generation(&self) -> u64 {
        self.auth_generation
    }
}

/// Candidate outcome of one seal attempt. `reused` means an earlier
/// identical seal (same parent generation, length, digest and partial flag)
/// returned the same immutable version instead of creating a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealOutcome {
    pub reference: OutputVersionRef,
    pub reused: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputError {
    /// Sealed data exceeds [`MAX_OUTPUT_BYTES`]; no state is changed.
    TooLarge,
    /// No free object or version slot, or every old version is still pinned.
    Capacity,
    /// The caller's expected object generation is neither current nor the
    /// parent of an already sealed version.
    StaleGeneration,
    /// The same request parent generation already sealed a different length,
    /// digest or partial flag. The object is not silently overwritten.
    SealConflict,
    /// No live version matches the reference (never sealed or retired).
    UnknownVersion,
    /// The caller's authorization stamp is not the object's current stamp.
    StaleAuthorization,
    /// An authorization stamp must move strictly forward.
    InvalidGeneration,
    /// `offset + length` overflowed or exceeds the sealed length.
    OutOfBounds,
    /// The caller's output buffer cannot hold the requested bounded range.
    BufferTooSmall,
}

#[derive(Clone, Copy)]
struct StoredVersion {
    generation: u64,
    digest: OutputDigest,
    length: u32,
    partial: bool,
    readers: u16,
    data: [u8; MAX_OUTPUT_BYTES],
}

#[derive(Clone, Copy)]
struct Object {
    object_id: u64,
    key: OutputKey,
    auth_generation: u64,
    generation: u64,
    versions: [Option<StoredVersion>; MAX_OUTPUT_VERSIONS],
}

impl Object {
    fn reference(&self, version: &StoredVersion) -> OutputVersionRef {
        OutputVersionRef {
            key: self.key,
            object_id: self.object_id,
            generation: version.generation,
            digest: version.digest,
            length: version.length,
            partial: version.partial,
        }
    }

    fn version(&self, generation: u64) -> Option<&StoredVersion> {
        self.versions
            .iter()
            .flatten()
            .find(|version| version.generation == generation)
    }

    fn version_mut(&mut self, generation: u64) -> Option<&mut StoredVersion> {
        self.versions
            .iter_mut()
            .flatten()
            .find(|version| version.generation == generation)
    }

    /// Pick a free slot, else the oldest non-latest version with no readers.
    /// Returns `None` (and changes nothing) when every slot is retained.
    fn next_slot(&self) -> Option<usize> {
        if let Some(index) = self.versions.iter().position(|slot| slot.is_none()) {
            return Some(index);
        }
        let mut candidate: Option<(u64, usize)> = None;
        for (index, stored) in self.versions.iter().enumerate() {
            let Some(version) = stored else { continue };
            if version.readers != 0 || version.generation == self.generation {
                continue;
            }
            if candidate.is_none_or(|(generation, _)| version.generation < generation) {
                candidate = Some((version.generation, index));
            }
        }
        candidate.map(|(_, index)| index)
    }
}

/// Bounded set of sealed output objects. No heap, no `unsafe`, no interior
/// mutability: every check happens before the single state transition.
pub struct OutputObjects {
    objects: [Option<Object>; MAX_OUTPUT_OBJECTS],
    next_object_id: u64,
}

impl Default for OutputObjects {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputObjects {
    pub fn new() -> Self {
        Self {
            objects: [None; MAX_OUTPUT_OBJECTS],
            next_object_id: 1,
        }
    }

    fn object_index(&self, key: OutputKey) -> Option<usize> {
        self.objects
            .iter()
            .position(|object| object.is_some_and(|object| object.key == key))
    }

    fn object_index_by_id(&self, object_id: u64) -> Option<usize> {
        self.objects
            .iter()
            .position(|object| object.is_some_and(|object| object.object_id == object_id))
    }

    /// Seal one immutable version under `key`.
    ///
    /// `expected_generation` is the object root generation the caller saw: 0
    /// for a new object, `object.generation` for a new version. Replaying a
    /// seal with the parent generation of an already sealed version returns
    /// that same version when length, digest and partial flag match, and
    /// returns [`OutputError::SealConflict`] otherwise. No silent overwrite.
    pub fn seal(
        &mut self,
        key: OutputKey,
        expected_generation: u64,
        auth_generation: u64,
        data: &[u8],
        partial: bool,
    ) -> Result<SealOutcome, OutputError> {
        if data.len() > MAX_OUTPUT_BYTES {
            return Err(OutputError::TooLarge);
        }
        let digest = model_digest(data);
        let length = data.len() as u32;

        if let Some(index) = self.object_index(key) {
            let object = self.objects[index]
                .as_mut()
                .expect("object_index returns an occupied slot");
            if object.auth_generation != auth_generation {
                return Err(OutputError::StaleAuthorization);
            }
            if let Some(version) = object.version(
                expected_generation
                    .checked_add(1)
                    .ok_or(OutputError::StaleGeneration)?,
            ) {
                if version.digest != digest
                    || version.length != length
                    || version.partial != partial
                {
                    return Err(OutputError::SealConflict);
                }
                return Ok(SealOutcome {
                    reference: object.reference(version),
                    reused: true,
                });
            }
            if expected_generation != object.generation {
                return Err(OutputError::StaleGeneration);
            }
            let generation = expected_generation + 1;
            let slot = object.next_slot().ok_or(OutputError::Capacity)?;
            let version = StoredVersion {
                generation,
                digest,
                length,
                partial,
                readers: 0,
                data: copy_data(data),
            };
            object.versions[slot] = Some(version);
            object.generation = generation;
            return Ok(SealOutcome {
                reference: object.reference(&version),
                reused: false,
            });
        }

        if expected_generation != 0 {
            return Err(OutputError::StaleGeneration);
        }
        let slot = self
            .objects
            .iter()
            .position(|object| object.is_none())
            .ok_or(OutputError::Capacity)?;
        let object_id = self.next_object_id;
        self.next_object_id = object_id.checked_add(1).ok_or(OutputError::Capacity)?;
        let version = StoredVersion {
            generation: 1,
            digest,
            length,
            partial,
            readers: 0,
            data: copy_data(data),
        };
        let mut versions = [None; MAX_OUTPUT_VERSIONS];
        versions[0] = Some(version);
        let object = Object {
            object_id,
            key,
            auth_generation,
            generation: 1,
            versions,
        };
        let reference = object.reference(&version);
        self.objects[slot] = Some(object);
        Ok(SealOutcome {
            reference,
            reused: false,
        })
    }

    /// Retain one sealed version and return the only handle that can read it.
    /// Requires the object's current authorization stamp; the stamp is an
    /// opaque model value, not an authorization decision (F13 stays owner).
    pub fn pin(
        &mut self,
        version: &OutputVersionRef,
        auth_generation: u64,
    ) -> Result<OutputReaderRef, OutputError> {
        let index = self
            .object_index_by_id(version.object_id)
            .ok_or(OutputError::UnknownVersion)?;
        let object = self.objects[index]
            .as_mut()
            .expect("object_index_by_id returns an occupied slot");
        if object.key != version.key {
            return Err(OutputError::UnknownVersion);
        }
        if object.auth_generation != auth_generation {
            return Err(OutputError::StaleAuthorization);
        }
        let version_matches = object.version(version.generation).is_some_and(|stored| {
            stored.digest == version.digest
                && stored.length == version.length
                && stored.partial == version.partial
        });
        if !version_matches {
            return Err(OutputError::UnknownVersion);
        }
        let stored = object
            .version_mut(version.generation)
            .expect("version just matched");
        stored.readers = stored.readers.checked_add(1).ok_or(OutputError::Capacity)?;
        Ok(OutputReaderRef {
            version: *version,
            auth_generation,
        })
    }

    /// Drop one reader reference. A revoked reference can still be released:
    /// releasing only ends retention and asserts nothing about authorization.
    pub fn release(&mut self, reader: OutputReaderRef) -> Result<(), OutputError> {
        let index = self
            .object_index_by_id(reader.version.object_id)
            .ok_or(OutputError::UnknownVersion)?;
        let object = self.objects[index]
            .as_mut()
            .expect("object_index_by_id returns an occupied slot");
        let stored = object
            .version_mut(reader.version.generation)
            .ok_or(OutputError::UnknownVersion)?;
        if stored.readers == 0 {
            return Err(OutputError::UnknownVersion);
        }
        stored.readers -= 1;
        Ok(())
    }

    /// Read a bounded slice of the pinned immutable version. Checks the
    /// current authorization stamp, the exact version facts, then the
    /// `offset + length` arithmetic and the sealed length before copying.
    /// Output bytes are untouched on any error.
    pub fn read_range(
        &self,
        reader: &OutputReaderRef,
        offset: u32,
        length: u32,
        out: &mut [u8],
    ) -> Result<u32, OutputError> {
        let index = self
            .object_index_by_id(reader.version.object_id)
            .ok_or(OutputError::UnknownVersion)?;
        let object = self.objects[index]
            .as_ref()
            .expect("object_index_by_id returns an occupied slot");
        if object.key != reader.version.key {
            return Err(OutputError::UnknownVersion);
        }
        if object.auth_generation != reader.auth_generation {
            return Err(OutputError::StaleAuthorization);
        }
        let stored = object
            .version(reader.version.generation)
            .ok_or(OutputError::UnknownVersion)?;
        if stored.digest != reader.version.digest
            || stored.length != reader.version.length
            || stored.partial != reader.version.partial
        {
            return Err(OutputError::UnknownVersion);
        }
        let end = offset.checked_add(length).ok_or(OutputError::OutOfBounds)?;
        if end > stored.length {
            return Err(OutputError::OutOfBounds);
        }
        let length = length as usize;
        if out.len() < length {
            return Err(OutputError::BufferTooSmall);
        }
        out[..length].copy_from_slice(&stored.data[offset as usize..end as usize]);
        Ok(length as u32)
    }

    /// Advance the authorization stamp monotonically, making all existing
    /// reader references stale on their next read. The real F13 owner decides
    /// who may advance the stamp; this model only records the comparison.
    pub fn invalidate(
        &mut self,
        key: OutputKey,
        new_auth_generation: u64,
    ) -> Result<(), OutputError> {
        let index = self.object_index(key).ok_or(OutputError::UnknownVersion)?;
        let object = self.objects[index]
            .as_mut()
            .expect("object_index returns an occupied slot");
        if new_auth_generation <= object.auth_generation {
            return Err(OutputError::InvalidGeneration);
        }
        object.auth_generation = new_auth_generation;
        Ok(())
    }
}

fn copy_data(data: &[u8]) -> [u8; MAX_OUTPUT_BYTES] {
    let mut stored = [0u8; MAX_OUTPUT_BYTES];
    stored[..data.len()].copy_from_slice(data);
    stored
}

/// Deterministic FNV-1a plus length mix for the bounded model only.
/// Not cryptographic; do not use as a real content digest.
pub fn model_digest(data: &[u8]) -> OutputDigest {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in data {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= data.len() as u64;
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    OutputDigest(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_seal_is_idempotent_for_same_request_and_rejects_other_digest() {
        let mut store = OutputObjects::new();
        let key = OutputKey(7);
        let first = store.seal(key, 0, 1, b"hello", false).unwrap();
        assert!(!first.reused);
        assert_eq!(first.reference.generation, 1);
        assert_eq!(first.reference.length, 5);
        assert_eq!(first.reference.digest, model_digest(b"hello"));
        assert_ne!(first.reference.object_id, 0);

        let retry = store.seal(key, 0, 1, b"hello", false).unwrap();
        assert!(retry.reused);
        assert_eq!(retry.reference, first.reference);

        // Same request parent generation with different content/length is a
        // conflict, not a silent overwrite of the immutable version.
        assert_eq!(
            store.seal(key, 0, 1, b"HELLO", false),
            Err(OutputError::SealConflict)
        );
        assert_eq!(
            store.seal(key, 0, 1, b"hello!", false),
            Err(OutputError::SealConflict)
        );

        let second = store.seal(key, 1, 1, b"hello world", true).unwrap();
        assert!(!second.reused);
        assert_eq!(second.reference.generation, 2);
        assert!(second.reference.partial);

        let second_retry = store.seal(key, 1, 1, b"hello world", true).unwrap();
        assert!(second_retry.reused);
        assert_eq!(second_retry.reference, second.reference);
        assert_eq!(
            store.seal(key, 1, 1, b"hello world", false),
            Err(OutputError::SealConflict)
        );
        assert_eq!(
            store.seal(key, 9, 1, b"x", false),
            Err(OutputError::StaleGeneration)
        );

        // Replaying the first request still resolves to the first immutable
        // version after a newer version exists.
        let replay = store.seal(key, 0, 1, b"hello", false).unwrap();
        assert!(replay.reused);
        assert_eq!(replay.reference, first.reference);
    }

    #[test]
    fn candidate_range_read_is_bounded_and_checks_arithmetic() {
        let mut store = OutputObjects::new();
        let h = store
            .seal(OutputKey(2), 0, 1, b"0123456789", false)
            .unwrap();
        let reader = store.pin(&h.reference, 1).unwrap();
        let mut three = [0u8; 3];
        assert_eq!(store.read_range(&reader, 2, 3, &mut three), Ok(3));
        assert_eq!(&three, b"234");

        assert_eq!(store.read_range(&reader, 10, 0, &mut []), Ok(0));
        assert_eq!(
            store.read_range(&reader, 11, 0, &mut []),
            Err(OutputError::OutOfBounds)
        );
        let mut one = [0u8; 1];
        assert_eq!(
            store.read_range(&reader, 10, 1, &mut one),
            Err(OutputError::OutOfBounds)
        );
        // offset + length overflows u32.
        assert_eq!(
            store.read_range(&reader, u32::MAX, 1, &mut one),
            Err(OutputError::OutOfBounds)
        );
        let mut eleven = [0u8; 11];
        assert_eq!(
            store.read_range(&reader, 0, 11, &mut eleven),
            Err(OutputError::OutOfBounds)
        );
        let mut small = [0xAAu8; 2];
        assert_eq!(
            store.read_range(&reader, 0, 3, &mut small),
            Err(OutputError::BufferTooSmall)
        );
        assert_eq!(small, [0xAA, 0xAA], "rejected read must not write output");

        let mut all = [0u8; 10];
        assert_eq!(store.read_range(&reader, 0, 10, &mut all), Ok(10));
        assert_eq!(&all, b"0123456789");
        store.release(reader).unwrap();
    }

    #[test]
    fn candidate_old_version_is_retained_while_pinned_then_retired() {
        let mut store = OutputObjects::new();
        let key = OutputKey(4);
        let v1 = store.seal(key, 0, 1, b"one", false).unwrap().reference;
        let v2 = store.seal(key, 1, 1, b"two", false).unwrap().reference;
        let v3 = store.seal(key, 2, 1, b"three", false).unwrap().reference;
        let v4 = store.seal(key, 3, 1, b"four", false).unwrap().reference;

        let r1 = store.pin(&v1, 1).unwrap();
        let r2 = store.pin(&v2, 1).unwrap();
        let r3 = store.pin(&v3, 1).unwrap();
        let r4 = store.pin(&v4, 1).unwrap();

        // All four version slots are retained: a new seal must fail closed
        // without publishing or changing generation.
        assert_eq!(
            store.seal(key, 4, 1, b"five", false),
            Err(OutputError::Capacity)
        );
        assert_eq!(
            store.seal(key, 4, 1, b"five", false),
            Err(OutputError::Capacity)
        );

        store.release(r3).unwrap();
        let v5 = store.seal(key, 4, 1, b"five", false).unwrap();
        assert_eq!(v5.reference.generation, 5);

        let mut buf = [0u8; 8];
        assert_eq!(store.read_range(&r1, 0, 3, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"one");
        assert_eq!(store.read_range(&r2, 0, 3, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"two");
        assert_eq!(store.read_range(&r4, 0, 4, &mut buf), Ok(4));
        assert_eq!(&buf[..4], b"four");
        // The unpinned old version was the retirement victim.
        assert_eq!(store.pin(&v3, 1).unwrap_err(), OutputError::UnknownVersion);

        let r5 = store.pin(&v5.reference, 1).unwrap();
        assert_eq!(store.read_range(&r5, 1, 3, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"ive");

        // Releasing the oldest pin lets the next seal retire it.
        store.release(r1).unwrap();
        let v6 = store.seal(key, 5, 1, b"six", false).unwrap();
        assert_eq!(v6.reference.generation, 6);
        assert_eq!(store.pin(&v1, 1).unwrap_err(), OutputError::UnknownVersion);
        assert_eq!(store.read_range(&r2, 0, 3, &mut buf), Ok(3));
        assert_eq!(store.read_range(&r4, 0, 4, &mut buf), Ok(4));

        store.release(r2).unwrap();
        store.release(r4).unwrap();
        store.release(r5).unwrap();
    }

    #[test]
    fn candidate_authorization_generation_is_checked_on_pin_and_read() {
        let mut store = OutputObjects::new();
        let key = OutputKey(9);
        let version = store.seal(key, 0, 1, b"secret", false).unwrap().reference;
        assert_eq!(
            store.pin(&version, 0).unwrap_err(),
            OutputError::StaleAuthorization
        );

        let reader = store.pin(&version, 1).unwrap();
        assert_eq!(
            store.invalidate(key, 1),
            Err(OutputError::InvalidGeneration)
        );
        assert_eq!(store.invalidate(key, 2), Ok(()));

        let mut buf = [0u8; 6];
        assert_eq!(
            store.read_range(&reader, 0, 6, &mut buf),
            Err(OutputError::StaleAuthorization)
        );
        assert_eq!(
            store.pin(&version, 1).unwrap_err(),
            OutputError::StaleAuthorization
        );
        assert_eq!(
            store.seal(key, 1, 1, b"more", false),
            Err(OutputError::StaleAuthorization)
        );

        let fresh = store.pin(&version, 2).unwrap();
        assert_eq!(store.read_range(&fresh, 0, 6, &mut buf), Ok(6));
        assert_eq!(&buf, b"secret");
        let more = store.seal(key, 1, 2, b"more", false).unwrap();
        assert_eq!(more.reference.generation, 2);

        // A revoked reader can still be released; release only ends retention.
        store.release(reader).unwrap();
        store.release(fresh).unwrap();
    }

    #[test]
    fn candidate_partial_is_explicit_and_oversize_changes_no_state() {
        let mut store = OutputObjects::new();
        let key = OutputKey(11);
        let too_big = [7u8; MAX_OUTPUT_BYTES + 1];
        assert_eq!(
            store.seal(key, 0, 1, &too_big, false),
            Err(OutputError::TooLarge)
        );

        // The rejected oversize call did not create an object or generation.
        let partial = store.seal(key, 0, 1, b"prefix", true).unwrap();
        assert!(partial.reference.partial);
        assert_eq!(partial.reference.length, 6);
        assert!(store.seal(key, 0, 1, b"prefix", true).unwrap().reused);
        assert_eq!(
            store.seal(key, 0, 1, b"prefix", false),
            Err(OutputError::SealConflict)
        );
        let complete = store.seal(key, 1, 1, b"prefix", false).unwrap();
        assert_eq!(complete.reference.generation, 2);
        assert!(!complete.reference.partial);
    }

    #[test]
    fn candidate_forged_or_stale_references_are_rejected() {
        let mut store = OutputObjects::new();
        let version = store
            .seal(OutputKey(12), 0, 1, b"ab", false)
            .unwrap()
            .reference;

        let mut forged = version;
        forged.key = OutputKey(13);
        assert_eq!(
            store.pin(&forged, 1).unwrap_err(),
            OutputError::UnknownVersion
        );
        let mut forged = version;
        forged.digest = OutputDigest(version.digest.0 ^ 1);
        assert_eq!(
            store.pin(&forged, 1).unwrap_err(),
            OutputError::UnknownVersion
        );
        let mut forged = version;
        forged.generation = 99;
        assert_eq!(
            store.pin(&forged, 1).unwrap_err(),
            OutputError::UnknownVersion
        );
        assert_eq!(
            store.invalidate(OutputKey(13), 2),
            Err(OutputError::UnknownVersion)
        );
    }

    #[test]
    fn candidate_keys_keep_independent_versions() {
        let mut store = OutputObjects::new();
        let a1 = store
            .seal(OutputKey(1), 0, 1, b"a", false)
            .unwrap()
            .reference;
        let b1 = store
            .seal(OutputKey(2), 0, 1, b"b", false)
            .unwrap()
            .reference;
        assert_ne!(a1.object_id, b1.object_id);

        let a2 = store
            .seal(OutputKey(1), 1, 1, b"aa", false)
            .unwrap()
            .reference;
        assert_eq!(a2.generation, 2);
        assert_eq!(b1.generation, 1);
        // Sealing key 1 did not advance key 2's expected generation.
        assert!(!store.seal(OutputKey(2), 1, 1, b"bb", false).unwrap().reused);
        assert!(store.seal(OutputKey(1), 1, 1, b"aa", false).unwrap().reused);
    }
}
