//! Candidate F05-D3 ModelCacheLookup / ModelCachePublish model checks.
//!
//! These are bounded pure-model tests only. They do not exercise a native F05
//! owner, F12 ledger, F13 decision, file/OFD/mapping, staging, journal or
//! persistence; the design remains Proposed / UNBOUND / NOT_RUN.

use cyxia_ai_fs::model_cache::*;

const MODEL: u64 = 17;
const DOMAIN: u64 = 3;
const BACKEND: u32 = 2;
const FORMAT: u32 = 4;
const SOURCE: u64 = 90;

fn key_at(build_generation: u64, reader_generation: u64) -> ModelCacheKey {
    ModelCacheKey {
        model_key: MODEL,
        source_revision: SOURCE,
        build_generation,
        weight_format: FORMAT,
        backend: BACKEND,
        auth_domain: DOMAIN,
        reader_generation,
    }
}

fn provenance() -> PublishEvidence {
    PublishEvidence::BuildProvenance {
        builder: 11,
        provenance_digest: 0x1111,
        input_digest: 0x2222,
    }
}

fn source_digest() -> PublishEvidence {
    PublishEvidence::SourceDigest {
        source_digest: 0x3333,
    }
}

fn publish(
    cache: &mut ModelCache,
    key: ModelCacheKey,
    digest: u64,
    data: &[u8],
) -> ModelVersionRef {
    cache
        .publish(key, digest, provenance(), data)
        .unwrap()
        .version
}

fn expect_hit(outcome: LookupOutcome) -> ModelVersionRef {
    match outcome {
        LookupOutcome::Hit(version) => version,
        other => panic!("expected a cache hit, got {other:?}"),
    }
}

#[test]
fn candidate_lookup_misses_before_publish_and_hits_only_the_exact_key() {
    let mut cache = ModelCache::new();
    let key = key_at(1, 1);
    assert_eq!(cache.lookup(&key, 0x11), LookupOutcome::Miss);
    assert_eq!(cache.counts().entries, 0);

    let first = cache
        .publish(key, 0x11, provenance(), b"weights-v1")
        .unwrap();
    assert!(!first.reused);
    assert_eq!(first.version.key, key);
    assert_eq!(first.version.weight_digest, 0x11);
    assert_eq!(expect_hit(cache.lookup(&key, 0x11)), first.version);

    // A wrong expected digest is not a hit.
    assert_eq!(cache.lookup(&key, 0x12), LookupOutcome::DigestMismatch);

    // Every other key component is bound: any mismatch misses.
    for wrong in [
        ModelCacheKey {
            model_key: MODEL + 1,
            ..key
        },
        ModelCacheKey {
            source_revision: SOURCE + 1,
            ..key
        },
        ModelCacheKey {
            weight_format: FORMAT + 1,
            ..key
        },
        ModelCacheKey {
            backend: BACKEND + 1,
            ..key
        },
        ModelCacheKey {
            auth_domain: DOMAIN + 1,
            ..key
        },
    ] {
        assert_eq!(cache.lookup(&wrong, 0x11), LookupOutcome::Miss, "{wrong:?}");
    }
    assert_eq!(
        cache.lookup(
            &ModelCacheKey {
                build_generation: 2,
                ..key
            },
            0x11
        ),
        LookupOutcome::Stale
    );
}

#[test]
fn candidate_republish_same_key_same_digest_is_idempotent_and_other_digest_conflicts() {
    let mut cache = ModelCache::new();
    let key = key_at(1, 1);
    let first = cache.publish(key, 0xaa, provenance(), b"w1").unwrap();
    let after_first = cache.counts();

    let replay = cache.publish(key, 0xaa, source_digest(), b"w1").unwrap();
    assert!(replay.reused);
    assert_eq!(replay.version, first.version);
    assert_eq!(cache.counts(), after_first);

    // Same key, different digest: conflict, never a silent overwrite.
    assert_eq!(
        cache.publish(key, 0xbb, provenance(), b"w2"),
        Err(ModelCacheError::Conflict)
    );
    assert_eq!(cache.counts(), after_first);
    assert_eq!(expect_hit(cache.lookup(&key, 0xaa)), first.version);
    assert_eq!(cache.lookup(&key, 0xbb), LookupOutcome::DigestMismatch);
}

#[test]
fn candidate_publish_requires_nonempty_provenance_or_source_digest() {
    let mut cache = ModelCache::new();
    let key = key_at(1, 1);

    for evidence in [
        PublishEvidence::BuildProvenance {
            builder: 0,
            provenance_digest: 1,
            input_digest: 2,
        },
        PublishEvidence::BuildProvenance {
            builder: 1,
            provenance_digest: 0,
            input_digest: 2,
        },
        PublishEvidence::BuildProvenance {
            builder: 1,
            provenance_digest: 2,
            input_digest: 0,
        },
        PublishEvidence::SourceDigest { source_digest: 0 },
    ] {
        assert_eq!(
            cache.publish(key, 0xaa, evidence, b"w"),
            Err(ModelCacheError::Unproven)
        );
    }
    // The cache index cannot self-certify: the rejected publishes allocated
    // no entry or version, so lookup stays a miss.
    assert_eq!(cache.lookup(&key, 0xaa), LookupOutcome::Miss);
    assert_eq!(cache.counts().entries, 0);
    assert_eq!(cache.counts().models, 0);

    // A non-zero source digest alone is an accepted alternative to provenance.
    let via_source = cache.publish(key, 0xaa, source_digest(), b"w").unwrap();
    assert!(!via_source.reused);
    assert_eq!(expect_hit(cache.lookup(&key, 0xaa)), via_source.version);
}

#[test]
fn candidate_build_generation_advance_is_stale_and_blocks_old_publishers() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let v1 = publish(&mut cache, old, 0x11, b"old");
    assert_eq!(expect_hit(cache.lookup(&old, 0x11)), v1);
    assert_eq!(
        cache.advance_build_generation(MODEL, 1),
        Err(ModelCacheError::InvalidGeneration)
    );

    cache.advance_build_generation(MODEL, 2).unwrap();
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(
        cache.publish(old, 0x11, provenance(), b"old"),
        Err(ModelCacheError::Stale)
    );
    assert_eq!(
        cache.publish(old, 0x22, provenance(), b"new"),
        Err(ModelCacheError::Stale)
    );
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);

    let current = key_at(2, 1);
    assert_eq!(cache.lookup(&current, 0x22), LookupOutcome::Miss);
    let v2 = publish(&mut cache, current, 0x22, b"new");
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_ne!(v1.version_id, v2.version_id);

    assert_eq!(
        cache.advance_build_generation(MODEL, 2),
        Err(ModelCacheError::InvalidGeneration)
    );
    assert_eq!(
        cache.advance_build_generation(MODEL, 1),
        Err(ModelCacheError::InvalidGeneration)
    );
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
}

#[test]
fn candidate_old_reader_generation_is_stale_and_publication_needs_the_current_one() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let v1 = publish(&mut cache, old, 0x11, b"old");
    assert_eq!(cache.reader_generation(), 1);
    assert_eq!(
        cache.advance_reader_generation(1),
        Err(ModelCacheError::InvalidGeneration)
    );
    cache.advance_reader_generation(2).unwrap();
    assert_eq!(cache.reader_generation(), 2);

    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(
        cache.publish(old, 0x11, provenance(), b"old"),
        Err(ModelCacheError::Stale)
    );
    assert_eq!(
        cache.publish(old, 0x22, provenance(), b"new"),
        Err(ModelCacheError::Stale)
    );

    let current = key_at(1, 2);
    assert_eq!(cache.lookup(&current, 0x11), LookupOutcome::Miss);
    let v2 = publish(&mut cache, current, 0x22, b"new");
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_ne!(v1.version_id, v2.version_id);
    assert_eq!(cache.counts().entries, 2);
}

#[test]
fn candidate_reader_leases_retain_the_old_version_and_guard_eviction() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let v1 = publish(&mut cache, old, 0x11, b"old");
    let lease = cache.retain(&v1).unwrap();
    assert_eq!(lease.version(), v1);

    cache.advance_build_generation(MODEL, 2).unwrap();
    let current = key_at(2, 1);
    let v2 = publish(&mut cache, current, 0x22, b"new");
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_eq!(cache.retain(&v1), Err(ModelCacheError::Stale));
    assert_eq!(cache.evict(&v1), Err(ModelCacheError::StillReferenced));

    // The pre-existing reader keeps the old version after the generation
    // advances and after a new version is published.
    let mut buf = [0u8; MAX_ARTIFACT_BYTES];
    assert_eq!(cache.read(&lease, &mut buf), Ok(3));
    assert_eq!(&buf[..3], b"old");

    cache.release(lease).unwrap();
    cache.evict(&v1).unwrap();
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(cache.evict(&v1), Err(ModelCacheError::UnknownVersion));
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
}

#[test]
fn candidate_bounded_cache_rejects_at_capacity_and_evicts_only_zero_reader_entries() {
    let mut cache = ModelCache::new();
    let mut versions = [None; MAX_CACHE_ENTRIES];
    for (slot, version) in versions.iter_mut().enumerate() {
        let key = ModelCacheKey {
            weight_format: FORMAT + slot as u32,
            ..key_at(1, 1)
        };
        *version = Some(publish(&mut cache, key, 0x11, b"w"));
    }
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES);

    let overflow = ModelCacheKey {
        weight_format: FORMAT + MAX_CACHE_ENTRIES as u32,
        ..key_at(1, 1)
    };
    assert_eq!(
        cache.publish(overflow, 0x11, provenance(), b"w"),
        Err(ModelCacheError::Capacity)
    );
    assert_eq!(cache.lookup(&overflow, 0x11), LookupOutcome::Miss);
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES);

    let first = versions[0].unwrap();
    let second = versions[1].unwrap();
    let lease = cache.retain(&first).unwrap();
    assert_eq!(cache.evict(&first), Err(ModelCacheError::StillReferenced));

    cache.evict(&second).unwrap();
    assert_eq!(cache.lookup(&second.key, 0x11), LookupOutcome::Miss);
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES - 1);

    let fifth = cache
        .publish(overflow, 0x11, provenance(), b"w")
        .unwrap()
        .version;
    assert_eq!(expect_hit(cache.lookup(&overflow, 0x11)), fifth);

    cache.release(lease).unwrap();
    cache.evict(&first).unwrap();
    assert_eq!(cache.lookup(&first.key, 0x11), LookupOutcome::Miss);
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES - 1);
}

#[test]
fn candidate_reader_count_and_read_buffers_are_bounded() {
    let mut cache = ModelCache::new();
    let key = key_at(1, 1);
    let version = publish(&mut cache, key, 0x11, b"payload");
    let lease1 = cache.retain(&version).unwrap();
    let lease2 = cache.retain(&version).unwrap();
    let lease3 = cache.retain(&version).unwrap();
    let lease4 = cache.retain(&version).unwrap();
    assert_eq!(cache.retain(&version), Err(ModelCacheError::Capacity));
    assert_eq!(cache.counts().readers, usize::from(MAX_READERS_PER_ENTRY));

    let mut tiny = [0xaau8; 2];
    assert_eq!(
        cache.read(&lease1, &mut tiny),
        Err(ModelCacheError::BufferTooSmall)
    );
    assert_eq!(tiny, [0xaa; 2]);

    let mut buf = [0u8; MAX_ARTIFACT_BYTES];
    assert_eq!(cache.read(&lease1, &mut buf), Ok(7));
    assert_eq!(&buf[..7], b"payload");

    cache.release(lease1).unwrap();
    let replacement = cache.retain(&version).unwrap();
    assert_eq!(cache.counts().readers, usize::from(MAX_READERS_PER_ENTRY));
    cache.release(lease2).unwrap();
    cache.release(lease3).unwrap();
    cache.release(lease4).unwrap();
    cache.release(replacement).unwrap();
    assert_eq!(cache.counts().readers, 0);
    cache.evict(&version).unwrap();
}

#[test]
fn candidate_reader_generation_advance_stales_leases_but_release_still_works() {
    let mut cache = ModelCache::new();
    let key = key_at(1, 1);
    let version = publish(&mut cache, key, 0x11, b"payload");
    let lease = cache.retain(&version).unwrap();
    cache.advance_reader_generation(2).unwrap();

    let mut buf = [0u8; MAX_ARTIFACT_BYTES];
    assert_eq!(cache.read(&lease, &mut buf), Err(ModelCacheError::Stale));
    assert_eq!(buf, [0u8; MAX_ARTIFACT_BYTES]);
    assert_eq!(cache.retain(&version), Err(ModelCacheError::Stale));

    // Revocation must not trap a reader's retention bookkeeping.
    cache.release(lease).unwrap();
    assert_eq!(cache.counts().readers, 0);
    cache.evict(&version).unwrap();
}

#[test]
fn candidate_model_generation_records_are_bounded() {
    let mut cache = ModelCache::new();
    for model in 0..MAX_MODELS as u64 {
        let key = ModelCacheKey {
            model_key: MODEL + model,
            ..key_at(1, 1)
        };
        let version = publish(&mut cache, key, 0x11, b"w");
        cache.evict(&version).unwrap();
    }
    assert_eq!(cache.counts().entries, 0);
    assert_eq!(cache.counts().models, MAX_MODELS);

    let extra = ModelCacheKey {
        model_key: MODEL + MAX_MODELS as u64,
        ..key_at(1, 1)
    };
    assert_eq!(
        cache.publish(extra, 0x11, provenance(), b"w"),
        Err(ModelCacheError::Capacity)
    );
    assert_eq!(cache.lookup(&extra, 0x11), LookupOutcome::Miss);
    assert_eq!(
        cache.advance_build_generation(MODEL + MAX_MODELS as u64, 1),
        Err(ModelCacheError::Capacity)
    );
}

#[test]
fn candidate_reclaims_superseded_build_entries_but_keeps_the_stale_watermark() {
    let mut cache = ModelCache::new();
    let mut versions = [None; MAX_CACHE_ENTRIES];
    for (slot, version) in versions.iter_mut().enumerate() {
        let key = ModelCacheKey {
            weight_format: FORMAT + slot as u32,
            ..key_at(1, 1)
        };
        *version = Some(publish(&mut cache, key, 0x11, b"w"));
    }
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES);

    // Superseding the build generation makes all four entries unreachable for
    // a lookup, but no capacity is recovered until the owner says so.
    cache.advance_build_generation(MODEL, 2).unwrap();
    assert_eq!(cache.counts().entries, MAX_CACHE_ENTRIES);
    assert_eq!(
        cache.publish(key_at(2, 1), 0x22, provenance(), b"new"),
        Err(ModelCacheError::Capacity)
    );
    assert_eq!(
        cache.lookup(&versions[0].unwrap().key, 0x11),
        LookupOutcome::Stale
    );

    assert_eq!(cache.reclaim_stale(), MAX_CACHE_ENTRIES);
    assert_eq!(cache.counts().entries, 0);
    assert_eq!(cache.counts().models, 1);
    for version in versions.iter().flatten() {
        assert_eq!(
            cache.evict(version),
            Err(ModelCacheError::UnknownVersion),
            "a reclaimed entry is gone, not merely unreachable"
        );
        assert_eq!(
            cache.lookup(&version.key, 0x11),
            LookupOutcome::Stale,
            "the model generation record still marks the old key stale"
        );
        assert_eq!(
            cache.publish(version.key, 0x11, provenance(), b"old"),
            Err(ModelCacheError::Stale),
            "an old publisher still fails instead of recreating the entry"
        );
    }

    let current = key_at(2, 1);
    let v2 = publish(&mut cache, current, 0x22, b"new");
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_eq!(cache.reclaim_stale(), 0, "a current entry is not reclaimed");
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_eq!(cache.counts().entries, 1);
}

#[test]
fn candidate_reclaims_superseded_reader_entries_only_after_leases_release() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let v1 = publish(&mut cache, old, 0x11, b"old");
    let lease = cache.retain(&v1).unwrap();

    cache.advance_reader_generation(2).unwrap();
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(
        cache.reclaim_stale(),
        0,
        "a live reader lease keeps its entry slot"
    );

    let mut buf = [0u8; MAX_ARTIFACT_BYTES];
    assert_eq!(cache.read(&lease, &mut buf), Err(ModelCacheError::Stale));
    cache.release(lease).unwrap();
    assert_eq!(cache.reclaim_stale(), 1);
    assert_eq!(cache.counts().entries, 0);
    assert_eq!(cache.counts().readers, 0);
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(
        cache.publish(old, 0x11, provenance(), b"old"),
        Err(ModelCacheError::Stale)
    );

    let current = key_at(1, 2);
    let v2 = publish(&mut cache, current, 0x22, b"new");
    assert_eq!(expect_hit(cache.lookup(&current, 0x22)), v2);
    assert_eq!(cache.reclaim_stale(), 0);
}

#[test]
fn candidate_reclaims_build_superseded_entries_only_after_their_readers_release() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let v1 = publish(&mut cache, old, 0x11, b"old");
    let lease = cache.retain(&v1).unwrap();
    cache.advance_build_generation(MODEL, 2).unwrap();
    assert_eq!(cache.reclaim_stale(), 0, "a live lease retains the entry");

    let mut buf = [0u8; MAX_ARTIFACT_BYTES];
    assert_eq!(cache.read(&lease, &mut buf), Ok(3));
    assert_eq!(&buf[..3], b"old");
    cache.release(lease).unwrap();
    assert_eq!(cache.reclaim_stale(), 1);
    assert_eq!(cache.counts().entries, 0);
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
}

#[test]
fn candidate_reclaim_stale_leaves_current_entries_and_other_models_reachable() {
    let mut cache = ModelCache::new();
    let old = key_at(1, 1);
    let old_build = publish(&mut cache, old, 0x11, b"old");
    let other_key = ModelCacheKey {
        model_key: MODEL + 1,
        ..key_at(1, 1)
    };
    let other = publish(&mut cache, other_key, 0x22, b"other");
    cache.advance_build_generation(MODEL, 2).unwrap();
    let current = key_at(2, 1);
    let current_build = publish(&mut cache, current, 0x33, b"new");
    assert_eq!(cache.counts().entries, 3);

    // Only the superseded entry is reclaimed. The current build, an
    // unrelated current model and their hits are left untouched.
    assert_eq!(cache.reclaim_stale(), 1);
    assert_eq!(cache.counts().entries, 2);
    assert_eq!(cache.lookup(&old, 0x11), LookupOutcome::Stale);
    assert_eq!(expect_hit(cache.lookup(&current, 0x33)), current_build);
    assert_eq!(expect_hit(cache.lookup(&other_key, 0x22)), other);
    assert_eq!(
        cache.evict(&old_build),
        Err(ModelCacheError::UnknownVersion)
    );
    assert_eq!(cache.reclaim_stale(), 0);
    assert_eq!(cache.counts().entries, 2);
    assert_eq!(expect_hit(cache.lookup(&current, 0x33)), current_build);
    assert_eq!(expect_hit(cache.lookup(&other_key, 0x22)), other);
}
