use cyxia_ai_fs::{Error, FILE_BYTES, FileSystem, Inode, Path, versions::FileAccess};
use sha2::{Digest, Sha256};

const ACCESS: FileAccess = FileAccess {
    principal: 17,
    generation: 6,
};

fn source() -> (Box<FileSystem>, Inode) {
    // The full-os fixture alone occupies over one MiB. Give its initial
    // construction a dedicated host stack and move only the box to the test.
    let mut fs = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| Box::new(FileSystem::new()))
        .unwrap()
        .join()
        .unwrap();
    let path = Path::resolve(Path::ROOT, "/source").unwrap();
    fs.write(path, b"root", false).unwrap();
    let file = fs.pin(path).unwrap();
    (fs, file)
}

#[test]
fn private_writes_share_original_until_first_edit_and_commit_once() {
    let (mut fs, file) = source();
    let (left, right) = {
        let root = fs.file_root(file, ACCESS).unwrap();
        let mut left = root.fork();
        let mut right = root.fork();
        assert!(core::ptr::eq(left.bytes(), right.bytes()));
        assert_eq!(left.write_at(FILE_BYTES, b"!"), Err(Error::TooLarge));
        assert!(core::ptr::eq(left.bytes(), right.bytes()));
        left.write_at(0, b"l").unwrap();
        right.write_at(6, b"r").unwrap();
        assert_eq!(left.bytes(), b"loot");
        assert_eq!(right.bytes(), b"root\0\0r");
        assert_eq!(root.bytes(), b"root");
        (left.prepare().unwrap(), right.prepare().unwrap())
    };
    let revision = fs.status().revision;
    assert_eq!(fs.commit_private(&left, ACCESS).unwrap(), revision + 1);
    assert_eq!(fs.commit_private(&right, ACCESS), Err(Error::Stale));
    let mut out = [0; 8];
    assert_eq!(fs.read_at(file, 0, &mut out).unwrap(), 4);
    assert_eq!(&out[..4], b"loot");
}

#[test]
fn branch_publishes_two_pinned_files_with_one_admission_or_neither() {
    let (mut fs, first) = source();
    let path = Path::resolve(Path::ROOT, "/second").unwrap();
    fs.write(path, b"two", false).unwrap();
    let second = fs.pin(path).unwrap();
    let prepare = |file, access| {
        let mut fork = fs.file_root(file, access).unwrap().fork();
        fork.write_at(5, b"!").unwrap();
        fork.prepare().unwrap()
    };
    let left = prepare(first, ACCESS);
    let right = prepare(second, ACCESS);
    let revoked = prepare(
        second,
        FileAccess {
            generation: 5,
            ..ACCESS
        },
    );
    let sequence = fs.change_sequence();
    let before = fs.status();
    assert_eq!(
        fs.commit_branch(&[&left, &left], ACCESS),
        Err(Error::InvalidDecision)
    );
    assert_eq!(
        fs.commit_branch(&[&left, &revoked], ACCESS),
        Err(Error::Stale)
    );
    assert_eq!(fs.file_root(first, ACCESS).unwrap().bytes(), b"root");
    assert_eq!(fs.file_root(second, ACCESS).unwrap().bytes(), b"two");
    assert_eq!(fs.change_sequence(), sequence);
    assert_eq!(
        fs.commit_branch(&[&left, &right], ACCESS),
        Ok(before.revision + 1)
    );
    assert_eq!(fs.status().decisions, before.decisions + 1);
    assert_eq!(fs.file_root(first, ACCESS).unwrap().bytes(), b"root\0!");
    assert_eq!(fs.file_root(second, ACCESS).unwrap().bytes(), b"two\0\0!");
    assert_eq!(fs.changes_after(sequence).count(), 2);
    assert_eq!(
        fs.commit_branch(&[&left, &right], ACCESS),
        Err(Error::Stale)
    );
}

#[test]
#[cfg(feature = "full-os")]
fn branch_reserves_combined_retained_bytes_before_the_first_write() {
    let (mut fs, first) = source();
    let path = Path::resolve(Path::ROOT, "/second").unwrap();
    fs.write(path, b"two", false).unwrap();
    let second = fs.pin(path).unwrap();
    for n in 0..(cyxia_ai_fs::RETAINED_BYTES / FILE_BYTES - 1) {
        let path = Path::resolve(Path::ROOT, &format!("/fill{n}")).unwrap();
        fs.write(path, &[0; FILE_BYTES], false).unwrap();
    }
    let edit = |file| {
        let mut fork = fs.file_root(file, ACCESS).unwrap().fork();
        fork.write_at(FILE_BYTES / 2, b"!").unwrap();
        fork.prepare().unwrap()
    };
    let left = edit(first);
    let right = edit(second);
    let before = fs.status();
    let sequence = fs.change_sequence();
    assert_eq!(fs.commit_branch(&[&left, &right], ACCESS), Err(Error::Full));
    assert_eq!(fs.status().revision, before.revision);
    assert_eq!(fs.status().bytes, before.bytes);
    assert_eq!(fs.change_sequence(), sequence);
    assert_eq!(fs.file_root(first, ACCESS).unwrap().bytes(), b"root");
    assert_eq!(fs.file_root(second, ACCESS).unwrap().bytes(), b"two");
    assert_eq!(fs.commit_private(&left, ACCESS), Ok(before.revision + 1));
}

#[test]
fn sealed_ranges_keep_exact_bytes_and_recheck_live_owner_on_each_read() {
    let (mut fs, file) = source();
    let root = fs.file_root(file, ACCESS).unwrap();
    let output = root.seal(48, 9).unwrap();
    assert_eq!(output.source_key(), 48);
    assert_eq!(output.digest(), <[u8; 32]>::from(Sha256::digest(b"root")));
    assert!(!output.complete());
    assert_eq!(output.len(), 4);
    fs.write_at(file, 0, b"next").unwrap();
    let mut out = [0xa5; 6];
    assert_eq!(
        fs.read_sealed(&output, ACCESS, u64::MAX, &mut out),
        Err(Error::TooLarge)
    );
    assert_eq!(
        fs.read_sealed(
            &output,
            FileAccess {
                generation: 7,
                ..ACCESS
            },
            0,
            &mut out
        ),
        Err(Error::Stale)
    );
    assert_eq!(out, [0xa5; 6]);
    assert_eq!(fs.read_sealed(&output, ACCESS, 1, &mut out), Ok(3));
    assert_eq!(&out, b"oot\xa5\xa5\xa5");
    fs.set_inode_mode(file, 0o400).unwrap();
    assert_eq!(
        fs.read_sealed(&output, ACCESS, 0, &mut out),
        Err(Error::Stale)
    );
    fs.unpin(file).unwrap();
    assert_eq!(
        fs.read_sealed(&output, ACCESS, 0, &mut out),
        Err(Error::Stale)
    );
}

#[test]
fn only_the_current_external_builder_can_publish_for_this_pinned_source() {
    use cyxia_ai_fs::model_cache::{
        BuildRequest, BuildRole, ModelCache, ModelCacheError, ModelCacheKey, PublishEvidence,
    };

    let (mut fs, file) = source();
    let root = fs.file_root(file, ACCESS).unwrap();
    let mut cache = ModelCache::new();
    cache.advance_reader_generation(ACCESS.generation).unwrap();
    let mut artifact = [0x54; FILE_BYTES];
    artifact[..8].copy_from_slice(b"compiled");
    artifact[FILE_BYTES - 1] = 0x37;
    let request = BuildRequest {
        key: ModelCacheKey {
            model_key: 5,
            source_revision: root.revision(),
            build_generation: 1,
            weight_format: 1,
            backend: 2,
            auth_domain: ACCESS.principal,
            reader_generation: ACCESS.generation,
        },
        weight_digest: 42,
        configuration_digest: [4; 32],
        artifact_digest: Sha256::digest(artifact).into(),
    };
    let proof = PublishEvidence::BuildProvenance {
        builder: 22,
        provenance_digest: 7,
        input_digest: 9,
    };
    let BuildRole::Builder(first) = cache.lookup_or_build(root, request, 22).unwrap() else {
        panic!()
    };
    for _ in 0..2 {
        assert!(matches!(
            cache.lookup_or_build(root, request, 23),
            Ok(BuildRole::Waiter)
        ));
    }
    assert_eq!(
        cache.publish(request.key, 42, proof, b"compiled"),
        Err(ModelCacheError::Conflict)
    );
    assert_eq!(
        cache.publish_build(&first, root, proof, b"damaged"),
        Err(ModelCacheError::Unproven)
    );
    cache.advance_build_generation(5, 2).unwrap();
    assert_eq!(
        cache.publish_build(&first, root, proof, b"compiled"),
        Err(ModelCacheError::Stale)
    );
    let mut next = request;
    next.key.build_generation = 2;
    let BuildRole::Builder(second) = cache.lookup_or_build(root, next, 22).unwrap() else {
        panic!()
    };
    assert_eq!(cache.pending_builds(), 2);
    let (mut staging, output) = source();
    let builder = FileAccess {
        principal: 22,
        generation: 4,
    };
    let mut fork = staging.file_root(output, builder).unwrap().fork();
    fork.write_at(0, &artifact).unwrap();
    let edit = fork.prepare().unwrap();
    let original = staging.status().revision;
    assert!(matches!(
        staging.publish_output(
            &edit,
            builder,
            second.staging_key(),
            (FILE_BYTES + 1) as u64
        ),
        Err(Error::InvalidDecision)
    ));
    assert_eq!(staging.status().revision, original);
    let seal = staging
        .publish_output(&edit, builder, second.staging_key(), FILE_BYTES as u64)
        .unwrap();
    let old_key = staging
        .file_root(output, builder)
        .unwrap()
        .seal(first.staging_key(), FILE_BYTES as u64)
        .unwrap();
    let partial = staging
        .file_root(output, builder)
        .unwrap()
        .seal(second.staging_key(), (FILE_BYTES + 1) as u64)
        .unwrap();
    for bad in [&old_key, &partial] {
        assert_eq!(
            cache.publish_staged_build(&second, root, proof, &staging, builder, bad),
            Err(ModelCacheError::Unproven)
        );
    }
    let mut tail = [0; 2];
    assert_eq!(
        staging.read_sealed(&seal, builder, (FILE_BYTES - 1) as u64, &mut tail),
        Ok(1)
    );
    assert_eq!(tail, [0x37, 0]);
    staging.write_at(output, 0, b"X").unwrap();
    assert_eq!(
        cache.publish_staged_build(&second, root, proof, &staging, builder, &seal),
        Err(ModelCacheError::Stale)
    );
    assert_eq!(cache.pending_builds(), 2);
    let mut fork = staging.file_root(output, builder).unwrap().fork();
    fork.write_at(0, &artifact).unwrap();
    let completed = staging
        .publish_output(
            &fork.prepare().unwrap(),
            builder,
            second.staging_key(),
            FILE_BYTES as u64,
        )
        .unwrap();
    cache.release_stopped_build(first).unwrap();
    cache
        .publish_staged_build(&second, root, proof, &staging, builder, &completed)
        .unwrap();
    assert_eq!(cache.pending_builds(), 0);
    let BuildRole::Hit(held) = cache.lookup_or_build(root, next, 23).unwrap() else {
        panic!()
    };
    let mut altered = next;
    altered.configuration_digest[31] ^= 1;
    assert!(matches!(
        cache.lookup_or_build(root, altered, 22),
        Err(ModelCacheError::Conflict)
    ));
    let mut bytes = [0; FILE_BYTES];
    assert_eq!(cache.read(&held, &mut bytes), Ok(FILE_BYTES));
    assert_eq!(bytes, artifact);
    cache.release(held).unwrap();
    fs.write_at(file, 0, b"edit").unwrap();
    let changed = fs.file_root(file, ACCESS).unwrap();
    assert!(matches!(
        cache.lookup_or_build(changed, next, 22),
        Err(ModelCacheError::Stale)
    ));
}
