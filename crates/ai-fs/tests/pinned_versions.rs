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
    cache.release_stopped_build(first).unwrap();
    cache
        .publish_build(&second, root, proof, &artifact)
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
