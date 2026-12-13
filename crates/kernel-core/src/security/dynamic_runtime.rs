//! A separately signed, finite FILE-backed SDK execution closure.
//!
//! Qualification binds the current authenticated deployment and its already
//! qualified bootstrap package. It does not read FILE bytes, create a lease,
//! allocate pages, install an executable mapping or publish a runnable task.
//! Those owners must consume this private proof and recheck their own live
//! authority. The format is independent of old package/wire/reserved fields.

use super::startup_catalog_v0199::{PinnedStartupCatalog, VerifiedNativeOwnerRuntime};
use super::{Error, offline_config_v1::VerifiedOfflineConfig};
use core::ops::Range;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

#[cfg(feature = "v0303-dynamic-thread-trial")]
pub const CHANNEL_TEMPLATE: u64 = u64::from_le_bytes(*b"CYXCHAN1");
pub const MANIFEST_BYTES: usize = 608;
pub const OBJECTS: usize = 3;
pub const SIGNATURE_LABEL: &[u8] = b"CYXIA-DYNAMIC-SDK-BUNDLE-V1\0";
pub const MAX_CONTAINER_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(feature = "v0303-segmented-runtime-trial")]
pub mod segments;
pub const MAX_PARTS: usize = 32;
pub const MAX_SEGMENTED_BYTES: u64 = MAX_CONTAINER_BYTES * MAX_PARTS as u64;
const V3_LABEL: &[u8] = b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0";
pub const MAX_VM_PAGES: u32 = 1024;
pub const MAX_FDS: u32 = 16;
pub const MAX_READ_BYTES: u32 = 256;
pub const ACTIVE_READ_BYTES: u32 = if cfg!(feature = "v0303-browser-image-trial") {
    416
} else {
    MAX_READ_BYTES
};
pub const MAX_OUTPUT_BYTES: u32 = 256;
// V2 is an explicit, independently signed trial. Keep V1 byte-exact even
// when both verifiers are compiled. The physical G1 FILE extent is unchanged.
const LEGACY_OBJECTS: usize = 6;
const LEGACY_FDS: u32 = 64;
const V4_LABEL: &[u8] = b"CYXIA-DYNAMIC-SDK-BUNDLE-V4\0";
const BROWSER_IMAGE_PAGES: u32 =
    super::memory::vm_capacity::DeploymentProfile::browser_image_v6().sparse_pages as u32;
pub const ACTIVE_OBJECTS: usize = if cfg!(feature = "v0303-browser-image-trial") {
    8
} else if cfg!(feature = "v0303-browser-runtime-trial") {
    LEGACY_OBJECTS
} else {
    OBJECTS
};
pub const ACTIVE_FDS: usize = if cfg!(feature = "v0303-browser-image-trial") {
    128
} else if cfg!(feature = "v0303-browser-runtime-trial") {
    LEGACY_FDS as usize
} else {
    MAX_FDS as usize
};
const MAX_MANIFEST_BYTES: usize = 128 + ACTIVE_OBJECTS * 160;
const V2_LABEL: &[u8] = b"CYXIA-DYNAMIC-SDK-BUNDLE-V2\0";
const PAGE: u64 = 4096;
const LOWER_VA: u64 = 128 * 1024 * 1024 * 1024;
const UPPER_VA: u64 = 256 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    Executable = 1,
    Interpreter = 2,
    Library = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRuntimeObject {
    manifest: [u8; 32],
    generation: u64,
    container_bytes: u64,
    offset: u64,
    bytes: u64,
    bias: u64,
    base: u64,
    span: u64,
    digest: [u8; 32],
    role: Role,
    index: u8,
    path: [u8; 64],
    path_len: u8,
}

impl VerifiedRuntimeObject {
    pub const fn manifest_digest(self) -> [u8; 32] {
        self.manifest
    }
    pub const fn runtime_generation(self) -> u64 {
        self.generation
    }
    pub const fn object_digest(self) -> [u8; 32] {
        self.digest
    }
    pub const fn object_bytes(self) -> u64 {
        self.bytes
    }
    pub const fn file_offset(self) -> u64 {
        self.offset
    }
    pub const fn container_bytes(self) -> u64 {
        self.container_bytes
    }
    pub const fn load_bias(self) -> u64 {
        self.bias
    }
    /// Libraries share a role, never a lease, mapping, FD identity or report bit.
    pub const fn index(&self) -> usize {
        self.index as usize
    }
    pub const fn role(self) -> Role {
        self.role
    }
    pub fn window(self) -> Range<u64> {
        self.base..self.base + self.span
    }
    pub fn path(&self) -> &[u8] {
        &self.path[..usize::from(self.path_len)]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRuntimeBundle {
    config: [u8; 32],
    bootstrap: [u8; 32],
    manifest: [u8; 32],
    generation: u64,
    container_bytes: u64,
    container_digest: [u8; 32],
    vm_pages: u32,
    fds: u32,
    max_read: u32,
    max_output: u32,
    objects: [VerifiedRuntimeObject; ACTIVE_OBJECTS],
    count: u8,
    version: u8,
}

impl VerifiedRuntimeBundle {
    pub const fn config_digest(self) -> [u8; 32] {
        self.config
    }
    pub const fn bootstrap_digest(self) -> [u8; 32] {
        self.bootstrap
    }
    pub const fn manifest_digest(self) -> [u8; 32] {
        self.manifest
    }
    pub const fn runtime_generation(self) -> u64 {
        self.generation
    }
    pub const fn container_bytes(self) -> u64 {
        self.container_bytes
    }
    pub const fn container_digest(self) -> [u8; 32] {
        self.container_digest
    }
    pub const fn vm_page_budget(self) -> u32 {
        self.vm_pages
    }
    pub const fn fd_budget(self) -> u32 {
        self.fds
    }
    pub const fn max_read_bytes(self) -> u32 {
        self.max_read
    }
    pub const fn max_output_bytes(self) -> u32 {
        self.max_output
    }
    pub const fn version(&self) -> u8 {
        self.version
    }
    /// The same feature-bound identity gates startup and each owner call.
    /// A verifier can parse historical manifests without authorizing them.
    pub const fn is_active_browser_trial(&self) -> bool {
        if cfg!(feature = "v0303-browser-image-trial") {
            self.version == 4
        } else if cfg!(feature = "v0303-segmented-runtime-trial") {
            self.version == 3
        } else {
            cfg!(feature = "v0303-browser-runtime-trial") && self.version == 2
        }
    }
    pub fn objects(&self) -> &[VerifiedRuntimeObject] {
        &self.objects[..self.count as usize]
    }
    pub fn object(self, role: Role) -> VerifiedRuntimeObject {
        self.objects[role as usize - 1]
    }
    pub fn lookup(&self, path: &[u8]) -> Option<VerifiedRuntimeObject> {
        self.objects()
            .iter()
            .find(|object| object.path() == path)
            .copied()
    }
}

impl PinnedStartupCatalog<'_> {
    pub fn qualify_dynamic_runtime(
        &self,
        policy: &VerifiedOfflineConfig<'_>,
        owner: VerifiedNativeOwnerRuntime,
        manifest: &[u8],
        signature: &[u8; 64],
    ) -> Result<VerifiedRuntimeBundle, Error> {
        if policy.wire() != self.offline_config || owner.config_digest() != policy.digest() {
            return Err(Error::Conflict);
        }
        // Every accepted execution still has exactly one root. A second
        // context requires its own signature, bound to this exact owner
        // manifest. Neither the old bundle nor a changed owner can opt in.
        if owner.max_processes() != 1
            || owner.allowed_child_roles() != 0
            || owner.initial_role() != 0
        {
            return Err(Error::Invalid);
        }
        let binding = match (owner.max_threads_per_process(), owner.max_contexts()) {
            (1, 1) => policy.digest(),
            #[cfg(feature = "v0303-dynamic-thread-trial")]
            (2, 2)
                if manifest.starts_with(b"CYXDSDK2")
                    || manifest.starts_with(b"CYXDSDK3")
                    || manifest.starts_with(b"CYXDSDK4") =>
            {
                Sha256::new()
                    .chain_update(if owner.template_generation() == CHANNEL_TEMPLATE {
                        if !cfg!(feature = "v0303-dynamic-channel-trial") {
                            return Err(Error::Invalid);
                        }
                        b"CYXIA-DYNAMIC-CHANNELS/v1\0" as &[u8]
                    } else {
                        b"CYXIA-DYNAMIC-THREADS/v1\0"
                    })
                    .chain_update(policy.digest())
                    .chain_update(owner.manifest_digest())
                    .finalize()
                    .into()
            }
            _ => return Err(Error::Invalid),
        };
        verify_payload(
            self.boot_public_key,
            binding,
            owner.package_digest(),
            manifest,
            signature,
        )
    }
}

fn u32_at(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap())
}
fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap())
}

fn valid_path(version: u32, index: usize, path: &[u8]) -> bool {
    // The CI package uses this exact nested name. No other directory,
    // traversal or library alias is added to the signed lookup namespace.
    if version == 4 && index == 0 && path == b"/app/out/CyxiaOSArm64/content_shell" {
        return true;
    }
    let prefix: &[u8] = match index {
        0 => b"/app/",
        1 => return path == b"/lib/ld-linux-aarch64.so.1",
        _ => b"/lib/aarch64-linux-gnu/",
    };
    path.strip_prefix(prefix).is_some_and(|name| {
        name.first().is_some_and(u8::is_ascii_alphanumeric)
            && name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'+' | b'-'))
    })
}

fn verify_payload(
    public_key: &[u8; 32],
    config: [u8; 32],
    bootstrap: [u8; 32],
    raw: &[u8],
    signature: &[u8; 64],
) -> Result<VerifiedRuntimeBundle, Error> {
    if raw.len() < MANIFEST_BYTES || raw.len() > MAX_MANIFEST_BYTES {
        return Err(Error::Invalid);
    }
    let version = u32_at(raw, 8);
    let count = u32_at(raw, 64) as usize;
    let (label, lower, upper, max_pages, max_fds) = match version {
        1 if raw[..8] == *b"CYXDSDK1" && count == OBJECTS => {
            (SIGNATURE_LABEL, LOWER_VA, UPPER_VA, MAX_VM_PAGES, MAX_FDS)
        }
        2 if cfg!(feature = "v0303-browser-runtime-trial")
            && raw[..8] == *b"CYXDSDK2"
            && (OBJECTS..=LEGACY_OBJECTS).contains(&count) =>
        {
            (V2_LABEL, 336u64 << 30, 352u64 << 30, 2048, LEGACY_FDS)
        }
        3 if cfg!(feature = "v0303-segmented-runtime-trial")
            && raw[..8] == *b"CYXDSDK3"
            && (OBJECTS..=LEGACY_OBJECTS).contains(&count) =>
        {
            (V3_LABEL, 336u64 << 30, 352u64 << 30, 2304, LEGACY_FDS)
        }
        4 if cfg!(feature = "v0303-browser-image-trial")
            && raw[..8] == *b"CYXDSDK4"
            && (OBJECTS..=ACTIVE_OBJECTS).contains(&count) =>
        {
            (
                V4_LABEL,
                336u64 << 30,
                352u64 << 30,
                BROWSER_IMAGE_PAGES,
                ACTIVE_FDS as u32,
            )
        }
        _ => return Err(Error::Invalid),
    };
    if raw.len() != 128 + count * 160
        || u32_at(raw, 12) as usize != raw.len()
        || u32_at(raw, 68) != PAGE as u32
        || raw[120..128] != [0; 8]
        || config == [0; 32]
        || bootstrap == [0; 32]
    {
        return Err(Error::Invalid);
    }
    if raw[88..120] != bootstrap {
        return Err(Error::Conflict);
    }
    let mut message = [0; SIGNATURE_LABEL.len() + 32 + MAX_MANIFEST_BYTES];
    let message = &mut message[..label.len() + 32 + raw.len()];
    message[..label.len()].copy_from_slice(label);
    message[label.len()..label.len() + 32].copy_from_slice(&config);
    message[label.len() + 32..].copy_from_slice(raw);
    VerifyingKey::from_bytes(public_key)
        .and_then(|key| key.verify_strict(message, &Signature::from_bytes(signature)))
        .map_err(|_| Error::Unauthorized)?;
    let generation = u64_at(raw, 16);
    let container_bytes = u64_at(raw, 24);
    let container_digest: [u8; 32] = raw[32..64].try_into().unwrap();
    let vm_pages = u32_at(raw, 72);
    let fds = u32_at(raw, 76);
    let max_read = u32_at(raw, 80);
    let max_output = u32_at(raw, 84);
    if generation == 0
        || container_bytes == 0
        || match version {
            3 | 4 => !(MAX_CONTAINER_BYTES + 1..=MAX_SEGMENTED_BYTES).contains(&container_bytes),
            _ => container_bytes > MAX_CONTAINER_BYTES,
        }
        || !container_bytes.is_multiple_of(PAGE)
        || container_digest == [0; 32]
        || !(1..=max_pages).contains(&vm_pages)
        || !(4..=max_fds).contains(&fds)
        || if version == 4 {
            max_read != ACTIVE_READ_BYTES
        } else {
            !(1..=MAX_READ_BYTES).contains(&max_read)
        }
        || !(14..=MAX_OUTPUT_BYTES).contains(&max_output)
    {
        return Err(Error::Invalid);
    }
    let digest: [u8; 32] = Sha256::digest(raw).into();
    let empty = VerifiedRuntimeObject {
        manifest: digest,
        generation,
        container_bytes,
        offset: 0,
        bytes: 0,
        bias: 0,
        base: 0,
        span: 0,
        digest: [0; 32],
        role: Role::Executable,
        index: 0,
        path: [0; 64],
        path_len: 0,
    };
    let mut objects = [empty; ACTIVE_OBJECTS];
    let paths: [&[u8]; 3] = [
        b"/app/sdk-probe",
        b"/lib/ld-linux-aarch64.so.1",
        b"/lib/aarch64-linux-gnu/libc.so.6",
    ];
    let mut previous_file_end = 0;
    let mut reserved_pages: u64 = 0;
    for index in 0..count {
        let record = &raw[128 + index * 160..128 + (index + 1) * 160];
        let offset = u64_at(record, 8);
        let bytes = u64_at(record, 16);
        let bias = u64_at(record, 24);
        let base = u64_at(record, 32);
        let span = u64_at(record, 40);
        let object_digest: [u8; 32] = record[48..80].try_into().unwrap();
        let path_len = usize::from(record[1]);
        let role = match index {
            0 => Role::Executable,
            1 => Role::Interpreter,
            _ => Role::Library,
        };
        let path = record[80..144].get(..path_len).ok_or(Error::Invalid)?;
        if record[0] != role as u8
            || record[2..8] != [0; 6]
            || record[144..160] != [0; 16]
            || (version == 1 && path != paths[index])
            || (version >= 2 && !valid_path(version, index, path))
            || record[80 + path_len..144].iter().any(|b| *b != 0)
            || bytes == 0
            || !offset.is_multiple_of(PAGE)
            || offset < previous_file_end
            || offset
                .checked_add(bytes)
                .filter(|end| *end <= container_bytes)
                .is_none()
            || !bias.is_multiple_of(PAGE)
            || !base.is_multiple_of(PAGE)
            || !span.is_multiple_of(PAGE)
            || span == 0
            || base < lower
            || base < bias
            || base.checked_add(span).filter(|end| *end <= upper).is_none()
            || object_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        if objects[..index].iter().any(|other| {
            other.path() == path || (base < other.base + other.span && other.base < base + span)
        }) {
            return Err(Error::Conflict);
        }
        reserved_pages = reserved_pages
            .checked_add(span / PAGE)
            .ok_or(Error::Capacity)?;
        if reserved_pages > u64::from(vm_pages) {
            return Err(Error::Capacity);
        }
        previous_file_end = offset + bytes;
        objects[index] = VerifiedRuntimeObject {
            manifest: digest,
            generation,
            container_bytes,
            offset,
            bytes,
            bias,
            base,
            span,
            digest: object_digest,
            role,
            index: index as u8,
            path: record[80..144].try_into().unwrap(),
            path_len: record[1],
        };
    }
    Ok(VerifiedRuntimeBundle {
        config,
        bootstrap,
        manifest: digest,
        generation,
        container_bytes,
        container_digest,
        vm_pages,
        fds,
        max_read,
        max_output,
        objects,
        count: count as u8,
        version: version as u8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture() -> (SigningKey, [u8; MANIFEST_BYTES]) {
        let mut raw = [0; MANIFEST_BYTES];
        raw[..8].copy_from_slice(b"CYXDSDK1");
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[12..16].copy_from_slice(&(MANIFEST_BYTES as u32).to_le_bytes());
        raw[16..24].copy_from_slice(&7u64.to_le_bytes());
        raw[24..32].copy_from_slice(&(3 * PAGE).to_le_bytes());
        raw[32..64].fill(2);
        for (offset, value) in [
            (64, 3),
            (68, 4096),
            (72, 16),
            (76, 16),
            (80, 256),
            (84, 256),
        ] {
            raw[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
        }
        raw[88..120].fill(3);
        let paths: [&[u8]; 3] = [
            b"/app/sdk-probe",
            b"/lib/ld-linux-aarch64.so.1",
            b"/lib/aarch64-linux-gnu/libc.so.6",
        ];
        for (index, path) in paths.iter().enumerate() {
            let r = &mut raw[128 + index * 160..128 + (index + 1) * 160];
            r[0] = index as u8 + 1;
            r[1] = path.len() as u8;
            for (offset, value) in [
                (8, index as u64 * PAGE),
                (16, 256),
                (24, LOWER_VA + (index as u64 + 1) * 0x100000),
                (32, LOWER_VA + (index as u64 + 1) * 0x100000),
                (40, PAGE),
            ] {
                r[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            r[48..80].fill(index as u8 + 4);
            r[80..80 + path.len()].copy_from_slice(path);
        }
        (SigningKey::from_bytes(&[0x51; 32]), raw)
    }
    fn signed(key: &SigningKey, raw: &[u8]) -> [u8; 64] {
        let mut m = [0; SIGNATURE_LABEL.len() + 32 + MANIFEST_BYTES];
        m[..SIGNATURE_LABEL.len()].copy_from_slice(SIGNATURE_LABEL);
        m[SIGNATURE_LABEL.len()..SIGNATURE_LABEL.len() + 32].fill(1);
        m[SIGNATURE_LABEL.len() + 32..].copy_from_slice(raw);
        key.sign(&m).to_bytes()
    }
    #[test]
    fn signed_objects_are_finite_distinct_and_bound_to_the_bootstrap() {
        let (key, raw) = fixture();
        let proof = verify_payload(
            &key.verifying_key().to_bytes(),
            [1; 32],
            [3; 32],
            &raw,
            &signed(&key, &raw),
        )
        .unwrap();
        assert_eq!(proof.objects().len(), 3);
        assert_eq!(proof.object(Role::Interpreter).file_offset(), PAGE);
        assert_eq!(
            proof
                .lookup(b"/lib/aarch64-linux-gnu/libc.so.6")
                .unwrap()
                .role(),
            Role::Library
        );
        assert!(proof.lookup(b"/etc/passwd").is_none());
        assert_eq!(
            verify_payload(
                &key.verifying_key().to_bytes(),
                [1; 32],
                [9; 32],
                &raw,
                &signed(&key, &raw)
            ),
            Err(Error::Conflict)
        );
    }
    #[test]
    fn changed_signed_fields_policy_and_key_cannot_authorize_a_runtime() {
        let (key, raw) = fixture();
        let sig = signed(&key, &raw);
        for offset in [16, 32, 72, 128 + 48, 288 + 16, 448 + 48] {
            let mut changed = raw;
            changed[offset] ^= 1;
            assert!(
                verify_payload(
                    &key.verifying_key().to_bytes(),
                    [1; 32],
                    [3; 32],
                    &changed,
                    &sig
                )
                .is_err()
            );
        }
        assert_eq!(
            verify_payload(
                &key.verifying_key().to_bytes(),
                [2; 32],
                [3; 32],
                &raw,
                &sig
            ),
            Err(Error::Unauthorized)
        );
        let other = SigningKey::from_bytes(&[0x52; 32]);
        assert_eq!(
            verify_payload(
                &other.verifying_key().to_bytes(),
                [1; 32],
                [3; 32],
                &raw,
                &sig
            ),
            Err(Error::Unauthorized)
        );
    }
    #[test]
    fn even_a_signed_manifest_cannot_exceed_slice_or_overlap_objects() {
        let (key, raw) = fixture();
        let changes = [
            (24, u64::MAX),
            (128 + 8, u64::MAX - 4095),
            (128 + 16, u64::MAX),
            (128 + 32, UPPER_VA),
            (128 + 40, u64::MAX - 4095),
            (288 + 32, LOWER_VA + 0x100000),
        ];
        for (offset, value) in changes {
            let mut changed = raw;
            changed[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            assert!(
                verify_payload(
                    &key.verifying_key().to_bytes(),
                    [1; 32],
                    [3; 32],
                    &changed,
                    &signed(&key, &changed)
                )
                .is_err()
            );
        }
        for length in [0, 7, 127, MANIFEST_BYTES - 1] {
            assert!(
                verify_payload(
                    &key.verifying_key().to_bytes(),
                    [1; 32],
                    [3; 32],
                    &raw[..length],
                    &signed(&key, &raw)
                )
                .is_err()
            );
        }
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    fn browser_manifest() -> (SigningKey, [u8; 768]) {
        let (key, sdk) = fixture();
        let mut raw = [0; 768];
        raw[..608].copy_from_slice(&sdk);
        raw[..8].copy_from_slice(b"CYXDSDK2");
        for (off, value) in [
            (8, 2u32),
            (12, 768),
            (24, 16384),
            (64, 4),
            (72, 2048),
            (76, 64),
        ] {
            raw[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw.copy_within(448..608, 608);
        let path = b"/lib/aarch64-linux-gnu/libm.so.6";
        raw[609] = path.len() as u8;
        raw[688..752].fill(0);
        raw[688..688 + path.len()].copy_from_slice(path);
        raw[616..624].copy_from_slice(&(3 * PAGE).to_le_bytes());
        for index in 0..4 {
            let base = (336u64 << 30) + (index as u64 + 1) * 0x100000;
            for offset in [24, 32] {
                let p = 128 + 160 * index + offset;
                raw[p..p + 8].copy_from_slice(&base.to_le_bytes());
            }
        }
        (key, raw)
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    fn browser_verify(key: &SigningKey, raw: &[u8]) -> Result<VerifiedRuntimeBundle, Error> {
        let signature =
            key.sign(&[b"CYXIA-DYNAMIC-SDK-BUNDLE-V2\0" as &[u8], &[1; 32], raw].concat());
        verify_payload(
            &key.verifying_key().to_bytes(),
            [1; 32],
            [3; 32],
            raw,
            &signature.to_bytes(),
        )
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    #[test]
    fn signed_segmented_bundle_is_a_distinct_domain() {
        let (key, mut raw) = browser_manifest();
        let verify = |raw: &[u8]| {
            let signature =
                key.sign(&[b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0" as &[u8], &[1; 32], raw].concat());
            verify_payload(
                &key.verifying_key().to_bytes(),
                [1; 32],
                [3; 32],
                raw,
                &signature.to_bytes(),
            )
        };
        raw[..8].copy_from_slice(b"CYXDSDK3");
        raw[8..12].copy_from_slice(&3u32.to_le_bytes());
        raw[24..32].copy_from_slice(&(MAX_CONTAINER_BYTES + PAGE).to_le_bytes());
        raw[72..76].copy_from_slice(&2304u32.to_le_bytes());
        raw[616..624].copy_from_slice(&MAX_CONTAINER_BYTES.to_le_bytes());
        assert!(browser_verify(&key, &raw).is_err());
        if cfg!(feature = "v0303-segmented-runtime-trial") {
            let proof = verify(&raw).unwrap();
            assert_eq!(proof.objects()[3].file_offset(), MAX_CONTAINER_BYTES);
            assert_eq!(
                proof.is_active_browser_trial(),
                !cfg!(feature = "v0303-browser-image-trial")
            );
            assert_eq!(proof.vm_page_budget(), 2304);
        } else {
            assert!(verify(&raw).is_err());
        }
        raw[24..32].copy_from_slice(&(MAX_CONTAINER_BYTES * 32 + PAGE).to_le_bytes());
        assert!(verify(&raw).is_err());
        raw[24..32].copy_from_slice(&(MAX_CONTAINER_BYTES + PAGE).to_le_bytes());
        raw[72..76].copy_from_slice(&2305u32.to_le_bytes());
        assert!(verify(&raw).is_err());
        raw[72..76].copy_from_slice(&2048u32.to_le_bytes());
        raw[..8].copy_from_slice(b"CYXDSDK2");
        raw[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(browser_verify(&key, &raw).is_err());
    }

    #[cfg(feature = "v0303-browser-image-trial")]
    #[test]
    fn signed_browser_image_requires_its_own_scope_and_preserves_old_limits() {
        let (key, four) = browser_manifest();
        let mut raw = [0u8; 128 + 8 * 160];
        raw[..four.len()].copy_from_slice(&four);
        raw[..8].copy_from_slice(b"CYXDSDK4");
        let bytes = raw.len() as u32;
        for (off, value) in [
            (8, 4u32),
            (12, bytes),
            (64, 8),
            (72, 3584),
            (76, 128),
            (80, 416),
        ] {
            raw[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[24..32].copy_from_slice(&(MAX_CONTAINER_BYTES + 8 * PAGE).to_le_bytes());
        raw[144..152].copy_from_slice(&(MAX_CONTAINER_BYTES + 1).to_le_bytes());
        for index in 1..8 {
            let start = 128 + index * 160;
            if index >= 4 {
                raw.copy_within(608..768, start);
                raw[start + 80 + b"/lib/aarch64-linux-gnu/lib".len()] = b'a' + index as u8;
            }
            let record = &mut raw[start..start + 160];
            let base = (336u64 << 30) + (index as u64 + 1) * 0x100000;
            record[8..16]
                .copy_from_slice(&(MAX_CONTAINER_BYTES + index as u64 * PAGE).to_le_bytes());
            record[24..32].copy_from_slice(&base.to_le_bytes());
            record[32..40].copy_from_slice(&base.to_le_bytes());
        }
        let verify = |raw: &[u8], label: &[u8]| {
            let signature = key.sign(&[label, &[1; 32], raw].concat());
            verify_payload(
                &key.verifying_key().to_bytes(),
                [1; 32],
                [3; 32],
                raw,
                &signature.to_bytes(),
            )
        };
        let label = b"CYXIA-DYNAMIC-SDK-BUNDLE-V4\0";
        let proof = verify(&raw, label).unwrap();
        assert!(proof.is_active_browser_trial());
        assert_eq!(proof.objects().len(), 8);
        assert_eq!(proof.fd_budget(), 128);
        assert_eq!(proof.max_read_bytes(), 416);
        assert_eq!(proof.objects()[0].object_bytes(), MAX_CONTAINER_BYTES + 1);
        assert_eq!(
            proof
                .lookup(b"/lib/aarch64-linux-gnu/libh.so.6")
                .unwrap()
                .index(),
            7
        );
        assert_eq!(verify(&raw, V3_LABEL), Err(Error::Unauthorized));
        let mut nested = raw;
        for (name, allowed) in [
            (b"/app/out/CyxiaOSArm64/content_shell" as &[u8], true),
            (b"/app/out/../content_shell", false),
            (b"/app/out/Other/content_shell", false),
        ] {
            nested[129] = name.len() as u8;
            nested[208..272].fill(0);
            nested[208..208 + name.len()].copy_from_slice(name);
            assert_eq!(verify(&nested, label).is_ok(), allowed);
        }
        for (offset, value) in [(64, 9u32), (72, 3585), (76, 129), (80, 417), (80, 256)] {
            let mut invalid = raw;
            invalid[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert_eq!(verify(&invalid, label), Err(Error::Invalid));
        }
        let mut old = raw;
        old[..8].copy_from_slice(b"CYXDSDK3");
        old[8..12].copy_from_slice(&3u32.to_le_bytes());
        old[72..76].copy_from_slice(&2304u32.to_le_bytes());
        old[76..80].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(verify(&old, V3_LABEL), Err(Error::Invalid));
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    #[test]
    fn independent_libraries_preserve_identity_and_signed_bounds() {
        let (key, raw) = browser_manifest();
        let proof = browser_verify(&key, &raw).unwrap();
        assert_eq!(
            proof.is_active_browser_trial(),
            !cfg!(feature = "v0303-segmented-runtime-trial")
        );
        assert_eq!(proof.objects().len(), 4);
        let fourth = proof.lookup(b"/lib/aarch64-linux-gnu/libm.so.6").unwrap();
        assert_eq!(fourth.role(), Role::Library);
        assert_eq!(fourth.file_offset(), 3 * PAGE);
        assert_ne!(fourth, proof.object(Role::Library));
        assert_eq!((proof.vm_page_budget(), proof.fd_budget()), (2048, 64));
        for (offset, value) in [(64, 3u32), (72, 2049), (76, 65), (76, 3), (608, 4)] {
            let mut modified = raw;
            modified[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(browser_verify(&key, &modified).is_err());
        }
        let mut duplicate = raw;
        duplicate.copy_within(528..592, 688);
        assert_eq!(browser_verify(&key, &duplicate), Err(Error::Conflict));
        for path in [
            b"/lib/aarch64-linux-gnu/.." as &[u8],
            b"/lib/aarch64-linux-gnu/a/b",
            b"/tmp/libm.so",
            b"/lib/aarch64-linux-gnu/\0name",
        ] {
            let mut bad = raw;
            bad[609] = path.len() as u8;
            bad[688..752].fill(0);
            bad[688..688 + path.len()].copy_from_slice(path);
            assert!(browser_verify(&key, &bad).is_err());
        }
        for va in [128u64 << 30, 352u64 << 30, (336u64 << 30) + 0x300000] {
            let mut bad = raw;
            bad[632..640].copy_from_slice(&va.to_le_bytes());
            bad[640..648].copy_from_slice(&va.to_le_bytes());
            assert!(browser_verify(&key, &bad).is_err());
        }
        let mut bad = raw;
        bad[609] = 255;
        assert!(browser_verify(&key, &bad).is_err());
        for n in [0, 7, 127, 608, 767] {
            assert!(browser_verify(&key, &raw[..n]).is_err());
        }
    }
}
