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

pub const MANIFEST_BYTES: usize = 608;
pub const OBJECTS: usize = 3;
pub const SIGNATURE_LABEL: &[u8] = b"CYXIA-DYNAMIC-SDK-BUNDLE-V1\0";
pub const MAX_CONTAINER_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_VM_PAGES: u32 = 1024;
pub const MAX_FDS: u32 = 16;
pub const MAX_READ_BYTES: u32 = 256;
pub const MAX_OUTPUT_BYTES: u32 = 256;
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
    objects: [VerifiedRuntimeObject; OBJECTS],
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
    pub fn objects(&self) -> &[VerifiedRuntimeObject; OBJECTS] {
        &self.objects
    }
    pub fn object(self, role: Role) -> VerifiedRuntimeObject {
        self.objects[role as usize - 1]
    }
    pub fn lookup(&self, path: &[u8]) -> Option<VerifiedRuntimeObject> {
        self.objects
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
        // This slice has no derived execution or second simultaneously live
        // context. Wider process policies require a different implementation.
        if owner.max_processes() != 1
            || owner.max_threads_per_process() != 1
            || owner.max_contexts() != 1
            || owner.allowed_child_roles() != 0
            || owner.initial_role() != 0
        {
            return Err(Error::Invalid);
        }
        verify_payload(
            self.boot_public_key,
            policy.digest(),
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

fn verify_payload(
    public_key: &[u8; 32],
    config: [u8; 32],
    bootstrap: [u8; 32],
    raw: &[u8],
    signature: &[u8; 64],
) -> Result<VerifiedRuntimeBundle, Error> {
    if raw.len() != MANIFEST_BYTES
        || raw[..8] != *b"CYXDSDK1"
        || u32_at(raw, 8) != 1
        || u32_at(raw, 12) != MANIFEST_BYTES as u32
        || u32_at(raw, 64) != OBJECTS as u32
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
    let mut message = [0; SIGNATURE_LABEL.len() + 32 + MANIFEST_BYTES];
    message[..SIGNATURE_LABEL.len()].copy_from_slice(SIGNATURE_LABEL);
    message[SIGNATURE_LABEL.len()..SIGNATURE_LABEL.len() + 32].copy_from_slice(&config);
    message[SIGNATURE_LABEL.len() + 32..].copy_from_slice(raw);
    VerifyingKey::from_bytes(public_key)
        .and_then(|key| key.verify_strict(&message, &Signature::from_bytes(signature)))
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
        || container_bytes > MAX_CONTAINER_BYTES
        || !container_bytes.is_multiple_of(PAGE)
        || container_digest == [0; 32]
        || !(1..=MAX_VM_PAGES).contains(&vm_pages)
        || !(4..=MAX_FDS).contains(&fds)
        || !(1..=MAX_READ_BYTES).contains(&max_read)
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
        path: [0; 64],
        path_len: 0,
    };
    let mut objects = [empty; OBJECTS];
    let paths: [&[u8]; 3] = [
        b"/app/sdk-probe",
        b"/lib/ld-linux-aarch64.so.1",
        b"/lib/aarch64-linux-gnu/libc.so.6",
    ];
    let mut previous_file_end = 0;
    let mut reserved_pages: u64 = 0;
    for index in 0..OBJECTS {
        let record = &raw[128 + index * 160..128 + (index + 1) * 160];
        let offset = u64_at(record, 8);
        let bytes = u64_at(record, 16);
        let bias = u64_at(record, 24);
        let base = u64_at(record, 32);
        let span = u64_at(record, 40);
        let object_digest: [u8; 32] = record[48..80].try_into().unwrap();
        let path_len = usize::from(record[1]);
        if record[0] != index as u8 + 1
            || record[2..8] != [0; 6]
            || record[144..160] != [0; 16]
            || path_len != paths[index].len()
            || record[80..80 + path_len] != *paths[index]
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
            || base < LOWER_VA
            || base < bias
            || base
                .checked_add(span)
                .filter(|end| *end <= UPPER_VA)
                .is_none()
            || object_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        if objects[..index]
            .iter()
            .any(|other| base < other.base + other.span && other.base < base + span)
        {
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
            role: [Role::Executable, Role::Interpreter, Role::Library][index],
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
}
