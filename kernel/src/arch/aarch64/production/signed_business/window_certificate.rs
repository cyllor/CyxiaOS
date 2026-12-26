//! Deployment owner attestation for the fixed four-record signed business pool.
//! A signature authenticates the owner's claim, never a board measurement.
//! The boot owner must independently qualify the evidence digest. In v1 the
//! claim is a minimum per record on EACH aligned period even with publication
//! delayed by up to latest_ns. This is NET of maintenance, isolated control,
//! recovery, contention, clock error and fault allowances. Business completion
//! is inside this scope. Never infer the minimum from a quota or observation.

//! CYXIA_SIGNED_WINDOW_HEX encodes a 200-byte body followed by its 64-byte
//! Ed25519 signature under the deployment boot key. Body order is MAGIC,
//! signed config digest, authorized image digest, separately approved
//! evidence SHA-256 (32 bytes each), then twelve little-endian u64 values
//! in verify() read order. Mode bits 0..3 are CNTVCT, control enabled,
//! catalog RT and mobile roots. Every other bit must be zero. Pin the
//! evidence separately in CYXIA_SIGNED_WINDOW_EVIDENCE_SHA256. No record,
//! scratch signer, missing bounded error or unknown quality means no grant.

use ed25519_dalek::{Signature, VerifyingKey};

const BODY: usize = 200;
const SIZE: usize = BODY + 64;
const MAGIC: &[u8; 8] = b"CYXF12B1";
// The public RFC 8032 scratch signer cannot authorize a deployment.
const SCRATCH: &[u8; 32] =
    b"\xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub epoch: u64,
    pub cpu_mask: u64,
    pub wall_hz: u64,
    pub execution_hz: u64,
    pub modes: u64,
    pub width: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Certificate {
    binding: Binding,
    first_ns: u64,
    until_ns: u64,
    latest_ns: u64,
    minimum_ns: u64,
    error_ns: u64,
    evidence: [u8; 32],
}

fn unpack<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != 2 * N {
        return None;
    }
    let mut result = [0; N];
    for (out, digits) in result.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *out = u8::from_str_radix(core::str::from_utf8(digits).ok()?, 16).ok()?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
    }
    Some(result)
}

impl Certificate {
    pub(super) fn verify(
        record: &str,
        evidence_pin: &str,
        key: &[u8; 32],
        config: [u8; 32],
        image: [u8; 32],
    ) -> Option<Self> {
        let bytes = unpack::<SIZE>(record)?;
        let evidence = unpack::<32>(evidence_pin)?;
        if key == SCRATCH
            || &bytes[..8] != MAGIC
            || bytes[8..40] != config
            || bytes[40..72] != image
            || bytes[72..104] != evidence
            || evidence == [0; 32]
        {
            return None;
        }
        let signature = Signature::from_slice(&bytes[BODY..]).ok()?;
        VerifyingKey::from_bytes(key)
            .ok()?
            .verify_strict(&bytes[..BODY], &signature)
            .ok()?;
        let mut fields = bytes[104..BODY].chunks_exact(8);
        let mut word = || Some(u64::from_le_bytes(fields.next()?.try_into().ok()?));
        let binding = Binding {
            epoch: word()?,
            cpu_mask: word()?,
            wall_hz: word()?,
            execution_hz: word()?,
            modes: word()?,
            width: word()?,
        };
        let first_ns = word()?;
        let until_ns = word()?;
        let latest_ns = word()?;
        let minimum_ns = word()?;
        let error_ns = word()?;
        // Explicit quality: only the owner's guaranteed claim is admissible.
        if word()? != 1
            || binding.epoch == 0
            || binding.cpu_mask == 0
            || binding.wall_hz == 0
            || binding.execution_hz == 0
            || binding.modes > 15
            || binding.width == 0
            || error_ns == 0
            || error_ns.checked_mul(2)? > latest_ns
            || first_ns >= until_ns
            || !first_ns.is_multiple_of(binding.width)
            || !until_ns.is_multiple_of(binding.width)
            || minimum_ns == 0
            || minimum_ns.checked_add(latest_ns)? > binding.width
        {
            return None;
        }
        Some(Self {
            binding,
            first_ns,
            until_ns,
            latest_ns,
            minimum_ns,
            error_ns,
            evidence,
        })
    }

    /// Recheck the whole protected roster, clock and epoch even on reuse.
    /// The late-start allowance applies only to first admission or renewal.
    pub(super) fn supply(self, current: Binding, now: u64, opening: bool) -> Option<u64> {
        if current != self.binding
            || !(self.first_ns..self.until_ns).contains(&now)
            // Keep the whole uncertainty interval inside this exact period.
            || now % current.width < self.error_ns
            || (now % current.width).checked_add(self.error_ns)? >= current.width
            || (opening && (now % current.width).checked_add(self.error_ns)? > self.latest_ns)
        {
            return None;
        }
        self.minimum_ns
            .checked_mul(u64::from(current.cpu_mask.count_ones()))
    }
}
