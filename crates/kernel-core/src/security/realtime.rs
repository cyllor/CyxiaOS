//! Separately signed RT_SOFT contracts for normal boot-admitted task roots.
//!
//! This catalog object is independent of legacy ABI/reserved fields. Its
//! authority comes from the pinned startup key and current offline-policy
//! digest. A selector routes an already authorized contract to one root; a
//! CPU number, package signature or default Cargo feature grants no RT rights.
//! Qualification reserves no resources and publishes no runnable task. The
//! existing task owner must atomically admit the returned contract and its
//! ordinary CPU reservation before releasing execution.
//!
//! All integers are little-endian. The fixed 320-byte object has a 32-byte
//! header and three 96-byte entry slots. Header: magic [0,8), version u16 at
//! 8, header bytes u16 at 10, count u16 at 12, entry bytes u16 at 14, profile
//! generation u64 at 16, mode u8=1 (RT_SOFT) at 24, and zeros [25,32).
//! Entry: selector u16 at 0, priority u8 at 2, zeros [3,8), exact image SHA-256
//! [8,40), phase/period/deadline/budget u64 at 40/48/56/64, zeros [72,96).
//! Entries are ordered by strictly increasing selectors 1..=3. Unused slots
//! are all zero. Phase is relative to one protected activation instant shared
//! by every admitted root, not a self-reported release or a CPU entitlement.
//! The signature covers LABEL || config_digest || SHA256(all 320 bytes).
//! Strict real-time authority is deliberately not expressible in this format.

use super::{Error, offline_config_v1::VerifiedOfflineConfig};
use cyxia_contracts::realtime::PeriodicContract;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const REALTIME_HEADER_BYTES: usize = 32;
pub const REALTIME_ENTRY_BYTES: usize = 96;
pub const MAX_REALTIME_ENTRIES: usize = 3;
pub const REALTIME_BYTES: usize =
    REALTIME_HEADER_BYTES + MAX_REALTIME_ENTRIES * REALTIME_ENTRY_BYTES;
pub const REALTIME_SIGNATURE_LABEL: &[u8] = b"CYX/STARTUP-REALTIME-SOFT/v1";
const MESSAGE_BYTES: usize = REALTIME_SIGNATURE_LABEL.len() + 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    selector: u16,
    package: [u8; 32],
    // anchor_ns holds the signed relative phase until contract_for binds it
    // to the single activation instant owned by the normal startup path.
    relative: PeriodicContract,
}

/// Authenticated immutable policy only. This token is neither an execution
/// permit nor a second CPU ledger. All fields and construction remain private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRealtime {
    config: [u8; 32],
    generation: u64,
    entries: [Option<Entry>; MAX_REALTIME_ENTRIES],
    count: u16,
}

impl VerifiedRealtime {
    pub const fn config_digest(&self) -> [u8; 32] {
        self.config
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn len(&self) -> usize {
        self.count as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn contains_selector(&self, selector: u16) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|entry| entry.selector == selector)
    }

    /// Resolve the exact actual image installed for this root. A Linux root
    /// supplies its qualified Linux image digest, not the outer native stub.
    /// An omitted root remains GENERAL; a listed root with a different image
    /// or an unrepresentable absolute phase is rejected, never downgraded.
    pub fn contract_for(
        &self,
        selector: u16,
        package_digest: [u8; 32],
        activation_ns: u64,
    ) -> Result<Option<PeriodicContract>, Error> {
        if !(1..=MAX_REALTIME_ENTRIES as u16).contains(&selector) {
            return Err(Error::Invalid);
        }
        let Some(entry) = self
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.selector == selector)
        else {
            return Ok(None);
        };
        if entry.package != package_digest {
            return Err(Error::Unauthorized);
        }
        let mut contract = entry.relative;
        contract.anchor_ns = activation_ns
            .checked_add(contract.anchor_ns)
            .ok_or(Error::Invalid)?;
        contract.validate().map_err(|_| Error::Invalid)?;
        Ok(Some(contract))
    }
}

fn u16_at(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap())
}

fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap())
}

pub(super) fn qualify(
    policy: &VerifiedOfflineConfig<'_>,
    public_key: &[u8; 32],
    raw: &[u8],
    signature: &[u8; 64],
) -> Result<VerifiedRealtime, Error> {
    if raw.len() != REALTIME_BYTES
        || raw[..8] != *b"CYXRTS01"
        || u16_at(raw, 8) != 1
        || usize::from(u16_at(raw, 10)) != REALTIME_HEADER_BYTES
        || usize::from(u16_at(raw, 14)) != REALTIME_ENTRY_BYTES
        || raw[24] != 1
        || raw[25..32].iter().any(|byte| *byte != 0)
    {
        return Err(Error::Invalid);
    }
    let count = u16_at(raw, 12);
    let generation = u64_at(raw, 16);
    if !(1..=MAX_REALTIME_ENTRIES as u16).contains(&count) || generation == 0 {
        return Err(Error::Invalid);
    }
    let mut entries = [None; MAX_REALTIME_ENTRIES];
    let mut previous = 0;
    for (i, record) in raw[REALTIME_HEADER_BYTES..]
        .chunks_exact(REALTIME_ENTRY_BYTES)
        .enumerate()
    {
        if i >= usize::from(count) {
            if record.iter().any(|byte| *byte != 0) {
                return Err(Error::Invalid);
            }
            continue;
        }
        let selector = u16_at(record, 0);
        let package: [u8; 32] = record[8..40].try_into().unwrap();
        let relative = PeriodicContract {
            anchor_ns: u64_at(record, 40),
            period_ns: u64_at(record, 48),
            deadline_ns: u64_at(record, 56),
            budget_ns: u64_at(record, 64),
            priority: record[2],
        };
        relative.validate().map_err(|_| Error::Invalid)?;
        if selector <= previous
            || usize::from(selector) > MAX_REALTIME_ENTRIES
            || package == [0; 32]
            || relative.anchor_ns >= relative.period_ns
            || record[3..8]
                .iter()
                .chain(record[72..].iter())
                .any(|byte| *byte != 0)
        {
            return Err(Error::Invalid);
        }
        entries[i] = Some(Entry {
            selector,
            package,
            relative,
        });
        previous = selector;
    }
    let config = policy.digest();
    let mut message = [0; MESSAGE_BYTES];
    let offset = REALTIME_SIGNATURE_LABEL.len();
    message[..offset].copy_from_slice(REALTIME_SIGNATURE_LABEL);
    message[offset..offset + 32].copy_from_slice(&config);
    message[offset + 32..].copy_from_slice(&Sha256::digest(raw));
    VerifyingKey::from_bytes(public_key)
        .and_then(|key| key.verify_strict(&message, &Signature::from_bytes(signature)))
        .map_err(|_| Error::Unauthorized)?;
    Ok(VerifiedRealtime {
        config,
        generation,
        entries,
        count,
    })
}
