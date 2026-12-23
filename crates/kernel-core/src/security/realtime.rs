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
//! All integers are little-endian. Version one (CYXRTS01, 320 bytes) binds
//! selectors 1..=3. Version two (CYXRTS02, 416 bytes) binds selectors 0..=3.
//! Both have a 32-byte header followed by three or four 96-byte entry slots.
//! Header: magic [0,8), version u16 at
//! 8, header bytes u16 at 10, count u16 at 12, entry bytes u16 at 14, profile
//! generation u64 at 16, mode u8=1 (RT_SOFT) at 24, and zeros [25,32).
//! Entry: selector u16 at 0, priority u8 at 2, zeros [3,8), exact image SHA-256
//! [8,40), phase/period/deadline/budget u64 at 40/48/56/64, zeros [72,96).
//! Selectors strictly increase. Unused slots are all zero. Phase is relative
//! to one protected activation instant shared by every admitted root.
//! The signature covers VERSION_LABEL || config_digest || SHA256(all bytes).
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
pub const MAX_REALTIME_ENTRIES_V2: usize = 4;
pub const REALTIME_BYTES_V2: usize =
    REALTIME_HEADER_BYTES + MAX_REALTIME_ENTRIES_V2 * REALTIME_ENTRY_BYTES;
pub const REALTIME_SIGNATURE_LABEL_V2: &[u8] = b"CYX/STARTUP-REALTIME-SOFT/v2";
const _: () = assert!(REALTIME_SIGNATURE_LABEL.len() == REALTIME_SIGNATURE_LABEL_V2.len());
const MESSAGE_BYTES: usize = REALTIME_SIGNATURE_LABEL.len() + 64;
const LAST_SELECTOR: u16 = 3;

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
    entries: [Option<Entry>; MAX_REALTIME_ENTRIES_V2],
    count: u16,
    first_selector: u16,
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
        if !(self.first_selector..=LAST_SELECTOR).contains(&selector) {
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
    // Check the whole version tuple before inspecting the common header.
    // Never interpret zero padding in a legacy policy as a CPU0 binding.
    let (first_selector, label) = match raw.len() {
        REALTIME_BYTES if raw.starts_with(b"CYXRTS01\x01\0") => (1, REALTIME_SIGNATURE_LABEL),
        REALTIME_BYTES_V2 if raw.starts_with(b"CYXRTS02\x02\0") => (0, REALTIME_SIGNATURE_LABEL_V2),
        _ => return Err(Error::Invalid),
    };
    if usize::from(u16_at(raw, 10)) != REALTIME_HEADER_BYTES
        || usize::from(u16_at(raw, 14)) != REALTIME_ENTRY_BYTES
        || raw[24] != 1
        || raw[25..32].iter().any(|byte| *byte != 0)
    {
        return Err(Error::Invalid);
    }
    let count = u16_at(raw, 12);
    let generation = u64_at(raw, 16);
    let records = raw[REALTIME_HEADER_BYTES..].chunks_exact(REALTIME_ENTRY_BYTES);
    if count == 0 || usize::from(count) > records.len() || generation == 0 {
        return Err(Error::Invalid);
    }
    let mut entries = [None; MAX_REALTIME_ENTRIES_V2];
    let mut minimum_selector = first_selector;
    for (i, record) in records.enumerate() {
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
        if selector < minimum_selector
            || selector > LAST_SELECTOR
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
        minimum_selector = selector + 1;
    }
    let config = policy.digest();
    let mut message = [0; MESSAGE_BYTES];
    let offset = label.len();
    message[..offset].copy_from_slice(label);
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
        first_selector,
    })
}
