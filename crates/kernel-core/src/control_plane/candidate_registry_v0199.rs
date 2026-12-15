//! Protected candidate registration for one current target/family.
//! This is an internal frozen object, not a new user wire format. Static
//! ordinals are taken from the authenticated ActionSchema catalog, never
//! assigned by a model or inferred from the candidate array index.
use super::{
    Error, Identity, action_schema_v2::ActionV2, registered_gate_v3::FrozenAction,
    snapshot_store_v3::PreparedSnapshot,
};
use cyxia_control_model::native_v0199::{SNAPSHOT_BYTES, SnapshotReplyV3};
use sha2::{Digest, Sha256};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogEntry {
    pub ordinal: u16,
    pub value: ActionV2,
}
#[derive(Clone, Copy)]
struct Payload {
    bytes: [u8; 6],
    len: u8,
}
const EMPTY: Payload = Payload {
    bytes: [0; 6],
    len: 0,
};
impl Payload {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}
pub struct FrozenCandidates {
    snapshot: SnapshotReplyV3,
    rows: CandidateRows,
    digest: [u8; 32],
}

struct CandidateRows {
    ordinals: [u16; 32],
    payloads: [Payload; 32],
    len: usize,
    raw_fields: [Option<u64>; 7],
}

// Derivation already owns the exact protected wire and authenticated
// catalog. Compress three full SHA-256 blocks there. Keep this chaining
// state private to the unpublished capture, with no global prefix cache.
const LABEL: &[u8] = b"CYX/REGISTERED-CANDIDATES/v0199";
const PREFIX_BYTES: usize = 3 * 64;
const PREFIX_WIRE: usize = PREFIX_BYTES - LABEL.len() - 32;
const _: () = assert!(PREFIX_WIRE < SNAPSHOT_BYTES);

fn digest_prefix(wire: &[u8; SNAPSHOT_BYTES], catalog_digest: &[u8; 32]) -> Sha256 {
    let mut prefix = [0; PREFIX_BYTES];
    prefix[..LABEL.len()].copy_from_slice(LABEL);
    prefix[LABEL.len()..LABEL.len() + 32].copy_from_slice(catalog_digest);
    prefix[LABEL.len() + 32..].copy_from_slice(&wire[..PREFIX_WIRE]);
    Sha256::new_with_prefix(prefix)
}

/// Derived owner evidence held together with the exact protected capture.
/// It has no action view or digest until `finish` completes it.
pub struct PreparedCandidates {
    snapshot: PreparedSnapshot,
    rows: CandidateRows,
    prefix: Sha256,
    trial: bool,
}

impl PreparedCandidates {
    #[allow(clippy::too_many_arguments)]
    pub fn derive(
        snapshot: PreparedSnapshot,
        catalog: &[CatalogEntry],
        catalog_digest: [u8; 32],
        current: ActionV2,
        used: Option<u64>,
        healthy: Option<bool>,
        trial: bool,
        verify_catalog: impl FnOnce(&[CatalogEntry], [u8; 32]) -> Result<(), Error>,
        hard_legal: impl FnMut(ActionV2) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        let rows = CandidateRows::derive(
            snapshot.row(),
            catalog,
            catalog_digest,
            current,
            used,
            healthy,
            trial,
            verify_catalog,
            hard_legal,
        )?;
        let prefix = digest_prefix(snapshot.encoded_row(), &catalog_digest);
        Ok(Self {
            snapshot,
            rows,
            prefix,
            trial,
        })
    }

    /// Complete the canonical digest and return the same unpublished capture.
    pub fn finish(self) -> (PreparedSnapshot, FrozenCandidates) {
        let frozen = self.rows.freeze(
            *self.snapshot.row(),
            self.snapshot.encoded_row(),
            self.prefix,
            self.trial,
        );
        (self.snapshot, frozen)
    }
}

pub struct View<'a> {
    set: &'a FrozenCandidates,
    refs: [&'a [u8]; 32],
}
impl<'a> View<'a> {
    pub fn selected(&self, index: u16) -> Result<FrozenAction<'_>, Error> {
        let s = self.set;
        let rows = &s.rows;
        let payload = *self.refs[..rows.len]
            .get(usize::from(index))
            .ok_or(Error::Denied)?;
        Ok(FrozenAction {
            domain_id: s.snapshot.domain,
            target: Identity {
                id: s.snapshot.target_id,
                generation: s.snapshot.target_generation,
            },
            candidate_set_hash: s.digest,
            static_ordinals: &rows.ordinals[..rows.len],
            candidate_payloads: &self.refs[..rows.len],
            raw_fields: rows.raw_fields,
            action_payload: payload,
        })
    }
}
impl FrozenCandidates {
    /// Each static value is considered exactly once, in the authenticated
    /// numeric/tier order required by main §6.1 and §8. A signed catalog
    /// may bind static ordinals but cannot reorder the canonical tiers.
    /// A hard-gate error aborts the whole capture, rather
    /// than pretending that an unavailable owner rejected that candidate.
    /// Ordinary admission forbids trial-only values.
    #[allow(clippy::too_many_arguments)]
    pub fn capture(
        snapshot: SnapshotReplyV3,
        catalog: &[CatalogEntry],
        catalog_digest: [u8; 32],
        current: ActionV2,
        used: Option<u64>,
        healthy: Option<bool>,
        trial: bool,
        verify_catalog: impl FnOnce(&[CatalogEntry], [u8; 32]) -> Result<(), Error>,
        hard_legal: impl FnMut(ActionV2) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        let wire = snapshot.encode().map_err(|_| Error::Invalid)?;
        Self::capture_with_wire(
            snapshot,
            &wire,
            catalog,
            catalog_digest,
            current,
            used,
            healthy,
            trial,
            verify_catalog,
            hard_legal,
        )
    }

    /// Stage candidates from the exact canonical row already validated by
    /// the protected snapshot registry. The row and bytes share custody.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_prepared(
        prepared: &PreparedSnapshot,
        catalog: &[CatalogEntry],
        catalog_digest: [u8; 32],
        current: ActionV2,
        used: Option<u64>,
        healthy: Option<bool>,
        trial: bool,
        verify_catalog: impl FnOnce(&[CatalogEntry], [u8; 32]) -> Result<(), Error>,
        hard_legal: impl FnMut(ActionV2) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        Self::capture_with_wire(
            *prepared.row(),
            prepared.encoded_row(),
            catalog,
            catalog_digest,
            current,
            used,
            healthy,
            trial,
            verify_catalog,
            hard_legal,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_with_wire(
        snapshot: SnapshotReplyV3,
        wire: &[u8; SNAPSHOT_BYTES],
        catalog: &[CatalogEntry],
        catalog_digest: [u8; 32],
        current: ActionV2,
        used: Option<u64>,
        healthy: Option<bool>,
        trial: bool,
        verify_catalog: impl FnOnce(&[CatalogEntry], [u8; 32]) -> Result<(), Error>,
        hard_legal: impl FnMut(ActionV2) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        let rows = CandidateRows::derive(
            &snapshot,
            catalog,
            catalog_digest,
            current,
            used,
            healthy,
            trial,
            verify_catalog,
            hard_legal,
        )?;
        let prefix = digest_prefix(wire, &catalog_digest);
        Ok(rows.freeze(snapshot, wire, prefix, trial))
    }

    pub fn snapshot(&self) -> SnapshotReplyV3 {
        self.snapshot
    }
    /// Borrow the full row bound into the candidate digest.
    pub fn snapshot_ref(&self) -> &SnapshotReplyV3 {
        &self.snapshot
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn ordinals(&self) -> &[u16] {
        &self.rows.ordinals[..self.rows.len]
    }
    pub fn rule_fields(&self) -> [Option<u64>; 7] {
        self.rows.raw_fields
    }
    pub fn view(&self) -> View<'_> {
        View {
            set: self,
            refs: core::array::from_fn(|i| self.rows.payloads[i].as_slice()),
        }
    }
}

impl CandidateRows {
    #[allow(clippy::too_many_arguments)]
    fn derive(
        snapshot: &SnapshotReplyV3,
        catalog: &[CatalogEntry],
        catalog_digest: [u8; 32],
        current: ActionV2,
        used: Option<u64>,
        healthy: Option<bool>,
        trial: bool,
        verify_catalog: impl FnOnce(&[CatalogEntry], [u8; 32]) -> Result<(), Error>,
        mut hard_legal: impl FnMut(ActionV2) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        let all = ActionV2::values(snapshot.domain)?;
        if catalog_digest == [0; 32]
            || catalog.len() != all.len()
            || catalog.len() > 32
            || !all.contains(&current)
        {
            return Err(Error::Invalid);
        }
        for (i, r) in catalog.iter().enumerate() {
            if r.ordinal == u16::MAX
                || r.value != all[i]
                || catalog[..i]
                    .iter()
                    .any(|old| old.ordinal == r.ordinal || old.value == r.value)
            {
                return Err(Error::Denied);
            }
        }
        verify_catalog(catalog, catalog_digest)?;
        let mut out = Self {
            ordinals: [u16::MAX; 32],
            payloads: [EMPTY; 32],
            len: 0,
            raw_fields: [None; 7],
        };
        out.raw_fields[..4].copy_from_slice(&snapshot.fields[8..12]);
        out.raw_fields[4] = catalog
            .iter()
            .find(|r| r.value == current)
            .map(|r| u64::from(r.ordinal));
        out.raw_fields[5] = used;
        out.raw_fields[6] = healthy.map(u64::from);
        for r in catalog {
            if !trial && r.value.requires_trial() {
                continue;
            }
            if !hard_legal(r.value)? {
                continue;
            }
            let mut bytes = [0; 6];
            let len = r.value.encode(snapshot.domain, &mut bytes)?;
            out.ordinals[out.len] = r.ordinal;
            out.payloads[out.len] = Payload {
                bytes,
                len: len as u8,
            };
            out.len += 1;
        }
        if out.len == 0 {
            return Err(Error::NotReady);
        }
        Ok(out)
    }

    fn freeze(
        self,
        snapshot: SnapshotReplyV3,
        wire: &[u8; SNAPSHOT_BYTES],
        prefix: Sha256,
        trial: bool,
    ) -> FrozenCandidates {
        let digest = self.candidate_digest(wire, prefix, trial);
        FrozenCandidates {
            snapshot,
            rows: self,
            digest,
        }
    }

    fn candidate_digest(
        &self,
        wire: &[u8; SNAPSHOT_BYTES],
        prefix: Sha256,
        trial: bool,
    ) -> [u8; 32] {
        // Finish only in the publication grant. No padding or length
        // marker occurs at the split between the two buffer updates.
        const FIXED: usize = SNAPSHOT_BYTES - PREFIX_WIRE + 1 + 7 * 9 + 2;
        let mut bytes = [0; FIXED + 32 * (2 + 1 + 6)];
        let mut end = 0;
        let mut append = |field: &[u8]| {
            bytes[end..end + field.len()].copy_from_slice(field);
            end += field.len();
        };
        append(&wire[PREFIX_WIRE..]);
        append(&[u8::from(trial)]);
        for value in self.raw_fields {
            append(&[u8::from(value.is_some())]);
            append(&value.unwrap_or(0).to_le_bytes());
        }
        append(&(self.len as u16).to_le_bytes());
        for (ordinal, payload) in self.ordinals.iter().zip(&self.payloads[..self.len]) {
            append(&ordinal.to_le_bytes());
            append(&[payload.len]);
            append(payload.as_slice());
        }
        prefix.chain_update(&bytes[..end]).finalize().into()
    }
}
#[cfg(test)]
mod tests {
    use super::super::snapshot_store_v3::{DomainObservation, SnapshotStore, Target};
    use super::*;
    fn snapshot() -> SnapshotReplyV3 {
        SnapshotReplyV3 {
            snapshot_seq: 1,
            boot_epoch: 1,
            ledger_generation: 2,
            core_generation: 3,
            target_id: 15,
            target_generation: 1,
            sampled_ns: 10,
            domain: 15,
            fields: [
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(20),
                Some(0),
                Some(1),
                Some(1),
            ],
        }
    }
    #[test]
    fn staged_digest_matches_unsplit_encoding_across_the_full_payload_range() {
        let catalog = core::array::from_fn(|i| (i * 7) as u8);
        let wire = core::array::from_fn(|i| (i * 13 + 5) as u8);
        for len in 1..=32 {
            let rows = CandidateRows {
                ordinals: core::array::from_fn(|i| 1000 + i as u16),
                payloads: core::array::from_fn(|i| Payload {
                    bytes: [i as u8 + 1; 6],
                    len: (i % 6 + 1) as u8,
                }),
                len,
                raw_fields: [Some(0), None, Some(u64::MAX), Some(4), None, Some(12), None],
            };
            for trial in [false, true] {
                let mut reference = Sha256::new();
                reference.update(b"CYX/REGISTERED-CANDIDATES/v0199");
                reference.update(catalog);
                reference.update(wire);
                reference.update([trial as u8]);
                for field in rows.raw_fields {
                    reference.update([field.is_some() as u8]);
                    reference.update(field.unwrap_or_default().to_le_bytes());
                }
                reference.update((len as u16).to_le_bytes());
                for i in 0..len {
                    let payload = rows.payloads[i];
                    reference.update(rows.ordinals[i].to_le_bytes());
                    reference.update([payload.len]);
                    reference.update(&payload.bytes[..usize::from(payload.len)]);
                }
                let expected: [u8; 32] = reference.finalize().into();
                let actual = rows.candidate_digest(&wire, digest_prefix(&wire, &catalog), trial);
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn stable_actual_payloads_and_raw_rule_fields_bind_scope() {
        let values = ActionV2::values(15).unwrap();
        let c: [CatalogEntry; 4] = core::array::from_fn(|i| CatalogEntry {
            ordinal: 10 + i as u16,
            value: values[i],
        });
        let s = FrozenCandidates::capture(
            snapshot(),
            &c,
            [1; 32],
            values[1],
            Some(20),
            Some(true),
            false,
            |_, _| Ok(()),
            |v| Ok(v != values[0]),
        )
        .unwrap();
        // Independently encoded old preimage for this canonical row,
        // catalog, rule field set and three ConsolePump actions.
        assert_eq!(
            s.digest(),
            [
                0xe1, 0xb8, 0x4e, 0xf1, 0x11, 0x87, 0x95, 0x9c, 0x18, 0x30, 0x50, 0x5e, 0xd9, 0x13,
                0x9d, 0x24, 0x3f, 0x5e, 0x21, 0x4f, 0x53, 0x20, 0x96, 0x5b, 0x87, 0x93, 0xfb, 0xb5,
                0xdd, 0xb4, 0x7f, 0x9c,
            ]
        );
        let mut store = SnapshotStore::new(1).unwrap();
        let target = Target {
            domain: 15,
            object: Identity {
                id: 15,
                generation: 1,
            },
            owner: Identity {
                id: 1,
                generation: 1,
            },
        };
        store.register_target(target, |_| Ok(())).unwrap();
        let observed = DomainObservation {
            target,
            fields: [Some(20), Some(0), Some(1), Some(1)],
        };
        let prepared = store
            .prepare_single_capture(2, 3, 10, [None; 8], &observed, |_| Ok(()))
            .unwrap();
        let reused = FrozenCandidates::capture_prepared(
            &prepared,
            &c,
            [1; 32],
            values[1],
            Some(20),
            Some(true),
            false,
            |_, _| Ok(()),
            |v| Ok(v != values[0]),
        )
        .unwrap();
        assert_eq!(reused.snapshot(), s.snapshot());
        assert_eq!(reused.digest(), s.digest());
        let draft = PreparedCandidates::derive(
            prepared,
            &c,
            [1; 32],
            values[1],
            Some(20),
            Some(true),
            false,
            |_, _| Ok(()),
            |v| Ok(v != values[0]),
        )
        .unwrap();
        let (prepared, completed) = draft.finish();
        assert_eq!(*prepared.row(), s.snapshot());
        assert_eq!(completed.digest(), s.digest());
        assert!(core::ptr::eq(completed.snapshot_ref(), &completed.snapshot));
        assert_eq!(completed.snapshot_ref(), prepared.row());
        let mut changed = *prepared.row();
        for i in 0..changed.fields.len() {
            let original = changed.fields[i];
            changed.fields[i] = if original.is_some() { None } else { Some(0) };
            assert_ne!(completed.snapshot_ref(), &changed);
            changed.fields[i] = original;
        }
        assert_eq!(completed.ordinals(), s.ordinals());
        assert_eq!(completed.rule_fields(), s.rule_fields());
        assert_eq!(
            store.frozen_for_owner(target, 2, 3, 10, |_| panic!("uncommitted capture")),
            Err(Error::NotReady)
        );
        let newer = store
            .prepare_single_capture(2, 3, 11, [None; 8], &observed, |_| Ok(()))
            .unwrap();
        let newer_row = *newer.row();
        assert_eq!(store.publish_single_capture(newer), Ok(1));
        assert_eq!(store.publish_single_capture(prepared), Err(Error::Stale));
        assert_eq!(
            store.frozen_for_owner(target, 2, 3, 11, |_| Ok(())),
            Ok(newer_row)
        );
        assert_eq!(s.ordinals(), &[11, 12, 13]);
        assert_eq!(
            s.rule_fields(),
            [
                Some(20),
                Some(0),
                Some(1),
                Some(1),
                Some(11),
                Some(20),
                Some(1)
            ]
        );
        let view = s.view();
        let f = view.selected(1).unwrap();
        assert_eq!(f.action_payload, &[32, 0]);
        assert!(view.selected(3).is_err());
        let mut reordered = c;
        reordered.swap(0, 3);
        assert!(matches!(
            FrozenCandidates::capture(
                snapshot(),
                &reordered,
                [1; 32],
                values[1],
                None,
                None,
                false,
                |_, _| panic!("noncanonical tier order"),
                |_| panic!()
            ),
            Err(Error::Denied)
        ));
        let mut invalid = c;
        invalid[1] = c[0];
        assert!(matches!(
            FrozenCandidates::capture(
                snapshot(),
                &invalid,
                [1; 32],
                values[1],
                None,
                None,
                false,
                |_, _| panic!(),
                |_| panic!()
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            FrozenCandidates::capture(
                snapshot(),
                &c,
                [1; 32],
                values[1],
                None,
                None,
                false,
                |_, _| Ok(()),
                |_| Err(Error::NotReady)
            ),
            Err(Error::NotReady)
        ));
    }
    #[test]
    fn entire_local_static_inventory_roundtrips() {
        for domain in 1..=15 {
            let values = ActionV2::values(domain).unwrap();
            assert!((3..=4).contains(&values.len()));
            for v in values {
                let mut b = [0; 6];
                let n = v.encode(domain, &mut b).unwrap();
                assert_eq!(ActionV2::decode(domain, 1, &b[..n]), Ok(*v));
            }
        }
        assert!(ActionV2::values(16).is_err());
    }
}
