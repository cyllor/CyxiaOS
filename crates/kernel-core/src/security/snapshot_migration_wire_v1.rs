//! D7 candidate wire codec for the v2 -> unified migration continuity witness.
//!
//! Authority: F06 §9.10 (v2 旧卷唯一兼容路径). The ONLY sanctioned legacy path
//! is: offline read-only export of business/snapshot/retention/control and
//! request/boot watermarks -> rebuild an exact 512 MiB all-zero new image per
//! §9.2.1 -> import and verify continuity. This module supplies the canonical
//! byte encoding of the [`MigrationWitness`] export record consumed by that
//! offline import owner. It is NOT an in-place v2 reinterpretation and NOT a
//! silent reformat of the original volume: the wire exists solely for the
//! OFFLINE export/import path. The continuity GATE itself (identity, retained
//! history and per-item monotonicity) already lives in
//! [`check_migration_continuity`](crate::security::file_media_unified_v1::check_migration_continuity);
//! this codec only freezes the bytes that carry
//! the two verified witnesses across the offline boundary.
//!
//! # D7-pending status (honest scope)
//! The witness COMPONENT geometry is frozen and reused byte-for-byte from the
//! production encoders (BootEpochStore v1 40 B header, SecurityStateStore v2
//! 248 B header, SnapshotRequestStore 16 x 128 B watermark rows). The outer
//! EXPORT-RECORD FRAMING (magic [`WITNESS_MAGIC`], version, length, reserved
//! words, record CRC placement) and the 64 B [`SlotContinuity`] cell layout are
//! CANDIDATE bytes introduced by this module and are explicitly **D7-pending**:
//! they are not ratified by the signed manifest and this module does NOT declare
//! D7 frozen. Production snapshot / unified writable mounts stay closed; the
//! all-zero-payload envelope discipline is unchanged. T6 binds these candidate
//! constants into the SchemaManifest consistency gate.
//!
//! # Fixed little-endian layout ([`WITNESS_BYTES`] = 2944)
//! | offset | len | field | source |
//! |--------|-----|-------|--------|
//! | 0      | 4   | magic u32 = `CYMW` 0x4359_4D57 | candidate framing (D7-pending) |
//! | 4      | 2   | version u16 = 1 | candidate framing |
//! | 6      | 2   | header_len u16 = 32 | candidate framing |
//! | 8      | 8   | record_len u64 = WITNESS_BYTES | candidate framing |
//! | 16     | 4   | reserved u32 = 0 | candidate framing |
//! | 20     | 4   | reserved u32 = 0 | candidate framing |
//! | 24     | 4   | crc32c u32 (whole record, self zeroed) | candidate framing |
//! | 28     | 4   | reserved u32 = 0 | candidate framing |
//! | 32     | 40  | BootEpochStore v1 canonical header | `BootEpochStoreV1::encode()[..40]` |
//! | 72     | 248 | SecurityStateStore v2 canonical header | `SecurityStateStoreV2::encode()[..248]` |
//! | 320    | 8   | protection_generation u64 | witness scalar |
//! | 328    | 8   | live_view_epoch u64 | witness scalar |
//! | 336    | 8   | online_age_ns u64 | witness scalar |
//! | 344    | 8   | snapshot_id_hi u64 | witness scalar |
//! | 352    | 32  | live_tree_digest [u8;32] | witness scalar |
//! | 384    | 2048| 16 x 128 B request watermark rows | `RequestStoreHeader::encode()` rows |
//! | 2432   | 512 | 8 x 64 B slot continuity cells | candidate cell layout (D7-pending) |
//!
//! Each 64 B slot cell: `+0` slot_generation u64, `+8` retained flag u8 (0/1),
//! `+9..16` reserved zero, `+16` snapshot_id u64, `+24` retention_deadline u64,
//! `+32..64` logical_tree_digest [u8;32]; the 48 B payload is all zero when the
//! flag is 0 (a retired free slot keeps its generation, carries no root).
//!
//! # Component encoder reuse vs transcription
//! * Boot / security: the production 4 KiB block encoders are called directly;
//!   only their canonical header prefix (40 B / 248 B) is carried, because both
//!   encoders zero the entire block tail and both decoders reject any non-zero
//!   tail. Decode rebuilds the zero-tailed 4 KiB block and calls the production
//!   decoder, so the carried bytes are byte-identical to production.
//! * Watermarks: `Watermark` has NO standalone public encoder; the public
//!   [`request_store::RequestStoreHeader`] encoder writes the frozen 128 B rows
//!   (magic 0x4359_574D, version 1, len 128, slot u32, client_generation@16,
//!   highest_accepted_seq@24, crc32c@124 — see snapshot_request_store_v1.rs).
//!   This codec reuses that encoder/decoder verbatim. The request-store
//!   envelope (fs_uuid/generation) is SCAFFOLDING only: the witness carries no
//!   request-store generation field, so a fixed scaffold generation
//!   ([`WATERMARK_SCAFFOLD_GENERATION`]) and the witness boot UUID build the
//!   envelope; only the 16 rows are placed on the wire. Decode splices the wire
//!   rows back into a scaffold page, recomputes the envelope CRC and runs the
//!   production `RequestStoreHeader::decode` as the cross-check.
//! * Slot continuity: no production encoder exists (the witness struct is an
//!   in-memory proof object); the 64 B cell layout above is transcribed here as
//!   a D7-pending candidate and validated structurally on decode.
//!
//! # Validation
//! `MigrationWitness::validate` is private. This module mirrors its public
//! structural rules in [`check_public_invariants`] (cited below) and relies on
//! the component codecs for boot/security/request structural validation. The
//! authoritative full `validate()` still runs inside
//! [`check_migration_continuity`](crate::security::file_media_unified_v1::check_migration_continuity);
//! decode re-checks the public invariants so a
//! malformed record never materializes a witness that the gate would reject.

use super::Error;
use super::boot_epoch_v1::BootEpochStoreV1;
use super::file_index_v0199::{SECURITY_HEADER, SecurityStateStoreV2};
use super::file_media_unified_v1::{
    MigrationWitness, RetainedSnapshot, SNAPSHOT_SLOTS, SlotContinuity, request_store,
};
use super::file_media_v0199::{SUPER_BYTES, crc32c_zeroed};
use super::snapshot_service_v4::PRINCIPALS;

// ---------------------------------------------------------------------------
// Candidate framing constants (D7-pending; the CYX magic family is 0x4359_XXXX).
// 0x4359_4D57 ("CYMW") was checked against every existing CYX magic (boot
// 0x43594245, security 0x43595353, watermark 0x4359574D, request record
// 0x43594652, catalog/slot/request/protection envelopes, log seal 0x43594C47,
// ResetProof 0x43595250, ControlRPC 0x43594351/2, legacy v2 0x43594632) and is
// distinct. Provisional until the signed manifest ratifies the export record.
// ---------------------------------------------------------------------------
pub const WITNESS_MAGIC: u32 = 0x4359_4D57;
pub const WITNESS_VERSION: u16 = 1;
pub const WITNESS_HEADER_BYTES: usize = 32;

/// Canonical BootEpochStore v1 header length (boot_epoch_v1.rs `encode`:
/// magic@0, version@4=1, header_len@6=40, uuid@8, boot_epoch@24, crc@32,
/// reserved@36=0; block tail 40..4096 is zero).
const BOOT_HEADER_BYTES: usize = 40;
/// One slot continuity cell (candidate layout, D7-pending).
const SLOT_CONTINUITY_BYTES: usize = 64;
/// Frozen request watermark row length (snapshot_request_store_v1.rs).
const WATERMARK_ROW_BYTES: usize = request_store::WATERMARK_BYTES;
const WATERMARK_REGION_BYTES: usize = PRINCIPALS as usize * WATERMARK_ROW_BYTES;
/// `FIRST_WATERMARK` in snapshot_request_store_v1.rs (private): the watermark
/// rows begin at byte 512 of the 4 KiB request-store page, after the 40 B
/// envelope + 8 x u16 count fields + zero gap.
const REQUEST_WATERMARK_START: usize = 512;
/// Fixed scaffold generation for the request-store envelope used ONLY to drive
/// the production row codec. It is not a witness field and never reaches the
/// decoded [`MigrationWitness`].
const WATERMARK_SCAFFOLD_GENERATION: u64 = 1;

const CRC_OFF: usize = 24;
const BOOT_OFF: usize = WITNESS_HEADER_BYTES;
const SEC_OFF: usize = BOOT_OFF + BOOT_HEADER_BYTES;
const PROT_OFF: usize = SEC_OFF + SECURITY_HEADER;
const LIVE_OFF: usize = PROT_OFF + 8;
const AGE_OFF: usize = LIVE_OFF + 8;
const IDHI_OFF: usize = AGE_OFF + 8;
const DIGEST_OFF: usize = IDHI_OFF + 8;
const WM_OFF: usize = DIGEST_OFF + 32;
const SLOT_OFF: usize = WM_OFF + WATERMARK_REGION_BYTES;

/// Total canonical export-record length: framing 32 + boot 40 + security 248 +
/// scalars 64 + 16 x 128 watermark rows + 8 x 64 slot cells.
pub const WITNESS_BYTES: usize = SLOT_OFF + SNAPSHOT_SLOTS as usize * SLOT_CONTINUITY_BYTES;

const _: () = assert!(BOOT_HEADER_BYTES == 40 && SECURITY_HEADER == 248);
const _: () = assert!(WATERMARK_ROW_BYTES == 128 && WATERMARK_REGION_BYTES == 2048);
const _: () = assert!(SLOT_CONTINUITY_BYTES == 64 && SNAPSHOT_SLOTS == 8 && PRINCIPALS == 16);
const _: () = assert!(WITNESS_BYTES == 32 + 40 + 248 + 64 + 2048 + 512);
const _: () = assert!(WITNESS_BYTES == 2944);
const _: () = assert!(REQUEST_WATERMARK_START + WATERMARK_REGION_BYTES <= SUPER_BYTES);

// ---------------------------------------------------------------------------
// Bounded little-endian helpers (no heap; copied arrays only).
// ---------------------------------------------------------------------------
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn le16(b: &[u8], off: usize) -> Result<u16, Error> {
    let s = b.get(off..off + 2).ok_or(Error::Invalid)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], off: usize) -> Result<u32, Error> {
    let s = b.get(off..off + 4).ok_or(Error::Invalid)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], off: usize) -> Result<u64, Error> {
    let s = b.get(off..off + 8).ok_or(Error::Invalid)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Mirror of the PUBLIC structural rules of the private
/// `MigrationWitness::validate` (file_media_unified_v1.rs, D4). The component
/// codecs separately enforce boot UUID non-zero, security generation/UUID/
/// config-hash non-zero and the request watermark `client_generation == 0 &&
/// highest_accepted_seq != 0` rule; this function covers the remaining witness
/// invariants. `boot.matches` failure is `Conflict` exactly as in `validate`.
/// The authoritative full `validate()` runs inside `check_migration_continuity`.
fn check_public_invariants(w: &MigrationWitness) -> Result<(), Error> {
    if w.protection_generation == 0
        || w.live_view_epoch == 0
        || w.live_tree_digest == [0; 32]
        || w.request_watermarks
            .iter()
            .any(|mark| mark.client_generation == 0 && mark.highest_accepted_seq != 0)
    {
        return Err(Error::Invalid);
    }
    if !w.boot.matches(&w.security) {
        return Err(Error::Conflict);
    }
    for (index, slot) in w.slots.iter().enumerate() {
        if let Some(retained) = slot.retained {
            if slot.slot_generation == 0
                || retained.snapshot_id == 0
                || retained.snapshot_id > w.snapshot_id_hi
                || retained.logical_tree_digest == [0; 32]
                || w.slots[..index]
                    .iter()
                    .filter_map(|previous| previous.retained)
                    .any(|previous| previous.snapshot_id == retained.snapshot_id)
            {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}

/// Encode a verified migration witness into the canonical offline export
/// record. Rejects any witness that fails the component codecs or the public
/// structural rules (mirroring the private `validate`). Fixed layout, LE, no
/// heap; the returned array is exactly [`WITNESS_BYTES`].
pub fn encode_witness(w: &MigrationWitness) -> Result<[u8; WITNESS_BYTES], Error> {
    // Component validation + canonical bytes (byte-identical to production).
    let boot_block = w.boot.encode()?;
    let security_block = w.security.encode()?;
    check_public_invariants(w)?;

    let mut out = [0u8; WITNESS_BYTES];
    put32(&mut out, 0, WITNESS_MAGIC);
    put16(&mut out, 4, WITNESS_VERSION);
    put16(&mut out, 6, WITNESS_HEADER_BYTES as u16);
    put64(&mut out, 8, WITNESS_BYTES as u64);
    // reserved words 16..24 and 28..32 stay zero; CRC@24 filled last.

    out[BOOT_OFF..BOOT_OFF + BOOT_HEADER_BYTES].copy_from_slice(&boot_block[..BOOT_HEADER_BYTES]);
    out[SEC_OFF..SEC_OFF + SECURITY_HEADER].copy_from_slice(&security_block[..SECURITY_HEADER]);

    put64(&mut out, PROT_OFF, w.protection_generation);
    put64(&mut out, LIVE_OFF, w.live_view_epoch);
    put64(&mut out, AGE_OFF, w.online_age_ns);
    put64(&mut out, IDHI_OFF, w.snapshot_id_hi);
    out[DIGEST_OFF..DIGEST_OFF + 32].copy_from_slice(&w.live_tree_digest);

    // Watermark rows via the production request-store encoder. The envelope is
    // scaffolding (see module docs); only the 16 x 128 B rows are carried.
    let mut page = [0u8; SUPER_BYTES];
    request_store::RequestStoreHeader {
        fs_uuid: w.boot.fs_uuid,
        generation: WATERMARK_SCAFFOLD_GENERATION,
        watermarks: w.request_watermarks,
    }
    .encode(&mut page)?;
    out[WM_OFF..WM_OFF + WATERMARK_REGION_BYTES].copy_from_slice(
        &page[REQUEST_WATERMARK_START..REQUEST_WATERMARK_START + WATERMARK_REGION_BYTES],
    );

    for (index, slot) in w.slots.iter().enumerate() {
        let base = SLOT_OFF + index * SLOT_CONTINUITY_BYTES;
        put64(&mut out, base, slot.slot_generation);
        if let Some(retained) = slot.retained {
            out[base + 8] = 1;
            put64(&mut out, base + 16, retained.snapshot_id);
            put64(&mut out, base + 24, retained.retention_deadline);
            out[base + 32..base + 64].copy_from_slice(&retained.logical_tree_digest);
        }
        // flag 0 leaves the 48 B payload zero (free slot keeps its generation).
    }

    let crc = crc32c_zeroed(&out, CRC_OFF)?;
    put32(&mut out, CRC_OFF, crc);
    Ok(out)
}

/// Decode a canonical offline export record. Validates framing (magic, version,
/// header length, record length, reserved words, record CRC), then the boot /
/// security / watermark component decoders, then the slot cells, then the
/// public witness invariants. Any missing or malformed evidence is rejected;
/// this never grants a writable migration (F06 §9.10: 缺证据 -> RECOVERY_REQUIRED
/// / read-only diagnosis).
pub fn decode_witness(bytes: &[u8]) -> Result<MigrationWitness, Error> {
    if bytes.len() != WITNESS_BYTES {
        return Err(Error::Invalid);
    }
    if le32(bytes, 0)? != WITNESS_MAGIC
        || le16(bytes, 4)? != WITNESS_VERSION
        || usize::from(le16(bytes, 6)?) != WITNESS_HEADER_BYTES
        || le64(bytes, 8)? != WITNESS_BYTES as u64
        || le32(bytes, 16)? != 0
        || le32(bytes, 20)? != 0
        || le32(bytes, 28)? != 0
        || le32(bytes, CRC_OFF)? != crc32c_zeroed(bytes, CRC_OFF)?
    {
        return Err(Error::Invalid);
    }

    // Rebuild the zero-tailed 4 KiB blocks and run the production decoders.
    let mut boot_block = [0u8; SUPER_BYTES];
    boot_block[..BOOT_HEADER_BYTES].copy_from_slice(&bytes[BOOT_OFF..BOOT_OFF + BOOT_HEADER_BYTES]);
    let boot = BootEpochStoreV1::decode(&boot_block)?;

    let mut security_block = [0u8; SUPER_BYTES];
    security_block[..SECURITY_HEADER].copy_from_slice(&bytes[SEC_OFF..SEC_OFF + SECURITY_HEADER]);
    let security = SecurityStateStoreV2::decode(&security_block)?;

    let protection_generation = le64(bytes, PROT_OFF)?;
    let live_view_epoch = le64(bytes, LIVE_OFF)?;
    let online_age_ns = le64(bytes, AGE_OFF)?;
    let snapshot_id_hi = le64(bytes, IDHI_OFF)?;
    let live_tree_digest: [u8; 32] = bytes[DIGEST_OFF..DIGEST_OFF + 32]
        .try_into()
        .map_err(|_| Error::Invalid)?;

    // Cross-check the watermark rows through the production request-store
    // decoder: splice the wire rows into a scaffold page, refresh the envelope
    // CRC (it covers the whole page) and decode.
    let mut page = [0u8; SUPER_BYTES];
    request_store::RequestStoreHeader {
        fs_uuid: boot.fs_uuid,
        generation: WATERMARK_SCAFFOLD_GENERATION,
        watermarks: [request_store::Watermark::EMPTY; PRINCIPALS as usize],
    }
    .encode(&mut page)?;
    page[REQUEST_WATERMARK_START..REQUEST_WATERMARK_START + WATERMARK_REGION_BYTES]
        .copy_from_slice(&bytes[WM_OFF..WM_OFF + WATERMARK_REGION_BYTES]);
    let page_crc = crc32c_zeroed(&page, 32)?;
    put32(&mut page, 32, page_crc);
    let request_watermarks = request_store::RequestStoreHeader::decode(&page)?
        .ok_or(Error::Invalid)?
        .watermarks;

    let mut slots = [SlotContinuity {
        slot_generation: 0,
        retained: None,
    }; SNAPSHOT_SLOTS as usize];
    for (index, slot) in slots.iter_mut().enumerate() {
        let base = SLOT_OFF + index * SLOT_CONTINUITY_BYTES;
        let slot_generation = le64(bytes, base)?;
        if bytes[base + 9..base + 16].iter().any(|&v| v != 0) {
            return Err(Error::Invalid);
        }
        let retained = match bytes[base + 8] {
            0 => {
                if bytes[base + 16..base + 64].iter().any(|&v| v != 0) {
                    return Err(Error::Invalid);
                }
                None
            }
            1 => Some(RetainedSnapshot {
                snapshot_id: le64(bytes, base + 16)?,
                retention_deadline: le64(bytes, base + 24)?,
                logical_tree_digest: bytes[base + 32..base + 64]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            }),
            _ => return Err(Error::Invalid),
        };
        *slot = SlotContinuity {
            slot_generation,
            retained,
        };
    }

    let witness = MigrationWitness {
        boot,
        security,
        protection_generation,
        live_view_epoch,
        online_age_ns,
        live_tree_digest,
        request_watermarks,
        snapshot_id_hi,
        slots,
    };
    check_public_invariants(&witness)?;
    Ok(witness)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::security::file_media_unified_v1::check_migration_continuity;

    /// Valid witness mirroring the production D4 test fixture
    /// (file_media_unified_v1.rs `witness()`).
    fn witness() -> MigrationWitness {
        MigrationWitness {
            boot: BootEpochStoreV1 {
                fs_uuid: [1; 16],
                boot_epoch: 2,
            },
            security: SecurityStateStoreV2 {
                fs_uuid: [1; 16],
                state_generation: 5,
                rule_min_generation: 1,
                security_min_generation: 1,
                key_generation: 2,
                isolated_service_bitmap: 1,
                last_boot_epoch: 2,
                offline_config_generation: 1,
                offline_config_hash: [9; 32],
                service_generations: core::array::from_fn(|index| index as u64 + 1),
            },
            protection_generation: 3,
            live_view_epoch: 4,
            online_age_ns: 20,
            live_tree_digest: [12; 32],
            request_watermarks: core::array::from_fn(|i| request_store::Watermark {
                client_generation: 2,
                highest_accepted_seq: 100 + i as u64,
            }),
            snapshot_id_hi: 9,
            slots: core::array::from_fn(|index| SlotContinuity {
                slot_generation: 1,
                retained: Some(RetainedSnapshot {
                    snapshot_id: index as u64 + 1,
                    retention_deadline: 1000,
                    logical_tree_digest: [index as u8 + 1; 32],
                }),
            }),
        }
    }

    fn roundtrip(w: &MigrationWitness) -> MigrationWitness {
        decode_witness(&encode_witness(w).unwrap()).unwrap()
    }

    /// Recompute the record CRC after a body mutation so structural rejections
    /// are not masked by a CRC mismatch.
    fn reseal(bytes: &mut [u8; WITNESS_BYTES]) {
        put32(bytes, CRC_OFF, 0);
        let crc = crc32c_zeroed(bytes, CRC_OFF).unwrap();
        put32(bytes, CRC_OFF, crc);
    }

    #[test]
    fn roundtrip_identity_preserves_every_field() {
        let w = witness();
        let bytes = encode_witness(&w).unwrap();
        assert_eq!(bytes.len(), WITNESS_BYTES);
        assert_eq!(decode_witness(&bytes).unwrap(), w);
        // Encoding is deterministic.
        assert_eq!(encode_witness(&w).unwrap(), bytes);
        // A free slot roundtrips too (retired slot keeps its generation).
        let mut free = w;
        free.slots[6] = SlotContinuity {
            slot_generation: 9,
            retained: None,
        };
        assert_eq!(roundtrip(&free), free);
    }

    #[test]
    fn component_bytes_are_identical_to_production_encoders() {
        let w = witness();
        let bytes = encode_witness(&w).unwrap();
        // Boot / security headers equal the production block prefixes.
        assert_eq!(
            &bytes[BOOT_OFF..BOOT_OFF + BOOT_HEADER_BYTES],
            &w.boot.encode().unwrap()[..BOOT_HEADER_BYTES]
        );
        assert_eq!(
            &bytes[SEC_OFF..SEC_OFF + SECURITY_HEADER],
            &w.security.encode().unwrap()[..SECURITY_HEADER]
        );
        // Watermark rows equal the production request-store page rows.
        let mut page = [0u8; SUPER_BYTES];
        request_store::RequestStoreHeader {
            fs_uuid: w.boot.fs_uuid,
            generation: WATERMARK_SCAFFOLD_GENERATION,
            watermarks: w.request_watermarks,
        }
        .encode(&mut page)
        .unwrap();
        assert_eq!(
            &bytes[WM_OFF..WM_OFF + WATERMARK_REGION_BYTES],
            &page[REQUEST_WATERMARK_START..REQUEST_WATERMARK_START + WATERMARK_REGION_BYTES]
        );
    }

    #[test]
    fn framing_magic_version_length_and_reserved_are_enforced() {
        let w = witness();
        let good = encode_witness(&w).unwrap();
        for off in [0usize, 4, 6, 8, 16, 20, 28] {
            let mut bad = good;
            bad[off] ^= 0xFF;
            reseal(&mut bad); // isolate the field check from the CRC check
            assert_eq!(decode_witness(&bad), Err(Error::Invalid), "offset {off}");
        }
    }

    #[test]
    fn crc_tamper_is_rejected() {
        let w = witness();
        let good = encode_witness(&w).unwrap();
        // Flip a body byte without resealing -> record CRC mismatch.
        let mut bad = good;
        bad[PROT_OFF] ^= 1;
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
        // Flip the CRC field itself.
        let mut bad = good;
        bad[CRC_OFF] ^= 1;
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
    }

    #[test]
    fn missing_evidence_is_rejected() {
        let w = witness();
        let good = encode_witness(&w).unwrap();
        // Truncated / oversized records.
        assert_eq!(
            decode_witness(&good[..WITNESS_BYTES - 1]),
            Err(Error::Invalid)
        );
        assert_eq!(decode_witness(&good[..1]), Err(Error::Invalid));
        let mut oversized = [0u8; WITNESS_BYTES + 1];
        oversized[..WITNESS_BYTES].copy_from_slice(&good);
        assert_eq!(decode_witness(&oversized), Err(Error::Invalid));
        // An all-zero record carries no evidence (bad magic + CRC).
        assert_eq!(decode_witness(&[0u8; WITNESS_BYTES]), Err(Error::Invalid));
    }

    #[test]
    fn boot_epoch_regression_conflicts() {
        let old = witness();
        let mut bad = witness();
        bad.boot.boot_epoch -= 1;
        bad.security.last_boot_epoch = bad.boot.boot_epoch;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn security_generation_rollback_conflicts() {
        let old = witness();
        let mutations: [fn(&mut MigrationWitness); 4] = [
            |w| w.security.state_generation -= 1,
            |w| w.security.rule_min_generation -= 1,
            |w| w.security.security_min_generation -= 1,
            |w| w.security.key_generation -= 1,
        ];
        for mutate in mutations {
            let mut bad = witness();
            mutate(&mut bad);
            assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
            assert_eq!(
                check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
                Err(Error::Conflict)
            );
        }
        // Each of the 16 service generations is individually monotonic.
        for index in 0..old.security.service_generations.len() {
            let mut bad = witness();
            bad.security.state_generation += 1;
            bad.security.service_generations[index] -= 1;
            assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
            assert_eq!(
                check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
                Err(Error::Conflict)
            );
        }
    }

    #[test]
    fn protection_live_view_and_age_regressions_conflict() {
        let old = witness();
        let mutations: [fn(&mut MigrationWitness); 3] = [
            |w| w.protection_generation -= 1,
            |w| w.live_view_epoch -= 1,
            |w| w.online_age_ns -= 1,
        ];
        for mutate in mutations {
            let mut bad = witness();
            mutate(&mut bad);
            assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
            assert_eq!(
                check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
                Err(Error::Conflict)
            );
        }
    }

    #[test]
    fn every_request_watermark_regression_conflicts() {
        let old = witness();
        for index in 0..PRINCIPALS as usize {
            // client_generation regression (2 -> 1 stays structurally valid).
            let mut bad = witness();
            bad.request_watermarks[index].client_generation -= 1;
            assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
            assert_eq!(
                check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
                Err(Error::Conflict)
            );
            // highest_accepted_seq regression.
            let mut bad = witness();
            bad.request_watermarks[index].highest_accepted_seq -= 1;
            assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
            assert_eq!(
                check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
                Err(Error::Conflict)
            );
        }
    }

    #[test]
    fn snapshot_id_hi_regression_conflicts() {
        let old = witness();
        let mut bad = witness();
        bad.snapshot_id_hi -= 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn slot_generation_regression_and_retained_vanish_conflict() {
        // Slot generation regression on a retired free slot (a retained slot at
        // generation 0 would be structurally Invalid, not a monotonicity Conflict).
        let mut old = witness();
        old.slots[6] = SlotContinuity {
            slot_generation: 9,
            retained: None,
        };
        let mut bad = old;
        bad.slots[6].slot_generation -= 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
        // An in-use (retained) slot may not become empty.
        let old = witness();
        let mut bad = witness();
        bad.slots[3].retained = None;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn retention_deadline_shortening_and_generation_advance_conflict() {
        let old = witness();
        // Same-generation retention deadline shortening.
        let mut bad = witness();
        bad.slots[3].retained.as_mut().unwrap().retention_deadline -= 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
        // Generation advance while keeping a retained root: the generation is
        // part of the retained snapshot key, so the deadline cannot rescue it.
        let mut bad = witness();
        bad.slots[3].slot_generation += 1;
        bad.slots[3].retained.as_mut().unwrap().retention_deadline += 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
        // Age advance shrinks remaining retention unless every deadline grows.
        let mut bad = witness();
        bad.online_age_ns += 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        for slot in &mut bad.slots {
            slot.retained.as_mut().unwrap().retention_deadline += 1;
        }
        assert_eq!(check_migration_continuity(&old, &bad), Ok(()));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Ok(())
        );
    }

    #[test]
    fn live_tree_digest_change_and_fs_uuid_mismatch_conflict() {
        let old = witness();
        let mut bad = witness();
        bad.live_tree_digest[0] ^= 1;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
        // FS UUID must be identical across the migration.
        let mut bad = witness();
        bad.boot.fs_uuid = [2; 16];
        bad.security.fs_uuid = bad.boot.fs_uuid;
        assert_eq!(check_migration_continuity(&old, &bad), Err(Error::Conflict));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&bad)),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn encode_rejects_structurally_invalid_witnesses() {
        let base = witness();
        // protection_generation / live_view_epoch / live_tree_digest non-zero,
        // watermark binding, and retained-slot structural rules (mirror validate).
        let mutations: [fn(&mut MigrationWitness); 8] = [
            |w| w.protection_generation = 0,
            |w| w.live_view_epoch = 0,
            |w| w.live_tree_digest = [0; 32],
            |w| {
                w.request_watermarks[0] = request_store::Watermark {
                    client_generation: 0,
                    highest_accepted_seq: 5,
                }
            },
            |w| w.slots[0].slot_generation = 0,
            |w| w.slots[0].retained.as_mut().unwrap().snapshot_id = 0,
            |w| w.slots[0].retained.as_mut().unwrap().logical_tree_digest = [0; 32],
            |w| w.slots[1].retained.as_mut().unwrap().snapshot_id = 1, // duplicate of slot 0
        ];
        for mutate in mutations {
            let mut bad = base;
            mutate(&mut bad);
            assert_eq!(encode_witness(&bad), Err(Error::Invalid));
        }
        // snapshot_id above the high-water mark.
        let mut bad = base;
        bad.slots[0].retained.as_mut().unwrap().snapshot_id = base.snapshot_id_hi + 1;
        assert_eq!(encode_witness(&bad), Err(Error::Invalid));
        // boot/security binding mismatch is Conflict (mirrors validate).
        let mut bad = base;
        bad.boot.boot_epoch = 3; // security.last_boot_epoch stays 2
        assert_eq!(encode_witness(&bad), Err(Error::Conflict));
        // Zero UUID is rejected by the component codecs.
        let mut bad = base;
        bad.boot.fs_uuid = [0; 16];
        bad.security.fs_uuid = [0; 16];
        assert!(encode_witness(&bad).is_err());
    }

    #[test]
    fn decode_rejects_structurally_invalid_payloads() {
        let w = witness();
        let good = encode_witness(&w).unwrap();
        // Retained flag must be 0 or 1.
        let mut bad = good;
        bad[SLOT_OFF + 8] = 2;
        reseal(&mut bad);
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
        // Slot reserved bytes must be zero.
        let mut bad = good;
        bad[SLOT_OFF + 9] = 1;
        reseal(&mut bad);
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
        // A free slot must carry an all-zero payload.
        let mut free = w;
        free.slots[6] = SlotContinuity {
            slot_generation: 9,
            retained: None,
        };
        let mut bad = encode_witness(&free).unwrap();
        bad[SLOT_OFF + 6 * SLOT_CONTINUITY_BYTES + 16] = 1;
        reseal(&mut bad);
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
        // protection_generation zero in the body (CRC refreshed).
        let mut bad = good;
        put64(&mut bad, PROT_OFF, 0);
        reseal(&mut bad);
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
        // A tampered watermark row fails the production row CRC cross-check.
        let mut bad = good;
        bad[WM_OFF + 16] ^= 1; // client_generation byte of row 0
        reseal(&mut bad);
        assert_eq!(decode_witness(&bad), Err(Error::Invalid));
    }

    #[test]
    fn continuity_verdict_survives_wire_roundtrip() {
        let old = witness();
        let old_wire = roundtrip(&old);
        // Accepted extension stays accepted through the wire.
        let mut new = witness();
        new.boot.boot_epoch += 1;
        new.security.last_boot_epoch = new.boot.boot_epoch;
        new.security.state_generation += 1;
        new.protection_generation += 1;
        new.request_watermarks[0].highest_accepted_seq += 10;
        new.security.service_generations[0] += 1;
        new.slots[0].retained.as_mut().unwrap().retention_deadline += 60;
        assert_eq!(check_migration_continuity(&old, &new), Ok(()));
        assert_eq!(
            check_migration_continuity(&old_wire, &roundtrip(&new)),
            Ok(())
        );
        // A broad set of mutations: the decoded verdict equals the original.
        let mutations: [fn(&mut MigrationWitness); 6] = [
            |w| w.protection_generation -= 1,
            |w| w.live_view_epoch -= 1,
            |w| w.snapshot_id_hi -= 1,
            |w| w.live_tree_digest[0] ^= 1,
            |w| w.slots[3].retained = None,
            |w| w.request_watermarks[7].highest_accepted_seq -= 1,
        ];
        for mutate in mutations {
            let mut bad = witness();
            mutate(&mut bad);
            let direct = check_migration_continuity(&old, &bad);
            let wired = check_migration_continuity(&old_wire, &roundtrip(&bad));
            assert_eq!(direct, wired);
            assert_eq!(direct, Err(Error::Conflict));
        }
    }

    #[test]
    fn self_continuity_and_free_slot_retirement_roundtrip() {
        let w = witness();
        assert_eq!(check_migration_continuity(&w, &w), Ok(()));
        assert_eq!(
            check_migration_continuity(&roundtrip(&w), &roundtrip(&w)),
            Ok(())
        );
        // Retiring a free slot without reusing identity stays accepted.
        let mut old = witness();
        old.slots[6] = SlotContinuity {
            slot_generation: 9,
            retained: None,
        };
        let mut new = old;
        new.snapshot_id_hi += 1;
        new.slots[6].slot_generation += 1;
        new.slots[6].retained = Some(RetainedSnapshot {
            snapshot_id: new.snapshot_id_hi,
            retention_deadline: 1234,
            logical_tree_digest: [7; 32],
        });
        assert_eq!(check_migration_continuity(&old, &new), Ok(()));
        assert_eq!(
            check_migration_continuity(&roundtrip(&old), &roundtrip(&new)),
            Ok(())
        );
    }
}
