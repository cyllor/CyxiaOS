//! Machine SchemaManifest registry and version-consistency gate.
//!
//! WHY (SAD-00 §1.3): version names are governed by the SchemaManifest, not
//! by prose or global aliases. The manifest binds each schema's canonical
//! spec bytes to a SHA-256 digest; a semantic or byte incompatibility MUST
//! produce an INDEPENDENT version bump. Re-registering the same name+version
//! with a different digest is therefore rejected, while an identical retry is
//! idempotent — the same key/digest discipline F12 §7.5.3 applies to
//! protected version registration (versions are registered by the trusted
//! authority, never filled in by a model, and a mismatch is refused rather
//! than silently resolved).
//!
//! WHY bind production constants: a design table that is never re-checked
//! against the implementation drifts silently. `v0301_inventory()` imports
//! the REAL production codec constants (`ADVICE_MAGIC`, `DECISION_BYTES`,
//! `SNAP_*_MAGIC`, ...) and a `const` block pins them to the design values,
//! so any production drift breaks compilation instead of quietly changing
//! the frozen inventory.
//!
//! HONESTY — building this infrastructure does NOT declare G1 frozen:
//! * The design remains DRAFT / G1 NOT_READY. `SchemaStatus::Locked` means
//!   the design bytes are pinned in the cited sections AND bound to the
//!   production codec; it is not a G1 freeze verdict.
//! * `SecurityBrainModelManifest` v2 carries `SchemaStatus::Provisional`:
//!   its magic `0x4359534D` is NOT design-pinned (the production module
//!   `security_brain_config_v2` documents it as provisional pending G1).
//! * Entries whose `spec_digest` is a STRUCTURAL descriptor (name/version/
//!   len/magic, domain `CYX/SCHEMA-STRUCT/v1`) do not yet carry a full
//!   field-level spec digest; that coverage is G1-pending and is listed per
//!   entry below. Field-table digests (domain `CYX/SCHEMA-SPEC/v1`) encode
//!   the design byte tables of F11 §6.1 / §2.2.3 / §13.1.
//! * Magics that production keeps PRIVATE or inline (TrialPermit/TrialTemplate,
//!   ControlRPC request/reply, ApplyWork, CapRecord, BootEpochStore,
//!   SecurityAudit, SnapshotReply) cannot be imported; they are transcribed
//!   as cited literals. Drift there is caught by the S4/S5/S6 golden-vector
//!   lanes, not at compile time. This gap is deliberate and documented.
//! * SAD-00 §1.3 also names FeatureSchema v3, ActionSchema v2, RewardSchema
//!   v2 and LearningConfig v2; their byte tables live in the model package
//!   (control-model / prototype) and are registered by the G1 model-manifest
//!   lane, not here. Open gap, not a coverage claim.
//!
//! Error convention (matches sibling `permission_matrix.rs`): the fixed
//! error type `crate::control_plane::Error` has no `Conflict` variant.
//! A same-name+version digest conflict returns `Error::Invalid`; capacity
//! and buffer overflow return `Error::Exhausted`.
//!
//! No heap allocation: bounded arrays only (`CAPACITY` entries), inherited
//! `#![forbid(unsafe_code)]`, host-testable mechanism evidence.

#![forbid(unsafe_code)]

use crate::control_plane::{
    Error,
    advice_disposition_v1::{DISPOSITION_BYTES, DISPOSITION_MAGIC, DISPOSITION_VERSION},
    advice_envelope_v1::{ADVICE_BYTES, ADVICE_MAGIC, ADVICE_VERSION},
    apply_report_v1::APPLY_HEADER_BYTES,
    apply_work_v1::HEADER_BYTES as WORK_HEADER_BYTES,
    control_rpc_v1::{FRAME_BYTES as RPC_FRAME_BYTES, HEADER_BYTES as RPC_HEADER_BYTES},
    decision_record_v3::{DECISION_BYTES, DECISION_MAGIC, DECISION_VERSION},
    plan_wire_v2::{
        MAX_PLAN_BYTES, PLAN_HEADER_BYTES, PLAN_MAGIC, PLAN_VERSION, POLICY_ENVELOPE_BYTES,
        POLICY_MAGIC, POLICY_VERSION,
    },
    rule_profile_v2::{
        ENTRY as RULE_ENTRY, HEADER as RULE_HEADER, PREDICATE as RULE_PREDICATE, RULE_MAGIC,
        RULE_VERSION, VALUE as RULE_VALUE,
    },
    security_brain_config_v2::{CONFIG_BYTES, CONFIG_MAGIC, MANIFEST_BYTES, MANIFEST_MAGIC},
    security_finding::{
        FINDING_BYTES, FINDING_DISPOSITION_BYTES, FINDING_DISPOSITION_MAGIC, FINDING_MAGIC,
        FINDING_VERSION,
    },
    trial_permit_v1::BYTES as PERMIT_BYTES,
};
use crate::security::{
    cap_record_v3::RECORD_BYTES as CAP_RECORD_BYTES,
    file_auth_v3::{
        ADMIT_REPLY_BYTES, ADMIT_REPLY_MAGIC, ADMIT_REPLY_VERSION, ADMIT_REQUEST_BYTES,
        ADMIT_REQUEST_MAGIC, ADMIT_REQUEST_VERSION, COMPLETE_REPLY_BYTES, COMPLETE_REQUEST_BYTES,
        COMPLETE_REQUEST_MAGIC, COMPLETE_REQUEST_VERSION,
    },
    file_index_v0199::{
        BLOCK_BYTES, INDEX_HEADER, INDEX_MAGIC, INDEX_VERSION, SECURITY_HEADER, SECURITY_MAGIC,
        SECURITY_VERSION,
    },
    file_media_unified_v1::{
        ENVELOPE_BYTES, ENVELOPE_VERSION, SNAP_CATALOG_MAGIC, SNAP_PROTECTION_MAGIC,
        SNAP_REQUEST_MAGIC, SNAP_SLOT_MAGIC,
    },
    file_media_v0199::{
        RECEIPT_BYTES, RECEIPT_MAGIC, RECEIPT_VERSION, SUPER_BYTES, SUPER_MAGIC, SUPER_VERSION,
    },
    file_service_v4::{
        REPLY_HEADER, REPLY_MAGIC, REPLY_VERSION, REQUEST_HEADER, REQUEST_MAGIC, REQUEST_VERSION,
    },
    recovery_proof_v2::{RECOVERY_PROOF_BYTES, RECOVERY_PROOF_MAGIC, RECOVERY_PROOF_VERSION},
};
use cyxia_control_model::native_v0199::SNAPSHOT_BYTES;
use sha2::{Digest, Sha256};

/// Governance status of one registered schema (SAD-00 §1.3, plan
/// `schema-abi-freeze.md`): `Locked` = design bytes pinned in the cited
/// design sections and bound to the production codec; `Provisional` =
/// at least one design byte is still G1-pending (documented per entry).
/// Neither variant is a G1 freeze declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaStatus {
    Locked,
    Provisional,
}

/// One frozen schema identity. `wire_len == 0` marks a variable-length
/// object (fixed header + payload, or block grammar); `magic == 0` marks a
/// schema whose production frame carries no magic word (ApplyReport v1,
/// FileAuth COMPLETE reply v1). `spec_digest` binds the canonical spec
/// bytes: either a field-table digest or a documented structural descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaEntry {
    pub name: &'static str,
    pub version: u16,
    pub wire_len: u16,
    pub magic: u32,
    pub spec_digest: [u8; 32],
    pub status: SchemaStatus,
}

/// Field value classes for the deterministic spec descriptor. Tag values
/// are part of the digest encoding (see [`spec_digest`]); they are frozen
/// by this module and must not be renumbered without a version bump of the
/// descriptor domain itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    U8,
    U16,
    U32,
    U64,
    I16,
    I32,
    Bytes,
    Reserved,
}

/// One field of a design byte table: byte `offset`, byte `size`, value
/// `kind`, and the design field `name`. Tables are supplied in design
/// (offset-ascending) order; the encoding preserves that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    pub offset: u16,
    pub size: u16,
    pub kind: FieldKind,
    pub name: &'static str,
}

/// Bounded registry capacity. The v0301 inventory registers 35 entries;
/// 64 leaves headroom for independent version bumps without heap growth.
pub const CAPACITY: usize = 64;

const MANIFEST_DOMAIN: &[u8] = b"CYX/SCHEMA-MANIFEST/v1";
const SPEC_DOMAIN: &[u8] = b"CYX/SCHEMA-SPEC/v1";
const STRUCT_DOMAIN: &[u8] = b"CYX/SCHEMA-STRUCT/v1";

const fn kind_tag(kind: FieldKind) -> u8 {
    match kind {
        FieldKind::U8 => 1,
        FieldKind::U16 => 2,
        FieldKind::U32 => 3,
        FieldKind::U64 => 4,
        FieldKind::I16 => 5,
        FieldKind::I32 => 6,
        FieldKind::Bytes => 7,
        FieldKind::Reserved => 8,
    }
}

const fn status_tag(status: SchemaStatus) -> u8 {
    match status {
        SchemaStatus::Locked => 0,
        SchemaStatus::Provisional => 1,
    }
}

/// Deterministic SHA-256 over a field-table descriptor.
///
/// Encoding (all integers little-endian, no padding):
/// 1. domain separator `CYX/SCHEMA-SPEC/v1` (18 bytes);
/// 2. field count `u16`;
/// 3. per field, IN THE ORDER GIVEN: `offset:u16`, `size:u16`,
///    `kind_tag:u8` (U8=1, U16=2, U32=3, U64=4, I16=5, I32=6, Bytes=7,
///    Reserved=8), `name_len:u16`, name bytes (ASCII).
///
/// Determinism means: the same table always yields the same digest. The
/// encoding is order-sensitive by design — callers must supply the design
/// table in its canonical offset-ascending order (all inventory tables do).
/// The function encodes; it does not validate layout semantics (overlap,
/// gaps, enum rules remain with the codec and the S4/S5 vector lanes).
pub fn spec_digest(fields: &[FieldSpec]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SPEC_DOMAIN);
    h.update(&(fields.len() as u16).to_le_bytes());
    for f in fields {
        h.update(&f.offset.to_le_bytes());
        h.update(&f.size.to_le_bytes());
        h.update(&[kind_tag(f.kind)]);
        h.update(&(f.name.len() as u16).to_le_bytes());
        h.update(f.name.as_bytes());
    }
    h.finalize().into()
}

/// Structural descriptor digest for entries WITHOUT a full field table.
///
/// Encoding: domain `CYX/SCHEMA-STRUCT/v1` (20 bytes), `name_len:u16`,
/// name bytes, `version:u16`, `wire_len:u16`, `magic:u32` (all LE).
/// The distinct domain guarantees a structural digest can never collide
/// with a field-table digest. HONEST GAP: for these entries the full
/// field-level spec digest is G1-pending; the structural descriptor binds
/// identity (name/version/len/magic) only, not the byte layout.
fn structural_digest(name: &str, version: u16, wire_len: u16, magic: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STRUCT_DOMAIN);
    h.update(&(name.len() as u16).to_le_bytes());
    h.update(name.as_bytes());
    h.update(&version.to_le_bytes());
    h.update(&wire_len.to_le_bytes());
    h.update(&magic.to_le_bytes());
    h.finalize().into()
}

const EMPTY: SchemaEntry = SchemaEntry {
    name: "",
    version: 0,
    wire_len: 0,
    magic: 0,
    spec_digest: [0; 32],
    status: SchemaStatus::Locked,
};

/// Bounded SchemaManifest registry (SAD-00 §1.3). Entries occupy the
/// compact prefix `entries[..len]`; there is no removal API, so the
/// invariant holds by construction and no `Option`/unwrap is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaManifest {
    entries: [SchemaEntry; CAPACITY],
    len: usize,
}

impl SchemaManifest {
    pub fn new() -> Self {
        Self {
            entries: [EMPTY; CAPACITY],
            len: 0,
        }
    }

    /// Register one schema identity.
    ///
    /// Version-consistency gate (SAD-00 §1.3 / F12 §7.5.3):
    /// * same name+version, DIFFERENT `spec_digest` → `Err(Error::Invalid)`.
    ///   The frozen binding cannot be rewritten in place; semantic or byte
    ///   incompatibility requires an INDEPENDENT version bump. (The fixed
    ///   `control_plane::Error` enum has no `Conflict` variant; `Invalid` is
    ///   the sibling-module convention for a refused validation.)
    /// * same name+version, SAME digest → idempotent `Ok(())`; the first
    ///   registration is retained unchanged.
    /// * new name+version → appended while capacity remains; a full
    ///   registry returns `Err(Error::Exhausted)`.
    /// * an empty name is refused (`Err(Error::Invalid)`).
    pub fn register(&mut self, e: SchemaEntry) -> Result<(), Error> {
        if e.name.is_empty() {
            return Err(Error::Invalid);
        }
        for slot in &self.entries[..self.len] {
            if slot.name == e.name && slot.version == e.version {
                return if slot.spec_digest == e.spec_digest {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                };
            }
        }
        if self.len == CAPACITY {
            return Err(Error::Exhausted);
        }
        self.entries[self.len] = e;
        self.len += 1;
        Ok(())
    }

    pub fn lookup(&self, name: &str, version: u16) -> Option<&SchemaEntry> {
        self.entries[..self.len]
            .iter()
            .find(|e| e.name == name && e.version == version)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Deterministic canonical serialization, entries sorted by
    /// `(name, version)` (byte-lexicographic name order, then ascending
    /// version), independent of registration order.
    ///
    /// Encoding (all integers little-endian):
    /// 1. domain separator `CYX/SCHEMA-MANIFEST/v1` (22 bytes);
    /// 2. entry count `u16`;
    /// 3. per entry: `name_len:u16`, name bytes, `version:u16`,
    ///    `wire_len:u16`, `magic:u32`, `spec_digest` (32 bytes),
    ///    `status:u8` (Locked=0, Provisional=1).
    ///
    /// `out` smaller than the encoded length → `Err(Error::Exhausted)`
    /// (nothing is written); otherwise returns the number of bytes written.
    pub fn canonical_bytes(&self, out: &mut [u8]) -> Result<usize, Error> {
        let need = self.canonical_len();
        if out.len() < need {
            return Err(Error::Exhausted);
        }
        let mut at = 0usize;
        self.emit(|chunk| {
            out[at..at + chunk.len()].copy_from_slice(chunk);
            at += chunk.len();
        });
        debug_assert_eq!(at, need);
        Ok(at)
    }

    /// SHA-256 over EXACTLY the [`SchemaManifest::canonical_bytes`] stream
    /// (same domain, same ordering, same field encoding). Because both
    /// share one emitter, the digest can never drift from the bytes.
    pub fn manifest_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        self.emit(|chunk| h.update(chunk));
        h.finalize().into()
    }

    fn canonical_len(&self) -> usize {
        let mut n = MANIFEST_DOMAIN.len() + 2;
        for e in &self.entries[..self.len] {
            // name_len + name + version + wire_len + magic + digest + status
            n += 2 + e.name.len() + 2 + 2 + 4 + 32 + 1;
        }
        n
    }

    /// Indices of `entries[..len]` insertion-sorted by `(name, version)`.
    /// Bounded stack array; no heap. Keys are unique by `register`, so the
    /// order is total and stable.
    fn order(&self) -> [usize; CAPACITY] {
        let mut idx = [0usize; CAPACITY];
        for (i, slot) in idx.iter_mut().enumerate().take(self.len) {
            *slot = i;
        }
        for i in 1..self.len {
            let key = idx[i];
            let cur = self.entries[key];
            let mut j = i;
            while j > 0 {
                let prev = self.entries[idx[j - 1]];
                if (prev.name, prev.version) <= (cur.name, cur.version) {
                    break;
                }
                idx[j] = idx[j - 1];
                j -= 1;
            }
            idx[j] = key;
        }
        idx
    }

    /// Single shared emitter for `canonical_bytes` and `manifest_digest`.
    fn emit(&self, mut sink: impl FnMut(&[u8])) {
        sink(MANIFEST_DOMAIN);
        sink(&(self.len as u16).to_le_bytes());
        let idx = self.order();
        for &i in idx.iter().take(self.len) {
            let e = &self.entries[i];
            sink(&(e.name.len() as u16).to_le_bytes());
            sink(e.name.as_bytes());
            sink(&e.version.to_le_bytes());
            sink(&e.wire_len.to_le_bytes());
            sink(&e.magic.to_le_bytes());
            sink(&e.spec_digest);
            sink(&[status_tag(e.status)]);
        }
    }
}

impl Default for SchemaManifest {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Design field tables (F11 §6.1 / §2.2.3 / §13.1). Offsets/sizes transcribed
// from the design byte tables and spot-verified against the production
// decoders. `order_u16x32` is the 32-entry u16 candidate order array,
// encoded as 64 raw bytes (FieldKind has no array variant; the name carries
// the element type). Reserved regions use FieldKind::Reserved.
// ---------------------------------------------------------------------------

const fn f(offset: u16, size: u16, kind: FieldKind, name: &'static str) -> FieldSpec {
    FieldSpec {
        offset,
        size,
        kind,
        name,
    }
}

/// AdviceEnvelope v1, 152 B (F11 §6.1).
const ADVICE_ENVELOPE_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "abi"),
    f(6, 2, FieldKind::U16, "header_len"),
    f(8, 8, FieldKind::U64, "advisor_epoch"),
    f(16, 8, FieldKind::U64, "advice_seq"),
    f(24, 8, FieldKind::U64, "snapshot_seq"),
    f(32, 8, FieldKind::U64, "target_id"),
    f(40, 8, FieldKind::U64, "target_generation"),
    f(48, 8, FieldKind::U64, "ledger_generation"),
    f(56, 8, FieldKind::U64, "core_generation"),
    f(64, 8, FieldKind::U64, "expires_local_ns"),
    f(72, 8, FieldKind::U64, "active_model_generation"),
    f(80, 2, FieldKind::U16, "domain_id"),
    f(82, 2, FieldKind::U16, "action_kind"),
    f(84, 2, FieldKind::U16, "recommended_index"),
    f(86, 2, FieldKind::U16, "candidate_count"),
    f(88, 32, FieldKind::Bytes, "model_hash"),
    f(120, 32, FieldKind::Bytes, "candidate_set_hash"),
];

/// AdviceDisposition v1, 240 B (F11 §6.1 table).
const ADVICE_DISPOSITION_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "record_len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "advisor_epoch"),
    f(24, 8, FieldKind::U64, "advice_seq"),
    f(32, 8, FieldKind::U64, "snapshot_seq"),
    f(40, 8, FieldKind::U64, "controller_epoch"),
    f(48, 8, FieldKind::U64, "decision_seq"),
    f(56, 8, FieldKind::U64, "target_id"),
    f(64, 8, FieldKind::U64, "target_generation"),
    f(72, 8, FieldKind::U64, "model_generation"),
    f(80, 8, FieldKind::U64, "processed_ns"),
    f(88, 2, FieldKind::U16, "domain_id"),
    f(90, 2, FieldKind::U16, "action_kind"),
    f(92, 2, FieldKind::U16, "state"),
    f(94, 2, FieldKind::U16, "reason_code"),
    f(96, 4, FieldKind::U32, "allowed_mask"),
    f(100, 2, FieldKind::U16, "fallback_index"),
    f(102, 2, FieldKind::U16, "recommended_index"),
    f(104, 2, FieldKind::U16, "selected_index"),
    f(106, 2, FieldKind::U16, "choice_policy"),
    f(108, 4, FieldKind::Reserved, "reserved"),
    f(112, 32, FieldKind::Bytes, "candidate_set_hash"),
    f(144, 32, FieldKind::Bytes, "advice_digest"),
    f(176, 32, FieldKind::Bytes, "decision_digest"),
    f(208, 32, FieldKind::Bytes, "rules_hash"),
];

/// DecisionRecord v3, 256 B (F11 §6.1 fixed-layout table).
const DECISION_RECORD_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "record_len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "controller_epoch"),
    f(24, 8, FieldKind::U64, "decision_seq"),
    f(32, 8, FieldKind::U64, "plan_seq"),
    f(40, 8, FieldKind::U64, "snapshot_seq"),
    f(48, 8, FieldKind::U64, "target_id"),
    f(56, 8, FieldKind::U64, "target_generation"),
    f(64, 8, FieldKind::U64, "ledger_generation"),
    f(72, 8, FieldKind::U64, "core_generation"),
    f(80, 8, FieldKind::U64, "rules_generation"),
    f(88, 4, FieldKind::U32, "rule_id"),
    f(92, 2, FieldKind::U16, "action_index"),
    f(94, 2, FieldKind::U16, "domain_id"),
    f(96, 2, FieldKind::U16, "action_kind"),
    f(98, 1, FieldKind::U8, "mode"),
    f(99, 1, FieldKind::U8, "source"),
    f(100, 1, FieldKind::U8, "disposition"),
    f(101, 1, FieldKind::U8, "advice_present"),
    f(102, 2, FieldKind::U16, "selected_index"),
    f(104, 2, FieldKind::U16, "recommended_index"),
    f(106, 2, FieldKind::Reserved, "reserved"),
    f(108, 4, FieldKind::U32, "reason_code"),
    f(112, 8, FieldKind::U64, "advisor_epoch"),
    f(120, 8, FieldKind::U64, "advice_seq"),
    f(128, 8, FieldKind::U64, "advice_model_generation"),
    f(136, 8, FieldKind::U64, "trial_permit_id"),
    f(144, 8, FieldKind::U64, "decision_expires_local_ns"),
    f(152, 4, FieldKind::U32, "allowed_mask"),
    f(156, 2, FieldKind::U16, "fallback_index"),
    f(158, 2, FieldKind::U16, "choice_policy"),
    f(160, 32, FieldKind::Bytes, "rules_hash"),
    f(192, 32, FieldKind::Bytes, "plan_digest"),
    f(224, 32, FieldKind::Bytes, "candidate_set_hash"),
];

/// PlanHeader v2, 64 B fixed header (F11 §6.1 table). The plan frame adds
/// action envelopes after this header; the header object itself is 64 B.
const PLAN_HEADER_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "abi"),
    f(6, 2, FieldKind::U16, "header_len"),
    f(8, 4, FieldKind::U32, "total_len"),
    f(12, 2, FieldKind::U16, "action_count"),
    f(14, 2, FieldKind::U16, "flags"),
    f(16, 8, FieldKind::U64, "plan_seq"),
    f(24, 8, FieldKind::U64, "base_plan_version"),
    f(32, 8, FieldKind::U64, "active_model_generation"),
    f(40, 8, FieldKind::U64, "controller_epoch"),
    f(48, 8, FieldKind::U64, "snapshot_seq"),
    f(56, 8, FieldKind::U64, "active_until_local_ns"),
];

/// PolicyEnvelope v2, 144 B fixed header (F11 §6.1 table); the approved
/// payload (<=256 B) is framed separately by `payload_len`.
const POLICY_ENVELOPE_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "abi"),
    f(6, 2, FieldKind::U16, "header_len"),
    f(8, 2, FieldKind::U16, "domain_id"),
    f(10, 2, FieldKind::U16, "action_kind"),
    f(12, 4, FieldKind::U32, "payload_len"),
    f(16, 8, FieldKind::U64, "controller_epoch"),
    f(24, 8, FieldKind::U64, "decision_seq"),
    f(32, 8, FieldKind::U64, "snapshot_seq"),
    f(40, 8, FieldKind::U64, "target_id"),
    f(48, 8, FieldKind::U64, "target_generation"),
    f(56, 8, FieldKind::U64, "ledger_generation"),
    f(64, 8, FieldKind::U64, "core_generation"),
    f(72, 8, FieldKind::U64, "expires_local_ns"),
    f(80, 32, FieldKind::Bytes, "model_hash"),
    f(112, 32, FieldKind::Bytes, "candidate_set_hash"),
];

/// TrialPermit v1 AND TrialTemplate v1, exact 256 B (F11 §2.2.3 table).
/// The template shares the identical layout with magic 0x43595454 and
/// zeroed permit_id/boot_epoch/target_generation/start_ns; the field-table
/// digest binds layout only, so both entries legitimately share it and are
/// distinguished by name + magic.
const TRIAL_PERMIT_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 8, FieldKind::U64, "permit_id"),
    f(16, 8, FieldKind::U64, "boot_epoch"),
    f(24, 8, FieldKind::U64, "rules_generation"),
    f(32, 8, FieldKind::U64, "target_id"),
    f(40, 8, FieldKind::U64, "target_generation"),
    f(48, 8, FieldKind::U64, "start_ns"),
    f(56, 8, FieldKind::U64, "expires_ns"),
    f(64, 4, FieldKind::U32, "rule_id"),
    f(68, 2, FieldKind::U16, "domain_id"),
    f(70, 2, FieldKind::U16, "action_kind"),
    f(72, 2, FieldKind::U16, "order_count"),
    f(74, 2, FieldKind::U16, "flags"),
    f(76, 4, FieldKind::U32, "max_submissions"),
    f(80, 8, FieldKind::U64, "cpu_budget_ns"),
    f(88, 8, FieldKind::U64, "memory_budget_bytes"),
    f(96, 32, FieldKind::Bytes, "rule_hash"),
    f(128, 32, FieldKind::Bytes, "model_hash"),
    f(160, 8, FieldKind::U64, "template_id"),
    f(168, 8, FieldKind::U64, "model_generation"),
    f(176, 64, FieldKind::Bytes, "order_u16x32"),
    f(240, 16, FieldKind::Reserved, "reserved"),
];

/// ControlRPC v1 request header, 48 B (F11 §2.2.3). Digest scope: the
/// fixed header only; the op-specific payloads (12-op table) are separately
/// versioned and their inclusion is G1-pending.
const RPC_REQUEST_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "ver"),
    f(6, 2, FieldKind::U16, "header_len"),
    f(8, 2, FieldKind::U16, "op"),
    f(10, 2, FieldKind::U16, "flags"),
    f(12, 4, FieldKind::U32, "payload_len"),
    f(16, 8, FieldKind::U64, "request_seq"),
    f(24, 8, FieldKind::U64, "ack_seq"),
    f(32, 8, FieldKind::U64, "expected_generation"),
    f(40, 8, FieldKind::U64, "deadline_ns"),
];

/// ControlRPC v1 reply header, 48 B (F11 §2.2.3). Same digest scope note
/// as the request header.
const RPC_REPLY_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "ver"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 2, FieldKind::U16, "op"),
    f(10, 2, FieldKind::U16, "state"),
    f(12, 4, FieldKind::I32, "result"),
    f(16, 8, FieldKind::U64, "request_seq"),
    f(24, 8, FieldKind::U64, "caller_role_generation"),
    f(32, 8, FieldKind::U64, "observed_generation"),
    f(40, 4, FieldKind::U32, "payload_len"),
    f(44, 4, FieldKind::Reserved, "reserved"),
];

/// ApplyWork v1 header, 80 B (F11 §2.2.3). The 24 B PlanKey is encoded as
/// its three u64 components (boot_epoch, controller_epoch, plan_seq),
/// matching production `apply_work_v1`/`apply_report_v1::PlanKey`. Digest
/// scope: fixed header; the canonical action payload (<=256 B) is framed by
/// `action_len` and its inclusion is G1-pending.
const APPLY_WORK_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "ver"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "controller_epoch"),
    f(24, 8, FieldKind::U64, "plan_seq"),
    f(32, 2, FieldKind::U16, "action_index"),
    f(34, 2, FieldKind::U16, "domain_id"),
    f(36, 2, FieldKind::U16, "action_kind"),
    f(38, 2, FieldKind::U16, "flags"),
    f(40, 8, FieldKind::U64, "target_id"),
    f(48, 8, FieldKind::U64, "target_gen"),
    f(56, 8, FieldKind::U64, "executor_gen"),
    f(64, 8, FieldKind::U64, "plan_version"),
    f(72, 4, FieldKind::U32, "action_len"),
    f(76, 4, FieldKind::Reserved, "reserved"),
];

/// ApplyReport v1 header, 96 B, NO magic word. Layout transcribed from the
/// production decoder `apply_report_v1::ApplyReportV1::decode` (SAD-00 §1.3
/// keeps the structure; F11 §2.2.3 fixes the 0x43 receipt entry). A design
/// byte-table citation for this header is G1-pending; the layout is bound
/// to production via APPLY_HEADER_BYTES and the S5 vector lane.
const APPLY_REPORT_FIELDS: &[FieldSpec] = &[
    f(0, 8, FieldKind::U64, "boot_epoch"),
    f(8, 8, FieldKind::U64, "controller_epoch"),
    f(16, 8, FieldKind::U64, "plan_seq"),
    f(24, 2, FieldKind::U16, "action_index"),
    f(26, 2, FieldKind::U16, "domain_id"),
    f(28, 2, FieldKind::U16, "state"),
    f(30, 2, FieldKind::Reserved, "reserved"),
    f(32, 8, FieldKind::U64, "target_id"),
    f(40, 8, FieldKind::U64, "target_generation"),
    f(48, 8, FieldKind::U64, "executor_generation"),
    f(56, 8, FieldKind::U64, "plan_version"),
    f(64, 4, FieldKind::I32, "result"),
    f(68, 4, FieldKind::U32, "action_len"),
    f(72, 8, FieldKind::U64, "completed_ns"),
    f(80, 16, FieldKind::Reserved, "reserved"),
];

/// SecurityFinding v2, 192 B (F11 §13.1 table).
const SECURITY_FINDING_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "ver"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "security_epoch"),
    f(24, 8, FieldKind::U64, "finding_seq"),
    f(32, 8, FieldKind::U64, "snapshot_seq"),
    f(40, 8, FieldKind::U64, "target_id"),
    f(48, 8, FieldKind::U64, "target_gen"),
    f(56, 8, FieldKind::U64, "expires_local_ns"),
    f(64, 2, FieldKind::U16, "kind"),
    f(66, 1, FieldKind::U8, "severity"),
    f(67, 1, FieldKind::U8, "hint"),
    f(68, 2, FieldKind::U16, "evidence_count"),
    f(70, 2, FieldKind::Reserved, "reserved"),
    f(72, 32, FieldKind::Bytes, "evidence_digest"),
    f(104, 32, FieldKind::Bytes, "model_hash"),
    f(136, 32, FieldKind::Bytes, "config_hash"),
    f(168, 2, FieldKind::I16, "score_q8_8"),
    f(170, 22, FieldKind::Reserved, "reserved"),
];

/// FindingDisposition v2, 128 B (F11 §13.1 prose layout).
const FINDING_DISPOSITION_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "ver"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "security_epoch"),
    f(24, 8, FieldKind::U64, "finding_seq"),
    f(32, 8, FieldKind::U64, "snapshot_seq"),
    f(40, 8, FieldKind::U64, "processed_ns"),
    f(48, 2, FieldKind::U16, "state"),
    f(50, 2, FieldKind::U16, "reason_code"),
    f(52, 4, FieldKind::Reserved, "reserved"),
    f(56, 32, FieldKind::Bytes, "model_hash"),
    f(88, 32, FieldKind::Bytes, "finding_digest"),
    f(120, 8, FieldKind::Reserved, "reserved"),
];

/// SecurityBrainConfig v2, 128 B (F11 §13.1 table).
const SECURITY_BRAIN_CONFIG_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 8, FieldKind::U64, "boot_epoch"),
    f(16, 8, FieldKind::U64, "security_epoch"),
    f(24, 2, FieldKind::U16, "cpu_id"),
    f(26, 2, FieldKind::U16, "mode"),
    f(28, 2, FieldKind::U16, "max_findings"),
    f(30, 2, FieldKind::Reserved, "reserved"),
    f(32, 8, FieldKind::U64, "cpu_budget_ns"),
    f(40, 8, FieldKind::U64, "single_ns"),
    f(48, 8, FieldKind::U64, "deadline_ns"),
    f(56, 4, FieldKind::U32, "max_input_bytes"),
    f(60, 4, FieldKind::U32, "max_model_bytes"),
    f(64, 32, FieldKind::Bytes, "security_rule_hash"),
    f(96, 32, FieldKind::Bytes, "model_hash"),
];

/// SecurityBrainModelManifest v2, 192 B (F11 §13.1 table). The LAYOUT is
/// design-described, but the magic 0x4359534D is PROVISIONAL pending G1
/// (see `security_brain_config_v2::MANIFEST_MAGIC` doc); the entry therefore
/// carries SchemaStatus::Provisional.
const SECURITY_BRAIN_MANIFEST_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "len"),
    f(8, 4, FieldKind::U32, "runtime_abi"),
    f(12, 4, FieldKind::U32, "model_bytes"),
    f(16, 32, FieldKind::Bytes, "model_hash"),
    f(48, 32, FieldKind::Bytes, "input_schema_hash"),
    f(80, 32, FieldKind::Bytes, "output_schema_hash"),
    f(112, 32, FieldKind::Bytes, "config_hash"),
    f(144, 32, FieldKind::Bytes, "vector_hash"),
    f(176, 16, FieldKind::Reserved, "reserved"),
];

// ---------------------------------------------------------------------------
// Magics that production keeps private or inline. Transcribed literals with
// citations; NOT compile-time bound (documented honest gap, verified by the
// S4/S5/S6 golden-vector lanes instead).
// ---------------------------------------------------------------------------

/// `trial_permit_v1::PERMIT` is private; F11 §2.2.3 design table pins
/// 0x43595450 and the production decoder checks the same literal.
const TRIAL_PERMIT_MAGIC: u32 = 0x4359_5450;
/// `trial_permit_v1::TEMPLATE` is private; F11 §2.2.3 pins 0x43595454.
const TRIAL_TEMPLATE_MAGIC: u32 = 0x4359_5454;
/// `control_rpc_v1` checks the request magic inline (decode at offset 0);
/// F11 §2.2.3 pins 0x43594351.
const RPC_REQUEST_MAGIC: u32 = 0x4359_4351;
/// `control_rpc_v1` writes the reply magic inline; F11 §2.2.3 pins
/// 0x43594352.
const RPC_REPLY_MAGIC: u32 = 0x4359_4352;
/// `apply_work_v1` checks/writes the magic inline; F11 §2.2.3 pins
/// 0x43594157.
const APPLY_WORK_MAGIC: u32 = 0x4359_4157;
/// `cap_record_v3` checks/writes the magic inline (no pub const); the
/// frozen CapRecord v3 frame uses 0x43594350.
const CAP_RECORD_MAGIC: u32 = 0x4359_4350;
/// `boot_epoch_v1::BootEpochStoreV1::decode/encode` use the magic inline;
/// the frozen §9.6 state block uses 0x43594245.
const BOOT_EPOCH_MAGIC: u32 = 0x4359_4245;
/// SecurityAudit v2 record magic. Encoders: kernel crate
/// `observations/audit_record.rs` (AUDIT_BYTES is pub(super) there, not
/// importable from kernel-core) and `recovery_proof_store::audit_payload`
/// (private). Both write 0x43594155; SAD-00 §1.3 keeps SecurityAudit v2.
const SECURITY_AUDIT_MAGIC: u32 = 0x4359_4155;
/// `cyxia_control_model::native_v0199::MAGIC` is private; SnapshotReply v3
/// uses 0x4359534E (F11 §13.1.1 keeps the v3 layout: 72 B header + 12x16 B
/// entries = 264 B).
const SNAPSHOT_REPLY_MAGIC: u32 = 0x4359_534E;

// ---------------------------------------------------------------------------
// Compile-time binding: production pub constants MUST equal the design
// values. Any drift breaks compilation of this module (and therefore the
// v0301-candidate build) instead of silently rewriting the inventory.
// ---------------------------------------------------------------------------

const _: () = {
    assert!(ADVICE_BYTES == 152 && ADVICE_MAGIC == 0x4359_4131 && ADVICE_VERSION == 1);
    assert!(
        DISPOSITION_BYTES == 240 && DISPOSITION_MAGIC == 0x4359_4144 && DISPOSITION_VERSION == 1
    );
    assert!(DECISION_BYTES == 256 && DECISION_MAGIC == 0x4359_4431 && DECISION_VERSION == 3);
    assert!(PLAN_HEADER_BYTES == 64 && PLAN_MAGIC == 0x4359_4C31 && PLAN_VERSION == 2);
    assert!(POLICY_ENVELOPE_BYTES == 144 && POLICY_MAGIC == 0x4359_5031 && POLICY_VERSION == 2);
    assert!(MAX_PLAN_BYTES == 6464);
    assert!(RULE_MAGIC == 0x4359_5255 && RULE_VERSION == 2);
    assert!(RULE_HEADER == 32 && RULE_ENTRY == 32 && RULE_PREDICATE == 16 && RULE_VALUE == 8);
    assert!(PERMIT_BYTES == 256);
    assert!(RPC_HEADER_BYTES == 48 && RPC_FRAME_BYTES == 512);
    assert!(WORK_HEADER_BYTES == 80);
    assert!(APPLY_HEADER_BYTES == 96);
    assert!(FINDING_BYTES == 192 && FINDING_MAGIC == 0x4359_4644 && FINDING_VERSION == 2);
    assert!(FINDING_DISPOSITION_BYTES == 128 && FINDING_DISPOSITION_MAGIC == 0x4359_4650);
    assert!(CONFIG_BYTES == 128 && CONFIG_MAGIC == 0x4359_5342);
    // Provisional magic: pinned to the CURRENT production value so a G1
    // change forces a deliberate manifest update (and status review).
    assert!(MANIFEST_BYTES == 192 && MANIFEST_MAGIC == 0x4359_534D);
    assert!(SNAPSHOT_BYTES == 264);
    assert!(CAP_RECORD_BYTES == 128);
    assert!(
        RECOVERY_PROOF_BYTES == 256
            && RECOVERY_PROOF_MAGIC == 0x4359_5241
            && RECOVERY_PROOF_VERSION == 2
    );
    assert!(SUPER_BYTES == 4096 && SUPER_MAGIC == 0x4359_4653 && SUPER_VERSION == 1);
    assert!(RECEIPT_BYTES == 192 && RECEIPT_MAGIC == 0x4359_5243 && RECEIPT_VERSION == 4);
    assert!(BLOCK_BYTES == 4096 && INDEX_MAGIC == 0x4359_5349 && INDEX_VERSION == 4);
    assert!(INDEX_HEADER == 64);
    assert!(SECURITY_MAGIC == 0x4359_5353 && SECURITY_VERSION == 2 && SECURITY_HEADER == 248);
    assert!(REQUEST_MAGIC == 0x4359_4651 && REQUEST_VERSION == 4 && REQUEST_HEADER == 32);
    assert!(REPLY_MAGIC == 0x4359_4652 && REPLY_VERSION == 3 && REPLY_HEADER == 128);
    assert!(
        ADMIT_REQUEST_MAGIC == 0x4359_5646
            && ADMIT_REQUEST_VERSION == 3
            && ADMIT_REQUEST_BYTES == 128
    );
    assert!(
        ADMIT_REPLY_MAGIC == 0x4359_5652 && ADMIT_REPLY_VERSION == 3 && ADMIT_REPLY_BYTES == 48
    );
    assert!(
        COMPLETE_REQUEST_MAGIC == 0x4359_4643
            && COMPLETE_REQUEST_VERSION == 1
            && COMPLETE_REQUEST_BYTES == 56
    );
    assert!(COMPLETE_REPLY_BYTES == 8);
    assert!(ENVELOPE_BYTES == 40 && ENVELOPE_VERSION == 1);
    assert!(SNAP_CATALOG_MAGIC == 0x4359_4143 && SNAP_SLOT_MAGIC == 0x4359_4C53);
    assert!(SNAP_REQUEST_MAGIC == 0x4359_5152 && SNAP_PROTECTION_MAGIC == 0x4359_4450);
    // Every wire_len stored in a u16 entry field must fit.
    assert!(SUPER_BYTES <= u16::MAX as usize && BLOCK_BYTES <= u16::MAX as usize);
};

fn field_entry(
    name: &'static str,
    version: u16,
    wire_len: u16,
    magic: u32,
    fields: &[FieldSpec],
) -> SchemaEntry {
    SchemaEntry {
        name,
        version,
        wire_len,
        magic,
        spec_digest: spec_digest(fields),
        status: SchemaStatus::Locked,
    }
}

fn struct_entry(name: &'static str, version: u16, wire_len: u16, magic: u32) -> SchemaEntry {
    SchemaEntry {
        name,
        version,
        wire_len,
        magic,
        spec_digest: structural_digest(name, version, wire_len, magic),
        status: SchemaStatus::Locked,
    }
}

/// The V0.30.1 candidate schema inventory: every production wire schema
/// listed in `plans/schema-abi-freeze.md` (S1), bound to the REAL codec
/// constants. 35 entries; 15 carry design field-table digests, 20 carry
/// documented structural descriptors (full field-level digest G1-pending).
///
/// Per-entry digest scope and gaps:
/// * Field-table (F11 §6.1): AdviceEnvelope, AdviceDisposition,
///   DecisionRecord, PlanHeader, PolicyEnvelope.
/// * Field-table (F11 §2.2.3): TrialPermit, TrialTemplate (shared 256 B
///   table), ControlRpcRequest/Reply (48 B headers only; op payloads
///   G1-pending), ApplyWork (80 B header only; action payload G1-pending).
/// * Field-table (F11 §13.1): SecurityFinding, FindingDisposition,
///   SecurityBrainConfig, SecurityBrainModelManifest (PROVISIONAL magic).
/// * Field-table from the production decoder (design citation G1-pending):
///   ApplyReport (96 B header, no magic).
/// * Structural descriptors (identity only; field-level digest G1-pending):
///   RuleProfile (variable grammar: 32 B set header + 32 B entries + 16 B
///   predicates + 8 B values, all design-pinned in F11 §6.1 and bound via
///   const asserts), SnapshotReply, CapRecord, SecurityAudit, RecoveryProof,
///   BootEpochStore (40 B record core inside the 4096 B §9.6 state block),
///   FileServiceRequest/Reply (32/128 B headers + variable payload),
///   FileAuth ADMIT/COMPLETE quartet, FileIndex, SecurityStateStore,
///   FileMediaSuperblock, FileReceipt, and the four snapshot object
///   envelopes (40 B envelope header inside the 4 KiB first block; object
///   bodies variable).
///
/// Registration is infallible by construction (35 unique static keys,
/// CAPACITY 64); a debug assertion guards that invariant in test builds.
pub fn v0301_inventory() -> SchemaManifest {
    fn put(m: &mut SchemaManifest, e: SchemaEntry) {
        let r = m.register(e);
        debug_assert!(r.is_ok(), "v0301 inventory keys must be unique and bounded");
    }

    let mut m = SchemaManifest::new();

    // ---- control plane: advice / decision / plan (F11 §6.1) ----
    put(
        &mut m,
        field_entry(
            "AdviceEnvelope",
            ADVICE_VERSION,
            ADVICE_BYTES as u16,
            ADVICE_MAGIC,
            ADVICE_ENVELOPE_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "AdviceDisposition",
            DISPOSITION_VERSION,
            DISPOSITION_BYTES as u16,
            DISPOSITION_MAGIC,
            ADVICE_DISPOSITION_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "DecisionRecord",
            DECISION_VERSION,
            DECISION_BYTES as u16,
            DECISION_MAGIC,
            DECISION_RECORD_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "PlanHeader",
            PLAN_VERSION,
            PLAN_HEADER_BYTES as u16,
            PLAN_MAGIC,
            PLAN_HEADER_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "PolicyEnvelope",
            POLICY_VERSION,
            POLICY_ENVELOPE_BYTES as u16,
            POLICY_MAGIC,
            POLICY_ENVELOPE_FIELDS,
        ),
    );
    // Variable total (set header + rule entries); structural descriptor,
    // sub-layout sizes bound by the const block above.
    put(
        &mut m,
        struct_entry("RuleProfile", RULE_VERSION, 0, RULE_MAGIC),
    );

    // ---- control plane: trial / RPC / apply (F11 §2.2.3) ----
    put(
        &mut m,
        field_entry(
            "TrialPermit",
            1,
            PERMIT_BYTES as u16,
            TRIAL_PERMIT_MAGIC,
            TRIAL_PERMIT_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "TrialTemplate",
            1,
            PERMIT_BYTES as u16,
            TRIAL_TEMPLATE_MAGIC,
            TRIAL_PERMIT_FIELDS,
        ),
    );
    // Frames are header + payload (variable); digests cover the 48 B
    // headers, frame bounds bound via RPC_HEADER_BYTES/RPC_FRAME_BYTES.
    put(
        &mut m,
        field_entry(
            "ControlRpcRequest",
            1,
            0,
            RPC_REQUEST_MAGIC,
            RPC_REQUEST_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry("ControlRpcReply", 1, 0, RPC_REPLY_MAGIC, RPC_REPLY_FIELDS),
    );
    put(
        &mut m,
        field_entry("ApplyWork", 1, 0, APPLY_WORK_MAGIC, APPLY_WORK_FIELDS),
    );
    // No magic word in the production report frame (magic = 0).
    put(
        &mut m,
        field_entry("ApplyReport", 1, 0, 0, APPLY_REPORT_FIELDS),
    );

    // ---- control plane: security brain (F11 §13.1) ----
    put(
        &mut m,
        field_entry(
            "SecurityFinding",
            FINDING_VERSION,
            FINDING_BYTES as u16,
            FINDING_MAGIC,
            SECURITY_FINDING_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "FindingDisposition",
            2,
            FINDING_DISPOSITION_BYTES as u16,
            FINDING_DISPOSITION_MAGIC,
            FINDING_DISPOSITION_FIELDS,
        ),
    );
    put(
        &mut m,
        field_entry(
            "SecurityBrainConfig",
            2,
            CONFIG_BYTES as u16,
            CONFIG_MAGIC,
            SECURITY_BRAIN_CONFIG_FIELDS,
        ),
    );
    // PROVISIONAL: magic 0x4359534D is not design-pinned (G1 pending);
    // see security_brain_config_v2::MANIFEST_MAGIC. Everything else about
    // the 192 B layout is design-described; the status must stay
    // Provisional until G1 pins the magic.
    put(
        &mut m,
        SchemaEntry {
            name: "SecurityBrainModelManifest",
            version: 2,
            wire_len: MANIFEST_BYTES as u16,
            magic: MANIFEST_MAGIC,
            spec_digest: spec_digest(SECURITY_BRAIN_MANIFEST_FIELDS),
            status: SchemaStatus::Provisional,
        },
    );
    // 72 B header + 12x16 B entries; layout kept by F11 §13.1.1, magic
    // private in control-model. Structural descriptor.
    put(
        &mut m,
        struct_entry(
            "SnapshotReply",
            3,
            SNAPSHOT_BYTES as u16,
            SNAPSHOT_REPLY_MAGIC,
        ),
    );

    // ---- security core ----
    put(
        &mut m,
        struct_entry("CapRecord", 3, CAP_RECORD_BYTES as u16, CAP_RECORD_MAGIC),
    );
    put(
        &mut m,
        struct_entry("SecurityAudit", 2, 128, SECURITY_AUDIT_MAGIC),
    );
    put(
        &mut m,
        struct_entry(
            "RecoveryProof",
            RECOVERY_PROOF_VERSION,
            RECOVERY_PROOF_BYTES as u16,
            RECOVERY_PROOF_MAGIC,
        ),
    );
    // §9.6 state block: 4096 B block carrying a 40 B record core
    // (magic/version/len + fs_uuid + boot_epoch + CRC); block size bound
    // via SUPER_BYTES (boot_epoch_v1 uses it as BLOCK).
    put(
        &mut m,
        struct_entry("BootEpochStore", 1, SUPER_BYTES as u16, BOOT_EPOCH_MAGIC),
    );

    // ---- file service / auth ----
    put(
        &mut m,
        struct_entry("FileServiceRequest", REQUEST_VERSION, 0, REQUEST_MAGIC),
    );
    put(
        &mut m,
        struct_entry("FileServiceReply", REPLY_VERSION, 0, REPLY_MAGIC),
    );
    put(
        &mut m,
        struct_entry(
            "FileAuthAdmitRequest",
            ADMIT_REQUEST_VERSION,
            ADMIT_REQUEST_BYTES as u16,
            ADMIT_REQUEST_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry(
            "FileAuthAdmitReply",
            ADMIT_REPLY_VERSION,
            ADMIT_REPLY_BYTES as u16,
            ADMIT_REPLY_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry(
            "FileAuthCompleteRequest",
            COMPLETE_REQUEST_VERSION,
            COMPLETE_REQUEST_BYTES as u16,
            COMPLETE_REQUEST_MAGIC,
        ),
    );
    // 8 B result + reserved reply, no magic word (SAD-00 §1.3 COMPLETE v1).
    put(
        &mut m,
        struct_entry("FileAuthCompleteReply", 1, COMPLETE_REPLY_BYTES as u16, 0),
    );

    // ---- file index / media ----
    put(
        &mut m,
        struct_entry("FileIndex", INDEX_VERSION, BLOCK_BYTES as u16, INDEX_MAGIC),
    );
    put(
        &mut m,
        struct_entry(
            "SecurityStateStore",
            SECURITY_VERSION,
            BLOCK_BYTES as u16,
            SECURITY_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry(
            "FileMediaSuperblock",
            SUPER_VERSION,
            SUPER_BYTES as u16,
            SUPER_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry(
            "FileReceipt",
            RECEIPT_VERSION,
            RECEIPT_BYTES as u16,
            RECEIPT_MAGIC,
        ),
    );

    // ---- unified snapshot object envelopes (file_media_unified_v1) ----
    // Each object's first block carries the 40 B envelope header; object
    // bodies are variable, hence wire_len = 0.
    put(
        &mut m,
        struct_entry(
            "SnapshotCatalogEnvelope",
            ENVELOPE_VERSION,
            0,
            SNAP_CATALOG_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry("SnapshotSlotEnvelope", ENVELOPE_VERSION, 0, SNAP_SLOT_MAGIC),
    );
    put(
        &mut m,
        struct_entry(
            "SnapshotRequestEnvelope",
            ENVELOPE_VERSION,
            0,
            SNAP_REQUEST_MAGIC,
        ),
    );
    put(
        &mut m,
        struct_entry(
            "SnapshotProtectionEnvelope",
            ENVELOPE_VERSION,
            0,
            SNAP_PROTECTION_MAGIC,
        ),
    );

    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &'static str, version: u16, byte: u8) -> SchemaEntry {
        SchemaEntry {
            name,
            version,
            wire_len: 16,
            magic: 0x4359_0001,
            spec_digest: [byte; 32],
            status: SchemaStatus::Locked,
        }
    }

    #[test]
    fn register_lookup_roundtrip() {
        let mut m = SchemaManifest::new();
        assert!(m.is_empty());
        assert_eq!(m.len(), 0);
        assert!(m.lookup("Alpha", 1).is_none());
        let e = entry("Alpha", 1, 1);
        assert_eq!(m.register(e), Ok(()));
        assert_eq!(m.len(), 1);
        assert_eq!(m.lookup("Alpha", 1), Some(&e));
        assert!(m.lookup("Alpha", 2).is_none());
        assert!(m.lookup("Beta", 1).is_none());
        // Empty names are refused.
        assert_eq!(m.register(entry("", 1, 9)), Err(Error::Invalid));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn same_key_different_digest_is_conflict() {
        let mut m = SchemaManifest::new();
        let first = entry("Alpha", 1, 1);
        assert_eq!(m.register(first), Ok(()));
        // Same name+version, different spec bytes: MUST be refused; the
        // only legal path is an independent version bump (SAD-00 §1.3).
        let mut changed = entry("Alpha", 1, 2);
        changed.wire_len = 32;
        assert_eq!(m.register(changed), Err(Error::Invalid));
        // The frozen binding is untouched.
        assert_eq!(m.lookup("Alpha", 1), Some(&first));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn same_key_same_digest_idempotent() {
        let mut m = SchemaManifest::new();
        let e = entry("Alpha", 1, 7);
        assert_eq!(m.register(e), Ok(()));
        assert_eq!(m.register(e), Ok(()));
        assert_eq!(m.register(e), Ok(()));
        assert_eq!(m.len(), 1);
        assert_eq!(m.lookup("Alpha", 1), Some(&e));
    }

    #[test]
    fn independent_version_bump_allowed() {
        let mut m = SchemaManifest::new();
        assert_eq!(m.register(entry("Alpha", 1, 1)), Ok(()));
        // Incompatible bytes under a NEW version: legal.
        assert_eq!(m.register(entry("Alpha", 2, 2)), Ok(()));
        // Same bytes under a new version: also legal (independent bump).
        assert_eq!(m.register(entry("Alpha", 3, 2)), Ok(()));
        assert_eq!(m.len(), 3);
        assert_eq!(m.lookup("Alpha", 1).unwrap().spec_digest, [1; 32]);
        assert_eq!(m.lookup("Alpha", 2).unwrap().spec_digest, [2; 32]);
        assert_eq!(m.lookup("Alpha", 3).unwrap().spec_digest, [2; 32]);
    }

    /// Parse the canonical stream's entry order into a bounded array.
    fn parse_order(buf: &[u8]) -> ([(&str, u16); 8], usize) {
        let mut out = [("", 0u16); 8];
        let mut at = MANIFEST_DOMAIN.len();
        let count = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        for slot in out.iter_mut().take(count) {
            let nl = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
            at += 2;
            let name = core::str::from_utf8(&buf[at..at + nl]).unwrap();
            at += nl;
            let version = u16::from_le_bytes([buf[at], buf[at + 1]]);
            at += 2 + 2 + 4 + 32 + 1;
            *slot = (name, version);
        }
        (out, count)
    }

    #[test]
    fn canonical_bytes_sorted_and_order_independent() {
        let mut m1 = SchemaManifest::new();
        for e in [
            entry("Zeta", 1, 4),
            entry("Alpha", 2, 2),
            entry("Mid", 1, 3),
            entry("Alpha", 1, 1),
        ] {
            assert_eq!(m1.register(e), Ok(()));
        }
        let mut m2 = SchemaManifest::new();
        for e in [
            entry("Alpha", 1, 1),
            entry("Mid", 1, 3),
            entry("Alpha", 2, 2),
            entry("Zeta", 1, 4),
        ] {
            assert_eq!(m2.register(e), Ok(()));
        }
        let mut b1 = [0u8; 512];
        let mut b2 = [0u8; 512];
        let n1 = m1.canonical_bytes(&mut b1).unwrap();
        let n2 = m2.canonical_bytes(&mut b2).unwrap();
        assert_eq!(n1, n2);
        assert_eq!(b1[..n1], b2[..n2]);
        // Name-lexicographic, then version-ascending.
        let (order, count) = parse_order(&b1[..n1]);
        assert_eq!(count, 4);
        assert_eq!(
            order[..4],
            [("Alpha", 1), ("Alpha", 2), ("Mid", 1), ("Zeta", 1)]
        );
        // Domain separator and count prefix.
        assert_eq!(&b1[..MANIFEST_DOMAIN.len()], MANIFEST_DOMAIN);
    }

    #[test]
    fn canonical_bytes_buffer_bounds() {
        let mut m = SchemaManifest::new();
        assert_eq!(m.register(entry("Alpha", 1, 1)), Ok(()));
        let mut big = [0u8; 512];
        let need = m.canonical_bytes(&mut big).unwrap();
        assert!(need > 0);
        // One byte short: refused, nothing written.
        let mut small = [0xAAu8; 512];
        assert_eq!(
            m.canonical_bytes(&mut small[..need - 1]),
            Err(Error::Exhausted)
        );
        assert!(small.iter().all(|&b| b == 0xAA));
        // Exact fit: accepted, returns bytes written.
        let mut exact = [0u8; 512];
        assert_eq!(m.canonical_bytes(&mut exact[..need]), Ok(need));
        assert_eq!(exact[..need], big[..need]);
        // Empty manifest: domain + zero count only.
        let empty = SchemaManifest::new();
        let mut eb = [0u8; 64];
        assert_eq!(
            empty.canonical_bytes(&mut eb),
            Ok(MANIFEST_DOMAIN.len() + 2)
        );
        assert_eq!(eb[MANIFEST_DOMAIN.len()], 0);
        assert_eq!(eb[MANIFEST_DOMAIN.len() + 1], 0);
    }

    #[test]
    fn manifest_digest_stability_and_sensitivity() {
        let mut m1 = SchemaManifest::new();
        let mut m2 = SchemaManifest::new();
        for e in [entry("Beta", 1, 2), entry("Alpha", 1, 1)] {
            assert_eq!(m1.register(e), Ok(()));
        }
        for e in [entry("Alpha", 1, 1), entry("Beta", 1, 2)] {
            assert_eq!(m2.register(e), Ok(()));
        }
        assert_eq!(m1.manifest_digest(), m2.manifest_digest());
        // The digest is exactly SHA-256 of the canonical stream.
        let mut buf = [0u8; 512];
        let n = m1.canonical_bytes(&mut buf).unwrap();
        let expect: [u8; 32] = Sha256::digest(&buf[..n]).into();
        assert_eq!(m1.manifest_digest(), expect);
        // Changing one spec digest changes the manifest digest.
        let mut m3 = SchemaManifest::new();
        assert_eq!(m3.register(entry("Alpha", 1, 1)), Ok(()));
        assert_eq!(m3.register(entry("Beta", 1, 9)), Ok(()));
        assert_ne!(m1.manifest_digest(), m3.manifest_digest());
        // Empty manifest digest is deterministic.
        assert_eq!(
            SchemaManifest::new().manifest_digest(),
            SchemaManifest::new().manifest_digest()
        );
    }

    #[test]
    fn capacity_overflow_exhausted() {
        let mut m = SchemaManifest::new();
        for v in 0..CAPACITY as u16 {
            assert_eq!(m.register(entry("S", v, 1)), Ok(()));
        }
        assert_eq!(m.len(), CAPACITY);
        assert_eq!(
            m.register(entry("S", CAPACITY as u16, 1)),
            Err(Error::Exhausted)
        );
        assert_eq!(m.len(), CAPACITY);
        // Idempotent retry still works at capacity.
        assert_eq!(m.register(entry("S", 0, 1)), Ok(()));
    }

    #[test]
    fn spec_digest_deterministic_and_sensitive() {
        let table = [
            f(0, 4, FieldKind::U32, "magic"),
            f(4, 2, FieldKind::U16, "version"),
            f(6, 2, FieldKind::U16, "len"),
        ];
        let d = spec_digest(&table);
        assert_eq!(d, spec_digest(&table));
        // Offset, size, kind and name each change the digest.
        let mut moved = table;
        moved[1].offset = 5;
        assert_ne!(d, spec_digest(&moved));
        let mut sized = table;
        sized[1].size = 4;
        assert_ne!(d, spec_digest(&sized));
        let mut kinded = table;
        kinded[1].kind = FieldKind::U32;
        assert_ne!(d, spec_digest(&kinded));
        let mut named = table;
        named[1].name = "ver";
        assert_ne!(d, spec_digest(&named));
        // Documented order-sensitivity: tables must be supplied in design
        // (offset-ascending) order; a reordered table is a different input.
        let reordered = [table[2], table[0], table[1]];
        assert_ne!(d, spec_digest(&reordered));
        // Empty table is deterministic and domain-separated.
        assert_eq!(spec_digest(&[]), spec_digest(&[]));
        assert_ne!(spec_digest(&[]), d);
    }

    #[test]
    fn structural_descriptor_domain_separated() {
        let s = structural_digest("X", 1, 16, 0x4359_0001);
        assert_eq!(s, structural_digest("X", 1, 16, 0x4359_0001));
        // Every identity component is bound.
        assert_ne!(s, structural_digest("Y", 1, 16, 0x4359_0001));
        assert_ne!(s, structural_digest("X", 2, 16, 0x4359_0001));
        assert_ne!(s, structural_digest("X", 1, 32, 0x4359_0001));
        assert_ne!(s, structural_digest("X", 1, 16, 0x4359_0002));
        // A structural digest can never equal a field-table digest for the
        // same identity (distinct domain separators).
        let fields = [f(0, 4, FieldKind::U32, "magic")];
        assert_ne!(s, spec_digest(&fields));
    }

    #[test]
    fn field_tables_tile_their_wire_len() {
        let tables: [(&[FieldSpec], u16); 14] = [
            (ADVICE_ENVELOPE_FIELDS, 152),
            (ADVICE_DISPOSITION_FIELDS, 240),
            (DECISION_RECORD_FIELDS, 256),
            (PLAN_HEADER_FIELDS, 64),
            (POLICY_ENVELOPE_FIELDS, 144),
            (TRIAL_PERMIT_FIELDS, 256),
            (RPC_REQUEST_FIELDS, 48),
            (RPC_REPLY_FIELDS, 48),
            (APPLY_WORK_FIELDS, 80),
            (APPLY_REPORT_FIELDS, 96),
            (SECURITY_FINDING_FIELDS, 192),
            (FINDING_DISPOSITION_FIELDS, 128),
            (SECURITY_BRAIN_CONFIG_FIELDS, 128),
            (SECURITY_BRAIN_MANIFEST_FIELDS, 192),
        ];
        for (table, len) in tables {
            let mut at = 0u16;
            for field in table {
                assert_eq!(field.offset, at, "gap/overlap in table for len {len}");
                assert!(field.size > 0);
                at += field.size;
            }
            assert_eq!(at, len, "table must tile exactly {len} bytes");
        }
    }

    #[test]
    fn inventory_covers_all_listed_schemas() {
        let m = v0301_inventory();
        // (name, version, wire_len, magic) — the full S1 list.
        let expected: [(&str, u16, u16, u32); 35] = [
            ("AdviceEnvelope", 1, 152, ADVICE_MAGIC),
            ("AdviceDisposition", 1, 240, DISPOSITION_MAGIC),
            ("DecisionRecord", 3, 256, DECISION_MAGIC),
            ("PlanHeader", 2, 64, PLAN_MAGIC),
            ("PolicyEnvelope", 2, 144, POLICY_MAGIC),
            ("RuleProfile", 2, 0, RULE_MAGIC),
            ("TrialPermit", 1, 256, 0x4359_5450),
            ("TrialTemplate", 1, 256, 0x4359_5454),
            ("ControlRpcRequest", 1, 0, 0x4359_4351),
            ("ControlRpcReply", 1, 0, 0x4359_4352),
            ("ApplyWork", 1, 0, 0x4359_4157),
            ("ApplyReport", 1, 0, 0),
            ("SecurityFinding", 2, 192, FINDING_MAGIC),
            ("FindingDisposition", 2, 128, FINDING_DISPOSITION_MAGIC),
            ("SecurityBrainConfig", 2, 128, CONFIG_MAGIC),
            ("SecurityBrainModelManifest", 2, 192, MANIFEST_MAGIC),
            ("SnapshotReply", 3, 264, 0x4359_534E),
            ("CapRecord", 3, 128, 0x4359_4350),
            ("SecurityAudit", 2, 128, 0x4359_4155),
            ("RecoveryProof", 2, 256, RECOVERY_PROOF_MAGIC),
            ("BootEpochStore", 1, 4096, 0x4359_4245),
            ("FileServiceRequest", 4, 0, REQUEST_MAGIC),
            ("FileServiceReply", 3, 0, REPLY_MAGIC),
            ("FileAuthAdmitRequest", 3, 128, ADMIT_REQUEST_MAGIC),
            ("FileAuthAdmitReply", 3, 48, ADMIT_REPLY_MAGIC),
            ("FileAuthCompleteRequest", 1, 56, COMPLETE_REQUEST_MAGIC),
            ("FileAuthCompleteReply", 1, 8, 0),
            ("FileIndex", 4, 4096, INDEX_MAGIC),
            ("SecurityStateStore", 2, 4096, SECURITY_MAGIC),
            ("FileMediaSuperblock", 1, 4096, SUPER_MAGIC),
            ("FileReceipt", 4, 192, RECEIPT_MAGIC),
            ("SnapshotCatalogEnvelope", 1, 0, SNAP_CATALOG_MAGIC),
            ("SnapshotSlotEnvelope", 1, 0, SNAP_SLOT_MAGIC),
            ("SnapshotRequestEnvelope", 1, 0, SNAP_REQUEST_MAGIC),
            ("SnapshotProtectionEnvelope", 1, 0, SNAP_PROTECTION_MAGIC),
        ];
        assert_eq!(m.len(), expected.len());
        for (name, version, wire_len, magic) in expected {
            let e = m
                .lookup(name, version)
                .unwrap_or_else(|| panic!("missing {name} v{version}"));
            assert_eq!(e.wire_len, wire_len, "{name} wire_len");
            assert_eq!(e.magic, magic, "{name} magic");
            assert_ne!(e.spec_digest, [0; 32], "{name} digest must be bound");
        }
        // The full inventory serializes and hashes within a bounded buffer.
        let mut buf = [0u8; 4096];
        let n = m.canonical_bytes(&mut buf).unwrap();
        assert!(n > 0 && n <= buf.len());
        assert_ne!(m.manifest_digest(), [0; 32]);
        // Rebuilding the inventory is deterministic.
        assert_eq!(m.manifest_digest(), v0301_inventory().manifest_digest());
    }

    #[test]
    fn provisional_status_preserved_and_honest() {
        let m = v0301_inventory();
        let manifest = m.lookup("SecurityBrainModelManifest", 2).unwrap();
        assert_eq!(manifest.status, SchemaStatus::Provisional);
        assert_eq!(manifest.magic, MANIFEST_MAGIC);
        // Every other entry is Locked: no provisional byte may hide behind
        // a Locked claim, and no Locked claim is a G1 freeze declaration.
        for e in &m.entries[..m.len] {
            if e.name != "SecurityBrainModelManifest" {
                assert_eq!(e.status, SchemaStatus::Locked, "{}", e.name);
            }
        }
        // The status byte survives canonical serialization (Provisional=1).
        let mut buf = [0u8; 4096];
        let n = m.canonical_bytes(&mut buf).unwrap();
        let mut at = MANIFEST_DOMAIN.len() + 2;
        let mut found = false;
        while at < n {
            let nl = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
            at += 2;
            let name = core::str::from_utf8(&buf[at..at + nl]).unwrap();
            at += nl + 2 + 2 + 4 + 32;
            let tag = buf[at];
            at += 1;
            if name == "SecurityBrainModelManifest" {
                assert_eq!(tag, 1);
                found = true;
            } else {
                assert_eq!(tag, 0, "{name}");
            }
        }
        assert!(found);
        // Idempotent re-registration keeps the Provisional binding intact.
        let mut m2 = m;
        assert_eq!(m2.register(*manifest), Ok(()));
        assert_eq!(
            m2.lookup("SecurityBrainModelManifest", 2).unwrap().status,
            SchemaStatus::Provisional
        );
        // A different digest under the same provisional key is still a
        // conflict: provisional does not mean rewritable in place.
        let mut changed = *manifest;
        changed.spec_digest = [0xFF; 32];
        assert_eq!(m2.register(changed), Err(Error::Invalid));
    }
}
