#![cfg(feature = "v0301-candidate")]
//! S6 — VERSION-CONSISTENCY and cross-artifact integration gate for the
//! machine Schema/ABI freeze infrastructure (finding: 机器 Schema 与 ABI
//! 未完整冻结). Ties the three v0301_candidate registries (schema_manifest,
//! parameter_registry, permission_matrix) to the REAL production constants
//! and codecs, and asserts the honest gap ledger.
//!
//! Honesty stance (plans/schema-abi-freeze.md 治理边界): building this
//! infrastructure is NOT a G1 freeze declaration. The design remains
//! DRAFT / G1 NOT_READY. Per-entry `Locked` only means "design bytes are
//! pinned"; `Provisional` (SecurityBrainModelManifest magic 0x4359534D)
//! and `Candidate` (F13 安0.12 projections) must never be presented as
//! frozen. There is deliberately no manifest API asserting a global
//! freeze, and the parameter gap ledger must stay non-empty until every
//! constant use-point is mapped (安0.10: 不假称 100%).
//!
//! Contract notes (S1–S3 have landed; these tests bind the LANDED API):
//! * Error types differ per module, as landed: S1 schema_manifest and S3
//!   permission_matrix use `control_plane::Error` (no `Conflict` variant;
//!   digest conflict / drift → `Invalid`, buffer overflow → `Exhausted`).
//!   S2 parameter_registry uses `security::Error` (duplicate owner+key →
//!   `Conflict`, non-ASCII → `Invalid`, buffer overflow → `Capacity`).
//!   The plan's "→ Conflict" wording is asserted as the real landed
//!   variant of each module.
//! * S2 `lookup(owner, key)` returns the VALUE (`Option<ParamValue>`,
//!   `None` for StrArray); metadata/status are read through the richer
//!   `entry()`/`entries()` view. Owner/key pairs below are the exact
//!   landed registrations (design-table spelling, F13 安0.10/安0.12).
//! * S1 `wire_len == 0` marks a variable-length frame (RuleProfile,
//!   ControlRPC request/reply, ApplyWork): the fixed HEADER lengths
//!   (32/48/48/80) are bound at compile time below and by the S1 field
//!   tables; the inventory entry honestly carries 0 for the total.
//! * Several production magics/versions are inline literals in the
//!   codecs (no pub const): TrialPermit 0x43595450 (private `PERMIT`),
//!   ControlRPC 0x43594351/0x43594352, ApplyWork 0x43594157, CapRecord
//!   0x43594350, FindingDisposition/SecurityBrainConfig/Manifest v2,
//!   TrialPermit/ControlRPC/ApplyWork v1. Those are spelled as literals
//!   with source comments; every EXPORTED constant is imported and
//!   cross-bound at compile time below, so drift fails the build.
//! * CLASS_LIMITS contains 7.5ms: 安0.10 forbids floats, so the registry
//!   holds the nanosecond integers (the production `CLASS_LIMITS` array,
//!   key `class_limits_ns`), not fractional milliseconds. The design-table
//!   ms keys (control_total_ms/cpu_window_ms) are bound to LIMIT_NS/WINDOW_NS
//!   divided by 10^6.
//! * `refill_amount` behavior pins low/high exactly; the batch cap is
//!   only observable as `min(high, batch)` at available=0, so the exact
//!   batch values (32/4) are bound through the registry (test 7) while
//!   test 11 proves the behavioral watermarks.

use cyxia_kernel_core::control_plane::{
    Error,
    advice_disposition_v1::{
        AdviceDispositionV1, DISPOSITION_BYTES, DISPOSITION_MAGIC, DISPOSITION_VERSION,
    },
    advice_envelope_v1::{ADVICE_BYTES, ADVICE_MAGIC, ADVICE_VERSION},
    apply_work_v1,
    control_pool_v0199::CONTROL_POOL_BYTES,
    control_rpc_v1::{self, Op},
    decision_record_v3::{
        DECISION_BYTES, DECISION_MAGIC, DECISION_VERSION, DecisionRecordV3, DecisionSource,
    },
    plan_wire_v2::{
        PLAN_HEADER_BYTES, PLAN_MAGIC, PLAN_VERSION, POLICY_ENVELOPE_BYTES, POLICY_MAGIC,
        POLICY_VERSION, PlanHeaderV2, PlanV2, PolicyActionV2, encode_single_action,
    },
    policy_lock_v0199::{
        ACQUISITION_BUDGET_NS, IRQ_OFF_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, WORK_BUDGET_NS,
    },
    role_budget_v0199::{CLASS_LIMITS, LIMIT_NS, WINDOW_NS},
    role_manifest_v0199::{CONTROL_NS_PER_100MS, CONTROL_POOL_LIMIT, PAGE_SIZE, ROLE_COUNT},
    rule_profile_v2::{HEADER as RULE_HEADER, RULE_MAGIC, RULE_VERSION},
    security_brain_config_v2::{CONFIG_BYTES, CONFIG_MAGIC, MANIFEST_BYTES, MANIFEST_MAGIC},
    security_finding::{
        FINDING_BYTES, FINDING_DISPOSITION_BYTES, FINDING_DISPOSITION_MAGIC, FINDING_MAGIC,
        FINDING_VERSION,
    },
    trial_permit_v1,
};
use cyxia_kernel_core::frame_meta_v0199::{COUNT, PAGE, RAM_BYTES};
use cyxia_kernel_core::security::Error as SecError;
use cyxia_kernel_core::security::cap_record_v3::{
    CONTROL_DECISION, IPC_RECV, IPC_SEND, PLAN_PUBLISH, RECORD_BYTES, SNAPSHOT_READ,
};
use cyxia_kernel_core::v0301_candidate::{
    pages::{FRAME_COUNT, Kind, refill_amount},
    parameter_registry::{
        ParamEntry, ParamStatus, ParamValue, ParameterRegistry, v0301_key_params,
    },
    permission_matrix::{
        capability_matrix, check_capability_consistency, check_rpc_consistency, control_rpc_matrix,
        find_capability_mismatch, find_rpc_mismatch,
    },
    schema_manifest::{SchemaEntry, SchemaManifest, SchemaStatus, v0301_inventory},
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Compile-time cross-binding: every EXPORTED production constant is tied to
// the design literal (SAD-00 §1.3, F13 安0.7/安0.10/安0.12, F11 §6.1/§13.1).
// Any drift fails the build before a single test runs.
// ---------------------------------------------------------------------------
const _: () = {
    assert!(ADVICE_BYTES == 152 && ADVICE_MAGIC == 0x4359_4131 && ADVICE_VERSION == 1);
    assert!(
        DISPOSITION_BYTES == 240 && DISPOSITION_MAGIC == 0x4359_4144 && DISPOSITION_VERSION == 1
    );
    assert!(DECISION_BYTES == 256 && DECISION_MAGIC == 0x4359_4431 && DECISION_VERSION == 3);
    assert!(PLAN_HEADER_BYTES == 64 && PLAN_MAGIC == 0x4359_4C31 && PLAN_VERSION == 2);
    assert!(POLICY_ENVELOPE_BYTES == 144 && POLICY_MAGIC == 0x4359_5031 && POLICY_VERSION == 2);
    assert!(trial_permit_v1::BYTES == 256);
    assert!(control_rpc_v1::HEADER_BYTES == 48);
    assert!(apply_work_v1::HEADER_BYTES == 80);
    assert!(FINDING_BYTES == 192 && FINDING_MAGIC == 0x4359_4644 && FINDING_VERSION == 2);
    assert!(FINDING_DISPOSITION_BYTES == 128 && FINDING_DISPOSITION_MAGIC == 0x4359_4650);
    assert!(CONFIG_BYTES == 128 && CONFIG_MAGIC == 0x4359_5342);
    assert!(MANIFEST_BYTES == 192 && MANIFEST_MAGIC == 0x4359_534D);
    assert!(RECORD_BYTES == 128);
    assert!(RULE_HEADER == 32 && RULE_MAGIC == 0x4359_5255 && RULE_VERSION == 2);
    // F13 安0.10 platform / resource owners.
    assert!(CONTROL_POOL_BYTES == 8_388_608);
    assert!(RAM_BYTES == 1_073_741_824 && PAGE == 4096 && COUNT == 262_144);
    // F11 §5.3 / role_budget_v0199 frozen control budget.
    assert!(LIMIT_NS == 70_000_000 && WINDOW_NS == 100_000_000);
    assert!(CLASS_LIMITS[0] == 30_000_000);
    assert!(CLASS_LIMITS[1] == 8_000_000);
    assert!(CLASS_LIMITS[2] == 7_500_000);
    assert!(CLASS_LIMITS[3] == 8_000_000);
    assert!(CLASS_LIMITS[4] == 8_000_000);
    assert!(CLASS_LIMITS[5] == 8_500_000);
    // role_manifest_v0199 must not become a second fact source.
    assert!(CONTROL_POOL_LIMIT == CONTROL_POOL_BYTES);
    assert!(CONTROL_NS_PER_100MS == LIMIT_NS);
    assert!(PAGE_SIZE == PAGE && ROLE_COUNT == 8);
    // policy_lock_v0199 frozen budgets (F13 安0.4 / 主§3.2).
    assert!(WORK_BUDGET_NS == 45_000);
    assert!(IRQ_OFF_BUDGET_NS == 50_000);
    assert!(ACQUISITION_BUDGET_NS == 5_000);
    assert!(MAX_LOCKS_PER_IRQ_OFF == 8);
    // F12 §7.5.6 delegation index covers exactly the physical frame ledger.
    assert!(FRAME_COUNT == COUNT);
};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn hash32(first: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = first;
    h
}
fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Inventory entry names are not pinned by the S1 contract; try the
/// design-table spelling first, then natural variants. A miss is a
/// coverage gap and fails loudly (S1 must bind every production schema).
fn find_entry<'m>(m: &'m SchemaManifest, names: &[&str], version: u16) -> &'m SchemaEntry {
    for name in names {
        if let Some(e) = m.lookup(name, version) {
            return e;
        }
    }
    panic!("S1 inventory must bind {names:?} v{version}; missing entry = coverage gap");
}

fn schema_entry(name: &'static str, version: u16, digest: [u8; 32]) -> SchemaEntry {
    SchemaEntry {
        name,
        version,
        wire_len: 64,
        // Probe magic, deliberately outside every production CYS* family.
        magic: 0x7465_7374,
        spec_digest: digest,
        status: SchemaStatus::Locked,
    }
}

fn param_entry(
    owner: &'static str,
    key: &'static str,
    value: ParamValue<'static>,
) -> ParamEntry<'static> {
    ParamEntry {
        owner,
        key,
        value,
        unit: "B",
        references: "S6-consistency",
        test_ids: "S6",
        derivation: None,
        status: ParamStatus::Locked,
    }
}

/// Landed S2 API: `lookup` returns the VALUE (`Option<ParamValue>`, and
/// `None` for StrArray entries); `entry`/`entries` expose the rich stored
/// view (metadata + status). Bind a scalar parameter to its production
/// constant through the real lookup.
fn require_int(reg: &ParameterRegistry, owner: &str, key: &str, expected: u64) {
    assert_eq!(
        reg.lookup(owner, key),
        Some(ParamValue::Int(expected)),
        "{owner}/{key} must equal the production constant"
    );
}

/// 安0.12 projections must carry Candidate status, never Locked.
fn require_candidate(reg: &ParameterRegistry, owner: &str, key: &str) {
    let e = reg
        .entry(owner, key)
        .unwrap_or_else(|| panic!("S2 contract requires {owner}/{key}; missing = gap"));
    assert_eq!(
        e.status(),
        ParamStatus::Candidate,
        "{owner}/{key} is a 安0.12 candidate projection, not a locked fact"
    );
}

// Inventory name candidates (design spelling first).
const ADVICE_NAMES: &[&str] = &["AdviceEnvelope", "AdviceEnvelopeV1", "AdviceSchema"];
const DISPOSITION_NAMES: &[&str] = &["AdviceDisposition", "AdviceDispositionV1"];
const DECISION_NAMES: &[&str] = &["DecisionRecord", "DecisionSchema", "DecisionRecordV3"];
const PLAN_NAMES: &[&str] = &["PlanHeader", "PlanHeaderV2"];
const POLICY_NAMES: &[&str] = &["PolicyEnvelope", "PolicyEnvelopeV2"];
const PERMIT_NAMES: &[&str] = &["TrialPermit", "TrialPermitV1"];
const RPC_REQ_NAMES: &[&str] = &[
    "ControlRpcRequest",
    "ControlRPCRequest",
    "ControlRPC_Request",
    "ControlRpcReq",
];
const RPC_REPLY_NAMES: &[&str] = &[
    "ControlRpcReply",
    "ControlRPCReply",
    "ControlRPC_Reply",
    "ControlRpcResp",
];
const APPLY_NAMES: &[&str] = &["ApplyWork", "ApplyWorkV1"];
const FINDING_NAMES: &[&str] = &["SecurityFinding", "SecurityFindingV2"];
const FINDING_DISP_NAMES: &[&str] = &["FindingDisposition", "FindingDispositionV2"];
const BRAIN_CONFIG_NAMES: &[&str] = &["SecurityBrainConfig", "SecurityBrainConfigV2"];
const CAP_NAMES: &[&str] = &["CapRecord", "CapRecordV3", "CapabilityRecord"];
const RULE_NAMES: &[&str] = &["RuleProfile", "RuleProfileV2"];
const MANIFEST_NAMES: &[&str] = &[
    "SecurityBrainModelManifest",
    "SecurityBrainManifest",
    "BrainModelManifest",
    "ModelManifest",
];

// ---------------------------------------------------------------------------
// 1. Manifest inventory binds the REAL production constants.
// ---------------------------------------------------------------------------

/// Every required (name, version, magic, wire_len) in v0301_inventory()
/// equals the actual production constant. Exported constants are imported
/// (and const-asserted above); inline production magics are spelled as
/// literals with their source location. Drift on either side fails.
#[test]
fn manifest_inventory_binds_production_constants() {
    let m = v0301_inventory();
    fn bind(m: &SchemaManifest, names: &[&str], version: u16, magic: u32, wire_len: u16) {
        let e = find_entry(m, names, version);
        assert_eq!(e.version, version);
        assert_eq!(e.magic, magic, "magic drift for {names:?}");
        assert_eq!(e.wire_len, wire_len, "wire_len drift for {names:?}");
        assert_ne!(
            e.spec_digest, [0u8; 32],
            "spec bytes must carry a SHA-256 for {names:?}"
        );
    }
    bind(
        &m,
        ADVICE_NAMES,
        ADVICE_VERSION,
        ADVICE_MAGIC,
        ADVICE_BYTES as u16,
    );
    bind(
        &m,
        DISPOSITION_NAMES,
        DISPOSITION_VERSION,
        DISPOSITION_MAGIC,
        DISPOSITION_BYTES as u16,
    );
    bind(
        &m,
        DECISION_NAMES,
        DECISION_VERSION,
        DECISION_MAGIC,
        DECISION_BYTES as u16,
    );
    bind(
        &m,
        PLAN_NAMES,
        PLAN_VERSION,
        PLAN_MAGIC,
        PLAN_HEADER_BYTES as u16,
    );
    bind(
        &m,
        POLICY_NAMES,
        POLICY_VERSION,
        POLICY_MAGIC,
        POLICY_ENVELOPE_BYTES as u16,
    );
    // trial_permit_v1.rs: private `const PERMIT: u32 = 0x43595450`, version 1
    // inline; BYTES is exported and const-bound above.
    bind(
        &m,
        PERMIT_NAMES,
        1,
        0x4359_5450,
        trial_permit_v1::BYTES as u16,
    );
    // control_rpc_v1.rs: magics inline in Request::decode (0x43594351) and
    // Frame::reply (0x43594352), version 1 inline. The full frame is variable
    // (header 48 + payload), so the landed S1 inventory carries wire_len 0
    // (variable marker); the frozen 48 B HEADER_BYTES is const-bound above
    // and covered by the S1 48 B header field table.
    bind(&m, RPC_REQ_NAMES, 1, 0x4359_4351, 0);
    bind(&m, RPC_REPLY_NAMES, 1, 0x4359_4352, 0);
    // apply_work_v1.rs: magic 0x43594157 / version 1 inline; HEADER_BYTES
    // exported (80), payload variable up to MAX_BYTES -> wire_len 0 marker,
    // 80 B header const-bound above and in the S1 field table.
    bind(&m, APPLY_NAMES, 1, 0x4359_4157, 0);
    bind(
        &m,
        FINDING_NAMES,
        FINDING_VERSION,
        FINDING_MAGIC,
        FINDING_BYTES as u16,
    );
    // security_finding.rs: FindingDisposition version 2 inline.
    bind(
        &m,
        FINDING_DISP_NAMES,
        2,
        FINDING_DISPOSITION_MAGIC,
        FINDING_DISPOSITION_BYTES as u16,
    );
    // security_brain_config_v2.rs: version 2 inline for config and manifest.
    bind(&m, BRAIN_CONFIG_NAMES, 2, CONFIG_MAGIC, CONFIG_BYTES as u16);
    // cap_record_v3.rs: magic 0x43594350 / version 3 inline; RECORD_BYTES
    // exported (128).
    bind(&m, CAP_NAMES, 3, 0x4359_4350, RECORD_BYTES as u16);
    // RuleProfile is a variable grammar (32 B set header + entries); the
    // landed inventory carries wire_len 0, the 32 B HEADER is const-bound.
    bind(&m, RULE_NAMES, RULE_VERSION, RULE_MAGIC, 0);
    // 14 required bindings above; the inventory may carry more, never fewer.
    assert!(m.len() >= 14, "inventory coverage gap: len {}", m.len());
}

// ---------------------------------------------------------------------------
// 2. Version-consistency gate: same name+version is one frozen identity.
// ---------------------------------------------------------------------------

/// Same name+version with a different spec_digest is refused (semantic or
/// byte incompatibility MUST bump the version independently, SAD-00 §1.3);
/// a version bump with the new digest is accepted; re-registering the
/// identical entry is idempotent; lookup returns exactly what was frozen.
#[test]
fn version_consistency_gate() {
    let mut m = SchemaManifest::new();
    let d1 = [0xAAu8; 32];
    let d2 = [0xBBu8; 32];
    assert_eq!(m.register(schema_entry("S6GateProbe", 1, d1)), Ok(()));
    assert_eq!(m.len(), 1);
    // Same key, different digest -> rejected. The plan words this "Conflict";
    // the landed S1 uses control_plane::Error, which has no Conflict variant,
    // and returns Invalid for the refused in-place rewrite (coordinator
    // alignment). The frozen binding can only change via a version bump.
    assert_eq!(
        m.register(schema_entry("S6GateProbe", 1, d2)),
        Err(Error::Invalid),
        "same name+version with a different spec digest must be refused"
    );
    assert_eq!(m.len(), 1);
    // Same key, same digest -> idempotent Ok, no duplicate row.
    assert_eq!(m.register(schema_entry("S6GateProbe", 1, d1)), Ok(()));
    assert_eq!(m.len(), 1);
    // Independent version bump carrying the new digest -> accepted.
    assert_eq!(m.register(schema_entry("S6GateProbe", 2, d2)), Ok(()));
    assert_eq!(m.len(), 2);
    // Lookup returns the registered entries, per version.
    let v1 = m.lookup("S6GateProbe", 1).expect("v1 registered");
    assert_eq!(v1.name, "S6GateProbe");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.spec_digest, d1);
    assert_eq!(v1.wire_len, 64);
    assert_eq!(v1.magic, 0x7465_7374);
    assert!(matches!(v1.status, SchemaStatus::Locked));
    let v2 = m.lookup("S6GateProbe", 2).expect("v2 registered");
    assert_eq!(v2.spec_digest, d2);
    assert!(m.lookup("S6GateProbe", 3).is_none());
    assert!(m.lookup("S6GateProbeX", 1).is_none());
}

// ---------------------------------------------------------------------------
// 3. Canonical manifest encoding is deterministic and bounded.
// ---------------------------------------------------------------------------

/// canonical_bytes is independent of registration order (name-sorted
/// deterministic encoding), manifest_digest agrees across orders, and a
/// too-small output buffer is an error, never a truncation.
#[test]
fn manifest_canonical_determinism() {
    let entries = [
        schema_entry("S6Alpha", 1, [1; 32]),
        schema_entry("S6Beta", 2, [2; 32]),
        schema_entry("S6Delta", 1, [3; 32]),
        schema_entry("S6Gamma", 3, [4; 32]),
    ];
    let mut a = SchemaManifest::new();
    let mut b = SchemaManifest::new();
    for e in &entries {
        assert_eq!(a.register(clone_entry(e)), Ok(()));
    }
    // Shuffled registration order, identical entry set.
    for i in [2usize, 0, 3, 1] {
        assert_eq!(b.register(clone_entry(&entries[i])), Ok(()));
    }
    assert_eq!(a.len(), b.len());
    let mut ba = [0u8; 8192];
    let mut bb = [0u8; 8192];
    let na = a.canonical_bytes(&mut ba).expect("buffer ample");
    let nb = b.canonical_bytes(&mut bb).expect("buffer ample");
    assert!(na > 0);
    assert_eq!(na, nb);
    assert_eq!(
        ba[..na],
        bb[..nb],
        "canonical bytes must not depend on order"
    );
    assert_eq!(a.manifest_digest(), b.manifest_digest());
    // Bounded output: one byte short and zero bytes must both fail closed
    // (landed S1 returns Exhausted and writes nothing).
    assert_eq!(a.canonical_bytes(&mut ba[..na - 1]), Err(Error::Exhausted));
    assert_eq!(a.canonical_bytes(&mut []), Err(Error::Exhausted));
}

/// Rebuild the entry field-by-field for the shuffled-order manifests. The
/// status match binds nothing, so it does not rely on SchemaStatus: Copy.
fn clone_entry(e: &SchemaEntry) -> SchemaEntry {
    SchemaEntry {
        name: e.name,
        version: e.version,
        wire_len: e.wire_len,
        magic: e.magic,
        spec_digest: e.spec_digest,
        status: match e.status {
            SchemaStatus::Locked => SchemaStatus::Locked,
            SchemaStatus::Provisional => SchemaStatus::Provisional,
        },
    }
}

// ---------------------------------------------------------------------------
// 4. Provisional status honesty (G1-pending bytes are never "Locked").
// ---------------------------------------------------------------------------

/// SecurityBrainModelManifest magic 0x4359534D is PROVISIONAL (the DRAFT
/// F11 design pins no manifest magic; see the production const doc). The
/// landed inventory carries it; the entry must be Provisional, and no
/// nameable entry may claim Locked for that magic. The design-frozen
/// config bytes (SecurityBrainConfig v2) are the contrasting Locked case.
#[test]
fn provisional_status_honesty() {
    let m = v0301_inventory();
    let cfg = find_entry(&m, BRAIN_CONFIG_NAMES, 2);
    assert_eq!(cfg.magic, CONFIG_MAGIC);
    assert!(
        matches!(cfg.status, SchemaStatus::Locked),
        "config bytes are design-frozen (F11 §13.1)"
    );
    let mut found = false;
    for name in MANIFEST_NAMES {
        if let Some(e) = m.lookup(name, 2) {
            found = true;
            assert_eq!(e.magic, MANIFEST_MAGIC);
            assert_eq!(e.wire_len, MANIFEST_BYTES as u16);
            assert!(
                matches!(e.status, SchemaStatus::Provisional),
                "manifest magic is G1-pending; Locked would be a false freeze claim"
            );
        }
    }
    // No entry reachable by name may claim Locked for the provisional magic.
    // (The manifest exposes no iterator; name-based lookup is the available
    // surface. Test 1 plus the S4/S5 vector lanes bound the rest.)
    for names in [MANIFEST_NAMES, BRAIN_CONFIG_NAMES] {
        for name in names {
            if let Some(e) = m.lookup(name, 2) {
                if e.magic == MANIFEST_MAGIC {
                    assert!(
                        !matches!(e.status, SchemaStatus::Locked),
                        "provisional magic 0x4359534D must never be Locked"
                    );
                }
            }
        }
    }
    // The landed S1 inventory registers the manifest entry; its absence
    // would silently drop the only Provisional honesty surface.
    assert!(found, "inventory must carry the provisional manifest entry");
}

// ---------------------------------------------------------------------------
// 5. Parameter registry uniqueness and ASCII keys (安0.10).
// ---------------------------------------------------------------------------

/// owner+key is the unique identity: a duplicate is refused even with a
/// different value; the same key under a different owner is a different
/// parameter; non-ASCII keys are refused; lookup round-trips every field.
#[test]
fn parameter_registry_uniqueness_and_ascii() {
    let mut r = ParameterRegistry::new();
    assert_eq!(
        r.register(param_entry("S6Owner", "s6.key", ParamValue::Int(7))),
        Ok(())
    );
    assert_eq!(r.len(), 1);
    // Duplicate owner+key -> Conflict (landed S2 uses security::Error,
    // which DOES carry Conflict; the plan wording holds here).
    assert_eq!(
        r.register(param_entry("S6Owner", "s6.key", ParamValue::Int(8))),
        Err(SecError::Conflict),
        "duplicate owner+key must be refused, not overwritten"
    );
    assert_eq!(r.len(), 1);
    // Same key, different owner -> distinct parameter, accepted.
    assert_eq!(
        r.register(param_entry("S6Other", "s6.key", ParamValue::Int(9))),
        Ok(())
    );
    assert_eq!(r.len(), 2);
    // 安0.10: ASCII keys only (landed S2 returns Invalid).
    assert_eq!(
        r.register(param_entry("S6Owner", "s6.kéy", ParamValue::Int(1))),
        Err(SecError::Invalid),
        "non-ASCII key must be refused"
    );
    assert_eq!(
        r.register(param_entry("S6Owner", "s6.键", ParamValue::Int(1))),
        Err(SecError::Invalid),
        "non-ASCII key must be refused"
    );
    assert_eq!(r.len(), 2);
    // Lookup round-trip: value via lookup, metadata via the rich entry view.
    assert_eq!(r.lookup("S6Owner", "s6.key"), Some(ParamValue::Int(7)));
    let e = r.entry("S6Owner", "s6.key").expect("registered");
    assert_eq!(e.owner(), "S6Owner");
    assert_eq!(e.key(), "s6.key");
    assert_eq!(e.as_int(), Some(7));
    assert_eq!(e.unit(), "B");
    assert_eq!(e.references(), "S6-consistency");
    assert_eq!(e.test_ids(), "S6");
    assert_eq!(e.derivation(), None);
    assert_eq!(e.status(), ParamStatus::Locked);
    assert_eq!(r.lookup("S6Other", "s6.key"), Some(ParamValue::Int(9)));
    assert!(r.lookup("S6Owner", "s6.absent").is_none());
    assert!(r.entry("S6Owner", "s6.absent").is_none());
}

// ---------------------------------------------------------------------------
// 6. Canonical JSON rules (安0.10) + determinism + digest binding.
// ---------------------------------------------------------------------------

/// Parse-lite audit of the canonical registry JSON: UTF-8 without BOM, no
/// whitespace anywhere, ASCII object keys in strict dictionary order per
/// object (no duplicate keys), decimal integers only (no floats, no
/// negatives, no true/false/null). Deterministic across registration
/// orders, and registry_digest == SHA-256(canonical_json).
#[test]
fn parameter_json_canonical_rules() {
    // Synthetic registry: exercises every value kind and shuffled orders.
    let entries = [
        param_entry("Zeta", "z.int", ParamValue::Int(5)),
        param_entry("Alpha", "a.arr", ParamValue::IntArray(&[8, 32, 32])),
        param_entry("Alpha", "a.str", ParamValue::Str("ns")),
        param_entry("Mid", "m.tags", ParamValue::StrArray(&["s6", "gate"])),
    ];
    let mut a = ParameterRegistry::new();
    let mut b = ParameterRegistry::new();
    for e in &entries {
        assert_eq!(a.register(clone_param(e)), Ok(()));
    }
    for i in [3usize, 1, 0, 2] {
        assert_eq!(b.register(clone_param(&entries[i])), Ok(()));
    }
    let mut ba = [0u8; 4096];
    let mut bb = [0u8; 4096];
    let na = a.canonical_json(&mut ba).expect("buffer ample");
    let nb = b.canonical_json(&mut bb).expect("buffer ample");
    assert_eq!(na, nb);
    assert_eq!(
        ba[..na],
        bb[..nb],
        "canonical JSON must not depend on order"
    );
    assert_eq!(a.registry_digest(), b.registry_digest());
    assert_canonical_json_rules(&ba[..na]);
    assert_eq!(a.registry_digest(), sha256(&ba[..na]));
    // Landed S2 returns Capacity for a too-small output buffer.
    assert_eq!(a.canonical_json(&mut ba[..na - 1]), Err(SecError::Capacity));
    assert_eq!(a.canonical_json(&mut []), Err(SecError::Capacity));

    // The real key-parameter registry obeys the same rules and is stable
    // across repeated construction.
    let r1 = v0301_key_params();
    let r2 = v0301_key_params();
    let mut j1 = [0u8; 65536];
    let mut j2 = [0u8; 65536];
    let n1 = r1
        .canonical_json(&mut j1)
        .expect("64KiB ample for key params");
    let n2 = r2
        .canonical_json(&mut j2)
        .expect("64KiB ample for key params");
    assert!(n1 > 0);
    assert_eq!(n1, n2);
    assert_eq!(j1[..n1], j2[..n2]);
    assert_canonical_json_rules(&j1[..n1]);
    assert_eq!(r1.registry_digest(), r2.registry_digest());
    assert_eq!(
        r1.registry_digest(),
        sha256(&j1[..n1]),
        "registry_digest must be SHA-256 of the canonical JSON bytes"
    );
    assert_eq!(
        r1.canonical_json(&mut j1[..n1 - 1]),
        Err(SecError::Capacity)
    );
}

/// Rebuild the registration field-by-field for the shuffled-order
/// registries. The status match binds nothing (no ParamStatus: Copy rely).
fn clone_param(e: &ParamEntry<'static>) -> ParamEntry<'static> {
    ParamEntry {
        owner: e.owner,
        key: e.key,
        value: clone_value(&e.value),
        unit: e.unit,
        references: e.references,
        test_ids: e.test_ids,
        derivation: e.derivation,
        status: match e.status {
            ParamStatus::Locked => ParamStatus::Locked,
            ParamStatus::Candidate => ParamStatus::Candidate,
        },
    }
}
fn clone_value(v: &ParamValue<'static>) -> ParamValue<'static> {
    match v {
        ParamValue::Int(x) => ParamValue::Int(*x),
        ParamValue::IntArray(a) => ParamValue::IntArray(*a),
        ParamValue::Str(s) => ParamValue::Str(*s),
        ParamValue::StrArray(a) => ParamValue::StrArray(*a),
    }
}

/// Bounded parse-lite scanner. Not a full JSON parser: it audits exactly
/// the 安0.10 canonical rules on the byte stream. Handles both a flat
/// object and nested owner objects by tracking dictionary order per
/// object depth.
fn assert_canonical_json_rules(json: &[u8]) {
    assert!(
        !json.starts_with(&[0xEF, 0xBB, 0xBF]),
        "UTF-8 BOM is forbidden"
    );
    // 安0.10 "无空白" forbids STRUCTURAL whitespace (compact canonical JSON).
    // Spaces inside string values are legal data: derivation formulas must
    // stay readable (the design requires registering formula + dependencies).
    let mut in_string = false;
    let mut escaped = false;
    for &b in json {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            assert!(
                !b.is_ascii_whitespace(),
                "no structural whitespace in canonical JSON"
            );
            if b == b'"' {
                in_string = true;
            }
        }
    }
    let s = core::str::from_utf8(json).expect("canonical JSON must be valid UTF-8");
    let b = s.as_bytes();
    let mut depth = 0usize;
    let mut last_key: [Option<&str>; 16] = [None; 16];
    let mut i = 0usize;
    let mut saw_number = false;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != b'"' {
                    if b[j] == b'\\' {
                        j += 1; // skip the escaped byte
                    }
                    j += 1;
                }
                assert!(j < b.len(), "unterminated string");
                if j + 1 < b.len() && b[j + 1] == b':' {
                    // This string is an object key.
                    let key = &s[start..j];
                    assert!(key.is_ascii(), "ASCII keys only (安0.10)");
                    assert!(!key.is_empty(), "empty key");
                    assert!(depth < 16, "nesting beyond audit bound");
                    if let Some(prev) = last_key[depth] {
                        assert!(
                            prev < key,
                            "object keys must be in strict dictionary order, no duplicates"
                        );
                    }
                    last_key[depth] = Some(key);
                }
                i = j + 1;
            }
            b'{' => {
                depth += 1;
                assert!(depth < 16, "nesting beyond audit bound");
                last_key[depth] = None;
                i += 1;
            }
            b'}' => {
                assert!(depth > 0, "unbalanced object");
                depth -= 1;
                i += 1;
            }
            b'0'..=b'9' => {
                saw_number = true;
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let tok = &s[start..i];
                assert!(tok == "0" || !tok.starts_with('0'), "no leading zeros");
                if i < b.len() {
                    assert!(
                        !matches!(b[i], b'.' | b'e' | b'E' | b'+' | b'-'),
                        "decimal integers only: no floats or scientific notation"
                    );
                }
            }
            b'-' => panic!("negative numbers forbidden (registry values are u64)"),
            b't' | b'f' | b'n' => {
                panic!("true/false/null forbidden: values are int/array/ASCII string only")
            }
            _ => i += 1,
        }
    }
    assert_eq!(depth, 0, "balanced objects");
    assert!(saw_number, "registry must contain integer values");
}

// ---------------------------------------------------------------------------
// 7. Parameter registry == production code constants.
// ---------------------------------------------------------------------------

/// v0301_key_params() entries equal the REAL production constants:
/// control pool / RAM / page bytes, the frozen control budget (LIMIT_NS,
/// CLASS_LIMITS, WINDOW_NS), the F12 §7.5.6 refill watermarks and the
/// F13 安0.12 audit candidate. Missing required keys fail loudly.
#[test]
fn parameter_code_constant_binding() {
    let reg = v0301_key_params();
    assert!(!reg.is_empty());

    // 安0.10 design-table owner/key, exact landed registrations.
    require_int(&reg, "PlatformSchema.v1", "platform.ram_bytes", RAM_BYTES);
    require_int(&reg, "PlatformSchema.v1", "platform.page_bytes", PAGE);
    require_int(
        &reg,
        "ResourceSchema.v1",
        "resource.control_pool_bytes",
        CONTROL_POOL_BYTES as u64,
    );

    // Frozen control budget. The design table spells the window/total in
    // ms; the production constants are ns. Bind the ms keys to the ns
    // constants divided by 10^6 (no second fact source).
    require_int(
        &reg,
        "ResourceSchema.v1",
        "resource.control_total_ms",
        LIMIT_NS / 1_000_000,
    );
    require_int(
        &reg,
        "ResourceSchema.v1",
        "resource.cpu_window_ms",
        WINDOW_NS / 1_000_000,
    );
    // CLASS_LIMITS contains 7.5ms: only the ns integer array is legal under
    // 安0.10 (no floats). Bind the whole ordered array to production.
    assert_eq!(
        reg.lookup("RoleBudget.v0199", "class_limits_ns"),
        Some(ParamValue::IntArray(&CLASS_LIMITS)),
        "class_limits_ns must equal the production CLASS_LIMITS array"
    );

    // F12 §7.5.6 refill watermarks, registered as 安0.12 candidates under
    // ResourceSchema.v0301. Values mirror pages::refill_amount (test 11
    // proves the behavior independently). Candidate status is mandatory:
    // these are projections, not locked facts.
    for (key, expected) in [
        ("refill.pages_low", 8u64),
        ("refill.pages_high", 32),
        ("refill.pages_batch", 32),
        ("credit_low", 1),
        ("credit_high", 4),
        ("credit_batch", 4),
    ] {
        require_int(&reg, "ResourceSchema.v0301", key, expected);
        require_candidate(&reg, "ResourceSchema.v0301", key);
    }

    // 安0.12 AuditSchedule candidate: audit_turn_max = 8, Candidate status.
    require_int(&reg, "AuditSchedule.v0301", "audit_turn_max", 8);
    require_candidate(&reg, "AuditSchedule.v0301", "audit_turn_max");

    // Remaining 安0.12 resource projections (design 安0.12 table).
    require_int(&reg, "ResourceSchema.v0301", "page.delegate_bits", 2);
    require_candidate(&reg, "ResourceSchema.v0301", "page.delegate_bits");
    require_int(&reg, "ResourceSchema.v0301", "idle_windows", 2);
    require_candidate(&reg, "ResourceSchema.v0301", "idle_windows");
    require_int(&reg, "ResourceSchema.v0301", "shard_sample_attempts", 2);
    require_candidate(&reg, "ResourceSchema.v0301", "shard_sample_attempts");

    // policy_lock_v0199 frozen budgets, bound as code constants (Locked).
    require_int(&reg, "PolicyLock.v0199", "work_budget_ns", WORK_BUDGET_NS);
    require_int(
        &reg,
        "PolicyLock.v0199",
        "irq_off_budget_ns",
        IRQ_OFF_BUDGET_NS,
    );
    require_int(
        &reg,
        "PolicyLock.v0199",
        "acquisition_budget_ns",
        ACQUISITION_BUDGET_NS,
    );
    require_int(
        &reg,
        "ResourceSchema.v1",
        "resource.lock_max_held",
        MAX_LOCKS_PER_IRQ_OFF as u64,
    );
}

// ---------------------------------------------------------------------------
// 8. Permission matrices == production, full combination.
// ---------------------------------------------------------------------------

/// Both consistency checks pass and report no mismatch; independently of
/// the check functions, every control_rpc_matrix row is re-derived against
/// Op::permits_role for roles 1..=15 (180 combinations), and the capability
/// matrix covers all 12 design kinds with the F13 安0.7 bit table bound to
/// the production rights constants.
#[test]
fn permission_matrices_match_production() {
    assert_eq!(check_capability_consistency(), Ok(()));
    assert_eq!(check_rpc_consistency(), Ok(()));
    assert_eq!(find_capability_mismatch(), None);
    assert_eq!(find_rpc_mismatch(), None);

    // Independent RPC cross-check: rebuild each mask from the REAL
    // Op::permits_role, not from the matrix or the check function.
    let rpc = control_rpc_matrix();
    assert_eq!(rpc.len(), 12, "exactly the 12 frozen ops");
    let mut seen_op = [false; 13];
    for row in rpc {
        assert!((1..=12).contains(&row.op), "foreign op code {}", row.op);
        assert!(!seen_op[row.op as usize], "duplicate op {}", row.op);
        seen_op[row.op as usize] = true;
        let op = op_of(row.op);
        let mut expected = 0u32;
        for role in 1u16..=15 {
            if op.permits_role(role) {
                expected |= 1u32 << (role - 1);
            }
            assert_eq!(
                row.roles_mask & (1u32 << (role - 1)) != 0,
                op.permits_role(role),
                "op {} role {} drift",
                row.op,
                role
            );
        }
        assert_eq!(row.roles_mask, expected, "op {} mask", row.op);
        assert_eq!(row.roles_mask & !0x7FFF, 0, "roles are bounded to 1..=15");
    }
    assert!(seen_op[1..].iter().all(|s| *s), "every op 1..=12 covered");

    // Capability matrix: all 12 design kinds, exactly once, design bits.
    let caps = capability_matrix();
    assert_eq!(caps.len(), 12);
    let mut seen_kind = [false; 13];
    // F13 安0.7 defined bits: 0..=3, 8..=14, 16..=17, 24..=28.
    let defined: u64 = 0xF | (0x7F << 8) | (0x3 << 16) | (0x1F << 24);
    for row in caps {
        assert!((1..=12).contains(&row.kind), "foreign kind {}", row.kind);
        assert!(!seen_kind[row.kind as usize], "duplicate kind {}", row.kind);
        seen_kind[row.kind as usize] = true;
        assert_eq!(row.allowed_mask & !defined, 0, "reserved bits must be 0");
        let expected: u64 = match row.kind {
            1 => 0b1110,                                        // TASK bit1..3
            2 => (1 << 8) | (1 << 9) | (1 << 13),               // FILE
            3 => (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14), // DIRECTORY
            4 => IPC_SEND | IPC_RECV,                           // IPC_ENDPOINT
            5 => 1 << 24,                                       // NET_ENDPOINT
            6 => 1 << 25,                                       // DEVICE
            7 => PLAN_PUBLISH,                                  // PLAN_ENDPOINT
            // CONTROL_ENDPOINT: bit27 OR the static-label IPC pair; the
            // landed S3 matrix carries the union (groups stay exclusive in
            // production, verified by check_capability_consistency).
            8 => CONTROL_DECISION | IPC_SEND | IPC_RECV,
            9 | 10 => 0,         // VM_REGION / OWNED_PAGE_SET
            11 => 1,             // SPAWN_GROUP bit0
            12 => SNAPSHOT_READ, // SNAPSHOT_VIEW
            _ => unreachable!(),
        };
        assert_eq!(row.allowed_mask, expected, "kind {} design bits", row.kind);
    }
    assert!(
        seen_kind[1..].iter().all(|s| *s),
        "every kind 1..=12 covered"
    );
}

/// Op::decode is private; mirror the frozen wire op table (control_rpc_v1.rs
/// Op discriminants) so the test can call the real permits_role.
fn op_of(v: u16) -> Op {
    match v {
        1 => Op::AuditRead,
        2 => Op::AuditAck,
        3 => Op::Promote,
        4 => Op::Rollback,
        5 => Op::EpochAllocate,
        6 => Op::TrialInstantiate,
        7 => Op::ValidationRegister,
        8 => Op::CandidateSubmit,
        9 => Op::DecisionRead,
        10 => Op::AdviceDisposition,
        11 => Op::ExecutorFetch,
        12 => Op::Ack,
        _ => panic!("frozen ControlRPC op table is 1..=12"),
    }
}

// ---------------------------------------------------------------------------
// 9. Cross-schema enum consistency: DecisionRecord v3 <-> AdviceDisposition.
// ---------------------------------------------------------------------------

/// F11 §6.1 pairing rules on legal/illegal vectors through the REAL
/// production decoders: source1 requires mode2/disposition1/reason8 and
/// advice presence; source0 reason7 pairs the REJECTED_FALLBACK disposition
/// (state2); sensitive domains 6/11/12/14 reject source1 and any adopted /
/// fallback disposition; observation states carry no decision key.
#[test]
fn cross_schema_enum_consistency() {
    let a = advice_wire();
    let rule = decision_rule_only();
    let ai = decision_ai_assisted();

    // Legal vectors decode and carry the frozen enum values.
    let rec = DecisionRecordV3::decode(&ai).unwrap();
    assert_eq!(rec.source, DecisionSource::AiAssisted);
    assert_eq!((rec.mode, rec.disposition, rec.reason_code), (2, 1, 8));
    assert!(rec.advice_present);
    let rrec = DecisionRecordV3::decode(&rule).unwrap();
    assert_eq!(rrec.source, DecisionSource::RuleOnly);
    assert_eq!(rrec.reason_code, 7);
    assert!(!rrec.advice_present);

    // source1 requires mode2 / disposition1 / reason8 / advice_present.
    for (at, val) in [(98usize, 0u8), (100, 0), (101, 0)] {
        let mut b = ai;
        b[at] = val;
        assert!(DecisionRecordV3::decode(&b).is_err(), "byte {at}");
    }
    let mut b = ai;
    put32(&mut b, 108, 7);
    assert!(DecisionRecordV3::decode(&b).is_err(), "AI reason must be 8");
    // reason8 is AI-only; a rule-only record cannot claim it.
    let mut b = rule;
    put32(&mut b, 108, 8);
    assert!(DecisionRecordV3::decode(&b).is_err());

    // Sensitive domains reject source1 (Denied), but allow rule-only.
    for dom in [6u16, 11, 12, 14] {
        let mut b = ai;
        put16(&mut b, 94, dom);
        assert_eq!(DecisionRecordV3::decode(&b), Err(Error::Denied));
        let mut r = rule;
        put16(&mut r, 94, dom);
        assert!(DecisionRecordV3::decode(&r).is_ok());
    }

    // state2 REJECTED_FALLBACK pairs source0/reason7 (F11 §6.1).
    let d2 = disposition_wire(&a, &rule, 2, 3, 1, 0);
    let p2 = AdviceDispositionV1::decode(&d2).unwrap();
    assert_eq!(p2.state, 2);
    assert_eq!(p2.matches_decision_pair(1, &a, &rule), Ok(()));
    // An adopted disposition can never pair a rule-only decision...
    let d1r = disposition_wire(&a, &rule, 1, 0, 0, 1);
    assert_eq!(
        AdviceDispositionV1::decode(&d1r)
            .unwrap()
            .matches_decision_pair(1, &a, &rule),
        Err(Error::Denied)
    );
    // ...and a fallback disposition can never pair an AI decision.
    let d2a = disposition_wire(&a, &ai, 2, 3, 1, 0);
    assert_eq!(
        AdviceDispositionV1::decode(&d2a)
            .unwrap()
            .matches_decision_pair(1, &a, &ai),
        Err(Error::Denied)
    );
    // state1 ADOPTED pairs the AI decision with matching advice key.
    let d1 = disposition_wire(&a, &ai, 1, 0, 0, 1);
    let p1 = AdviceDispositionV1::decode(&d1).unwrap();
    assert_eq!(p1.state, 1);
    assert_eq!(p1.matches_decision_pair(1, &a, &ai), Ok(()));
    // Rebinding the advisor epoch inside an otherwise valid AI decision is
    // denied even when the disposition digest is recomputed over it.
    let mut ai2 = ai;
    put64(&mut ai2, 112, 8);
    let d1b = disposition_wire(&a, &ai2, 1, 0, 0, 1);
    assert_eq!(
        AdviceDispositionV1::decode(&d1b)
            .unwrap()
            .matches_decision_pair(1, &a, &ai2),
        Err(Error::Denied)
    );

    // Sensitive domains: no adopted/fallback disposition at all.
    let mut ds = disposition_wire(&a, &rule, 1, 0, 0, 1);
    put16(&mut ds, 88, 6);
    assert!(AdviceDispositionV1::decode(&ds).is_err());
    // state6 (sensitive-domain observation) requires reason2 AND a
    // sensitive domain; observation states carry no decision key.
    let mut obs = disposition_wire(&a, &rule, 6, 2, 1, 0);
    put64(&mut obs, 40, 0); // controller_epoch
    put64(&mut obs, 48, 0); // decision_seq
    put32(&mut obs, 96, 0); // allowed_mask
    put16(&mut obs, 100, u16::MAX); // fallback_index
    put16(&mut obs, 104, u16::MAX); // selected_index
    put16(&mut obs, 106, u16::MAX); // choice_policy
    obs[176..208].fill(0); // decision_digest
    put16(&mut obs, 88, 6);
    assert!(AdviceDispositionV1::decode(&obs).is_ok());
    assert_eq!(
        AdviceDispositionV1::decode(&obs)
            .unwrap()
            .matches_decision_pair(1, &a, &rule),
        Err(Error::Denied)
    );
    put16(&mut obs, 88, 1);
    assert!(
        AdviceDispositionV1::decode(&obs).is_err(),
        "state6 is sensitive-domain only"
    );
}

// ---------------------------------------------------------------------------
// 10. Cross-schema binding: PlanHeader flags <-> DecisionRecord source.
// ---------------------------------------------------------------------------

/// plan_wire_v2 check_sidecar: flags==0 forbids an AI-assisted sidecar,
/// flags==1 requires one and binds its advice_model_generation to the
/// header. Legal/illegal vectors go through the REAL production encoder
/// and sidecar gate (independent byte vectors are the S4 lane).
#[test]
fn plan_flags_bind_decision_source() {
    const PLAN_FRAME: usize = PLAN_HEADER_BYTES + POLICY_ENVELOPE_BYTES + 4;
    fn header(flags: u16, model_gen: u64) -> PlanHeaderV2 {
        PlanHeaderV2 {
            plan_seq: 1,
            base_plan_version: 0,
            active_model_generation: model_gen,
            controller_epoch: 2,
            snapshot_seq: 3,
            active_until_local_ns: 10000,
            action_count: 1,
            flags,
        }
    }
    fn action(model_hash: [u8; 32]) -> PolicyActionV2<'static> {
        PolicyActionV2 {
            domain_id: 1,
            action_kind: 1,
            controller_epoch: 2,
            decision_seq: 4,
            snapshot_seq: 3,
            target_id: 17,
            target_generation: 1,
            ledger_generation: 5,
            core_generation: 6,
            expires_local_ns: 200,
            model_hash,
            candidate_set_hash: hash32(1),
            candidate_index: 1,
            action_payload: &[2, 0],
        }
    }
    fn encode(flags: u16, model_gen: u64, model_hash: [u8; 32]) -> [u8; PLAN_FRAME] {
        let mut out = [0u8; PLAN_FRAME];
        let n = encode_single_action(header(flags, model_gen), action(model_hash), &mut out)
            .expect("legal single-action plan");
        assert_eq!(n, PLAN_FRAME);
        out
    }

    // PlanV2 borrows the frame bytes: bind the encoded arrays to locals
    // before decoding (a temporary would be dropped while borrowed).
    let f0 = encode(0, 0, [0; 32]);
    let p0 = PlanV2::decode(&f0).unwrap();
    assert_eq!(p0.header.flags, 0);
    assert!(
        p0.matches_untrusted_sidecars(&[sidecar_rule_only()])
            .is_ok()
    );
    assert!(
        p0.matches_untrusted_sidecars(&[sidecar_ai(13)]).is_err(),
        "flags0 plan can never carry an AI-assisted decision"
    );
    assert!(p0.matches_untrusted_sidecars(&[]).is_err());

    let f1 = encode(1, 13, hash32(3));
    let p1 = PlanV2::decode(&f1).unwrap();
    assert_eq!(p1.header.flags, 1);
    assert!(p1.matches_untrusted_sidecars(&[sidecar_ai(13)]).is_ok());
    assert!(
        p1.matches_untrusted_sidecars(&[sidecar_rule_only()])
            .is_err(),
        "flags1 plan requires an AI-assisted decision"
    );
    assert!(
        p1.matches_untrusted_sidecars(&[sidecar_ai(14)]).is_err(),
        "advice model generation must equal the header generation"
    );

    // flags outside {0,1} are not a legal plan identity.
    let mut out = [0u8; PLAN_FRAME];
    assert!(encode_single_action(header(2, 0), action([0; 32]), &mut out).is_err());
}

// ---------------------------------------------------------------------------
// 11. Refill watermarks: pages::refill_amount behavior == design 8/32/32, 1/4/4.
// ---------------------------------------------------------------------------

/// Independent behavioral proof of the F12 §7.5.6 refill watermarks (the
/// registry binding is test 7). low is the trigger boundary (refill only
/// at available <= low), high is the target (refill = high - available when
/// uncapped), and the root/subject remainders cap the grant. At available=0
/// behavior observes min(high, batch); the exact batch values are bound via
/// the registry because high==batch makes them behaviorally inseparable.
#[test]
fn refill_watermarks_match_design_behavior() {
    assert_eq!(FRAME_COUNT, COUNT);
    // Page: low=8, high=32, batch=32.
    assert_eq!(refill_amount(Kind::Page, 9, 1000, 1000), 0);
    assert_eq!(refill_amount(Kind::Page, 8, 1000, 1000), 24); // 32 - 8
    assert_eq!(refill_amount(Kind::Page, 1, 1000, 1000), 31); // 32 - 1
    assert_eq!(refill_amount(Kind::Page, 0, 1000, 1000), 32); // min(high, batch)
    assert_eq!(refill_amount(Kind::Page, 0, 5, 1000), 5); // root remainder cap
    assert_eq!(refill_amount(Kind::Page, 0, 1000, 3), 3); // subject remainder cap
    assert_eq!(refill_amount(Kind::Page, 8, 2, 1000), 2);
    // Credit: low=1, high=4, batch=4.
    assert_eq!(refill_amount(Kind::Credit, 2, 1000, 1000), 0);
    assert_eq!(refill_amount(Kind::Credit, 1, 1000, 1000), 3); // 4 - 1
    assert_eq!(refill_amount(Kind::Credit, 0, 1000, 1000), 4); // min(high, batch)
    assert_eq!(refill_amount(Kind::Credit, 0, 1, 1000), 1);
}

// ---------------------------------------------------------------------------
// 12. Gap ledger honesty: infrastructure != G1 freeze declaration.
// ---------------------------------------------------------------------------

/// The parameter gap ledger is non-empty and declares the G1-pending full
/// coverage (安0.10: 未穷尽参数留缺口台账，不假称 100%). The registry still
/// carries Candidate entries, so it cannot be read as an all-Locked freeze.
/// The manifest exposes NO global freeze API — per-entry Locked only means
/// "design bytes pinned", and the provisional manifest magic stays
/// Provisional (test 4). This file asserts infrastructure consistency; it
/// does NOT declare G1 freeze or a runtime PASS.
#[test]
fn gap_ledger_honesty() {
    let reg = v0301_key_params();
    let ledger = reg.gap_ledger();
    assert!(
        !ledger.is_empty(),
        "安0.10 requires an explicit gap ledger; empty would claim 100% coverage"
    );
    assert!(
        ledger.iter().any(|s| s.contains("G1")),
        "the ledger must declare the G1-pending full use-point coverage"
    );
    // A Candidate entry proves the registry is not an all-Locked freeze
    // claim (安0.12 projections remain candidates until G1).
    require_candidate(&reg, "AuditSchedule.v0301", "audit_turn_max");
    // The inventory likewise carries no frozen-status assertion beyond the
    // per-entry design-byte status; its provisional entry is asserted in
    // provisional_status_honesty. Nothing here upgrades the DRAFT design.
    assert!(!v0301_inventory().is_empty());
}

// ---------------------------------------------------------------------------
// Production wire builders for tests 9/10 (field values mirror the existing
// production unit vectors; the codecs under test are the REAL ones).
// ---------------------------------------------------------------------------

fn advice_wire() -> [u8; ADVICE_BYTES] {
    let mut a = [0u8; ADVICE_BYTES];
    put32(&mut a, 0, ADVICE_MAGIC);
    put16(&mut a, 4, ADVICE_VERSION);
    put16(&mut a, 6, ADVICE_BYTES as u16);
    for (at, v) in [
        (8, 7u64), // advisor_epoch
        (16, 9),   // advice_seq
        (24, 4),   // snapshot_seq
        (32, 17),  // target.id
        (40, 5),   // target.generation
        (48, 2),   // ledger_generation
        (56, 3),   // core_generation
        (64, 200), // expires_ns
        (72, 6),   // active_model_generation
    ] {
        put64(&mut a, at, v);
    }
    put16(&mut a, 80, 1); // domain
    put16(&mut a, 82, 1); // action_kind
    put16(&mut a, 84, 0); // recommended_index
    put16(&mut a, 86, 2); // candidate_count
    a[88..120].fill(3); // model_hash
    a[120..152].fill(4); // candidate_set_hash
    a
}

/// Rule-only decision, reason7 (REJECTED_FALLBACK pairing), matching the
/// advice key above: boot1/controller2/decision_seq3/snapshot4/target17-5/
/// ledger2/core3, selected==fallback==1, recommended absent.
fn decision_rule_only() -> [u8; DECISION_BYTES] {
    let mut d = [0u8; DECISION_BYTES];
    put32(&mut d, 0, DECISION_MAGIC);
    put16(&mut d, 4, DECISION_VERSION);
    put16(&mut d, 6, DECISION_BYTES as u16);
    for (at, v) in [
        (8, 1u64),  // boot_epoch
        (16, 2),    // controller_epoch
        (24, 3),    // decision_seq
        (32, 8),    // plan_seq
        (40, 4),    // snapshot_seq
        (48, 17),   // target_id
        (56, 5),    // target_generation
        (64, 2),    // ledger_generation
        (72, 3),    // core_generation
        (80, 5),    // rules_generation
        (144, 200), // decision_expires_ns
    ] {
        put64(&mut d, at, v);
    }
    put32(&mut d, 88, 1); // rule_id
    put16(&mut d, 92, 0); // action_index
    put16(&mut d, 94, 1); // domain_id
    put16(&mut d, 96, 1); // action_kind
    // mode/source/disposition/advice_present stay 0 (rule-only).
    put16(&mut d, 102, 1); // selected_index
    put16(&mut d, 104, u16::MAX); // recommended_index absent
    put32(&mut d, 108, 7); // reason_code
    put32(&mut d, 152, 0b11); // allowed_mask
    put16(&mut d, 156, 1); // fallback_index
    put16(&mut d, 158, 0); // choice_policy
    d[160..192].fill(5); // rules_hash
    d[192..224].fill(6); // plan_digest
    d[224..256].fill(4); // candidate_set_hash (matches advice)
    d
}

/// AI-assisted decision: mode2/source1/disposition1/reason8, advice key
/// bound to the advice envelope (advisor7/seq9/model6), recommended==
/// selected==0, choice_policy1.
fn decision_ai_assisted() -> [u8; DECISION_BYTES] {
    let mut d = decision_rule_only();
    d[98] = 2; // mode ASSISTED
    d[99] = 1; // source AI_ASSISTED
    d[100] = 1; // disposition ADOPTED
    d[101] = 1; // advice_present
    put16(&mut d, 102, 0); // selected == recommended
    put16(&mut d, 104, 0); // recommended_index
    put32(&mut d, 108, 8); // reason_code
    put64(&mut d, 112, 7); // advisor_epoch
    put64(&mut d, 120, 9); // advice_seq
    put64(&mut d, 128, 6); // advice_model_generation
    put16(&mut d, 158, 1); // choice_policy
    d
}

fn disposition_wire(
    a: &[u8],
    d: &[u8],
    state: u16,
    reason: u16,
    selected: u16,
    choice: u16,
) -> [u8; DISPOSITION_BYTES] {
    let mut b = [0u8; DISPOSITION_BYTES];
    put32(&mut b, 0, DISPOSITION_MAGIC);
    put16(&mut b, 4, DISPOSITION_VERSION);
    put16(&mut b, 6, DISPOSITION_BYTES as u16);
    for (at, v) in [
        (8, 1u64), // boot_epoch
        (16, 7),   // advisor_epoch
        (24, 9),   // advice_seq
        (32, 4),   // snapshot_seq
        (40, 2),   // controller_epoch
        (48, 3),   // decision_seq
        (56, 17),  // target.id
        (64, 5),   // target.generation
        (72, 6),   // model_generation
        (80, 150), // processed_ns (< advice/decision expiry 200)
    ] {
        put64(&mut b, at, v);
    }
    put16(&mut b, 88, 1); // domain_id
    put16(&mut b, 90, 1); // action_kind
    put16(&mut b, 92, state);
    put16(&mut b, 94, reason);
    put32(&mut b, 96, 0b11); // allowed_mask
    put16(&mut b, 100, 1); // fallback_index
    put16(&mut b, 102, 0); // recommended_index (matches advice)
    put16(&mut b, 104, selected);
    put16(&mut b, 106, choice);
    b[112..144].fill(4); // candidate_set_hash
    b[144..176].copy_from_slice(&sha256(a)); // advice_digest
    b[176..208].copy_from_slice(&sha256(d)); // decision_digest
    b[208..240].fill(5); // rules_hash
    b
}

/// Rule-only sidecar matching the test-10 plan action (plan_seq1,
/// decision_seq4, snapshot3, target17-1, ledger5/core6, expires200,
/// candidate_index1, candidate_set_hash hash32(1)).
fn sidecar_rule_only() -> [u8; DECISION_BYTES] {
    let mut d = [0u8; DECISION_BYTES];
    put32(&mut d, 0, DECISION_MAGIC);
    put16(&mut d, 4, DECISION_VERSION);
    put16(&mut d, 6, DECISION_BYTES as u16);
    for (at, v) in [
        (8, 1u64),  // boot_epoch
        (16, 2),    // controller_epoch
        (24, 4),    // decision_seq
        (32, 1),    // plan_seq
        (40, 3),    // snapshot_seq
        (48, 17),   // target_id
        (56, 1),    // target_generation
        (64, 5),    // ledger_generation
        (72, 6),    // core_generation
        (80, 7),    // rules_generation
        (144, 200), // decision_expires_ns
    ] {
        put64(&mut d, at, v);
    }
    put32(&mut d, 88, 8); // rule_id
    put16(&mut d, 92, 0); // action_index
    put16(&mut d, 94, 1); // domain_id
    put16(&mut d, 96, 1); // action_kind
    put16(&mut d, 102, 1); // selected_index == candidate_index
    put16(&mut d, 104, u16::MAX); // recommended absent
    put32(&mut d, 108, 2); // reason_code (rule-only legal set)
    put32(&mut d, 152, 0b11); // allowed_mask
    put16(&mut d, 156, 1); // fallback_index
    put16(&mut d, 158, 0); // choice_policy
    d[160] = 1; // rules_hash
    d[192] = 2; // plan_digest
    d[224] = 1; // candidate_set_hash (matches action)
    d
}

/// AI-assisted sidecar for the flags1 plan; advice_model_generation is the
/// parameter so the header-binding negative vector can vary it.
fn sidecar_ai(model_gen: u64) -> [u8; DECISION_BYTES] {
    let mut d = sidecar_rule_only();
    d[98] = 2; // mode ASSISTED
    d[99] = 1; // source AI_ASSISTED
    d[100] = 1; // disposition ADOPTED
    d[101] = 1; // advice_present
    put16(&mut d, 104, 1); // recommended == selected
    put32(&mut d, 108, 8); // reason_code
    put64(&mut d, 112, 11); // advisor_epoch
    put64(&mut d, 120, 12); // advice_seq
    put64(&mut d, 128, model_gen); // advice_model_generation
    put16(&mut d, 158, 1); // choice_policy
    d
}
