//! F11 §13.1 SecurityBrainConfig v2 (128B) + SecurityBrainModelManifest v2
//! (192B) frozen wire codecs and the protected registration gate.
//!
//! Audit finding L08-003: the security brain's mode, CPU budget and model
//! identity previously depended on ad-hoc adapter parameters. This module
//! replaces that with a frozen registration supplied only by a trusted build
//! and an independent manager role. Advice and model output have NO entry
//! point here: they can never rewrite the config, the budget, or the mode.
//!
//! Mode governance follows F11 §6.1: the registered mode is fixed at
//! registration; at runtime only the registered supervisor may TIGHTEN it
//! (Assisted -> Shadow -> Disabled) and may restore it only through a frozen
//! permit self-check, never above the registered ceiling. ANY registration
//! error degrades to DISABLED (fail-closed); a degraded registration can never
//! be restored and requires a fresh trusted registration.
//!
//! All codecs are explicit little-endian, no padding, and never build Rust
//! references to unaligned fields: words are copied into arrays and read with
//! `from_le_bytes`. No heap allocation; bounded arrays and checked comparisons
//! only. This is host-testable mechanism evidence, not a G1 freeze or a runtime
//! PASS claim (see plans/f11-dual-brain-control-budget.md, lane B1).
use super::{Error, Identity, security_finding::FindingMode};

/// Fixed SecurityBrainConfig v2 wire length (F11 §13.1).
pub const CONFIG_BYTES: usize = 128;
/// Fixed SecurityBrainModelManifest v2 wire length (F11 §13.1).
pub const MANIFEST_BYTES: usize = 192;
/// Config magic, CYSB family (F11 §13.1, design-frozen).
pub const CONFIG_MAGIC: u32 = 0x4359_5342;
/// Manifest magic, CYSM family.
///
/// PROVISIONAL value `0x4359534D`. The DRAFT F11 design does not pin a
/// manifest-specific magic (verified against the original docx: the magic
/// inventory carries no Manifest entry). G1 confirmation is pending. This is
/// NOT a design-frozen byte; do not treat it as frozen until G1 pins it.
pub const MANIFEST_MAGIC: u32 = 0x4359_534D;

/// Frozen per-window security-brain CPU budget, 8ms (F11 §13.1 / SAD-00 §4.1).
/// These are frozen budget values, not configurable knobs: decode rejects any
/// deviation so a model or adapter cannot widen its own allowance.
pub const CPU_BUDGET_NS: u64 = 8_000_000;
/// Frozen single-evaluation CPU ceiling, 2ms (F11 §13.1).
pub const SINGLE_NS: u64 = 2_000_000;
/// Frozen finding deadline, 50ms (F11 §13.1).
pub const DEADLINE_NS: u64 = 50_000_000;
/// Frozen maximum sanitized input size (F11 §13.1).
pub const MAX_INPUT_BYTES: u32 = 4096;
/// Frozen maximum model image size (F11 §13.1 / §13.1.1 candidate cap).
pub const MAX_MODEL_BYTES: u32 = 32768;
/// Frozen maximum findings per window (F11 §13.1).
pub const MAX_FINDINGS: u16 = 4;

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    let a = b.get(at..at + 2).ok_or(Error::Invalid)?;
    Ok(u16::from_le_bytes([a[0], a[1]]))
}
fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    let a = b.get(at..at + 4).ok_or(Error::Invalid)?;
    Ok(u32::from_le_bytes([a[0], a[1], a[2], a[3]]))
}
fn u64_at(b: &[u8], at: usize) -> Result<u64, Error> {
    let a = b.get(at..at + 8).ok_or(Error::Invalid)?;
    Ok(u64::from_le_bytes([
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
    ]))
}
fn hash_at(b: &[u8], at: usize) -> Result<[u8; 32], Error> {
    b.get(at..at + 32)
        .ok_or(Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)
}
fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).into()
}

/// Wire discriminants for the security-brain mode (F11 §13.1: 0 DISABLED,
/// 1 SHADOW, 2 ASSISTED). Reuses the custody `FindingMode` so the registration
/// gate and the finding consumer speak the same mode vocabulary.
fn mode_from_u16(v: u16) -> Result<FindingMode, Error> {
    match v {
        0 => Ok(FindingMode::Disabled),
        1 => Ok(FindingMode::Shadow),
        2 => Ok(FindingMode::Assisted),
        _ => Err(Error::Invalid),
    }
}
const fn mode_to_u16(mode: FindingMode) -> u16 {
    match mode {
        FindingMode::Disabled => 0,
        FindingMode::Shadow => 1,
        FindingMode::Assisted => 2,
    }
}
/// Ordinal used to enforce "tighten only downward". Disabled < Shadow < Assisted.
const fn mode_rank(mode: FindingMode) -> u8 {
    match mode {
        FindingMode::Disabled => 0,
        FindingMode::Shadow => 1,
        FindingMode::Assisted => 2,
    }
}

/// Frozen SecurityBrainConfig v2 (F11 §13.1). The budget fields are constants
/// on the wire; only the epochs, mode and the two binding hashes vary, and all
/// of those are fixed at trusted registration. Advice cannot modify them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityBrainConfigV2 {
    pub boot_epoch: u64,
    pub security_epoch: u64,
    pub mode: FindingMode,
    pub security_rule_hash: [u8; 32],
    pub model_hash: [u8; 32],
}
impl SecurityBrainConfigV2 {
    /// Strict decode: exact 128B length, magic/version/len, cpu_id=0,
    /// max_findings=4, reserved=0, every frozen budget constant exact, mode in
    /// 0..=2, and both epochs nonzero. Any deviation is `Invalid` (fail-closed).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CONFIG_BYTES
            || u32_at(bytes, 0)? != CONFIG_MAGIC
            || u16_at(bytes, 4)? != 2
            || usize::from(u16_at(bytes, 6)?) != CONFIG_BYTES
            || u16_at(bytes, 24)? != 0
            || u16_at(bytes, 28)? != MAX_FINDINGS
            || u16_at(bytes, 30)? != 0
            || u64_at(bytes, 32)? != CPU_BUDGET_NS
            || u64_at(bytes, 40)? != SINGLE_NS
            || u64_at(bytes, 48)? != DEADLINE_NS
            || u32_at(bytes, 56)? != MAX_INPUT_BYTES
            || u32_at(bytes, 60)? != MAX_MODEL_BYTES
        {
            return Err(Error::Invalid);
        }
        let boot_epoch = u64_at(bytes, 8)?;
        let security_epoch = u64_at(bytes, 16)?;
        let mode = mode_from_u16(u16_at(bytes, 26)?)?;
        if boot_epoch == 0 || security_epoch == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            boot_epoch,
            security_epoch,
            mode,
            security_rule_hash: hash_at(bytes, 64)?,
            model_hash: hash_at(bytes, 96)?,
        })
    }
    /// Pure serializer. It writes the frozen constants and the stored fields;
    /// it does not validate. `decode` remains the strict gate, so encoding an
    /// invalid state (e.g. zero epochs) yields bytes that `decode` rejects.
    pub fn encode(&self) -> [u8; CONFIG_BYTES] {
        let mut b = [0u8; CONFIG_BYTES];
        b[0..4].copy_from_slice(&CONFIG_MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[6..8].copy_from_slice(&(CONFIG_BYTES as u16).to_le_bytes());
        b[8..16].copy_from_slice(&self.boot_epoch.to_le_bytes());
        b[16..24].copy_from_slice(&self.security_epoch.to_le_bytes());
        // cpu_id 24..26 stays 0 (CPU0-only control plane).
        b[26..28].copy_from_slice(&mode_to_u16(self.mode).to_le_bytes());
        b[28..30].copy_from_slice(&MAX_FINDINGS.to_le_bytes());
        // reserved 30..32 stays 0.
        b[32..40].copy_from_slice(&CPU_BUDGET_NS.to_le_bytes());
        b[40..48].copy_from_slice(&SINGLE_NS.to_le_bytes());
        b[48..56].copy_from_slice(&DEADLINE_NS.to_le_bytes());
        b[56..60].copy_from_slice(&MAX_INPUT_BYTES.to_le_bytes());
        b[60..64].copy_from_slice(&MAX_MODEL_BYTES.to_le_bytes());
        b[64..96].copy_from_slice(&self.security_rule_hash);
        b[96..128].copy_from_slice(&self.model_hash);
        b
    }
}

/// Frozen SecurityBrainModelManifest v2 (F11 §13.1). Binds the model image and
/// its schema/vector hashes to the exact config bytes via `config_hash`.
/// `input_schema_hash` binds SecurityBrainSchema v2 and `output_schema_hash`
/// binds Finding v2. Any error degrades the registration to DISABLED.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityBrainModelManifestV2 {
    pub runtime_abi: u32,
    pub model_bytes: u32,
    pub model_hash: [u8; 32],
    pub input_schema_hash: [u8; 32],
    pub output_schema_hash: [u8; 32],
    pub config_hash: [u8; 32],
    pub vector_hash: [u8; 32],
}
impl SecurityBrainModelManifestV2 {
    /// Strict decode: exact 192B length, magic/version/len, reserved 16B zero,
    /// `0 < model_bytes <= MAX_MODEL_BYTES`, and all five hashes nonzero.
    /// `runtime_abi` is supplied by the trusted build and is not pinned by the
    /// DRAFT design, so it is carried as-is (validated in production wiring).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != MANIFEST_BYTES
            || u32_at(bytes, 0)? != MANIFEST_MAGIC
            || u16_at(bytes, 4)? != 2
            || usize::from(u16_at(bytes, 6)?) != MANIFEST_BYTES
            || bytes[176..].iter().any(|v| *v != 0)
        {
            return Err(Error::Invalid);
        }
        let model_bytes = u32_at(bytes, 12)?;
        if model_bytes == 0 || model_bytes > MAX_MODEL_BYTES {
            return Err(Error::Invalid);
        }
        let value = Self {
            runtime_abi: u32_at(bytes, 8)?,
            model_bytes,
            model_hash: hash_at(bytes, 16)?,
            input_schema_hash: hash_at(bytes, 48)?,
            output_schema_hash: hash_at(bytes, 80)?,
            config_hash: hash_at(bytes, 112)?,
            vector_hash: hash_at(bytes, 144)?,
        };
        if [
            value.model_hash,
            value.input_schema_hash,
            value.output_schema_hash,
            value.config_hash,
            value.vector_hash,
        ]
        .iter()
        .any(|h| *h == [0; 32])
        {
            return Err(Error::Invalid);
        }
        Ok(value)
    }
    /// Pure serializer; `decode` remains the strict gate (see config encode).
    pub fn encode(&self) -> [u8; MANIFEST_BYTES] {
        let mut b = [0u8; MANIFEST_BYTES];
        b[0..4].copy_from_slice(&MANIFEST_MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[6..8].copy_from_slice(&(MANIFEST_BYTES as u16).to_le_bytes());
        b[8..12].copy_from_slice(&self.runtime_abi.to_le_bytes());
        b[12..16].copy_from_slice(&self.model_bytes.to_le_bytes());
        b[16..48].copy_from_slice(&self.model_hash);
        b[48..80].copy_from_slice(&self.input_schema_hash);
        b[80..112].copy_from_slice(&self.output_schema_hash);
        b[112..144].copy_from_slice(&self.config_hash);
        b[144..176].copy_from_slice(&self.vector_hash);
        // reserved 176..192 stays 0.
        b
    }
}

/// Sentinel config exposed by a degraded registration. Every field is zero and
/// the mode is DISABLED; callers MUST check `degraded()` before trusting any
/// field. A degraded registration is unusable and can never be restored.
const fn disabled_config() -> SecurityBrainConfigV2 {
    SecurityBrainConfigV2 {
        boot_epoch: 0,
        security_epoch: 0,
        mode: FindingMode::Disabled,
        security_rule_hash: [0; 32],
        model_hash: [0; 32],
    }
}

/// Validate the trusted asset pair. Returns the frozen config on success.
/// `trusted_build=false` or any decode/binding failure is an error here, which
/// `register` converts into a degraded DISABLED registration (never a hard Err
/// for bad assets). Binding requires `manifest.config_hash == SHA-256(config)`
/// and `manifest.model_hash == config.model_hash` (F11 §13.1).
fn validated_assets(
    config_wire: &[u8],
    manifest_wire: &[u8],
    trusted_build: bool,
) -> Result<SecurityBrainConfigV2, Error> {
    if !trusted_build {
        return Err(Error::Denied);
    }
    let config = SecurityBrainConfigV2::decode(config_wire)?;
    let manifest = SecurityBrainModelManifestV2::decode(manifest_wire)?;
    if manifest.config_hash != sha256(config_wire) || manifest.model_hash != config.model_hash {
        return Err(Error::Invalid);
    }
    Ok(config)
}

/// Protected security-brain registration (F11 §13.1, §6.1; audit L08-003).
///
/// Only a trusted build plus an independent manager role can create a live
/// registration; the supervisor is a distinct identity that alone may tighten
/// or self-check-restore the mode. There is deliberately no setter that takes
/// model/advice input, so the model can never elevate or rewrite its own mode,
/// budget, or identity. All fields are private and bounded; no heap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectedBrainRegistration {
    /// Frozen config as registered (sentinel when degraded).
    config: SecurityBrainConfigV2,
    /// Frozen registered mode: the ceiling `restore` may never exceed.
    registered_mode: FindingMode,
    /// Current runtime mode; only `tighten`/`restore` may change it.
    current_mode: FindingMode,
    /// The only identity allowed to tighten/restore.
    supervisor: Identity,
    /// True when registration failed closed; such a body can never restore.
    degraded: bool,
}
impl ProtectedBrainRegistration {
    /// Register a frozen config/manifest pair.
    ///
    /// Identity gate: manager and supervisor must both be valid AND distinct
    /// (independent roles), else `Err(Denied)`. Asset gate: `trusted_build=false`
    /// or any decode/binding failure yields `Ok` of a degraded registration with
    /// `mode=Disabled` (error -> DISABLED, fail-closed) — never a hard `Err` for
    /// bad assets. Success freezes the registered mode for the restore ceiling.
    pub fn register(
        config_wire: &[u8],
        manifest_wire: &[u8],
        trusted_build: bool,
        manager: Identity,
        supervisor: Identity,
    ) -> Result<Self, Error> {
        if !manager.valid() || !supervisor.valid() || manager == supervisor {
            return Err(Error::Denied);
        }
        Ok(
            match validated_assets(config_wire, manifest_wire, trusted_build) {
                Ok(config) => Self {
                    registered_mode: config.mode,
                    current_mode: config.mode,
                    config,
                    supervisor,
                    degraded: false,
                },
                Err(_) => Self {
                    registered_mode: FindingMode::Disabled,
                    current_mode: FindingMode::Disabled,
                    config: disabled_config(),
                    supervisor,
                    degraded: true,
                },
            },
        )
    }
    /// Current runtime mode (never above the frozen registered mode).
    pub fn mode(&self) -> FindingMode {
        self.current_mode
    }
    /// True when registration failed closed; the body is DISABLED and unusable.
    pub fn degraded(&self) -> bool {
        self.degraded
    }
    /// Frozen registered config. Check `degraded()` first: a degraded body
    /// exposes the zeroed DISABLED sentinel, not a trustworthy config.
    pub fn config(&self) -> &SecurityBrainConfigV2 {
        &self.config
    }
    /// Tighten the mode, strictly downward (Assisted -> Shadow -> Disabled).
    /// Only the registered supervisor may call it; upward or equal is `Denied`.
    /// A degraded body is already Disabled, so every target is refused. There is
    /// no model/advice entry point: mode can only ever shrink here.
    pub fn tighten(&mut self, supervisor: Identity, to: FindingMode) -> Result<(), Error> {
        if supervisor != self.supervisor {
            return Err(Error::Denied);
        }
        if mode_rank(to) >= mode_rank(self.current_mode) {
            return Err(Error::Denied);
        }
        self.current_mode = to;
        Ok(())
    }
    /// Restore through a frozen-permit self-check (F11 §6.1). Only the registered
    /// supervisor; `self_check()` must pass; restores at most to the frozen
    /// registered mode. A degraded registration can NEVER restore (it requires a
    /// fresh trusted registration). On self-check failure the mode is unchanged
    /// and the error propagates.
    pub fn restore(
        &mut self,
        supervisor: Identity,
        self_check: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if supervisor != self.supervisor {
            return Err(Error::Denied);
        }
        if self.degraded {
            return Err(Error::Denied);
        }
        self_check()?;
        self.current_mode = self.registered_mode;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANAGER: Identity = Identity {
        id: 20,
        generation: 1,
    };
    const SUPERVISOR: Identity = Identity {
        id: 21,
        generation: 1,
    };
    /// A foreign/model-side identity: never the supervisor, so it must never be
    /// able to change the mode through any entry point.
    const MODEL: Identity = Identity {
        id: 7,
        generation: 1,
    };

    fn hash(tag: u8) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0] = tag;
        h
    }
    /// Valid Assisted config wire; negative tests mutate individual bytes.
    fn config_wire() -> [u8; CONFIG_BYTES] {
        SecurityBrainConfigV2 {
            boot_epoch: 1,
            security_epoch: 2,
            mode: FindingMode::Assisted,
            security_rule_hash: hash(0xA1),
            model_hash: hash(0xB2),
        }
        .encode()
    }
    /// Manifest bound to the exact config bytes (config_hash = SHA-256(config)).
    fn manifest_for(config: &[u8]) -> [u8; MANIFEST_BYTES] {
        SecurityBrainModelManifestV2 {
            runtime_abi: 1,
            model_bytes: 2772,
            model_hash: hash(0xB2),
            input_schema_hash: hash(0xC3),
            output_schema_hash: hash(0xD4),
            config_hash: sha256(config),
            vector_hash: hash(0xE5),
        }
        .encode()
    }

    #[test]
    fn config_round_trips_all_modes_and_carries_frozen_budgets() {
        for mode in [
            FindingMode::Disabled,
            FindingMode::Shadow,
            FindingMode::Assisted,
        ] {
            let c = SecurityBrainConfigV2 {
                boot_epoch: 1,
                security_epoch: 2,
                mode,
                security_rule_hash: hash(0xA1),
                model_hash: hash(0xB2),
            };
            let b = c.encode();
            assert_eq!(SecurityBrainConfigV2::decode(&b), Ok(c));
        }
        let b = config_wire();
        assert_eq!(u16_at(&b, 24).unwrap(), 0); // cpu_id
        assert_eq!(u16_at(&b, 28).unwrap(), MAX_FINDINGS);
        assert_eq!(u16_at(&b, 30).unwrap(), 0); // reserved
        assert_eq!(u64_at(&b, 32).unwrap(), CPU_BUDGET_NS);
        assert_eq!(u64_at(&b, 40).unwrap(), SINGLE_NS);
        assert_eq!(u64_at(&b, 48).unwrap(), DEADLINE_NS);
        assert_eq!(u32_at(&b, 56).unwrap(), MAX_INPUT_BYTES);
        assert_eq!(u32_at(&b, 60).unwrap(), MAX_MODEL_BYTES);
        // Exact length is mandatory.
        assert!(SecurityBrainConfigV2::decode(&b[..127]).is_err());
        assert!(SecurityBrainConfigV2::decode(&[0u8; 129]).is_err());
        assert!(SecurityBrainConfigV2::decode(&[0u8; 128]).is_err());
    }

    #[test]
    fn config_rejects_any_constant_mode_or_epoch_deviation() {
        // Single-byte mutations: magic/version/len/cpu_id/max_findings/reserved,
        // each frozen budget, an out-of-range mode, and zeroed epochs.
        for (at, val) in [
            (0, 1),  // magic
            (4, 1),  // version
            (6, 1),  // len
            (24, 1), // cpu_id
            (26, 3), // mode out of range
            (27, 1), // mode high byte -> 258
            (28, 5), // max_findings
            (30, 1), // reserved
            (32, 1), // cpu_budget_ns
            (40, 1), // single_ns
            (48, 1), // deadline_ns
            (56, 1), // max_input_bytes
            (60, 1), // max_model_bytes
            (8, 0),  // boot_epoch -> 0
            (16, 0), // security_epoch -> 0
        ] {
            let mut b = config_wire();
            b[at] = val;
            assert!(
                SecurityBrainConfigV2::decode(&b).is_err(),
                "offset {at} must fail closed"
            );
        }
    }

    #[test]
    fn manifest_round_trips_and_enforces_bounds_and_nonzero_hashes() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        let m = SecurityBrainModelManifestV2::decode(&mw).unwrap();
        assert_eq!(m.encode(), mw);
        assert_eq!(m.model_bytes, 2772);
        assert_eq!(m.config_hash, sha256(&cw));
        // model_bytes boundaries: 1 and MAX_MODEL_BYTES are accepted.
        for mb in [1u32, MAX_MODEL_BYTES] {
            let mut mm = m;
            mm.model_bytes = mb;
            assert_eq!(
                SecurityBrainModelManifestV2::decode(&mm.encode())
                    .unwrap()
                    .model_bytes,
                mb
            );
        }
        // magic/version/len/reserved deviations.
        for (at, val) in [(0, 1), (4, 1), (6, 1), (176, 1), (191, 1)] {
            let mut b = mw;
            b[at] = val;
            assert!(
                SecurityBrainModelManifestV2::decode(&b).is_err(),
                "offset {at}"
            );
        }
        // model_bytes out of bounds: 0 and MAX_MODEL_BYTES+1.
        for mb in [0u32, MAX_MODEL_BYTES + 1] {
            let mut b = mw;
            b[12..16].copy_from_slice(&mb.to_le_bytes());
            assert!(SecurityBrainModelManifestV2::decode(&b).is_err());
        }
        // Each of the five hashes must be nonzero.
        for at in [16, 48, 80, 112, 144] {
            let mut b = mw;
            b[at..at + 32].copy_from_slice(&[0; 32]);
            assert!(
                SecurityBrainModelManifestV2::decode(&b).is_err(),
                "zero hash at {at}"
            );
        }
        assert!(SecurityBrainModelManifestV2::decode(&mw[..191]).is_err());
    }

    #[test]
    fn register_success_freezes_mode_and_binds_hashes() {
        for mode in [
            FindingMode::Disabled,
            FindingMode::Shadow,
            FindingMode::Assisted,
        ] {
            let mut cw = config_wire();
            cw[26..28].copy_from_slice(&mode_to_u16(mode).to_le_bytes());
            let mw = manifest_for(&cw);
            let reg =
                ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR).unwrap();
            assert!(!reg.degraded());
            assert_eq!(reg.mode(), mode);
            assert_eq!(reg.config().mode, mode);
            assert_eq!(reg.config().boot_epoch, 1);
            assert_eq!(reg.config().security_epoch, 2);
            assert_eq!(reg.config().model_hash, hash(0xB2));
            assert_eq!(reg.config().security_rule_hash, hash(0xA1));
        }
    }

    #[test]
    fn register_identity_gate_requires_valid_distinct_roles() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        let zero_id = Identity {
            id: 0,
            generation: 1,
        };
        let zero_gen = Identity {
            id: 5,
            generation: 0,
        };
        for (m, s) in [
            (zero_id, SUPERVISOR),
            (zero_gen, SUPERVISOR),
            (MANAGER, zero_id),
            (MANAGER, zero_gen),
            (MANAGER, MANAGER), // not independent
        ] {
            assert_eq!(
                ProtectedBrainRegistration::register(&cw, &mw, true, m, s),
                Err(Error::Denied)
            );
        }
        // Distinct full identities (same id, different generation) are independent.
        let distinct = Identity {
            id: 20,
            generation: 2,
        };
        assert!(ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, distinct).is_ok());
    }

    #[test]
    fn untrusted_build_degrades_to_disabled_and_cannot_restore() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        let mut reg =
            ProtectedBrainRegistration::register(&cw, &mw, false, MANAGER, SUPERVISOR).unwrap();
        assert!(reg.degraded());
        assert_eq!(reg.mode(), FindingMode::Disabled);
        // Even a passing self-check cannot restore a degraded body.
        assert_eq!(reg.restore(SUPERVISOR, || Ok(())), Err(Error::Denied));
        // Tighten is also refused (already Disabled; equal/downward impossible).
        assert_eq!(
            reg.tighten(SUPERVISOR, FindingMode::Disabled),
            Err(Error::Denied)
        );
        assert_eq!(reg.mode(), FindingMode::Disabled);
    }

    #[test]
    fn bad_assets_degrade_instead_of_hard_error() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        // Corrupt config magic.
        let mut bad_c = cw;
        bad_c[0] = 0;
        let reg =
            ProtectedBrainRegistration::register(&bad_c, &mw, true, MANAGER, SUPERVISOR).unwrap();
        assert!(reg.degraded());
        assert_eq!(reg.mode(), FindingMode::Disabled);
        // Corrupt manifest reserved byte.
        let mut bad_m = mw;
        bad_m[176] = 1;
        assert!(
            ProtectedBrainRegistration::register(&cw, &bad_m, true, MANAGER, SUPERVISOR)
                .unwrap()
                .degraded()
        );
        // Wrong lengths on either wire.
        assert!(
            ProtectedBrainRegistration::register(&cw[..127], &mw, true, MANAGER, SUPERVISOR)
                .unwrap()
                .degraded()
        );
        assert!(
            ProtectedBrainRegistration::register(&cw, &mw[..191], true, MANAGER, SUPERVISOR)
                .unwrap()
                .degraded()
        );
    }

    #[test]
    fn hash_binding_mismatch_degrades() {
        let cw = config_wire();
        // config_hash no longer equals SHA-256(config_wire).
        let mut mw = manifest_for(&cw);
        mw[112..144].copy_from_slice(&hash(0x99));
        assert!(
            ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR)
                .unwrap()
                .degraded()
        );
        // manifest.model_hash no longer equals config.model_hash.
        let mut mw2 = manifest_for(&cw);
        mw2[16..48].copy_from_slice(&hash(0x77));
        assert!(
            ProtectedBrainRegistration::register(&cw, &mw2, true, MANAGER, SUPERVISOR)
                .unwrap()
                .degraded()
        );
        // Config mutated after the manifest was built -> stale config_hash.
        let mut cw2 = cw;
        cw2[8] = 9;
        assert!(
            ProtectedBrainRegistration::register(
                &cw2,
                &manifest_for(&cw),
                true,
                MANAGER,
                SUPERVISOR
            )
            .unwrap()
            .degraded()
        );
    }

    #[test]
    fn tighten_is_supervisor_only_and_strictly_downward() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        let mut reg =
            ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR).unwrap();
        assert_eq!(reg.mode(), FindingMode::Assisted);
        // Foreign/model and manager identities have no entry point.
        assert_eq!(reg.tighten(MODEL, FindingMode::Shadow), Err(Error::Denied));
        assert_eq!(
            reg.tighten(MANAGER, FindingMode::Shadow),
            Err(Error::Denied)
        );
        // Equal is refused.
        assert_eq!(
            reg.tighten(SUPERVISOR, FindingMode::Assisted),
            Err(Error::Denied)
        );
        // Downward succeeds.
        reg.tighten(SUPERVISOR, FindingMode::Shadow).unwrap();
        assert_eq!(reg.mode(), FindingMode::Shadow);
        // Upward and equal are refused.
        assert_eq!(
            reg.tighten(SUPERVISOR, FindingMode::Assisted),
            Err(Error::Denied)
        );
        assert_eq!(
            reg.tighten(SUPERVISOR, FindingMode::Shadow),
            Err(Error::Denied)
        );
        // Skipping straight to Disabled is allowed.
        reg.tighten(SUPERVISOR, FindingMode::Disabled).unwrap();
        assert_eq!(reg.mode(), FindingMode::Disabled);
        // Nothing is below Disabled.
        assert_eq!(
            reg.tighten(SUPERVISOR, FindingMode::Disabled),
            Err(Error::Denied)
        );
        assert_eq!(reg.mode(), FindingMode::Disabled);
    }

    #[test]
    fn restore_requires_passing_self_check_and_caps_at_frozen_mode() {
        let cw = config_wire();
        let mw = manifest_for(&cw);
        let mut reg =
            ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR).unwrap();
        reg.tighten(SUPERVISOR, FindingMode::Shadow).unwrap();
        // Failing self-check leaves the mode unchanged and propagates the error.
        assert_eq!(
            reg.restore(SUPERVISOR, || Err(Error::Stale)),
            Err(Error::Stale)
        );
        assert_eq!(reg.mode(), FindingMode::Shadow);
        // Foreign identity is refused even with a passing check.
        assert_eq!(reg.restore(MODEL, || Ok(())), Err(Error::Denied));
        assert_eq!(reg.mode(), FindingMode::Shadow);
        // Passing check restores to the frozen registered Assisted ceiling.
        reg.restore(SUPERVISOR, || Ok(())).unwrap();
        assert_eq!(reg.mode(), FindingMode::Assisted);
        // Even from Disabled, restore caps at the registered mode (no elevation).
        reg.tighten(SUPERVISOR, FindingMode::Disabled).unwrap();
        reg.restore(SUPERVISOR, || Ok(())).unwrap();
        assert_eq!(reg.mode(), FindingMode::Assisted);
    }

    #[test]
    fn restore_ceiling_respects_a_registered_shadow_mode() {
        let mut cw = config_wire();
        cw[26..28].copy_from_slice(&1u16.to_le_bytes()); // Shadow
        let mw = manifest_for(&cw);
        let mut reg =
            ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR).unwrap();
        assert_eq!(reg.mode(), FindingMode::Shadow);
        reg.tighten(SUPERVISOR, FindingMode::Disabled).unwrap();
        reg.restore(SUPERVISOR, || Ok(())).unwrap();
        // Restores to Shadow, never elevates to Assisted.
        assert_eq!(reg.mode(), FindingMode::Shadow);
    }

    #[test]
    fn registered_disabled_mode_is_valid_not_degraded() {
        let mut cw = config_wire();
        cw[26..28].copy_from_slice(&0u16.to_le_bytes()); // Disabled
        let mw = manifest_for(&cw);
        let mut reg =
            ProtectedBrainRegistration::register(&cw, &mw, true, MANAGER, SUPERVISOR).unwrap();
        assert!(!reg.degraded());
        assert_eq!(reg.mode(), FindingMode::Disabled);
        // A non-degraded Disabled body may run the self-check; it stays Disabled.
        reg.restore(SUPERVISOR, || Ok(())).unwrap();
        assert_eq!(reg.mode(), FindingMode::Disabled);
        assert!(!reg.degraded());
    }
}
