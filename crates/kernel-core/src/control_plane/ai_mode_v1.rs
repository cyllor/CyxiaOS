//! F11 §6.1 operations-brain protected mode gate (audit finding L08-004).
//!
//! WHY this exists: `fixed.rs::review_with_rule_profile` currently takes the
//! operations AI mode as a caller-supplied `assisted: bool`. Any caller —
//! including a forged model/trainer/message path — could flip that bool, so
//! there was no protected registration, no state machine, and no supervisor
//! tightening/recovery self-check. This gate turns the mode into a protected,
//! registered fact instead of an argument:
//!
//! * The starting mode is determined by the offline trusted-boot configuration
//!   (`OfflineModeAuthorization`) AND the independent deterministic self-check
//!   result carried in that authorization. `AI_DISABLED` loads no model;
//!   `SHADOW` only records; `ASSISTED` is reserved for objects/actions the
//!   RuleProfile already pre-authorized offline. A failed boot self-check fails
//!   closed to `AiDisabled` while the frozen offline permit is retained as the
//!   restore ceiling, so the deterministic path keeps running without AI.
//! * At runtime ONLY the registered supervisor may tighten/disable on a fault,
//!   and may restore only up to the frozen permit after a fresh independent
//!   self-check passes. Online authorization expansion is forbidden: no public
//!   method can raise the mode above the offline permit, and `frozen` is private
//!   and immutable after construction.
//! * AI, trainer and message paths have NO entry point here. `assisted()` is the
//!   derived boolean future `fixed.rs` wiring must consume instead of a caller
//!   bool; this module deliberately does not edit `fixed.rs` itself.
//!
//! Discriminants are the DecisionRecord v3 `mode` wire values (0 AI_DISABLED /
//! 1 SHADOW / 2 ASSISTED, see `decision_record_v3.rs`), so governance state can
//! be stamped into records without translation. The strict governance order
//! AiDisabled < Shadow < Assisted is exactly the discriminant order; transitions
//! use only ordering comparisons on these u8 values — no arithmetic, no heap
//! allocation, no unsafe (the parent module forbids unsafe). Facts are `Copy`;
//! the gate itself is deliberately NOT `Copy`/`Clone` so governance state cannot
//! be duplicated and restored from a stale copy.
use super::{Error, Identity};

/// Operations-brain AI mode (F11 §6.1). Discriminants MUST equal DecisionRecord
/// v3 `mode`: 0 AI_DISABLED, 1 SHADOW, 2 ASSISTED. The numeric order is the
/// governance order: a fault may only move the mode strictly downward, and
/// recovery may only move it back up to the frozen offline permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpsMode {
    AiDisabled = 0,
    Shadow = 1,
    Assisted = 2,
}

// Wire-contract proof: if these ever drift from DecisionRecord v3 the build
// fails here rather than silently mis-stamping decision records.
const _: () = assert!(OpsMode::AiDisabled as u8 == 0);
const _: () = assert!(OpsMode::Shadow as u8 == 1);
const _: () = assert!(OpsMode::Assisted as u8 == 2);

/// Offline trusted-boot mode authorization (F11 §6.1). Supplied by the trusted
/// boot adapter, never by a model/trainer/message. `config_digest` binds the
/// permit to the signed offline configuration; `self_check_passed` is the
/// outcome of the independent deterministic boot self-check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OfflineModeAuthorization {
    pub mode: OpsMode,
    pub config_digest: [u8; 32],
    pub self_check_passed: bool,
}

/// Protected operations-mode gate. Private state:
/// * `frozen`        — the offline permit ceiling, immutable after `new`.
/// * `current`       — the live mode, invariant `current <= frozen`.
/// * `config_digest` — the bound offline configuration digest.
/// * `supervisor`    — the only identity allowed to tighten/restore.
/// * `last_fault`    — bounded last-fault digest retained for audit; recorded on
///   tighten and deliberately NOT erased on restore so recovery cannot hide the
///   fault evidence.
pub struct OpsModeGate {
    frozen: OpsMode,
    current: OpsMode,
    config_digest: [u8; 32],
    supervisor: Identity,
    last_fault: [u8; 32],
}

// Bounded-storage proof (no heap): the whole gate fits one small fixed footprint,
// consistent with the control-plane pool discipline.
const _: () = assert!(core::mem::size_of::<OpsModeGate>() <= 128);

impl OpsModeGate {
    /// Register the gate from the offline trusted-boot authorization.
    ///
    /// WHY `Invalid`: this is registration-time structural validation, the same
    /// convention as `FindingCustody::bind` — an invalid supervisor identity or
    /// an all-zero (unbound) config digest means there is no valid permit to
    /// register, not a runtime authorization contest. Runtime caller mismatches
    /// in `tighten`/`restore` return `Denied` instead.
    ///
    /// A failed boot self-check is NOT a registration error: the gate fails
    /// closed to `AiDisabled` while `frozen` keeps the offline permitted mode as
    /// the restore ceiling. The gate never starts above the offline permit.
    pub fn new(offline: OfflineModeAuthorization, supervisor: Identity) -> Result<Self, Error> {
        if !supervisor.valid() || offline.config_digest == [0; 32] {
            return Err(Error::Invalid);
        }
        let current = if offline.self_check_passed {
            offline.mode
        } else {
            OpsMode::AiDisabled
        };
        Ok(Self {
            frozen: offline.mode,
            current,
            config_digest: offline.config_digest,
            supervisor,
            last_fault: [0; 32],
        })
    }

    /// The live mode. Read-only; no caller input can mutate it.
    pub fn mode(&self) -> OpsMode {
        self.current
    }

    /// Offline authorization digest bound at construction (audit observability).
    pub fn config_digest(&self) -> [u8; 32] {
        self.config_digest
    }

    /// Last fault digest recorded by `tighten`; retained across `restore` so
    /// recovery cannot hide fault evidence (audit observability).
    pub fn last_fault(&self) -> [u8; 32] {
        self.last_fault
    }

    /// Derived `assisted` flag for future `fixed.rs` wiring (L08-004): true ONLY
    /// when the live mode is `Assisted`. `AiDisabled` (no model loaded) and
    /// `Shadow` (record only) both derive false. This replaces the caller-supplied
    /// bool; even when true, adoption stays bounded by the offline-preauthorized
    /// RuleProfile objects/actions enforced elsewhere.
    pub fn assisted(&self) -> bool {
        self.current == OpsMode::Assisted
    }

    /// Supervisor-only fault tightening (F11 §6.1: runtime may only tighten or
    /// disable on fault). Requirements:
    /// * caller identity equals the registered supervisor (full id AND
    ///   generation; a recycled id with a new generation is denied);
    /// * `fault_digest` is nonzero — a tighten must be backed by real fault
    ///   evidence, otherwise `Invalid`;
    /// * `to` is strictly below `current` (AiDisabled < Shadow < Assisted).
    ///   Upward or equal moves are `Denied`: there is no online elevation.
    ///
    /// The fault digest is recorded (bounded, last fault) for auditability.
    pub fn tighten(
        &mut self,
        supervisor: Identity,
        to: OpsMode,
        fault_digest: [u8; 32],
    ) -> Result<(), Error> {
        if supervisor != self.supervisor {
            return Err(Error::Denied);
        }
        if fault_digest == [0; 32] {
            return Err(Error::Invalid);
        }
        // Discriminant order == governance order; strictly downward only.
        if to as u8 >= self.current as u8 {
            return Err(Error::Denied);
        }
        self.current = to;
        self.last_fault = fault_digest;
        Ok(())
    }

    /// Supervisor-only recovery up to the frozen permit (F11 §6.1: restore via
    /// frozen-permit self-check). Requirements:
    /// * caller identity equals the registered supervisor;
    /// * an independent deterministic `self_check` must return `Ok`. The closure
    ///   is supplied by the trusted supervisor adapter, never by a
    ///   model/trainer/message; on failure the live mode is left unchanged and
    ///   the self-check error is propagated verbatim.
    ///
    /// Recovery sets `current = frozen` and can NEVER exceed it (`frozen` is
    /// private and immutable). When already at `frozen` this is an idempotent
    /// `Ok(())` that does not consume a self-check, because no elevation occurs.
    /// The recorded last-fault digest is retained across recovery.
    pub fn restore(
        &mut self,
        supervisor: Identity,
        self_check: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if supervisor != self.supervisor {
            return Err(Error::Denied);
        }
        if self.current == self.frozen {
            return Ok(());
        }
        self_check()?;
        self.current = self.frozen;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUP: Identity = Identity {
        id: 7,
        generation: 3,
    };
    const OTHER: Identity = Identity {
        id: 8,
        generation: 3,
    };
    // Same id, new generation: a different kernel-authenticated identity.
    const RECYCLED: Identity = Identity {
        id: 7,
        generation: 4,
    };

    fn digest(seed: u8) -> [u8; 32] {
        let mut d = [0; 32];
        d[0] = seed;
        d
    }

    fn offline(mode: OpsMode, passed: bool) -> OfflineModeAuthorization {
        OfflineModeAuthorization {
            mode,
            config_digest: digest(0xA1),
            self_check_passed: passed,
        }
    }

    fn gate(mode: OpsMode) -> OpsModeGate {
        OpsModeGate::new(offline(mode, true), SUP).unwrap()
    }

    #[test]
    fn offline_self_check_failure_starts_ai_disabled_but_keeps_frozen_permit() {
        let mut g = OpsModeGate::new(offline(OpsMode::Assisted, false), SUP).unwrap();
        assert_eq!(g.mode(), OpsMode::AiDisabled);
        assert!(!g.assisted());
        assert_eq!(g.frozen, OpsMode::Assisted);
        // A passing supervisor self-check restores up to the retained permit.
        g.restore(SUP, || Ok(())).unwrap();
        assert_eq!(g.mode(), OpsMode::Assisted);
        assert!(g.assisted());

        let mut s = OpsModeGate::new(offline(OpsMode::Shadow, false), SUP).unwrap();
        assert_eq!(s.mode(), OpsMode::AiDisabled);
        s.restore(SUP, || Ok(())).unwrap();
        assert_eq!(s.mode(), OpsMode::Shadow);
        assert!(!s.assisted());
    }

    #[test]
    fn new_rejects_invalid_supervisor_and_unbound_config_digest() {
        assert!(matches!(
            OpsModeGate::new(
                offline(OpsMode::Assisted, true),
                Identity {
                    id: 0,
                    generation: 3
                }
            ),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            OpsModeGate::new(
                offline(OpsMode::Assisted, true),
                Identity {
                    id: 7,
                    generation: 0
                }
            ),
            Err(Error::Invalid)
        ));
        let zero = OfflineModeAuthorization {
            mode: OpsMode::Assisted,
            config_digest: [0; 32],
            self_check_passed: true,
        };
        assert!(matches!(OpsModeGate::new(zero, SUP), Err(Error::Invalid)));
    }

    #[test]
    fn tighten_only_downward_with_nonzero_fault_digest() {
        let mut g = gate(OpsMode::Assisted);
        g.tighten(SUP, OpsMode::Shadow, digest(1)).unwrap();
        assert_eq!(g.mode(), OpsMode::Shadow);
        assert_eq!(g.last_fault, digest(1));
        g.tighten(SUP, OpsMode::AiDisabled, digest(2)).unwrap();
        assert_eq!(g.mode(), OpsMode::AiDisabled);
        assert_eq!(g.last_fault, digest(2));
        // Equal and upward moves are denied; mode stays at the floor.
        assert_eq!(
            g.tighten(SUP, OpsMode::AiDisabled, digest(3)),
            Err(Error::Denied)
        );
        assert_eq!(
            g.tighten(SUP, OpsMode::Shadow, digest(3)),
            Err(Error::Denied)
        );
        assert_eq!(
            g.tighten(SUP, OpsMode::Assisted, digest(3)),
            Err(Error::Denied)
        );
        assert_eq!(g.mode(), OpsMode::AiDisabled);
        // A zero fault digest is not fault-backed tightening.
        let mut h = gate(OpsMode::Assisted);
        assert_eq!(
            h.tighten(SUP, OpsMode::Shadow, [0; 32]),
            Err(Error::Invalid)
        );
        assert_eq!(h.mode(), OpsMode::Assisted);
        assert_eq!(h.last_fault, [0; 32]);
    }

    #[test]
    fn wrong_supervisor_denied_for_tighten_and_restore() {
        let mut g = gate(OpsMode::Assisted);
        assert_eq!(
            g.tighten(OTHER, OpsMode::Shadow, digest(1)),
            Err(Error::Denied)
        );
        assert_eq!(
            g.tighten(RECYCLED, OpsMode::Shadow, digest(1)),
            Err(Error::Denied)
        );
        assert_eq!(
            g.tighten(
                Identity {
                    id: 0,
                    generation: 0
                },
                OpsMode::Shadow,
                digest(1)
            ),
            Err(Error::Denied)
        );
        assert_eq!(g.mode(), OpsMode::Assisted);
        g.tighten(SUP, OpsMode::Shadow, digest(1)).unwrap();
        assert_eq!(g.restore(OTHER, || Ok(())), Err(Error::Denied));
        assert_eq!(g.restore(RECYCLED, || Ok(())), Err(Error::Denied));
        assert_eq!(g.mode(), OpsMode::Shadow);
        // Identity is checked first: a wrong supervisor never consumes the check.
        assert_eq!(
            g.restore(OTHER, || panic!(
                "self-check must not run for wrong supervisor"
            )),
            Err(Error::Denied)
        );
    }

    #[test]
    fn restore_only_up_to_frozen_permit() {
        // Offline permit Shadow: recovery stops at Shadow, never Assisted.
        let mut g = gate(OpsMode::Shadow);
        g.tighten(SUP, OpsMode::AiDisabled, digest(1)).unwrap();
        g.restore(SUP, || Ok(())).unwrap();
        assert_eq!(g.mode(), OpsMode::Shadow);
        assert!(!g.assisted());
        assert_eq!(g.frozen, OpsMode::Shadow);
        // Offline permit Assisted: recovery reaches Assisted.
        let mut a = gate(OpsMode::Assisted);
        a.tighten(SUP, OpsMode::AiDisabled, digest(1)).unwrap();
        a.restore(SUP, || Ok(())).unwrap();
        assert_eq!(a.mode(), OpsMode::Assisted);
        assert!(a.assisted());
    }

    #[test]
    fn restore_self_check_failure_keeps_tightened_mode() {
        let mut g = gate(OpsMode::Assisted);
        g.tighten(SUP, OpsMode::Shadow, digest(1)).unwrap();
        assert_eq!(
            g.restore(SUP, || Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert_eq!(g.mode(), OpsMode::Shadow);
        // The self-check error propagates verbatim.
        assert_eq!(g.restore(SUP, || Err(Error::Clock)), Err(Error::Clock));
        assert_eq!(g.mode(), OpsMode::Shadow);
        g.restore(SUP, || Ok(())).unwrap();
        assert_eq!(g.mode(), OpsMode::Assisted);
        // Failure at the floor keeps AiDisabled.
        let mut f = gate(OpsMode::Assisted);
        f.tighten(SUP, OpsMode::AiDisabled, digest(1)).unwrap();
        assert_eq!(f.restore(SUP, || Err(Error::Expired)), Err(Error::Expired));
        assert_eq!(f.mode(), OpsMode::AiDisabled);
    }

    #[test]
    fn no_elevation_path_exists() {
        // From every mode, tighten to any mode >= current is Denied.
        for start in [OpsMode::AiDisabled, OpsMode::Shadow, OpsMode::Assisted] {
            let mut g = gate(start);
            for to in [OpsMode::AiDisabled, OpsMode::Shadow, OpsMode::Assisted] {
                if to as u8 >= start as u8 {
                    assert_eq!(g.tighten(SUP, to, digest(9)), Err(Error::Denied));
                }
            }
            assert_eq!(g.mode(), start);
        }
        // Restore can never exceed the frozen offline permit (Shadow ceiling).
        let mut g = gate(OpsMode::Shadow);
        g.tighten(SUP, OpsMode::AiDisabled, digest(1)).unwrap();
        for _ in 0..4 {
            g.restore(SUP, || Ok(())).unwrap();
            assert!(g.mode() as u8 <= OpsMode::Shadow as u8);
            assert!(!g.assisted());
        }
        // Repeated tighten/restore cycles never exceed the offline permit.
        let mut a = gate(OpsMode::Assisted);
        for _ in 0..4 {
            a.tighten(SUP, OpsMode::AiDisabled, digest(1)).unwrap();
            a.restore(SUP, || Ok(())).unwrap();
            assert!(a.mode() as u8 <= OpsMode::Assisted as u8);
        }
    }

    #[test]
    fn assisted_derivation_matches_current_mode() {
        for mode in [OpsMode::AiDisabled, OpsMode::Shadow, OpsMode::Assisted] {
            let g = gate(mode);
            assert_eq!(g.assisted(), mode == OpsMode::Assisted);
        }
        let mut g = gate(OpsMode::Assisted);
        assert!(g.assisted());
        g.tighten(SUP, OpsMode::Shadow, digest(1)).unwrap();
        assert!(!g.assisted());
        g.tighten(SUP, OpsMode::AiDisabled, digest(2)).unwrap();
        assert!(!g.assisted());
        g.restore(SUP, || Ok(())).unwrap();
        assert!(g.assisted());
    }

    #[test]
    fn idempotent_restore_at_frozen() {
        let mut g = gate(OpsMode::Assisted);
        // Already at frozen: Ok without consuming a self-check.
        g.restore(SUP, || panic!("self-check must not run at frozen"))
            .unwrap();
        assert_eq!(g.mode(), OpsMode::Assisted);
        for _ in 0..3 {
            g.restore(SUP, || Ok(())).unwrap();
            assert_eq!(g.mode(), OpsMode::Assisted);
        }
        // After a full tighten+restore cycle, still idempotent at frozen.
        g.tighten(SUP, OpsMode::Shadow, digest(1)).unwrap();
        g.restore(SUP, || Ok(())).unwrap();
        g.restore(SUP, || panic!("self-check must not run at frozen"))
            .unwrap();
        assert_eq!(g.mode(), OpsMode::Assisted);
    }

    #[test]
    fn fault_digest_recorded_and_survives_restore() {
        let mut g = gate(OpsMode::Assisted);
        assert_eq!(g.last_fault, [0; 32]);
        g.tighten(SUP, OpsMode::Shadow, digest(0x11)).unwrap();
        assert_eq!(g.last_fault, digest(0x11));
        g.tighten(SUP, OpsMode::AiDisabled, digest(0x22)).unwrap();
        // Bounded: only the last fault is kept.
        assert_eq!(g.last_fault, digest(0x22));
        g.restore(SUP, || Ok(())).unwrap();
        // Recovery must not erase fault evidence.
        assert_eq!(g.last_fault, digest(0x22));
        assert_eq!(g.mode(), OpsMode::Assisted);
    }

    #[test]
    fn gate_never_starts_above_offline_permit() {
        for mode in [OpsMode::AiDisabled, OpsMode::Shadow, OpsMode::Assisted] {
            for passed in [false, true] {
                let g = OpsModeGate::new(offline(mode, passed), SUP).unwrap();
                assert!(g.mode() as u8 <= mode as u8);
                assert_eq!(g.frozen, mode);
                if passed {
                    assert_eq!(g.mode(), mode);
                } else {
                    assert_eq!(g.mode(), OpsMode::AiDisabled);
                }
            }
        }
    }

    #[test]
    fn ai_disabled_is_the_floor() {
        let mut g = gate(OpsMode::AiDisabled);
        for to in [OpsMode::AiDisabled, OpsMode::Shadow, OpsMode::Assisted] {
            assert_eq!(g.tighten(SUP, to, digest(1)), Err(Error::Denied));
        }
        assert_eq!(g.mode(), OpsMode::AiDisabled);
        g.restore(SUP, || Ok(())).unwrap();
        assert_eq!(g.mode(), OpsMode::AiDisabled);
    }

    #[test]
    fn discriminants_match_decision_record_v3_mode() {
        assert_eq!(OpsMode::AiDisabled as u8, 0);
        assert_eq!(OpsMode::Shadow as u8, 1);
        assert_eq!(OpsMode::Assisted as u8, 2);
    }
}
