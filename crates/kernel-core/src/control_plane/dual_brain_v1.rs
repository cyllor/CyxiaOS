//! Dual-brain isolation fact registry — F11 §5.4 (unified AI infrastructure
//! with two isolated analysis domains) and §13.8 (independent verification
//! negative boundary).
//!
//! WHY this exists: the design keeps the eight control EL0 roles and forbids
//! both a central inference service and merged brains. Only the integer
//! inference runtime is shared, as *read-only code*; model parameters,
//! feature encoding, endpoints, permissions, address spaces, stacks,
//! writable workspaces, fault recovery and generations stay independent per
//! analysis domain. There is no shared writable inference cache, and one
//! analysis domain must never write the other domain's input. No structured
//! registry carried these facts before; this bounded, host-testable gate
//! records them once at registration so production wiring can consult them.
//! It is mechanism evidence, NOT a claim of proven EL0 page-table isolation:
//! native negative proofs (J13/A03) remain G4 verification obligations.
//!
//! Fault semantics (F11 §5.4 table, §13.8):
//! - A single-domain crash must not corrupt the other domain's writable
//!   state: facts are immutable after registration; only liveness flags flip.
//! - A shared read-only code defect is a common-cause fault: both brains
//!   degrade together.
//! - Publication/adjudication/recovery never depend on either brain, so the
//!   deterministic path is structurally unaffected in every registry state.
//!
//! Workspace limits come from F11 §13.7: operations MLP/evaluation workspace
//! 384 KiB, security MLP/analysis workspace 512 KiB.
//!
//! All arithmetic is checked (`base + bytes` overflow => `Err(Invalid)`),
//! facts are bounded `Copy` values, there is no heap allocation, and the
//! `#![forbid(unsafe_code)]` inherited from `control_plane/mod.rs` applies.

use super::{Error, Identity};

/// Analysis-domain selector for the isolation registry (F11 §5.4). This is
/// the registry's own enumeration per the B3 contract; the mailbox-side
/// `fixed::Brain` is a separate contract and production wiring maps between
/// them. Neither variant may publish policy or execute work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Brain {
    Operations,
    Security,
}

/// Immutable isolation facts for one analysis domain, supplied by the
/// protected supervisor at registration (F11 §13.8: independent
/// advisor_epoch/security_advisor_epoch, endpoints, model/config hashes and
/// non-shared writable workspace/stack). `Copy` and bounded: no pointers, no
/// allocation, no shared mutable state. There are deliberately no setters —
/// crash/fault handling may only flip liveness, never rewrite evidence about
/// a domain, so the surviving domain's facts stay trustworthy after a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrainFacts {
    pub epoch: u64,
    pub endpoint: u16,
    pub address_space: u16,
    pub model_hash: [u8; 32],
    pub config_hash: [u8; 32],
    pub workspace_base: u64,
    pub workspace_bytes: u64,
    pub stack_base: u64,
    pub stack_bytes: u64,
}

/// F11 §13.7: operations MLP/evaluation workspace upper bound (384 KiB).
pub const OPERATIONS_WORKSPACE_LIMIT: u64 = 384 * 1024;
/// F11 §13.7: security MLP/analysis workspace upper bound (512 KiB).
pub const SECURITY_WORKSPACE_LIMIT: u64 = 512 * 1024;

/// Half-open interval overlap test: `[base, base + bytes)` vs `[addr, end)`.
/// Registration guarantees `base + bytes` cannot overflow; if it ever did,
/// fail closed and report overlap so the write is denied.
fn overlaps(base: u64, bytes: u64, addr: u64, end: u64) -> bool {
    match base.checked_add(bytes) {
        Some(limit) => addr < limit && base < end,
        None => true,
    }
}

/// Checked interval end; overflow is a malformed registration => Invalid.
fn interval_end(base: u64, bytes: u64) -> Result<u64, Error> {
    base.checked_add(bytes).ok_or(Error::Invalid)
}

/// Bounded fact gate for the two independent analysis domains (F11 §5.4 /
/// §13.8). Facts are frozen at registration; the only mutable state is the
/// two liveness flags. This gate models analysis-domain *writable isolation*
/// only — it does not start CPUs, install page tables, or schedule work.
#[derive(Debug, PartialEq, Eq)]
pub struct DualBrainIsolation {
    ops: BrainFacts,
    sec: BrainFacts,
    ops_live: bool,
    sec_live: bool,
}

impl DualBrainIsolation {
    /// Register both domains' isolation facts under a kernel-authenticated
    /// supervisor. Fail-closed: any violation => `Err(Invalid)`, nothing is
    /// registered. Validation (F11 §5.4/§13.8, limits per §13.7):
    /// - supervisor identity valid (nonzero id AND generation);
    /// - both epochs nonzero AND distinct (supervisor-assigned independent
    ///   advisor_epoch / security_advisor_epoch — neither brain may reuse or
    ///   impersonate the other's generation);
    /// - endpoints distinct; address spaces distinct;
    /// - model_hash and config_hash each distinct AND nonzero (a shared or
    ///   all-zero digest would let one domain's model/config stand in for
    ///   the other's — merged brains are forbidden);
    /// - the four writable intervals (two workspaces + two stacks) pairwise
    ///   non-overlapping, with `checked_add` overflow => Invalid;
    /// - workspace_bytes > 0 and within the respective §13.7 limit;
    ///   stack_bytes > 0.
    ///
    /// The supervisor identity is validated here and not retained: this
    /// contract exposes no supervisor-gated mutation (crash/fault are trusted
    /// EL1 transitions), so there is nothing to authorize later.
    pub fn register(ops: BrainFacts, sec: BrainFacts, supervisor: Identity) -> Result<Self, Error> {
        if !supervisor.valid() {
            return Err(Error::Invalid);
        }
        if ops.epoch == 0 || sec.epoch == 0 || ops.epoch == sec.epoch {
            return Err(Error::Invalid);
        }
        if ops.endpoint == sec.endpoint || ops.address_space == sec.address_space {
            return Err(Error::Invalid);
        }
        if ops.model_hash == sec.model_hash
            || ops.config_hash == sec.config_hash
            || ops.model_hash == [0u8; 32]
            || sec.model_hash == [0u8; 32]
            || ops.config_hash == [0u8; 32]
            || sec.config_hash == [0u8; 32]
        {
            return Err(Error::Invalid);
        }
        if ops.workspace_bytes == 0
            || ops.workspace_bytes > OPERATIONS_WORKSPACE_LIMIT
            || sec.workspace_bytes == 0
            || sec.workspace_bytes > SECURITY_WORKSPACE_LIMIT
            || ops.stack_bytes == 0
            || sec.stack_bytes == 0
        {
            return Err(Error::Invalid);
        }
        // Checked ends first: a wrapping interval could alias any memory.
        let ops_ws_end = interval_end(ops.workspace_base, ops.workspace_bytes)?;
        let sec_ws_end = interval_end(sec.workspace_base, sec.workspace_bytes)?;
        let ops_st_end = interval_end(ops.stack_base, ops.stack_bytes)?;
        let sec_st_end = interval_end(sec.stack_base, sec.stack_bytes)?;
        // Pairwise disjointness across BOTH domains and BOTH interval kinds:
        // no shared writable inference cache, and one domain's workspace can
        // never alias the other's workspace or stack (F11 §5.4).
        let ranges = [
            (ops.workspace_base, ops_ws_end),
            (sec.workspace_base, sec_ws_end),
            (ops.stack_base, ops_st_end),
            (sec.stack_base, sec_st_end),
        ];
        for i in 0..ranges.len() {
            for j in (i + 1)..ranges.len() {
                let (a_base, a_end) = ranges[i];
                let (b_base, b_end) = ranges[j];
                if a_base < b_end && b_base < a_end {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(Self {
            ops,
            sec,
            ops_live: true,
            sec_live: true,
        })
    }

    /// Immutable registered facts for one domain. Crash/fault handling never
    /// rewrites these, so evidence about the surviving domain stays intact.
    pub fn facts(&self, brain: Brain) -> &BrainFacts {
        match brain {
            Brain::Operations => &self.ops,
            Brain::Security => &self.sec,
        }
    }

    /// Whether the domain is currently live. Single-domain crash clears only
    /// that flag; a common-cause code fault clears both.
    pub fn live(&self, brain: Brain) -> bool {
        match brain {
            Brain::Operations => self.ops_live,
            Brain::Security => self.sec_live,
        }
    }

    /// Analysis-domain writable-isolation gate (F11 §5.4: one analysis domain
    /// must never write the other domain's input; §13.8 cross-brain negative
    /// boundary). Range semantics, using checked math:
    /// - `len == 0` or `addr + len` overflow => `Err(Invalid)`;
    /// - any range touching the OTHER brain's workspace or stack => Denied;
    /// - a range fully inside the writer's OWN workspace => Ok;
    /// - everything else (own stack, kernel ranges, partial escapes) =>
    ///   Denied. This gate models writable isolation only, not a general
    ///   write permission oracle.
    ///
    /// Liveness is orthogonal: a crashed domain's attempted writes are still
    /// judged by the frozen ranges (denied outside its own workspace), and a
    /// live domain gains no reach into the other domain.
    pub fn cross_brain_write(&self, writer: Brain, addr: u64, len: u64) -> Result<(), Error> {
        if len == 0 {
            return Err(Error::Invalid);
        }
        let Some(end) = addr.checked_add(len) else {
            return Err(Error::Invalid);
        };
        let other = match writer {
            Brain::Operations => &self.sec,
            Brain::Security => &self.ops,
        };
        // Explicit negative boundary first: ANY touch of the other domain's
        // writable workspace or stack is denied, even a single byte.
        if overlaps(other.workspace_base, other.workspace_bytes, addr, end)
            || overlaps(other.stack_base, other.stack_bytes, addr, end)
        {
            return Err(Error::Denied);
        }
        let own = self.facts(writer);
        let Some(own_end) = own.workspace_base.checked_add(own.workspace_bytes) else {
            return Err(Error::Invalid);
        };
        if addr >= own.workspace_base && end <= own_end {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }

    /// Single-domain crash (F11 §5.4: a single-domain crash must not corrupt
    /// the other domain's writable state). Only the crashed domain's liveness
    /// flag flips; both domains' facts and the other domain's liveness are
    /// untouched. Idempotent. Recovery of the crashed domain is a separate
    /// supervisor concern and never depends on the surviving brain.
    pub fn crash(&mut self, brain: Brain) {
        match brain {
            Brain::Operations => self.ops_live = false,
            Brain::Security => self.sec_live = false,
        }
    }

    /// Shared read-only inference code defect = common-cause fault (F11 §5.4:
    /// 共用代码缺陷属于共同故障，失效即降级). Both domains degrade together
    /// because they share the read-only runtime; facts stay immutable and the
    /// deterministic path is unaffected (see `deterministic_unaffected`).
    pub fn common_code_fault(&mut self) {
        self.ops_live = false;
        self.sec_live = false;
    }

    /// Constant `true`: adjudication, publication and recovery NEVER depend
    /// on either brain (F11 §5.4 / §13.8). This is a STRUCTURAL invariant of
    /// the contract — the registry exposes no path through which brain
    /// liveness could gate a deterministic operation — not a measured runtime
    /// claim. Native negative proof (J13/A03: crash/flood/stale epoch/model
    /// corruption/tamper must not affect deterministic decision/recovery/
    /// authorized plans) remains a G4 verification obligation.
    pub fn deterministic_unaffected(&self) -> bool {
        true
    }

    /// Old-generation rejection (F11 §13.8): advice/findings carrying an epoch
    /// other than the domain's registered epoch are stale and must be
    /// rejected by consumers. A zero epoch is always stale (registration
    /// requires nonzero). Liveness does not change the registered epoch.
    pub fn stale_epoch(&self, brain: Brain, epoch: u64) -> bool {
        epoch != self.facts(brain).epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPS_WS: u64 = 0x1000_0000;
    const OPS_WS_BYTES: u64 = 64 * 1024;
    const OPS_ST: u64 = 0x2000_0000;
    const ST_BYTES: u64 = 32 * 1024;
    const SEC_WS: u64 = 0x3000_0000;
    const SEC_WS_BYTES: u64 = 128 * 1024;
    const SEC_ST: u64 = 0x4000_0000;

    fn ops_facts() -> BrainFacts {
        BrainFacts {
            epoch: 11,
            endpoint: 1,
            address_space: 3,
            model_hash: [1u8; 32],
            config_hash: [3u8; 32],
            workspace_base: OPS_WS,
            workspace_bytes: OPS_WS_BYTES,
            stack_base: OPS_ST,
            stack_bytes: ST_BYTES,
        }
    }

    fn sec_facts() -> BrainFacts {
        BrainFacts {
            epoch: 22,
            endpoint: 2,
            address_space: 4,
            model_hash: [2u8; 32],
            config_hash: [4u8; 32],
            workspace_base: SEC_WS,
            workspace_bytes: SEC_WS_BYTES,
            stack_base: SEC_ST,
            stack_bytes: ST_BYTES,
        }
    }

    fn supervisor() -> Identity {
        Identity {
            id: 7,
            generation: 1,
        }
    }

    fn registry() -> DualBrainIsolation {
        DualBrainIsolation::register(ops_facts(), sec_facts(), supervisor()).unwrap()
    }

    fn facts_equal(a: &BrainFacts, b: &BrainFacts) -> bool {
        a.epoch == b.epoch
            && a.endpoint == b.endpoint
            && a.address_space == b.address_space
            && a.model_hash == b.model_hash
            && a.config_hash == b.config_hash
            && a.workspace_base == b.workspace_base
            && a.workspace_bytes == b.workspace_bytes
            && a.stack_base == b.stack_base
            && a.stack_bytes == b.stack_bytes
    }

    #[test]
    fn register_accepts_isolated_facts_and_both_brains_start_live() {
        let r = registry();
        assert!(r.live(Brain::Operations));
        assert!(r.live(Brain::Security));
        assert!(facts_equal(r.facts(Brain::Operations), &ops_facts()));
        assert!(facts_equal(r.facts(Brain::Security), &sec_facts()));
        assert!(r.deterministic_unaffected());
        // Limits pinned to F11 §13.7.
        assert_eq!(OPERATIONS_WORKSPACE_LIMIT, 384 * 1024);
        assert_eq!(SECURITY_WORKSPACE_LIMIT, 512 * 1024);
    }

    #[test]
    fn register_rejects_overlapping_workspaces_and_stacks() {
        // Identical workspace bases across domains.
        let mut ops = ops_facts();
        ops.workspace_base = SEC_WS;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // One-byte overlap at the security workspace tail.
        let mut ops = ops_facts();
        ops.workspace_base = SEC_WS + SEC_WS_BYTES - 1;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Same-brain workspace/stack overlap is also forbidden.
        let mut ops = ops_facts();
        ops.workspace_base = OPS_ST;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Cross-domain stack overlap.
        let mut ops = ops_facts();
        ops.stack_base = SEC_ST;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Security workspace over the operations stack.
        let mut sec = sec_facts();
        sec.workspace_base = OPS_ST;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
        // Adjacent (touching, non-overlapping) intervals are acceptable.
        let mut ops = ops_facts();
        ops.workspace_base = SEC_WS - OPS_WS_BYTES;
        assert!(DualBrainIsolation::register(ops, sec_facts(), supervisor()).is_ok());
    }

    #[test]
    fn register_rejects_equal_epochs_endpoints_spaces_and_hashes() {
        // Equal epochs: generations must be supervisor-assigned and distinct.
        let mut ops = ops_facts();
        ops.epoch = sec_facts().epoch;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Zero epochs on either side.
        let mut ops = ops_facts();
        ops.epoch = 0;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        let mut sec = sec_facts();
        sec.epoch = 0;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
        // Equal endpoint.
        let mut ops = ops_facts();
        ops.endpoint = sec_facts().endpoint;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Equal address space.
        let mut ops = ops_facts();
        ops.address_space = sec_facts().address_space;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Equal model hash / equal config hash (merged brains forbidden).
        let mut ops = ops_facts();
        ops.model_hash = sec_facts().model_hash;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        let mut ops = ops_facts();
        ops.config_hash = sec_facts().config_hash;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // All-zero hashes on either side, either kind.
        for zero_ops in [true, false] {
            for zero_model in [true, false] {
                let mut ops = ops_facts();
                let mut sec = sec_facts();
                if zero_ops {
                    if zero_model {
                        ops.model_hash = [0u8; 32];
                    } else {
                        ops.config_hash = [0u8; 32];
                    }
                } else if zero_model {
                    sec.model_hash = [0u8; 32];
                } else {
                    sec.config_hash = [0u8; 32];
                }
                assert_eq!(
                    DualBrainIsolation::register(ops, sec, supervisor()),
                    Err(Error::Invalid)
                );
            }
        }
    }

    #[test]
    fn register_enforces_workspace_limits_and_nonzero_sizes() {
        // Over the respective F11 §13.7 limit.
        let mut ops = ops_facts();
        ops.workspace_bytes = OPERATIONS_WORKSPACE_LIMIT + 1;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        let mut sec = sec_facts();
        sec.workspace_bytes = SECURITY_WORKSPACE_LIMIT + 1;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
        // Exactly at the limit is acceptable (still disjoint here).
        let mut ops = ops_facts();
        ops.workspace_bytes = OPERATIONS_WORKSPACE_LIMIT;
        assert!(DualBrainIsolation::register(ops, sec_facts(), supervisor()).is_ok());
        let mut sec = sec_facts();
        sec.workspace_bytes = SECURITY_WORKSPACE_LIMIT;
        assert!(DualBrainIsolation::register(ops_facts(), sec, supervisor()).is_ok());
        // Zero workspace or stack sizes rejected.
        let mut ops = ops_facts();
        ops.workspace_bytes = 0;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        let mut sec = sec_facts();
        sec.workspace_bytes = 0;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
        let mut ops = ops_facts();
        ops.stack_bytes = 0;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        let mut sec = sec_facts();
        sec.stack_bytes = 0;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn register_rejects_zero_supervisor() {
        assert_eq!(
            DualBrainIsolation::register(
                ops_facts(),
                sec_facts(),
                Identity {
                    id: 0,
                    generation: 1
                }
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            DualBrainIsolation::register(
                ops_facts(),
                sec_facts(),
                Identity {
                    id: 7,
                    generation: 0
                }
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            DualBrainIsolation::register(
                ops_facts(),
                sec_facts(),
                Identity {
                    id: 0,
                    generation: 0
                }
            ),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn register_rejects_overflowing_intervals() {
        // Workspace base + bytes wraps u64.
        let mut ops = ops_facts();
        ops.workspace_base = u64::MAX - 16;
        ops.workspace_bytes = 32;
        assert_eq!(
            DualBrainIsolation::register(ops, sec_facts(), supervisor()),
            Err(Error::Invalid)
        );
        // Stack base + bytes wraps u64.
        let mut sec = sec_facts();
        sec.stack_base = u64::MAX;
        sec.stack_bytes = 1;
        assert_eq!(
            DualBrainIsolation::register(ops_facts(), sec, supervisor()),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn cross_brain_write_denies_other_brain_workspace_and_stack() {
        let r = registry();
        // Full other workspace, both directions.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_WS, SEC_WS_BYTES),
            Err(Error::Denied)
        );
        assert_eq!(
            r.cross_brain_write(Brain::Security, OPS_WS, OPS_WS_BYTES),
            Err(Error::Denied)
        );
        // A single byte inside the other workspace.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_WS, 1),
            Err(Error::Denied)
        );
        // Ranges straddling the other workspace's boundaries.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_WS - 1, 2),
            Err(Error::Denied)
        );
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_WS + SEC_WS_BYTES - 1, 2),
            Err(Error::Denied)
        );
        // The other brain's stack is equally protected.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_ST, ST_BYTES),
            Err(Error::Denied)
        );
        assert_eq!(
            r.cross_brain_write(Brain::Security, OPS_ST, 1),
            Err(Error::Denied)
        );
        // Denial persists after the writer crashes: facts are immutable and
        // the address gate does not depend on liveness.
        let mut r = registry();
        r.crash(Brain::Operations);
        assert_eq!(
            r.cross_brain_write(Brain::Operations, SEC_WS, 1),
            Err(Error::Denied)
        );
    }

    #[test]
    fn own_workspace_write_ok_and_everything_else_denied() {
        let r = registry();
        // Exact full own workspace and interior subranges.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_WS, OPS_WS_BYTES),
            Ok(())
        );
        assert_eq!(
            r.cross_brain_write(Brain::Security, SEC_WS, SEC_WS_BYTES),
            Ok(())
        );
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_WS + 10, 16),
            Ok(())
        );
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_WS + OPS_WS_BYTES - 1, 1),
            Ok(())
        );
        // Own stack is NOT writable through this analysis-isolation gate.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_ST, ST_BYTES),
            Err(Error::Denied)
        );
        // Kernel/unknown ranges denied.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, 0, 8),
            Err(Error::Denied)
        );
        assert_eq!(
            r.cross_brain_write(Brain::Security, 0x5000_0000, 8),
            Err(Error::Denied)
        );
        // A range escaping the own workspace tail is not fully contained.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_WS + OPS_WS_BYTES - 1, 2),
            Err(Error::Denied)
        );
        // Zero length and overflowing ranges are invalid input.
        assert_eq!(
            r.cross_brain_write(Brain::Operations, OPS_WS, 0),
            Err(Error::Invalid)
        );
        assert_eq!(
            r.cross_brain_write(Brain::Operations, u64::MAX, 2),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn crash_isolates_other_brain_facts_and_liveness() {
        let mut r = registry();
        let ops_before = *r.facts(Brain::Operations);
        let sec_before = *r.facts(Brain::Security);
        r.crash(Brain::Operations);
        assert!(!r.live(Brain::Operations));
        assert!(r.live(Brain::Security));
        // Surviving domain's facts AND the crashed domain's facts unchanged.
        assert!(facts_equal(r.facts(Brain::Security), &sec_before));
        assert!(facts_equal(r.facts(Brain::Operations), &ops_before));
        // Repeated crash is idempotent and still isolates.
        r.crash(Brain::Operations);
        assert!(!r.live(Brain::Operations));
        assert!(r.live(Brain::Security));
        // Opposite direction.
        r.crash(Brain::Security);
        assert!(!r.live(Brain::Security));
        assert!(facts_equal(r.facts(Brain::Operations), &ops_before));
        assert!(facts_equal(r.facts(Brain::Security), &sec_before));
        // Deterministic path and epoch rejection survive both crashes.
        assert!(r.deterministic_unaffected());
        assert!(r.stale_epoch(Brain::Operations, 12));
        assert!(!r.stale_epoch(Brain::Operations, 11));
    }

    #[test]
    fn common_code_fault_degrades_both_but_deterministic_path_unaffected() {
        let mut r = registry();
        let ops_before = *r.facts(Brain::Operations);
        let sec_before = *r.facts(Brain::Security);
        assert!(r.deterministic_unaffected());
        r.common_code_fault();
        // Shared read-only code defect = common-cause degradation of BOTH.
        assert!(!r.live(Brain::Operations));
        assert!(!r.live(Brain::Security));
        assert!(facts_equal(r.facts(Brain::Operations), &ops_before));
        assert!(facts_equal(r.facts(Brain::Security), &sec_before));
        assert!(r.deterministic_unaffected());
        // Idempotent; invariant holds in every state.
        r.common_code_fault();
        assert!(r.deterministic_unaffected());
        let mut r2 = registry();
        r2.crash(Brain::Security);
        assert!(r2.deterministic_unaffected());
    }

    #[test]
    fn stale_epoch_detected_for_both_brains() {
        let r = registry();
        // Current registered epochs are not stale.
        assert!(!r.stale_epoch(Brain::Operations, 11));
        assert!(!r.stale_epoch(Brain::Security, 22));
        // The OTHER brain's epoch is stale for this brain (no generation
        // sharing between domains).
        assert!(r.stale_epoch(Brain::Operations, 22));
        assert!(r.stale_epoch(Brain::Security, 11));
        // Zero and any other value are stale.
        assert!(r.stale_epoch(Brain::Operations, 0));
        assert!(r.stale_epoch(Brain::Security, 0));
        assert!(r.stale_epoch(Brain::Operations, 12));
        assert!(r.stale_epoch(Brain::Security, 23));
    }
}
