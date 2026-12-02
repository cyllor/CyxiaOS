//! Machine-readable frozen permission matrices (G1 artifact list).
//!
//! WHY: the G1 machine-judgment artifact list requires the permission
//! surface as a frozen machine-readable table, not only prose. A design
//! table that is never re-checked against the implementation can drift
//! silently. This module therefore holds two static projections of the
//! design — CapabilityRightsSchema v3 `object_kind` × rights bits
//! (F13 安0.7 SEC-CAP) and ControlRPC v1 12-op × role authorization
//! (F11 §2.2.3) — plus consistency checks that re-derive the REAL
//! production behavior (`cap_record_v3` record validation and
//! `Op::permits_role`) on every call. Any design↔production drift is
//! surfaced as `Err`, never silently resolved: the design table is
//! authoritative and production must not be edited to make a check pass.
//!
//! Error convention: drift returns `Error::Invalid`. The fixed error type
//! `crate::control_plane::Error` has no `Conflict` variant; `Invalid` is
//! the sibling-module convention for a failed validation.
//!
//! Scope: these are kind×rights and op×role bit tables. Static endpoint
//! label/role eligibility beyond the RPC table (manifest `allowed_caps`,
//! `StaticControlCaps` labels) stays owned by the production modules.
#![forbid(unsafe_code)]

use crate::control_plane::control_rpc_v1::Op;
use crate::control_plane::{Error, Identity};
use crate::security::cap_record_v3::CapRecordV3;

/// One frozen row of CapabilityRightsSchema v3 (F13 安0.7): the rights
/// bits a record of `kind` may carry. `allowed_mask` is the union of the
/// design-allowed bits; kind 8 (CONTROL_ENDPOINT) is "bit27 OR the static
/// label bits 16/17" — the groups are mutually exclusive in production,
/// which the consistency check verifies in addition to the per-bit union.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KindRights {
    pub kind: u16,
    pub allowed_mask: u64,
}

/// Design source: F13 安0.7 "CapRecord v3枚举 … 允许位" table. Bit names
/// per the frozen bit table: bit0 TASK_SPAWN, bit1..3 TASK_QUERY/JOIN/
/// REVOKE, bit8..14 FILE_READ/WRITE/CREATE/REMOVE/ENUM/FSYNC/TRAVERSE,
/// bit16..17 IPC_SEND/RECV, bit24..27 NET_ECHO/DEVICE_CONTROL/
/// PLAN_PUBLISH/CONTROL_DECISION, bit28 SNAPSHOT_READ. All other bits
/// are reserved and must be 0. Literals are spelled from the DESIGN bit
/// numbers (not production constants) so the cross-check is independent.
static CAPABILITY_MATRIX: [KindRights; 12] = [
    // 1 TASK: TASK_QUERY/JOIN/REVOKE only; bit0 spawn lives on kind 11.
    KindRights {
        kind: 1,
        allowed_mask: (1 << 1) | (1 << 2) | (1 << 3),
    },
    // 2 FILE: FILE_READ/WRITE/FSYNC.
    KindRights {
        kind: 2,
        allowed_mask: (1 << 8) | (1 << 9) | (1 << 13),
    },
    // 3 DIRECTORY: FILE_CREATE/REMOVE/ENUM/TRAVERSE.
    KindRights {
        kind: 3,
        allowed_mask: (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14),
    },
    // 4 IPC_ENDPOINT: IPC_SEND/RECV.
    KindRights {
        kind: 4,
        allowed_mask: (1 << 16) | (1 << 17),
    },
    // 5 NET_ENDPOINT: NET_ECHO.
    KindRights {
        kind: 5,
        allowed_mask: 1 << 24,
    },
    // 6 DEVICE: DEVICE_CONTROL.
    KindRights {
        kind: 6,
        allowed_mask: 1 << 25,
    },
    // 7 PLAN_ENDPOINT: PLAN_PUBLISH.
    KindRights {
        kind: 7,
        allowed_mask: 1 << 26,
    },
    // 8 CONTROL_ENDPOINT: CONTROL_DECISION or static-label IPC_SEND/RECV.
    KindRights {
        kind: 8,
        allowed_mask: (1 << 27) | (1 << 16) | (1 << 17),
    },
    // 9 VM_REGION: rights=0, owner-bound.
    KindRights {
        kind: 9,
        allowed_mask: 0,
    },
    // 10 OWNED_PAGE_SET: rights=0, owner-bound.
    KindRights {
        kind: 10,
        allowed_mask: 0,
    },
    // 11 SPAWN_GROUP: TASK_SPAWN (bit0) only.
    KindRights {
        kind: 11,
        allowed_mask: 1,
    },
    // 12 SNAPSHOT_VIEW: SNAPSHOT_READ.
    KindRights {
        kind: 12,
        allowed_mask: 1 << 28,
    },
];

/// Frozen CapabilityRightsSchema v3 kind×rights table (F13 安0.7).
/// One row per design object kind 1..=12, in kind order.
pub fn capability_matrix() -> &'static [KindRights] {
    &CAPABILITY_MATRIX
}

/// One frozen row of the ControlRPC v1 authorization table (F11 §2.2.3):
/// `roles_mask` bit `(role - 1)` set ⇔ that role may invoke `op`.
/// Roles are 1..=15; bits 15..31 must be 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpRole {
    pub op: u16,
    pub roles_mask: u32,
}

/// Design source: F11 §2.2.3 op/授权 table. Role ids per 主§2.0:
/// 2 DeterministicController, 3 ModelManager, 8 Publisher, 9 Validator,
/// 10 Learner, 11 Supervisor, 12 D04 EL0 executor. op12 ACK is authorized
/// for exactly the real callers of ops 1–11 (the union of their roles).
static RPC_MATRIX: [OpRole; 12] = [
    OpRole {
        op: 1,
        roles_mask: 1 << 10,
    }, // AUDIT_READ role11
    OpRole {
        op: 2,
        roles_mask: 1 << 10,
    }, // AUDIT_ACK role11
    OpRole {
        op: 3,
        roles_mask: 1 << 2,
    }, // MODEL_PROMOTE role3
    OpRole {
        op: 4,
        roles_mask: 1 << 2,
    }, // MODEL_ROLLBACK role3
    OpRole {
        op: 5,
        roles_mask: 1 << 10,
    }, // EPOCH_ALLOC role11
    OpRole {
        op: 6,
        roles_mask: (1 << 1) | (1 << 2),
    }, // TRIAL_INSTANTIATE role2|3
    OpRole {
        op: 7,
        roles_mask: 1 << 8,
    }, // VALIDATION_REGISTER role9
    OpRole {
        op: 8,
        roles_mask: 1 << 9,
    }, // CANDIDATE_SUBMIT role10
    OpRole {
        op: 9,
        roles_mask: 1 << 7,
    }, // DECISION_READ role8
    OpRole {
        op: 10,
        roles_mask: 1 << 1,
    }, // ADVICE_DISPOSITION role2
    OpRole {
        op: 11,
        roles_mask: 1 << 11,
    }, // EXECUTOR_FETCH role12
    // ACK: the actual callers of ops 1–11 = roles {2,3,8,9,10,11,12}.
    OpRole {
        op: 12,
        roles_mask: (1 << 1) | (1 << 2) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11),
    },
];

/// Frozen ControlRPC v1 op×role table (F11 §2.2.3). Exactly 12 rows,
/// one per op code 1..=12, in op order.
pub fn control_rpc_matrix() -> &'static [OpRole] {
    &RPC_MATRIX
}

/// Every production op variant, bound to the real enum so the check can
/// never miss an op or invent one. Discriminants are the wire op codes.
const ALL_OPS: [Op; 12] = [
    Op::AuditRead,
    Op::AuditAck,
    Op::Promote,
    Op::Rollback,
    Op::EpochAllocate,
    Op::TrialInstantiate,
    Op::ValidationRegister,
    Op::CandidateSubmit,
    Op::DecisionRead,
    Op::AdviceDisposition,
    Op::ExecutorFetch,
    Op::Ack,
];

/// Bits 0..=14 ↔ roles 1..=15; any higher bit is undefined authority.
const ROLE_BITS: u32 = 0x7FFF;

/// Probe record for the capability cross-check. Production does NOT
/// expose a public per-kind mask getter: `CapRecordV3::valid()` is
/// private and the public surface is `encode()`/`decode()`, both of
/// which enforce the kind×rights mask. Method: hold every non-rights
/// field at a value that satisfies `valid()` (nonzero cap_id/holder/
/// target generation/record_generation, state 1, depth 0 with zero
/// parent fields, source_role in 1..=15, owner_group = u32::MAX), then
/// vary `rights` alone. `encode().is_ok()` therefore isolates exactly
/// the kind×rights rule under test.
fn probe(kind: u16, rights: u64) -> CapRecordV3 {
    CapRecordV3 {
        cap_id: 1,
        holder: Identity {
            id: 1,
            generation: 1,
        },
        target: Identity {
            id: 2,
            generation: 1,
        },
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 0,
        rights,
        object_kind: kind,
        state: 1,
        depth: 0,
        source_role: 11,
        owner_group: u32::MAX,
        record_generation: 1,
    }
}

/// Compare candidate rows against production record validation.
///
/// For every design kind 1..=12 (exactly one row each) and every bit
/// 0..63: a single-bit rights record must be accepted by production
/// iff the row's `allowed_mask` contains that bit. Kinds whose design
/// mask is 0 must additionally accept the empty rights set. Two design
/// combination rules are checked on top of the per-bit union:
/// kind 8 is "bit27 OR bits16/17" (mixing the groups is rejected, the
/// IPC pair together is accepted), and unlisted kinds stay closed.
/// `rights = 0` is a legal subset for any kind (production only checks
/// rights ⊆ mask); the design does not require non-empty rights, so no
/// rejection is asserted for it on nonzero-mask kinds.
fn check_capability_rows(rows: &[KindRights]) -> Result<(), Error> {
    if rows.len() != CAPABILITY_MATRIX.len() {
        return Err(Error::Invalid);
    }
    for kind in 1..=12u16 {
        let mut row = None;
        for r in rows {
            if r.kind == kind {
                if row.is_some() {
                    return Err(Error::Invalid); // duplicate kind
                }
                row = Some(r);
            }
        }
        let row = row.ok_or(Error::Invalid)?;
        for bit in 0..64u32 {
            let rights = 1u64 << bit;
            let accepted = probe(kind, rights).encode().is_ok();
            if accepted != (row.allowed_mask & rights != 0) {
                return Err(Error::Invalid);
            }
        }
        if row.allowed_mask == 0 && probe(kind, 0).encode().is_err() {
            return Err(Error::Invalid);
        }
    }
    // F13 安0.7: CONTROL_ENDPOINT = bit27 或静态标签 bit16/17 — exclusive.
    if probe(8, (1 << 27) | (1 << 16)).encode().is_ok() {
        return Err(Error::Invalid);
    }
    if probe(8, (1 << 16) | (1 << 17)).encode().is_err() {
        return Err(Error::Invalid);
    }
    // Unlisted kinds are rejected even with empty rights.
    for kind in [0u16, 13, u16::MAX] {
        if probe(kind, 0).encode().is_ok() {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

/// Compare candidate rows against `Op::permits_role` for the full
/// 12 op × 15 role grid (180 combinations). Rows must cover each real
/// op variant exactly once (length + uniqueness ⇒ no foreign op codes)
/// and must not claim roles outside 1..=15.
fn check_rpc_rows(rows: &[OpRole]) -> Result<(), Error> {
    if rows.len() != ALL_OPS.len() {
        return Err(Error::Invalid);
    }
    for op in ALL_OPS {
        let code = op as u16;
        let mut row = None;
        for r in rows {
            if r.op == code {
                if row.is_some() {
                    return Err(Error::Invalid); // duplicate op
                }
                row = Some(r);
            }
        }
        let row = row.ok_or(Error::Invalid)?;
        if row.roles_mask & !ROLE_BITS != 0 {
            return Err(Error::Invalid); // undefined role bit
        }
        for role in 1..=15u16 {
            let allowed = row.roles_mask & (1u32 << (role - 1)) != 0;
            if allowed != op.permits_role(role) {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}

/// Cross-check the frozen capability matrix (F13 安0.7) against the
/// production `cap_record_v3` kind×rights validation. `Err` means the
/// design table and the implementation disagree — a finding to report,
/// not something to fix by editing either side here.
pub fn check_capability_consistency() -> Result<(), Error> {
    check_capability_rows(capability_matrix())
}

/// Cross-check the frozen ControlRPC matrix (F11 §2.2.3) against
/// `Op::permits_role` for every op×role combination, roles 1..=15.
/// `Err` means design↔production drift; use [`find_rpc_mismatch`] to
/// identify the offending op/role pair.
pub fn check_rpc_consistency() -> Result<(), Error> {
    check_rpc_rows(control_rpc_matrix())
}

/// Diagnostic: first `(kind, bit)` where the frozen capability matrix
/// and production single-bit acceptance disagree, or `None`. Reports
/// per-bit authorization drift only; structural/completeness failures
/// are surfaced by [`check_capability_consistency`] itself.
pub fn find_capability_mismatch() -> Option<(u16, u8)> {
    find_capability_mismatch_in(capability_matrix())
}

fn find_capability_mismatch_in(rows: &[KindRights]) -> Option<(u16, u8)> {
    for kind in 1..=12u16 {
        let row = rows.iter().find(|r| r.kind == kind)?;
        for bit in 0..64u32 {
            let rights = 1u64 << bit;
            let accepted = probe(kind, rights).encode().is_ok();
            if accepted != (row.allowed_mask & rights != 0) {
                return Some((kind, bit as u8));
            }
        }
    }
    None
}

/// Diagnostic: first `(op, role)` where the frozen RPC matrix and
/// `Op::permits_role` disagree, or `None`. Reports authorization-bit
/// drift only; structural/completeness failures are surfaced by
/// [`check_rpc_consistency`] itself.
pub fn find_rpc_mismatch() -> Option<(u16, u16)> {
    find_rpc_mismatch_in(control_rpc_matrix())
}

fn find_rpc_mismatch_in(rows: &[OpRole]) -> Option<(u16, u16)> {
    for op in ALL_OPS {
        let row = rows.iter().find(|r| r.op == op as u16)?;
        for role in 1..=15u16 {
            let allowed = row.roles_mask & (1u32 << (role - 1)) != 0;
            if allowed != op.permits_role(role) {
                return Some((op as u16, role));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::cap_record_v3::{
        CONTROL_DECISION, IPC_RECV, IPC_SEND, PLAN_PUBLISH, SNAPSHOT_READ,
    };

    fn cap_row(kind: u16) -> u64 {
        capability_matrix()
            .iter()
            .find(|r| r.kind == kind)
            .unwrap()
            .allowed_mask
    }

    fn rpc_row(op: u16) -> u32 {
        control_rpc_matrix()
            .iter()
            .find(|r| r.op == op)
            .unwrap()
            .roles_mask
    }

    /// Full per-bit cross-check: every design kind × all 64 bits against
    /// production record validation, plus the combination/closure rules.
    #[test]
    fn capability_matrix_matches_production_masks_every_kind() {
        assert_eq!(check_capability_consistency(), Ok(()));
        assert_eq!(find_capability_mismatch(), None);
    }

    /// Full 12×15 grid against the real `Op::permits_role`, asserted both
    /// through the check function and directly in the test.
    #[test]
    fn rpc_matrix_matches_permits_role_all_180_combinations() {
        assert_eq!(check_rpc_consistency(), Ok(()));
        assert_eq!(find_rpc_mismatch(), None);
        for row in control_rpc_matrix() {
            let op = ALL_OPS
                .iter()
                .copied()
                .find(|o| *o as u16 == row.op)
                .unwrap();
            for role in 1..=15u16 {
                let allowed = row.roles_mask & (1u32 << (role - 1)) != 0;
                assert_eq!(
                    allowed,
                    op.permits_role(role),
                    "op {} role {}",
                    row.op,
                    role
                );
            }
        }
    }

    /// Negative control: a deliberately wrong mask (extra bit0 on TASK)
    /// must be detected by the check function, not pass silently.
    #[test]
    fn capability_negative_control_extra_bit_detected() {
        let mut bad = CAPABILITY_MATRIX;
        bad[0].allowed_mask |= 1; // TASK must not carry TASK_SPAWN
        assert_eq!(check_capability_rows(&bad), Err(Error::Invalid));
        assert_eq!(find_capability_mismatch_in(&bad), Some((1, 0)));
    }

    /// Negative control: a missing design bit (FILE_FSYNC dropped from
    /// FILE) must also be detected — drift in both directions.
    #[test]
    fn capability_negative_control_missing_bit_detected() {
        let mut bad = CAPABILITY_MATRIX;
        bad[1].allowed_mask &= !(1 << 13);
        assert_eq!(check_capability_rows(&bad), Err(Error::Invalid));
        assert_eq!(find_capability_mismatch_in(&bad), Some((2, 13)));
    }

    /// Negative control: granting an extra role (role3 on AUDIT_READ)
    /// must be detected and pinpointed by the diagnostic helper.
    #[test]
    fn rpc_negative_control_extra_role_detected() {
        let mut bad = RPC_MATRIX;
        bad[0].roles_mask |= 1 << 2; // role3
        assert_eq!(check_rpc_rows(&bad), Err(Error::Invalid));
        assert_eq!(find_rpc_mismatch_in(&bad), Some((1, 3)));
    }

    /// Negative control: revoking a design role (role2 lost from
    /// TRIAL_INSTANTIATE) must be detected.
    #[test]
    fn rpc_negative_control_missing_role_detected() {
        let mut bad = RPC_MATRIX;
        bad[5].roles_mask &= !(1 << 1); // role2
        assert_eq!(check_rpc_rows(&bad), Err(Error::Invalid));
        assert_eq!(find_rpc_mismatch_in(&bad), Some((6, 2)));
    }

    /// Completeness: all 12 design kinds and all 12 real ops, each
    /// exactly once; structural corruption (duplicate/missing/foreign
    /// rows) is refused by the checks.
    #[test]
    fn matrix_completeness_and_uniqueness() {
        let caps = capability_matrix();
        assert_eq!(caps.len(), 12);
        for kind in 1..=12u16 {
            assert_eq!(caps.iter().filter(|r| r.kind == kind).count(), 1);
        }
        let rpcs = control_rpc_matrix();
        assert_eq!(rpcs.len(), 12);
        for op in ALL_OPS {
            assert_eq!(rpcs.iter().filter(|r| r.op == op as u16).count(), 1);
        }
        // Duplicate kind row (kind 12 overwritten by kind 1).
        let mut dup = CAPABILITY_MATRIX;
        dup[11] = dup[0];
        assert_eq!(check_capability_rows(&dup), Err(Error::Invalid));
        // Missing row.
        assert_eq!(check_capability_rows(&caps[..11]), Err(Error::Invalid));
        // Duplicate op row.
        let mut dup_op = RPC_MATRIX;
        dup_op[11] = dup_op[0];
        assert_eq!(check_rpc_rows(&dup_op), Err(Error::Invalid));
        // Foreign op code 13.
        let mut foreign = RPC_MATRIX;
        foreign[11].op = 13;
        assert_eq!(check_rpc_rows(&foreign), Err(Error::Invalid));
        // Missing op row.
        assert_eq!(check_rpc_rows(&rpcs[..11]), Err(Error::Invalid));
    }

    /// Spot checks against the F13 安0.7 design values, spelled in hex
    /// independently of the matrix, plus bindings to the production
    /// rights constants so a constant change cannot drift unnoticed.
    #[test]
    fn capability_design_bit_table_spot_checks() {
        assert_eq!(cap_row(1), 0b1110); // TASK bit1..3
        assert_eq!(cap_row(2), 0x2300); // FILE bit8/9/13
        assert_eq!(cap_row(3), 0x5C00); // DIRECTORY bit10/11/12/14
        assert_eq!(cap_row(4), 0x0003_0000); // IPC bit16/17
        assert_eq!(cap_row(5), 0x0100_0000); // NET bit24
        assert_eq!(cap_row(6), 0x0200_0000); // DEVICE bit25
        assert_eq!(cap_row(7), 0x0400_0000); // PLAN bit26
        assert_eq!(cap_row(8), 0x0803_0000); // CONTROL bit27|16|17
        assert_eq!(cap_row(9), 0); // VM_REGION
        assert_eq!(cap_row(10), 0); // OWNED_PAGE_SET
        assert_eq!(cap_row(11), 1); // SPAWN_GROUP bit0
        assert_eq!(cap_row(12), 0x1000_0000); // SNAPSHOT_VIEW bit28
        // Bindings to the real production constants.
        assert_eq!(cap_row(4), IPC_SEND | IPC_RECV);
        assert_eq!(cap_row(7), PLAN_PUBLISH);
        assert_eq!(cap_row(8), CONTROL_DECISION | IPC_SEND | IPC_RECV);
        assert_eq!(cap_row(12), SNAPSHOT_READ);
    }

    /// Spot checks against the F11 §2.2.3 design role sets; ACK must be
    /// exactly the union of the real callers of ops 1–11.
    #[test]
    fn rpc_design_role_table_spot_checks() {
        assert_eq!(rpc_row(1), 1 << 10); // AUDIT_READ role11
        assert_eq!(rpc_row(2), 1 << 10); // AUDIT_ACK role11
        assert_eq!(rpc_row(3), 1 << 2); // MODEL_PROMOTE role3
        assert_eq!(rpc_row(4), 1 << 2); // MODEL_ROLLBACK role3
        assert_eq!(rpc_row(5), 1 << 10); // EPOCH_ALLOC role11
        assert_eq!(rpc_row(6), (1 << 1) | (1 << 2)); // TRIAL role2|3
        assert_eq!(rpc_row(7), 1 << 8); // VALIDATION_REGISTER role9
        assert_eq!(rpc_row(8), 1 << 9); // CANDIDATE_SUBMIT role10
        assert_eq!(rpc_row(9), 1 << 7); // DECISION_READ role8
        assert_eq!(rpc_row(10), 1 << 1); // ADVICE_DISPOSITION role2
        assert_eq!(rpc_row(11), 1 << 11); // EXECUTOR_FETCH role12
        let union = control_rpc_matrix()[..11]
            .iter()
            .fold(0u32, |acc, r| acc | r.roles_mask);
        assert_eq!(rpc_row(12), union); // ACK = callers of ops 1–11
        assert_eq!(rpc_row(12), 0xF86); // roles {2,3,8,9,10,11,12}
        for role in [1u16, 4, 5, 6, 7, 13, 14, 15] {
            assert_eq!(rpc_row(12) & (1 << (role - 1)), 0);
            assert!(!Op::Ack.permits_role(role));
        }
    }

    /// F13 安0.7 combination rule: CONTROL_ENDPOINT is bit27 OR the
    /// static-label IPC pair, never a mix of the two groups.
    #[test]
    fn control_endpoint_groups_are_exclusive() {
        assert!(probe(8, (1 << 27) | (1 << 16)).encode().is_err());
        assert!(probe(8, (1 << 27) | (1 << 17)).encode().is_err());
        assert!(probe(8, (1 << 16) | (1 << 17)).encode().is_ok());
        assert!(probe(8, 1 << 27).encode().is_ok());
        assert!(probe(8, 1 << 16).encode().is_ok());
        assert!(probe(8, 1 << 17).encode().is_ok());
    }

    /// rights=0 kinds accept only the empty set; unlisted kinds and
    /// reserved/cross-object bits stay closed (F13 安0.7).
    #[test]
    fn zero_rights_kinds_and_unknown_kinds_closed() {
        assert!(probe(9, 0).encode().is_ok());
        assert!(probe(10, 0).encode().is_ok());
        assert!(probe(9, 1).encode().is_err());
        assert!(probe(10, 1 << 28).encode().is_err());
        for kind in [0u16, 13, u16::MAX] {
            assert!(probe(kind, 0).encode().is_err());
        }
        // Reserved high bits and cross-object mixing are rejected.
        assert!(probe(1, 1 << 29).encode().is_err());
        assert!(probe(12, 1 << 63).encode().is_err());
        assert!(probe(7, PLAN_PUBLISH | SNAPSHOT_READ).encode().is_err());
        // bit0 belongs to SPAWN_GROUP, never to TASK.
        assert!(probe(1, 1).encode().is_err());
        assert!(probe(11, 1).encode().is_ok());
        assert!(probe(11, 1 << 1).encode().is_err());
    }

    /// Methodology guard: the probe base record satisfies every
    /// non-rights constraint of production validation and round-trips
    /// through the real codec, so per-bit verdicts isolate the mask rule.
    #[test]
    fn probe_record_round_trips_through_production_codec() {
        let r = probe(7, PLAN_PUBLISH);
        let b = r.encode().unwrap();
        assert_eq!(CapRecordV3::decode(&b), Ok(r));
        assert!(probe(7, 0).encode().is_ok()); // empty subset is legal
    }

    /// Roles are bounded to 1..=15: a matrix bit for role16 is undefined
    /// authority and must be refused even if permits_role agrees.
    #[test]
    fn rpc_role_bits_out_of_range_rejected() {
        let mut bad = RPC_MATRIX;
        bad[0].roles_mask |= 1 << 15; // role16
        assert_eq!(check_rpc_rows(&bad), Err(Error::Invalid));
    }
}
