//! Finite `DeploymentProfile` candidate for the REF-A53-QEMU-4 reference
//! topology: 4 eligible CPUs, a 100 ms accounting period and a 70 ms
//! aggregate logical-control CPU total with an 8 ms recovery reference.
//!
//! This is a **reference candidate only**. It is not signed, not deployed,
//! not formally frozen and not the unique design value. The design contract
//! `docs/design/v0.30.3/contracts/g1/profile_candidate.json` is left
//! untouched: it stays `Proposed`, its 14 parameter values stay `UNBOUND`
//! and its `G1` state stays `NOT_READY`. This module closes no G1 gap, does
//! not change any formal gate and does not enable any default path.
//!
//! Every number is a finite, explicit candidate taken from the
//! REF-A53-QEMU-4 reference statements where one exists (F02/F04/F08/F11/
//! F12/F13) or chosen as a bounded candidate value where the design states
//! no REF number (advice stream count, result retention, counter width and
//! the per-CPU supply split). None of these values is a new hard commitment,
//! a schedulability proof or a measurement of the actual platform supply.
//! In particular [`REF_A53_PER_CPU_SUPPLY_NS`] (70 ms / 4) and
//! [`REF_A53_PER_CPU_SYSTEM_RESERVE_NS`] (the legacy 10 ms maintenance-reserve
//! scale) are candidate-derived values, not normative guarantees.
//!
//! The 70 ms total and the 8 ms recovery reference are quoted verbatim from
//! F11 (`F11_AI控制平面与策略闭环.md`, 6.5 计算 row):
//!
//! > REF-A53-QEMU-4 可采用 100 ms 周期、逻辑控制合计 70 ms CPU 时间及其中 8 ms 恢复参考子预算；不预留任何长期专用核，也不把旧每业务核 90+10 ms 直接叠加为新硬承诺。
//!
//! # Digest binding
//!
//! [`REF_A53_PROFILE_CANONICAL_JSON`] is the exact byte content of
//! `docs/implementation/f02-ref-a53-profile-v1.json`. That file is its own
//! canonical JSON form: no other normalization is applied. The
//! [`REF_A53_PROFILE_DIGEST`] constant is SHA-256 over those exact UTF-8
//! bytes and the file intentionally carries no self-referential digest
//! field. The host test recomputes the digest and compares the embedded
//! bytes, so a Rust constant/JSON disagreement fails the test.
//!
//! # Model limits
//!
//! [`reference_a53_qemu4`] returns the checked
//! `DomainDeployment<4, 1>` accepted by `DomainDeployment::new`, unchanged: it
//! still has one subject with the full 70 ms and no independent recovery
//! pool, so its 8 ms recovery reference is metadata only.
//!
//! The additive [`reference_a53_recovery_split_checked`] candidate derives a
//! disjoint partition for the recovery-pool model: ordinary subject
//! 62 ms / 3 permits, recovery reserve 8 ms / 1 permit, parent total still
//! 70 ms / 4 permits. A caller can install the ordinary limit in the
//! `DomainBudget`, seal the undelegated remainder and create
//! `super::recovery_pool::RecoveryPool` from that token. That is a candidate
//! model, not a signed, deployed or formally frozen Profile, and the canonical
//! JSON artifact stays byte-identical. All other finite capacity parameters
//! (records, streams, audit segments, descriptors, IRQ-off delay, result
//! retention, counter width) remain declared metadata for future consumers;
//! this module does not install them in any ledger.

use super::domain_budget::{CpuSupply, DomainDeployment, SubjectQuota};
use super::{Cadence, Error, Limit};
use crate::control_plane::Identity;
use crate::v0302::topology::CpuRef;
use core::num::NonZeroU64;

/// Eligible CPU count of the REF-A53-QEMU-4 reference topology (`4 vCPU`).
pub const REF_A53_ELIGIBLE_CPU_COUNT: usize = 4;
/// Accounting period: `100 ms`.
pub const REF_A53_ACCOUNTING_PERIOD_NS: u64 = 100_000_000;
/// Aggregate logical-control CPU total: `70 ms` per accounting period.
///
/// REF-A53-QEMU-4 transition/reference candidate only (F11, 6.5 计算 row:
/// "逻辑控制合计 70 ms CPU 时间"); not signed, deployed or formally frozen.
pub const REF_A53_CPU_BUDGET_TOTAL_NS: u64 = 70_000_000;
/// Recovery reference sub-budget inside the total: `8 ms`.
///
/// REF-A53-QEMU-4 transition/reference candidate only (F11, 6.5 计算 row:
/// "其中 8 ms 恢复参考子预算"). The original single-root candidate returned
/// by [`reference_a53_qemu4`] still has no independent pool and keeps this
/// value as metadata. The additive [`reference_a53_recovery_split_checked`]
/// candidate plus the independent
/// `super::recovery_pool::RecoveryPool` model can isolate it in a real reserve
/// account; that model is a candidate, not signed/deployed/frozen, and does
/// not alter the canonical JSON artifact.
pub const REF_A53_RECOVERY_CPU_RESERVE_NS: u64 = 8_000_000;
/// Real admission identity/deduplication record capacity: 64 records.
pub const REF_A53_ADMISSION_CAPACITY: u32 = 64;
/// Real completion record capacity reserved before side effects: 64 records.
pub const REF_A53_COMPLETION_CAPACITY: u32 = 64;
/// Recovery record capacity reserved before UNKNOWN migration: 64 records.
pub const REF_A53_RECOVERY_RECORD_CAPACITY: u32 = 64;
/// Unretired optional advice/Finding record capacity: 64 records.
pub const REF_A53_ADVICE_ACTIVE_CAPACITY: u32 = 64;
/// Protected advice stream and retirement-watermark capacity: 16 streams.
pub const REF_A53_ADVICE_STREAM_CAPACITY: u32 = 16;
/// Audit segment retention capacity including old CPU generations: 64.
pub const REF_A53_AUDIT_SEGMENT_CAPACITY: u32 = 64;
/// Physical DMA descriptor upper bound: 256 descriptors.
pub const REF_A53_DMA_DESCRIPTOR_CAPACITY: u32 = 256;
/// Maximum continuous IRQ-disabled interval: `50 us`.
pub const REF_A53_IRQ_DISABLED_BUDGET_NS: u64 = 50_000;
/// Bounded terminal-result retention policy parameter: `10 s`.
pub const REF_A53_RESULT_RETENTION_NS: u64 = 10_000_000_000;
/// Internal counter candidate width: 64 bits. Legacy wire widths are unchanged.
pub const REF_A53_COUNTER_BIT_WIDTH: u32 = 64;

/// Candidate-derived per-CPU supply: an equal share of the 70 ms total
/// (`70 ms / 4 = 17.5 ms`). This is not a normative guarantee or a measured
/// platform supply.
pub const REF_A53_PER_CPU_SUPPLY_NS: u64 = 17_500_000;
/// Candidate-derived per-CPU IRQ/maintenance system reserve: `10 ms`, at the
/// legacy 100 ms maintenance-reserve scale. This is not a normative guarantee
/// and not a new hard commitment.
pub const REF_A53_PER_CPU_SYSTEM_RESERVE_NS: u64 = 10_000_000;
/// Single subject quota equal to the parent total (`70 ms`).
pub const REF_A53_SUBJECT_QUOTA_NS: u64 = 70_000_000;
/// Parallel permits of the parent total: 4 (one per eligible CPU).
pub const REF_A53_TOTAL_PARALLEL: usize = 4;
/// Parallel permits of the single subject quota: 4.
pub const REF_A53_SUBJECT_PARALLEL: usize = 4;
/// Candidate-derived ordinary subject quota after carving the 8 ms recovery
/// reserve out of the 70 ms parent total: `70 ms - 8 ms = 62 ms`.
///
/// This is a NEW additive split candidate for the independent recovery pool
/// model, not a value from the canonical JSON artifact and not a frozen
/// Profile. [`REF_A53_SUBJECT_QUOTA_NS`] (70 ms) stays unchanged.
pub const REF_A53_ORDINARY_SUBJECT_QUOTA_NS: u64 =
    match REF_A53_CPU_BUDGET_TOTAL_NS.checked_sub(REF_A53_RECOVERY_CPU_RESERVE_NS) {
        Some(value) => value,
        None => panic!("REF-A53-QEMU-4 ordinary subject quota underflows"),
    };
/// Candidate-derived recovery concurrency permits: 1.
pub const REF_A53_RECOVERY_PARALLEL: usize = 1;
/// Candidate-derived ordinary subject permits: 3 (`4 - 1`).
pub const REF_A53_ORDINARY_SUBJECT_PARALLEL: usize =
    match REF_A53_TOTAL_PARALLEL.checked_sub(REF_A53_RECOVERY_PARALLEL) {
        Some(value) => value,
        None => panic!("REF-A53-QEMU-4 ordinary subject parallel underflows"),
    };
/// CPU ids covered by the reference candidate (CPU0 included, not special).
pub const REF_A53_CPU_IDS: [u64; REF_A53_ELIGIBLE_CPU_COUNT] = [0, 1, 2, 3];
/// Candidate CPU generation bound into the profile: 1.
pub const REF_A53_CPU_GENERATION: u64 = 1;
/// Candidate opaque timebase id: 1.
pub const REF_A53_TIMEBASE_ID: u64 = 1;
/// Candidate owner epoch: 1.
pub const REF_A53_OWNER_EPOCH_ID: u64 = 1;
/// The single candidate subject identity.
pub const REF_A53_SUBJECT: Identity = Identity {
    id: 1,
    generation: 1,
};
/// Candidate profile identifier (not a signed deployment id).
pub const REF_A53_PROFILE_ID: &str = "REF-A53-QEMU-4-CANDIDATE-20261220";

/// Checked aggregate supply (`4 * 17.5 ms == 70 ms`).
pub const REF_A53_AGGREGATE_CPU_SUPPLY_NS: u64 =
    match REF_A53_PER_CPU_SUPPLY_NS.checked_mul(REF_A53_ELIGIBLE_CPU_COUNT as u64) {
        Some(total) => total,
        None => panic!("REF-A53-QEMU-4 aggregate CPU supply overflows u64"),
    };
/// Checked per-CPU supply plus system reserve (`17.5 ms + 10 ms == 27.5 ms`).
pub const REF_A53_PER_CPU_ALLOCATED_NS: u64 =
    match REF_A53_PER_CPU_SUPPLY_NS.checked_add(REF_A53_PER_CPU_SYSTEM_RESERVE_NS) {
        Some(total) => total,
        None => panic!("REF-A53-QEMU-4 per-CPU supply plus reserve overflows u64"),
    };

/// Exact canonical JSON bytes of the companion candidate artifact.
pub const REF_A53_PROFILE_CANONICAL_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/implementation/f02-ref-a53-profile-v1.json"
));
/// SHA-256 of [`REF_A53_PROFILE_CANONICAL_JSON`]'s exact UTF-8 bytes.
pub const REF_A53_PROFILE_DIGEST: [u8; 32] = [
    0x05, 0x11, 0x07, 0x14, 0xf8, 0x26, 0xed, 0x93, 0x3d, 0x79, 0xeb, 0x76, 0x01, 0x97, 0x3a, 0x33,
    0x88, 0x0c, 0x7a, 0x9b, 0xf7, 0x6e, 0xb5, 0x95, 0x96, 0x12, 0xb5, 0x87, 0x8e, 0x7d, 0x26, 0x37,
];
/// Lower-case hex form of [`REF_A53_PROFILE_DIGEST`].
pub const REF_A53_PROFILE_DIGEST_HEX: &str =
    "05110714f826ed933d79eb7601973a33880c7a9bf76eb5959612b5878e7d2637";

const _: () = {
    assert!(REF_A53_ELIGIBLE_CPU_COUNT == REF_A53_CPU_IDS.len());
    assert!(REF_A53_AGGREGATE_CPU_SUPPLY_NS >= REF_A53_CPU_BUDGET_TOTAL_NS);
    assert!(REF_A53_PER_CPU_ALLOCATED_NS <= REF_A53_ACCOUNTING_PERIOD_NS);
    assert!(REF_A53_RECOVERY_CPU_RESERVE_NS <= REF_A53_CPU_BUDGET_TOTAL_NS);
    assert!(REF_A53_SUBJECT_QUOTA_NS == REF_A53_CPU_BUDGET_TOTAL_NS);
    assert!(
        REF_A53_ORDINARY_SUBJECT_QUOTA_NS + REF_A53_RECOVERY_CPU_RESERVE_NS
            == REF_A53_CPU_BUDGET_TOTAL_NS
    );
    assert!(
        REF_A53_ORDINARY_SUBJECT_PARALLEL + REF_A53_RECOVERY_PARALLEL == REF_A53_TOTAL_PARALLEL
    );
    assert!(REF_A53_TOTAL_PARALLEL <= REF_A53_ELIGIBLE_CPU_COUNT);
    assert!(REF_A53_SUBJECT_PARALLEL <= REF_A53_TOTAL_PARALLEL);
    assert!(REF_A53_COUNTER_BIT_WIDTH > 0 && REF_A53_COUNTER_BIT_WIDTH <= 64);
    assert!(REF_A53_IRQ_DISABLED_BUDGET_NS <= REF_A53_ACCOUNTING_PERIOD_NS);
};

/// Build the checked REF-A53-QEMU-4 candidate `DomainDeployment<4, 1>`.
///
/// The derived capacity relations are re-checked with `checked_*` arithmetic
/// before `DomainDeployment::new` validates the complete profile. Every
/// returned value is still a candidate: it is not signed, deployed or
/// formally frozen, and passing this constructor proves no schedulability or
/// platform supply.
///
/// LIMITATION: this unchanged `DomainDeployment`/`DomainBudget` model has one
/// parent root and no independent recovery pool. The 8 ms recovery reserve is
/// declared metadata only; it is NOT separately protected by a ledger here.
/// The single subject quota equals the full parent total. The separate
/// additive [`reference_a53_recovery_split_checked`] candidate and the
/// recovery-pool model do not change this returned deployment.
pub fn reference_a53_qemu4_checked() -> Result<DomainDeployment<4, 1>, Error> {
    let timebase = NonZeroU64::new(REF_A53_TIMEBASE_ID).ok_or(Error::Invalid)?;
    let period_ns = NonZeroU64::new(REF_A53_ACCOUNTING_PERIOD_NS).ok_or(Error::Invalid)?;
    let owner_epoch = NonZeroU64::new(REF_A53_OWNER_EPOCH_ID).ok_or(Error::Invalid)?;
    let cpu_generation = NonZeroU64::new(REF_A53_CPU_GENERATION).ok_or(Error::Invalid)?;

    let cpu_count = u64::try_from(REF_A53_ELIGIBLE_CPU_COUNT).map_err(|_| Error::Invalid)?;
    let aggregate_supply = REF_A53_PER_CPU_SUPPLY_NS
        .checked_mul(cpu_count)
        .ok_or(Error::Invalid)?;
    let per_cpu_allocated = REF_A53_PER_CPU_SUPPLY_NS
        .checked_add(REF_A53_PER_CPU_SYSTEM_RESERVE_NS)
        .ok_or(Error::Invalid)?;
    if aggregate_supply < REF_A53_CPU_BUDGET_TOTAL_NS
        || per_cpu_allocated > REF_A53_ACCOUNTING_PERIOD_NS
        || REF_A53_RECOVERY_CPU_RESERVE_NS > REF_A53_CPU_BUDGET_TOTAL_NS
        || REF_A53_SUBJECT_QUOTA_NS != REF_A53_CPU_BUDGET_TOTAL_NS
        || REF_A53_TOTAL_PARALLEL == 0
        || REF_A53_TOTAL_PARALLEL > REF_A53_ELIGIBLE_CPU_COUNT
        || REF_A53_SUBJECT_PARALLEL == 0
        || REF_A53_SUBJECT_PARALLEL > REF_A53_TOTAL_PARALLEL
        || REF_A53_ELIGIBLE_CPU_COUNT != REF_A53_CPU_IDS.len()
        || REF_A53_PROFILE_DIGEST.iter().all(|byte| *byte == 0)
    {
        return Err(Error::Invalid);
    }

    let cpus = core::array::from_fn(|index| CpuSupply {
        cpu: CpuRef::new(REF_A53_CPU_IDS[index], cpu_generation),
        supply_ns: REF_A53_PER_CPU_SUPPLY_NS,
        system_reserve_ns: REF_A53_PER_CPU_SYSTEM_RESERVE_NS,
    });
    DomainDeployment::new(
        Cadence {
            timebase,
            anchor_ns: 0,
            period_ns,
        },
        Limit {
            cpu_ns: REF_A53_CPU_BUDGET_TOTAL_NS,
            parallel: REF_A53_TOTAL_PARALLEL,
        },
        owner_epoch,
        REF_A53_PROFILE_DIGEST,
        cpus,
        [SubjectQuota {
            subject: REF_A53_SUBJECT,
            limit: Limit {
                cpu_ns: REF_A53_SUBJECT_QUOTA_NS,
                parallel: REF_A53_SUBJECT_PARALLEL,
            },
        }],
    )
}

/// Convenience constructor for the checked REF-A53-QEMU-4 candidate profile.
///
/// Panics only if a future edit makes the fixed candidate constants
/// inconsistent. Call [`reference_a53_qemu4_checked`] to handle that
/// condition explicitly.
#[must_use]
pub fn reference_a53_qemu4() -> DomainDeployment<4, 1> {
    reference_a53_qemu4_checked()
        .expect("REF-A53-QEMU-4 reference candidate constants must remain self-consistent")
}

/// Additive candidate-only partition of the 70 ms parent total into an
/// ordinary subject quota and an independent recovery reserve.
///
/// `ordinary` = 62 ms / 3 permits, `recovery` = 8 ms / 1 permit. This is not
/// the unchanged canonical candidate from
/// `docs/implementation/f02-ref-a53-profile-v1.json` (which grants 70 ms /
/// 4 permits to its single subject and has no pool). These values are
/// candidate-derived (`70 ms - 8 ms`, `4 - 1`) and prove no schedulability or
/// deployment readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReferenceRecoverySplit {
    ordinary: Limit,
    recovery: Limit,
    parent_total: Limit,
}

impl ReferenceRecoverySplit {
    pub const fn ordinary_limit(&self) -> Limit {
        self.ordinary
    }

    pub const fn recovery_limit(&self) -> Limit {
        self.recovery
    }

    pub const fn parent_total_limit(&self) -> Limit {
        self.parent_total
    }
}

/// Validate the additive REF-A53-QEMU-4 recovery split.
///
/// The checks use checked arithmetic and require
/// `ordinary.cpu_ns + recovery.cpu_ns == total.cpu_ns` and the same for
/// `parallel`. `recovery.cpu_ns` is exactly
/// [`REF_A53_RECOVERY_CPU_RESERVE_NS`] (8 ms). The returned limits can be
/// installed into a `DomainBudget` (`ordinary`) and sealed out of its
/// undelegated remainder (`recovery`) for the independent
/// `super::recovery_pool::RecoveryPool` model. This is a candidate model; it
/// does not sign, deploy or formally freeze any Profile.
pub fn reference_a53_recovery_split_checked() -> Result<ReferenceRecoverySplit, Error> {
    let ordinary = Limit {
        cpu_ns: REF_A53_ORDINARY_SUBJECT_QUOTA_NS,
        parallel: REF_A53_ORDINARY_SUBJECT_PARALLEL,
    };
    let recovery = Limit {
        cpu_ns: REF_A53_RECOVERY_CPU_RESERVE_NS,
        parallel: REF_A53_RECOVERY_PARALLEL,
    };
    let parent_total = Limit {
        cpu_ns: REF_A53_CPU_BUDGET_TOTAL_NS,
        parallel: REF_A53_TOTAL_PARALLEL,
    };
    if ordinary.cpu_ns == 0
        || ordinary.parallel == 0
        || recovery.cpu_ns == 0
        || recovery.parallel == 0
        || ordinary.cpu_ns.checked_add(recovery.cpu_ns) != Some(parent_total.cpu_ns)
        || ordinary.parallel.checked_add(recovery.parallel) != Some(parent_total.parallel)
        || recovery.cpu_ns != REF_A53_RECOVERY_CPU_RESERVE_NS
    {
        return Err(Error::Invalid);
    }
    Ok(ReferenceRecoverySplit {
        ordinary,
        recovery,
        parent_total,
    })
}
