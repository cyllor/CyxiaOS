//! Default-off candidate: unified-pool wake routing from an eligible CPU set.
//!
//! Compiled only with the non-default `unified-cpu-pool` Cargo feature. There
//! is no production caller. The default build keeps the legacy fixed routing
//! in `signed_business.rs` (`WAKE_TARGETS`, `realtime_routes`,
//! `register_realtime_wake`, SGI 11/12 and the settlement wake),
//! `task_services` (SGI 13/14) and `panic_stop` (SGI 15) unchanged.
//!
//! # What this model is
//!
//! [`WakeRouteTable::plan`] turns an already-evaluated eligible CPU set into
//! the single-bit GICv2 target list for one notification class. CPU locators
//! are opaque: `CpuId(0)` is an ordinary member, sparse locators are ordinary
//! identifiers, and a locator is never shifted into a hardware target bit.
//! Every target bit must come from that CPU's own registration row, be exactly
//! one bit and be unique. An eligible CPU without a matching registration
//! fails the whole route instead of being silently omitted.
//!
//! # What this model is not
//!
//! A wake is only a hint. [`WakeHintPlan`] contains no token, grant,
//! dispatch, budget or receipt, and there is no API that turns it into
//! entry, return, completion or stop evidence. It does not prove that the GIC
//! delivered an SGI or that the receiver acted on it. Eligibility itself is an
//! input evaluated elsewhere (G1-IF-01 is still NOT_READY); this module does
//! not authenticate it, does not authenticate a sender and defines no frozen
//! G1 field or wire encoding.
//!
//! This candidate does not allocate, remap or renumber interrupt-controller
//! lines. The legacy SGI numbers 11/12/13/14/15 stay owned by the existing
//! code above; wiring this model into an actual `SGIR` remains blocked on that
//! fixed numbering and on the same-batch S2b/S2c/S2f work.
#![forbid(unsafe_code)]

use cyxia_contracts::CpuId;

/// Source-level candidate schema version accepted by [`WakeRouteTable::new`].
pub const UNIFIED_CPU_WAKE_ROUTE_VERSION: u16 = 1;

/// A GICv2 SGI target list has eight single-bit targets.
pub const MAX_WAKE_TARGETS: usize = 8;

/// Notification class.
///
/// The class never changes eligibility or recipient selection: all five
/// classes use the same routing rule on the same eligible set. In particular
/// there is no control/business CPU class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeNoticeKind {
    /// A stopped-dispatch settlement record may need foreground attention.
    SettlementHint,
    /// An RT release was published; a CPU may need to re-enter the final
    /// dispatch decision.
    RealtimeReleaseHint,
    /// A VM owner requests a stop return. This is only a hint; it is never a
    /// stop proof.
    VmStopHint,
    /// A VM owner requests per-target TLB/code maintenance.
    VmTlbHint,
    /// A terminal stop notification. Delivery is not an acknowledgement.
    TerminalStopHint,
}

impl WakeNoticeKind {
    /// Every notification class in this candidate version.
    pub const ALL: [Self; 5] = [
        Self::SettlementHint,
        Self::RealtimeReleaseHint,
        Self::VmStopHint,
        Self::VmTlbHint,
        Self::TerminalStopHint,
    ];
}

/// One registration row.
///
/// `target` is the single-bit target-list value that the CPU itself reported
/// from its banked GIC interface. `cpu_generation` is a candidate identity
/// field; no frozen G1 encoding or issuance rule is defined here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeTargetRegistration {
    pub cpu: CpuId,
    pub cpu_generation: u64,
    pub target: u8,
}

/// One member of the already-evaluated eligible set, with the CPU instance
/// generation the eligibility result was computed for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeEligibleCpu {
    pub cpu: CpuId,
    pub cpu_generation: u64,
}

impl WakeEligibleCpu {
    pub const fn new(cpu: CpuId, cpu_generation: u64) -> Self {
        Self {
            cpu,
            cpu_generation,
        }
    }
}

/// Which members of the eligible set a notification should reach.
///
/// None of these variants grants eligibility: every recipient must already be
/// in the eligible set and have a matching registration row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeAudience<'a> {
    /// Every member of the eligible set.
    AllEligible,
    /// Every eligible member except this locator when it is a member.
    ///
    /// A sender need not itself be eligible: the legacy RT wake sender CPU0
    /// is not in the three business slots, so requiring sender membership
    /// would reject a valid notification.
    AllEligibleExcept(CpuId),
    /// An explicit nonempty subset of the eligible set, for example a
    /// per-request lane selection. A locator outside the eligible set is
    /// refused; the plan never widens to "all eligible" on a bad subset.
    EligibleSubset(&'a [CpuId]),
}

/// Fail-closed reasons this pure route model refuses to produce a target list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeRouteError {
    /// The caller passed a candidate schema version this source does not
    /// implement.
    UnsupportedVersion(u16),
    /// A CPU instance generation of zero is not accepted.
    ZeroCpuGeneration(CpuId),
    /// More registration rows than the eight GICv2 target bits.
    TooManyRegistrations,
    /// A target value was not exactly one bit.
    InvalidTarget(u8),
    /// Two registration rows name the same opaque CPU locator.
    DuplicateRegisteredCpu(CpuId),
    /// Two registration rows claim the same hardware target bit.
    DuplicateTarget(u8),
    /// The eligible set was empty, so no route can be formed.
    EmptyEligibleSet,
    /// The eligible set named one CPU locator twice.
    DuplicateEligibleCpu(CpuId),
    /// An eligible CPU has no registration row. The whole route is refused;
    /// the CPU is not silently omitted.
    NotRegistered(CpuId),
    /// The eligible entry's CPU generation does not match its registration
    /// row (a stale or different CPU instance).
    GenerationMismatch(CpuId),
    /// An explicit recipient subset was empty.
    EmptyRecipientSubset,
    /// An explicit recipient subset repeated a CPU locator.
    DuplicateRecipient(CpuId),
    /// An explicit recipient is not a member of the eligible set.
    RecipientNotEligible(CpuId),
    /// The audience selected no remote recipient (for example the only
    /// eligible CPU was the excluded sender).
    NoRecipients,
}

/// Validated hardware target registrations for one view of the pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeRouteTable<'a> {
    registrations: &'a [WakeTargetRegistration],
}

impl<'a> WakeRouteTable<'a> {
    /// Validate and adopt one registration snapshot.
    ///
    /// An empty registration list is valid, but every non-empty eligible set
    /// then fails with [`WakeRouteError::NotRegistered`].
    pub fn new(
        version: u16,
        registrations: &'a [WakeTargetRegistration],
    ) -> Result<Self, WakeRouteError> {
        if version != UNIFIED_CPU_WAKE_ROUTE_VERSION {
            return Err(WakeRouteError::UnsupportedVersion(version));
        }
        if registrations.len() > MAX_WAKE_TARGETS {
            return Err(WakeRouteError::TooManyRegistrations);
        }
        let mut index = 0;
        while index < registrations.len() {
            let row = registrations[index];
            if row.cpu_generation == 0 {
                return Err(WakeRouteError::ZeroCpuGeneration(row.cpu));
            }
            if row.target.count_ones() != 1 {
                return Err(WakeRouteError::InvalidTarget(row.target));
            }
            let mut prior = 0;
            while prior < index {
                let earlier = registrations[prior];
                if earlier.cpu == row.cpu {
                    return Err(WakeRouteError::DuplicateRegisteredCpu(row.cpu));
                }
                if earlier.target == row.target {
                    return Err(WakeRouteError::DuplicateTarget(row.target));
                }
                prior += 1;
            }
            index += 1;
        }
        Ok(Self { registrations })
    }

    fn registration(&self, cpu: CpuId) -> Option<WakeTargetRegistration> {
        let mut index = 0;
        while index < self.registrations.len() {
            let row = self.registrations[index];
            if row.cpu == cpu {
                return Some(row);
            }
            index += 1;
        }
        None
    }

    /// Compute the target-list bits for one notification class over an
    /// already-evaluated eligible CPU set.
    ///
    /// The result is a hint destination only. Calling this function does not
    /// send an interrupt, reserve time, change a budget or record any
    /// completion, return or stop fact.
    pub fn plan(
        &self,
        kind: WakeNoticeKind,
        eligible: &[WakeEligibleCpu],
        audience: WakeAudience<'_>,
    ) -> Result<WakeHintPlan, WakeRouteError> {
        if eligible.is_empty() {
            return Err(WakeRouteError::EmptyEligibleSet);
        }
        let mut index = 0;
        while index < eligible.len() {
            let member = eligible[index];
            if member.cpu_generation == 0 {
                return Err(WakeRouteError::ZeroCpuGeneration(member.cpu));
            }
            let Some(registration) = self.registration(member.cpu) else {
                return Err(WakeRouteError::NotRegistered(member.cpu));
            };
            if registration.cpu_generation != member.cpu_generation {
                return Err(WakeRouteError::GenerationMismatch(member.cpu));
            }
            let mut prior = 0;
            while prior < index {
                if eligible[prior].cpu == member.cpu {
                    return Err(WakeRouteError::DuplicateEligibleCpu(member.cpu));
                }
                prior += 1;
            }
            index += 1;
        }

        if let WakeAudience::EligibleSubset(subset) = audience {
            if subset.is_empty() {
                return Err(WakeRouteError::EmptyRecipientSubset);
            }
            let mut index = 0;
            while index < subset.len() {
                let cpu = subset[index];
                let mut prior = 0;
                while prior < index {
                    if subset[prior] == cpu {
                        return Err(WakeRouteError::DuplicateRecipient(cpu));
                    }
                    prior += 1;
                }
                let mut present = false;
                let mut candidate = 0;
                while candidate < eligible.len() {
                    if eligible[candidate].cpu == cpu {
                        present = true;
                        break;
                    }
                    candidate += 1;
                }
                if !present {
                    return Err(WakeRouteError::RecipientNotEligible(cpu));
                }
                index += 1;
            }
        }

        let mut recipients = [None; MAX_WAKE_TARGETS];
        let mut count = 0usize;
        let mut target_mask = 0u8;
        let mut index = 0;
        while index < eligible.len() {
            let member = eligible[index];
            let selected = match audience {
                WakeAudience::AllEligible => true,
                WakeAudience::AllEligibleExcept(sender) => member.cpu != sender,
                WakeAudience::EligibleSubset(subset) => {
                    let mut found = false;
                    let mut candidate = 0;
                    while candidate < subset.len() {
                        if subset[candidate] == member.cpu {
                            found = true;
                            break;
                        }
                        candidate += 1;
                    }
                    found
                }
            };
            if selected {
                let Some(registration) = self.registration(member.cpu) else {
                    return Err(WakeRouteError::NotRegistered(member.cpu));
                };
                recipients[count] = Some(member.cpu);
                count += 1;
                target_mask |= registration.target;
            }
            index += 1;
        }
        if count == 0 {
            return Err(WakeRouteError::NoRecipients);
        }
        Ok(WakeHintPlan {
            kind,
            target_mask,
            recipients,
            recipient_count: count,
        })
    }
}

/// The pure output of [`WakeRouteTable::plan`]: a non-authoritative hint.
///
/// The value carries only a notification class, opaque recipient locators and
/// the union of their hardware target bits. It has no acknowledgement or
/// completion/stop-proof meaning, no budget or grant, and no dispatch token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeHintPlan {
    kind: WakeNoticeKind,
    target_mask: u8,
    recipients: [Option<CpuId>; MAX_WAKE_TARGETS],
    recipient_count: usize,
}

impl WakeHintPlan {
    pub const fn kind(&self) -> WakeNoticeKind {
        self.kind
    }

    /// Union of the recipients' single-bit GICv2 target-list bits. This is an
    /// SGIR destination only; it never grants eligibility or authority.
    pub const fn target_mask(&self) -> u8 {
        self.target_mask
    }

    pub const fn recipient_count(&self) -> usize {
        self.recipient_count
    }

    /// Recipient locators in eligible-set order (deterministic for every
    /// audience form).
    pub fn recipient(&self, index: usize) -> Option<CpuId> {
        if index < self.recipient_count {
            self.recipients[index]
        } else {
            None
        }
    }

    pub fn recipients(&self) -> impl Iterator<Item = CpuId> + '_ {
        self.recipients[..self.recipient_count]
            .iter()
            .flatten()
            .copied()
    }

    pub fn includes(&self, cpu: CpuId) -> bool {
        self.recipients().any(|recipient| recipient == cpu)
    }
}
