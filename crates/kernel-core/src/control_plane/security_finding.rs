//! Canonical SecurityFinding v2 risk-report wire, not an action proposal.
//!
//! EL1 authenticates the role and builds FrozenObservation from protected
//! snapshot metadata. A REVIEW_RESTRICTION hint requests an independent
//! deterministic review. It is never an allow, deny, policy, or execution.
use super::{Error, Identity, role_manifest_v0199::Role};

pub const FINDING_BYTES: usize = 192;
pub const FINDING_MAGIC: u32 = 0x4359_4644;
pub const FINDING_VERSION: u16 = 2;
pub const MAX_FINDING_AGE_NS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FindingKey {
    pub boot_epoch: u64,
    pub security_epoch: u64,
    pub finding_seq: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityFinding {
    pub boot_epoch: u64,
    pub security_epoch: u64,
    pub finding_seq: u64,
    pub snapshot_seq: u64,
    pub target: Identity,
    pub expires_ns: u64,
    pub kind: u16,
    pub severity: u8,
    pub hint: u8,
    pub evidence_count: u16,
    pub evidence_digest: [u8; 32],
    pub model_hash: [u8; 32],
    pub config_hash: [u8; 32],
    pub score_q8_8: i16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrozenObservation {
    pub boot_epoch: u64,
    pub security_epoch: u64,
    pub snapshot_seq: u64,
    pub domain_id: u16,
    pub target: Identity,
    pub sampled_ns: u64,
    pub now_ns: u64,
    pub model_hash: [u8; 32],
    pub config_hash: [u8; 32],
}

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

/// The observation class comes from the trusted snapshot, not model scoring.
pub const fn domain_for_kind(kind: u16) -> Option<u16> {
    match kind {
        1 => Some(12), // AUTH_ANOMALY
        2 => Some(3),  // MEMORY_FAULT
        3 => Some(10), // NETWORK_ABUSE
        4 => Some(11), // DEVICE_ANOMALY
        5 => Some(4),  // FILE_RECOVERY
        _ => None,
    }
}
impl SecurityFinding {
    pub fn key(self) -> FindingKey {
        FindingKey {
            boot_epoch: self.boot_epoch,
            security_epoch: self.security_epoch,
            finding_seq: self.finding_seq,
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != FINDING_BYTES
            || u32_at(bytes, 0)? != FINDING_MAGIC
            || u16_at(bytes, 4)? != FINDING_VERSION
            || usize::from(u16_at(bytes, 6)?) != FINDING_BYTES
            || u16_at(bytes, 70)? != 0
            || bytes[170..].iter().any(|b| *b != 0)
        {
            return Err(Error::Invalid);
        }
        let value = Self {
            boot_epoch: u64_at(bytes, 8)?,
            security_epoch: u64_at(bytes, 16)?,
            finding_seq: u64_at(bytes, 24)?,
            snapshot_seq: u64_at(bytes, 32)?,
            target: Identity {
                id: u64_at(bytes, 40)?,
                generation: u64_at(bytes, 48)?,
            },
            expires_ns: u64_at(bytes, 56)?,
            kind: u16_at(bytes, 64)?,
            severity: bytes[66],
            hint: bytes[67],
            evidence_count: u16_at(bytes, 68)?,
            evidence_digest: hash_at(bytes, 72)?,
            model_hash: hash_at(bytes, 104)?,
            config_hash: hash_at(bytes, 136)?,
            score_q8_8: u16_at(bytes, 168)? as i16,
        };
        if !value.structurally_valid() {
            return Err(Error::Invalid);
        }
        Ok(value)
    }
    fn structurally_valid(&self) -> bool {
        self.boot_epoch != 0
            && self.security_epoch != 0
            && self.finding_seq != 0
            && self.snapshot_seq != 0
            && self.target.valid()
            && self.expires_ns != 0
            && domain_for_kind(self.kind).is_some()
            && self.hint <= 1
            && self.evidence_count != 0
            && self.evidence_digest != [0; 32]
            && self.model_hash != [0; 32]
            && self.config_hash != [0; 32]
            && match self.score_q8_8 {
                1..=255 => self.severity == 1,
                256..=511 => self.severity == 2,
                512..=i16::MAX => self.severity == 3,
                _ => false,
            }
    }
    fn matches_scope(&self, trusted: FrozenObservation) -> bool {
        self.structurally_valid()
            && self.boot_epoch == trusted.boot_epoch
            && self.security_epoch == trusted.security_epoch
            && self.snapshot_seq == trusted.snapshot_seq
            && domain_for_kind(self.kind) == Some(trusted.domain_id)
            && self.target == trusted.target
            && self.model_hash == trusted.model_hash
            && self.config_hash == trusted.config_hash
            && trusted.sampled_ns <= trusted.now_ns
            && trusted.now_ns < self.expires_ns
            && trusted
                .sampled_ns
                .checked_add(MAX_FINDING_AGE_NS)
                .is_some_and(|end| self.expires_ns <= end)
    }

    /// True merely requests a new deterministic RuleProfile review.
    pub fn requests_review(&self, trusted: FrozenObservation) -> bool {
        self.hint == 1 && self.matches_scope(trusted)
    }
}

/// Canonical FindingDisposition v2, generated only by the protected
/// consumer. A REVIEWED disposition is an observation of an independent
/// rule result, not an execution receipt or an authorization token.
pub const FINDING_DISPOSITION_BYTES: usize = 128;
pub const FINDING_DISPOSITION_MAGIC: u32 = 0x4359_4650;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FindingDisposition {
    pub boot_epoch: u64,
    pub security_epoch: u64,
    pub finding_seq: u64,
    pub snapshot_seq: u64,
    pub processed_ns: u64,
    pub state: u16,
    pub reason_code: u16,
    pub model_hash: [u8; 32],
    pub finding_digest: [u8; 32],
}
impl FindingDisposition {
    fn valid(&self) -> bool {
        self.boot_epoch != 0
            && self.security_epoch != 0
            && self.finding_seq != 0
            && self.snapshot_seq != 0
            && self.model_hash != [0; 32]
            && self.finding_digest != [0; 32]
            && matches!(
                (self.state, self.reason_code),
                (1, 0) | (2, 1 | 2) | (3, 3) | (4, 4..=6) | (5, 7 | 8)
            )
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != FINDING_DISPOSITION_BYTES
            || u32_at(b, 0)? != FINDING_DISPOSITION_MAGIC
            || u16_at(b, 4)? != 2
            || u16_at(b, 6)? != 128
            || u32_at(b, 52)? != 0
            || b[120..].iter().any(|v| *v != 0)
        {
            return Err(Error::Invalid);
        }
        let d = Self {
            boot_epoch: u64_at(b, 8)?,
            security_epoch: u64_at(b, 16)?,
            finding_seq: u64_at(b, 24)?,
            snapshot_seq: u64_at(b, 32)?,
            processed_ns: u64_at(b, 40)?,
            state: u16_at(b, 48)?,
            reason_code: u16_at(b, 50)?,
            model_hash: hash_at(b, 56)?,
            finding_digest: hash_at(b, 88)?,
        };
        if !d.valid() {
            return Err(Error::Invalid);
        }
        Ok(d)
    }
    pub fn encode(self) -> Result<[u8; FINDING_DISPOSITION_BYTES], Error> {
        if !self.valid() {
            return Err(Error::Invalid);
        }
        let mut b = [0; FINDING_DISPOSITION_BYTES];
        b[..4].copy_from_slice(&FINDING_DISPOSITION_MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[6..8].copy_from_slice(&128u16.to_le_bytes());
        for (at, v) in [
            (8, self.boot_epoch),
            (16, self.security_epoch),
            (24, self.finding_seq),
            (32, self.snapshot_seq),
            (40, self.processed_ns),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[48..50].copy_from_slice(&self.state.to_le_bytes());
        b[50..52].copy_from_slice(&self.reason_code.to_le_bytes());
        b[56..88].copy_from_slice(&self.model_hash);
        b[88..120].copy_from_slice(&self.finding_digest);
        Ok(b)
    }
}
fn finding_sha256(b: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).into()
}

/// Trusted EL1 adapter supplies the independent consumer outcome, never a
/// role7 message. The Reviewed variants require a separately authenticated
/// controller observation; this ledger does not create that proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingResolution {
    Recorded,
    IgnoredPolicy,
    IgnoredBackpressure,
    Expired,
    InvalidTarget,
    IndependentRuleRejected,
    IndependentRuleEntered,
}
impl FindingResolution {
    fn pair(self) -> (u16, u16) {
        match self {
            Self::Recorded => (1, 0),
            Self::IgnoredPolicy => (2, 1),
            Self::IgnoredBackpressure => (2, 2),
            Self::Expired => (3, 3),
            Self::InvalidTarget => (4, 6),
            Self::IndependentRuleRejected => (5, 7),
            Self::IndependentRuleEntered => (5, 8),
        }
    }
}
#[derive(Clone, Copy)]
struct DispositionStamp {
    processed_ns: u64,
    resolution: FindingResolution,
}

/// Protected role7/role11 evaluation and review custody. The native EL1
/// adapter supplies these scopes from an authorized 0x40 snapshot, binds
/// both actor identities and the offline mode, and separately accounts CPU.
/// No field or method grants an action, capability, restriction or APPLIED.
pub const FINDING_SLOTS: usize = 16;
pub const FINDING_REVIEW_POOL_BYTES: usize = 8192;
pub const EVALUATIONS_PER_WINDOW: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingMode {
    Disabled,
    Shadow,
    Assisted,
}

/// Sender-visible progress only. The independent disposition and its audit
/// acknowledgement remain with the supervisor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingStatus {
    Recorded,
    Pending,
    Consumed,
    Finalized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingSubmissionError {
    Conflict,
    Rejected(Error),
}

impl From<Error> for FindingSubmissionError {
    fn from(error: Error) -> Self {
        Self::Rejected(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisteredObservation {
    pub scope: FrozenObservation,
    pub evidence_count: u16,
    pub evidence_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewTarget {
    /// Exact admitted identity; never reconstruct from the current epoch.
    pub key: FindingKey,
    pub domain_id: u16,
    pub target: Identity,
    pub evidence_digest: [u8; 32],
    /// Only an index for a fresh independent deterministic review.
    pub request_review: bool,
}

#[derive(Clone, Copy)]
struct FindingRow {
    observation: RegisteredObservation,
    mode: FindingMode,
    expires_ns: u64,
    finding: Option<SecurityFinding>,
    consumed: bool,
    review_eligible: bool,
    finding_digest: [u8; 32],
    terminal: Option<DispositionStamp>,
    audit_acked: bool,
}
impl FindingRow {
    fn has_key(&self, key: FindingKey) -> bool {
        self.finding.is_some_and(|finding| finding.key() == key)
    }
}
const _: () = assert!(core::mem::size_of::<Option<FindingRow>>() <= 512);
const _: () = assert!(FINDING_SLOTS * 512 == FINDING_REVIEW_POOL_BYTES);

#[repr(C, align(4096))]
pub struct FindingCustody {
    boot_epoch: u64,
    security_epoch: u64,
    security: Identity,
    supervisor: Identity,
    high_water: u64,
    last_ns: u64,
    window: u64,
    evaluations: u8,
    security_live: bool,
    supervisor_live: bool,
    rows: [Option<FindingRow>; FINDING_SLOTS],
}

const _: () = assert!(core::mem::size_of::<FindingCustody>() == FINDING_REVIEW_POOL_BYTES);

impl FindingCustody {
    pub const fn unbound() -> Self {
        let unset = Identity {
            id: 0,
            generation: 0,
        };
        Self {
            boot_epoch: 0,
            security_epoch: 0,
            security: unset,
            supervisor: unset,
            high_water: 0,
            last_ns: 0,
            window: 0,
            evaluations: 0,
            security_live: false,
            supervisor_live: false,
            rows: [None; FINDING_SLOTS],
        }
    }

    pub fn new(
        security: Identity,
        supervisor: Identity,
        boot_epoch: u64,
        security_epoch: u64,
    ) -> Result<Self, Error> {
        let mut custody = Self::unbound();
        custody.bind(security, supervisor, boot_epoch, security_epoch)?;
        Ok(custody)
    }

    /// Bind the reserved storage to one verified boot and role pair.
    pub fn bind(
        &mut self,
        security: Identity,
        supervisor: Identity,
        boot_epoch: u64,
        security_epoch: u64,
    ) -> Result<(), Error> {
        if self.boot_epoch != 0 {
            return Err(Error::Busy);
        }
        if !security.valid()
            || !supervisor.valid()
            || security.id == supervisor.id
            || boot_epoch == 0
            || security_epoch == 0
        {
            return Err(Error::Invalid);
        }
        self.security = security;
        self.supervisor = supervisor;
        self.boot_epoch = boot_epoch;
        self.security_epoch = security_epoch;
        self.security_live = true;
        self.supervisor_live = true;
        Ok(())
    }

    fn role_binding(&mut self, role: Role) -> Result<(&mut Identity, &mut bool), Error> {
        match role {
            Role::Security => Ok((&mut self.security, &mut self.security_live)),
            Role::Supervisor => Ok((&mut self.supervisor, &mut self.supervisor_live)),
            _ => Err(Error::Denied),
        }
    }

    /// Revoke a stopped holder while retaining all admitted rows.
    pub fn suspend_role(&mut self, role: Role, actor: Identity) -> Result<(), Error> {
        let (holder, live) = self.role_binding(role)?;
        if !actor.valid() || actor != *holder {
            return Err(Error::Denied);
        }
        *live = false;
        Ok(())
    }

    /// Drop only undispatched views of an already fenced, physically
    /// retired source. No receipt, review claim or evaluation debit is
    /// cleared. A failed stop proof leaves all slots with the old owner.
    pub fn retire_stopped_source(
        &mut self,
        actor: Identity,
        verify_stop: impl FnOnce(Identity) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if self.security_live || !actor.valid() || actor != self.security {
            return Err(Error::Denied);
        }
        verify_stop(actor)?;
        let mut count = 0;
        for slot in &mut self.rows {
            if slot.as_ref().is_some_and(|row| {
                row.observation.scope.security_epoch == self.security_epoch && row.finding.is_none()
            }) {
                *slot = None;
                count += 1;
            }
        }
        Ok(count)
    }

    /// The caller has verified the successor's durable lifecycle generation.
    pub fn restore_role(
        &mut self,
        role: Role,
        old: Identity,
        next: Identity,
        boot_epoch: u64,
    ) -> Result<(), Error> {
        if boot_epoch == 0 || boot_epoch != self.boot_epoch {
            return Err(Error::Stale);
        }
        if !old.valid()
            || next.id != old.id
            || old.generation.checked_add(1) != Some(next.generation)
        {
            return Err(Error::Denied);
        }
        let advanced_epoch = self.security_epoch.checked_add(1);
        let (holder, live) = self.role_binding(role)?;
        if *holder == next && *live {
            return Ok(());
        }
        if *holder != old || *live {
            return Err(Error::Stale);
        }
        let epoch = match role {
            Role::Security => Some(advanced_epoch.ok_or(Error::Exhausted)?),
            _ => None,
        };
        *holder = next;
        *live = true;
        if let Some(epoch) = epoch {
            // Only the source sequence is fresh. The shared evaluation
            // debit and every old receipt remain in custody.
            self.security_epoch = epoch;
            self.high_water = 0;
        }
        Ok(())
    }

    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_ns {
            return Err(Error::Clock);
        }
        self.last_ns = now;
        let window = now / MAX_FINDING_AGE_NS;
        if window != self.window {
            self.window = window;
            self.evaluations = 0;
        }
        Ok(())
    }
    fn same_context(a: FrozenObservation, b: FrozenObservation) -> bool {
        a.boot_epoch == b.boot_epoch
            && a.security_epoch == b.security_epoch
            && a.snapshot_seq == b.snapshot_seq
            && a.domain_id == b.domain_id
            && a.target == b.target
    }
    fn valid_observation(&self, o: RegisteredObservation) -> bool {
        let s = o.scope;
        s.boot_epoch == self.boot_epoch
            && s.security_epoch == self.security_epoch
            && s.snapshot_seq != 0
            && s.target.valid()
            && (1..=5).any(|kind| domain_for_kind(kind) == Some(s.domain_id))
            && s.sampled_ns <= s.now_ns
            && s.sampled_ns
                .checked_add(MAX_FINDING_AGE_NS)
                .is_some_and(|end| s.now_ns < end)
            && s.model_hash != [0; 32]
            && s.config_hash != [0; 32]
            && o.evidence_count != 0
            && o.evidence_digest != [0; 32]
    }
    /// Reserve before copying an authorized safety view to EL0. Full queues
    /// and exhausted evaluation counts drop only advisory work.
    pub fn reserve(
        &mut self,
        actor: Identity,
        observation: RegisteredObservation,
        mode: FindingMode,
    ) -> Result<(), Error> {
        if !self.security_live || actor != self.security || mode == FindingMode::Disabled {
            return Err(Error::Denied);
        }
        if !self.valid_observation(observation) {
            return Err(Error::Invalid);
        }
        self.time(observation.scope.now_ns)?;
        if self
            .rows
            .iter()
            .flatten()
            .any(|r| Self::same_context(r.observation.scope, observation.scope))
        {
            return Err(Error::Busy);
        }
        if self.evaluations >= EVALUATIONS_PER_WINDOW {
            return Err(Error::Exhausted);
        }
        let at = self
            .rows
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Exhausted)?;
        let expires_ns = observation
            .scope
            .sampled_ns
            .checked_add(MAX_FINDING_AGE_NS)
            .ok_or(Error::Invalid)?;
        self.rows[at] = Some(FindingRow {
            observation,
            mode,
            expires_ns,
            finding: None,
            consumed: false,
            review_eligible: false,
            finding_digest: [0; 32],
            terminal: None,
            audit_acked: false,
        });
        self.evaluations += 1;
        Ok(())
    }
    pub fn submit(&mut self, actor: Identity, wire: &[u8], now: u64) -> Result<(), Error> {
        self.submit_with_status(actor, wire, now)
            .map(|_| ())
            .map_err(|error| match error {
                FindingSubmissionError::Conflict => Error::Denied,
                FindingSubmissionError::Rejected(error) => error,
            })
    }

    pub fn submit_with_status(
        &mut self,
        actor: Identity,
        wire: &[u8],
        now: u64,
    ) -> Result<FindingStatus, FindingSubmissionError> {
        if !self.security_live || actor != self.security {
            return Err(Error::Denied.into());
        }
        let finding = SecurityFinding::decode(wire)?;
        self.time(now)?;
        // The key spans every authorized view within a security epoch. Look
        // up retained work before considering a new reservation or deadline.
        let key = finding.key();
        if let Some(row) = self.rows.iter().flatten().find(|row| row.has_key(key)) {
            if row.finding_digest != finding_sha256(wire) || row.finding != Some(finding) {
                return Err(FindingSubmissionError::Conflict);
            }
            return Ok(if row.terminal.is_some() {
                FindingStatus::Finalized
            } else if row.consumed {
                FindingStatus::Consumed
            } else {
                FindingStatus::Pending
            });
        }
        if finding.boot_epoch != self.boot_epoch
            || finding.security_epoch != self.security_epoch
            || finding.finding_seq <= self.high_water
        {
            return Err(Error::Stale.into());
        }
        let domain = domain_for_kind(finding.kind).ok_or(Error::Invalid)?;
        let at = self
            .rows
            .iter()
            .position(|r| {
                r.is_some_and(|r| {
                    let s = r.observation.scope;
                    s.boot_epoch == finding.boot_epoch
                        && s.security_epoch == finding.security_epoch
                        && s.snapshot_seq == finding.snapshot_seq
                        && s.target == finding.target
                        && s.domain_id == domain
                })
            })
            .ok_or(Error::Stale)?;
        let row = self.rows[at].as_mut().ok_or(Error::Stale)?;
        if row.finding.is_some() {
            return Err(Error::Denied.into());
        }
        let mut scope = row.observation.scope;
        scope.now_ns = now;
        if !finding.matches_scope(scope)
            || finding.evidence_count != row.observation.evidence_count
            || finding.evidence_digest != row.observation.evidence_digest
        {
            return Err(Error::Denied.into());
        }
        row.finding = Some(finding);
        row.finding_digest = finding_sha256(wire);
        self.high_water = finding.finding_seq;
        Ok(FindingStatus::Recorded)
    }
    /// Only role11 may consume. SHADOW, mode downgrade and missing current
    /// offline authorization yield observation-only evidence. A stale or
    /// relabelled context never creates a review target.
    pub fn consume(
        &mut self,
        actor: Identity,
        finding_seq: u64,
        current: RegisteredObservation,
        mode: FindingMode,
        offline_review_allowed: bool,
    ) -> Result<ReviewTarget, Error> {
        if !self.security_live || !self.supervisor_live || actor != self.supervisor {
            return Err(Error::Denied);
        }
        if !self.valid_observation(current) {
            return Err(Error::Invalid);
        }
        self.time(current.scope.now_ns)?;
        let key = FindingKey {
            boot_epoch: current.scope.boot_epoch,
            security_epoch: current.scope.security_epoch,
            finding_seq,
        };
        // The same protected evidence may reappear in a newer snapshot.
        // Retain the original review claim through audit ACK until the
        // observation expires. A duplicate gets its own record-only outcome.
        let reviewed = self.rows.iter().flatten().any(|r| {
            let prior = r.observation;
            r.review_eligible
                && current.scope.now_ns < r.expires_ns
                && prior.scope.boot_epoch == key.boot_epoch
                // Carry completed reviews through source replacement.
                // Unsettled old claims remain keyed to their original epoch.
                && (prior.scope.security_epoch == key.security_epoch || r.terminal.is_some())
                && prior.scope.domain_id == current.scope.domain_id
                && prior.scope.target == current.scope.target
                && prior.evidence_digest == current.evidence_digest
        });
        let row = self
            .rows
            .iter_mut()
            .flatten()
            .find(|r| r.has_key(key))
            .ok_or(Error::Stale)?;
        // InvalidTarget can finalize an admitted finding before review. Its
        // retained terminal evidence must never be turned back into work,
        // including after the audit owner has acknowledged the disposition.
        if row.consumed || row.terminal.is_some() {
            return Err(Error::Stale);
        }
        let f = row.finding.ok_or(Error::NotReady)?;
        let mut registered = row.observation;
        registered.scope.now_ns = current.scope.now_ns;
        if registered != current || !f.matches_scope(current.scope) {
            return Err(Error::Denied);
        }
        row.consumed = true;
        row.review_eligible = row.mode == FindingMode::Assisted
            && mode == FindingMode::Assisted
            && offline_review_allowed
            && !reviewed
            && f.hint == 1;
        // Retain the context tombstone until expiry so a reread of the same
        // snapshot cannot reserve another evaluation and reissue its finding.
        Ok(ReviewTarget {
            key: f.key(),
            domain_id: current.scope.domain_id,
            target: f.target,
            evidence_digest: f.evidence_digest,
            request_review: row.review_eligible,
        })
    }
    fn disposition(row: &FindingRow) -> Result<FindingDisposition, Error> {
        let f = row.finding.ok_or(Error::NotReady)?;
        let stamp = row.terminal.ok_or(Error::NotReady)?;
        let (state, reason_code) = stamp.resolution.pair();
        Ok(FindingDisposition {
            boot_epoch: f.boot_epoch,
            security_epoch: f.security_epoch,
            finding_seq: f.finding_seq,
            snapshot_seq: f.snapshot_seq,
            processed_ns: stamp.processed_ns,
            state,
            reason_code,
            model_hash: f.model_hash,
            finding_digest: row.finding_digest,
        })
    }

    /// Freeze exactly one disposition for an authenticated admitted finding.
    /// The protected consumer must independently establish InvalidTarget or
    /// either rule outcome. No score/hint can establish those facts.
    /// The caller carries the original review key, including for delayed settlement.
    pub fn finalize_for_key(
        &mut self,
        actor: Identity,
        key: FindingKey,
        resolution: FindingResolution,
        now: u64,
    ) -> Result<FindingDisposition, Error> {
        if !self.supervisor_live || actor != self.supervisor {
            return Err(Error::Denied);
        }
        self.time(now)?;
        let row = self
            .rows
            .iter_mut()
            .flatten()
            .find(|r| r.has_key(key))
            .ok_or(Error::Stale)?;
        if let Some(old) = row.terminal {
            return if old.resolution == resolution {
                Self::disposition(row)
            } else {
                Err(Error::Denied)
            };
        }
        let f = row.finding.ok_or(Error::NotReady)?;
        use FindingResolution::*;
        let valid = match resolution {
            Expired => now >= f.expires_ns,
            InvalidTarget => true, // trusted consumer's current target check
            Recorded | IgnoredPolicy => row.consumed && !row.review_eligible && now < f.expires_ns,
            IgnoredBackpressure => row.consumed && now < f.expires_ns,
            IndependentRuleRejected | IndependentRuleEntered => {
                row.consumed && row.review_eligible && now < f.expires_ns
            }
        };
        if !valid {
            return Err(Error::Denied);
        }
        row.terminal = Some(DispositionStamp {
            processed_ns: now,
            resolution,
        });
        Self::disposition(row)
    }
    pub fn query_disposition_for_key(
        &self,
        actor: Identity,
        key: FindingKey,
    ) -> Result<FindingDisposition, Error> {
        if !self.supervisor_live || actor != self.supervisor {
            return Err(Error::Denied);
        }
        let row = self
            .rows
            .iter()
            .flatten()
            .find(|r| r.has_key(key))
            .ok_or(Error::Stale)?;
        Self::disposition(row)
    }
    /// The EL1 audit owner must record the exact disposition before ACK.
    /// ACK never grants review permission; the context remains a tombstone
    /// until its evaluation lifetime expires.
    pub fn acknowledge_disposition_for_key(
        &mut self,
        actor: Identity,
        key: FindingKey,
        digest: [u8; 32],
        now: u64,
    ) -> Result<(), Error> {
        if !self.supervisor_live || actor != self.supervisor {
            return Err(Error::Denied);
        }
        self.time(now)?;
        let row = self
            .rows
            .iter_mut()
            .flatten()
            .find(|r| r.has_key(key))
            .ok_or(Error::Stale)?;
        if finding_sha256(&Self::disposition(row)?.encode()?) != digest {
            return Err(Error::Denied);
        }
        row.audit_acked = true;
        Ok(())
    }
    pub fn reap_expired(&mut self, actor: Identity, now: u64) -> Result<usize, Error> {
        if !self.supervisor_live || actor != self.supervisor {
            return Err(Error::Denied);
        }
        self.time(now)?;
        let mut count = 0;
        for slot in &mut self.rows {
            let Some(row) = slot.as_mut() else {
                continue;
            };
            if let Some(f) = row.finding {
                if row.terminal.is_none() && now >= f.expires_ns {
                    row.terminal = Some(DispositionStamp {
                        processed_ns: now,
                        resolution: FindingResolution::Expired,
                    });
                }
                if !row.audit_acked {
                    continue;
                }
            }
            if now >= row.expires_ns {
                *slot = None;
                count += 1;
            }
        }
        Ok(count)
    }
    pub fn occupied(&self) -> usize {
        self.rows.iter().flatten().count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wire() -> [u8; FINDING_BYTES] {
        let mut b = [0u8; FINDING_BYTES];
        b[0..4].copy_from_slice(&FINDING_MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&FINDING_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&(FINDING_BYTES as u16).to_le_bytes());
        for (at, v) in [
            (8, 1u64),
            (16, 2),
            (24, 3),
            (32, 4),
            (40, 5),
            (48, 6),
            (56, 190),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[64..66].copy_from_slice(&1u16.to_le_bytes());
        b[66] = 2;
        b[67] = 1;
        b[68..70].copy_from_slice(&1u16.to_le_bytes());
        b[72] = 1;
        b[104] = 2;
        b[136] = 3;
        b[168..170].copy_from_slice(&256i16.to_le_bytes());
        b
    }
    fn observation() -> FrozenObservation {
        FrozenObservation {
            boot_epoch: 1,
            security_epoch: 2,
            snapshot_seq: 4,
            domain_id: 12,
            target: Identity {
                id: 5,
                generation: 6,
            },
            sampled_ns: 100,
            now_ns: 150,
            model_hash: {
                let mut h = [0; 32];
                h[0] = 2;
                h
            },
            config_hash: {
                let mut h = [0; 32];
                h[0] = 3;
                h
            },
        }
    }
    #[test]
    fn canonical_finding_is_only_independent_review_request() {
        let f = SecurityFinding::decode(&wire()).unwrap();
        assert!(f.requests_review(observation()));
        let mut stale = observation();
        stale.snapshot_seq += 1;
        assert!(!f.requests_review(stale));
        let mut other_domain = observation();
        other_domain.domain_id = 1;
        assert!(!f.requests_review(other_domain));
        let mut old = observation();
        old.now_ns = 190;
        assert!(!f.requests_review(old));
    }
    #[test]
    fn overflowing_finding_deadline_is_never_a_valid_review_request() {
        let mut finding = SecurityFinding::decode(&wire()).unwrap();
        finding.expires_ns = u64::MAX;
        let mut trusted = observation();
        trusted.sampled_ns = u64::MAX - 100;
        trusted.now_ns = u64::MAX - 2;
        assert!(!finding.requests_review(trusted));
    }
    #[test]
    fn corrupt_length_reserved_kind_score_and_legacy_format_fail_closed() {
        for (at, value) in [
            (0, 0),
            (4, 1),
            (6, 0),
            (64, 99),
            (66, 3),
            (67, 2),
            (70, 1),
            (171, 1),
        ] {
            let mut b = wire();
            b[at] = value;
            assert!(SecurityFinding::decode(&b).is_err(), "offset {at}");
        }
        assert!(SecurityFinding::decode(&wire()[..191]).is_err());
        let mut b = wire();
        b[168..170].copy_from_slice(&(-1i16).to_le_bytes());
        assert!(SecurityFinding::decode(&b).is_err());
        let mut b = wire();
        b[136] = 0;
        assert!(SecurityFinding::decode(&b).is_err());
    }
    const ROLE7: Identity = Identity {
        id: 7,
        generation: 1,
    };
    const ROLE11: Identity = Identity {
        id: 11,
        generation: 1,
    };
    const ORIGINAL_KEY: FindingKey = FindingKey {
        boot_epoch: 1,
        security_epoch: 2,
        finding_seq: 3,
    };
    fn registered() -> RegisteredObservation {
        RegisteredObservation {
            scope: observation(),
            evidence_count: 1,
            evidence_digest: {
                let mut h = [0; 32];
                h[0] = 1;
                h
            },
        }
    }
    #[test]
    fn bounded_context_custody_binds_evidence_and_consumes_review_once() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        let o = registered();
        assert_eq!(q.submit(ROLE7, &wire(), 150), Err(Error::Stale));
        assert_eq!(
            q.reserve(ROLE7, o, FindingMode::Disabled),
            Err(Error::Denied)
        );
        q.reserve(ROLE7, o, FindingMode::Assisted).unwrap();
        let mut wrong = wire();
        wrong[72] = 9;
        assert_eq!(q.submit(ROLE7, &wrong, 150), Err(Error::Denied));
        assert_eq!(q.submit(ROLE11, &wire(), 150), Err(Error::Denied));
        q.submit(ROLE7, &wire(), 150).unwrap();
        q.submit(ROLE7, &wire(), 150).unwrap();
        let mut current = o;
        current.scope.now_ns = 151;
        assert_eq!(
            q.consume(ROLE7, 3, current, FindingMode::Assisted, true),
            Err(Error::Denied)
        );
        let mut forged = current;
        forged.scope.target.generation += 1;
        assert_eq!(
            q.consume(ROLE11, 3, forged, FindingMode::Assisted, true),
            Err(Error::Denied)
        );
        assert!(
            q.consume(ROLE11, 3, current, FindingMode::Assisted, true)
                .unwrap()
                .request_review
        );
        assert_eq!(
            q.consume(ROLE11, 3, current, FindingMode::Assisted, true),
            Err(Error::Stale)
        );
        assert_eq!(
            q.reserve(ROLE7, current, FindingMode::Assisted),
            Err(Error::Busy)
        );
        // The consumer has claimed the work, but the sender's key is still
        // retained. An exact retry must not look like a retired key.
        assert_eq!(q.submit(ROLE7, &wire(), 151), Ok(()));
        assert_eq!(
            q.submit_with_status(ROLE7, &wire(), 151),
            Ok(FindingStatus::Consumed)
        );
        let disp = q
            .finalize_for_key(
                ROLE11,
                ORIGINAL_KEY,
                FindingResolution::IndependentRuleRejected,
                152,
            )
            .unwrap();
        q.acknowledge_disposition_for_key(
            ROLE11,
            ORIGINAL_KEY,
            finding_sha256(&disp.encode().unwrap()),
            153,
        )
        .unwrap();
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(1));
        assert_eq!(q.occupied(), 0);
    }
    #[test]
    fn retained_terminal_replay_is_a_query_until_ack_and_reap() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        q.reserve(ROLE7, registered(), FindingMode::Shadow).unwrap();
        assert_eq!(
            q.submit_with_status(ROLE7, &wire(), 150),
            Ok(FindingStatus::Recorded)
        );
        assert_eq!(
            q.submit_with_status(ROLE7, &wire(), 150),
            Ok(FindingStatus::Pending)
        );
        let mut other_view = wire();
        other_view[32..40].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(
            q.submit_with_status(ROLE7, &other_view, 150),
            Err(FindingSubmissionError::Conflict)
        );
        assert_eq!((q.occupied(), q.high_water, q.evaluations), (1, 3, 1));
        let terminal = q
            .finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::InvalidTarget, 151)
            .unwrap();
        assert_eq!(q.submit(ROLE7, &wire(), 152), Ok(()));
        let mut changed = wire();
        changed[67] = 0;
        assert_eq!(q.submit(ROLE7, &changed, 152), Err(Error::Denied));
        assert_eq!(
            q.query_disposition_for_key(ROLE11, ORIGINAL_KEY),
            Ok(terminal)
        );
        let end = 100 + MAX_FINDING_AGE_NS;
        assert_eq!(q.reap_expired(ROLE11, end), Ok(0));
        assert_eq!(q.submit(ROLE7, &wire(), end), Ok(()));
        assert_eq!(
            q.submit_with_status(ROLE7, &wire(), end),
            Ok(FindingStatus::Finalized)
        );
        assert_eq!((q.occupied(), q.high_water), (1, 3));
        q.acknowledge_disposition_for_key(
            ROLE11,
            ORIGINAL_KEY,
            finding_sha256(&terminal.encode().unwrap()),
            end,
        )
        .unwrap();
        assert_eq!(q.submit(ROLE7, &wire(), end), Ok(()));
        assert_eq!(q.reap_expired(ROLE11, end), Ok(1));
        assert_eq!(q.submit(ROLE7, &wire(), end), Err(Error::Stale));
        assert_eq!((q.occupied(), q.high_water), (0, 3));
    }

    #[test]
    fn new_snapshot_of_reviewed_evidence_cannot_reissue_an_inquiry() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        for (i, digest, review) in [(0u64, 1, true), (1, 1, false), (2, 2, true)] {
            let mut o = registered();
            o.scope.snapshot_seq += i;
            o.scope.now_ns += i;
            o.evidence_digest[0] = digest;
            let mut b = wire();
            b[24..32].copy_from_slice(&(3 + i).to_le_bytes());
            b[32..40].copy_from_slice(&o.scope.snapshot_seq.to_le_bytes());
            b[72] = digest;
            let now = o.scope.now_ns;
            q.reserve(ROLE7, o, FindingMode::Assisted).unwrap();
            q.submit(ROLE7, &b, now).unwrap();
            let target = q
                .consume(ROLE11, 3 + i, o, FindingMode::Assisted, true)
                .unwrap();
            assert_eq!(target.request_review, review);
            let outcome = if review {
                FindingResolution::IndependentRuleRejected
            } else {
                assert_eq!(
                    q.finalize_for_key(
                        ROLE11,
                        target.key,
                        FindingResolution::IndependentRuleEntered,
                        now
                    ),
                    Err(Error::Denied)
                );
                FindingResolution::Recorded
            };
            let disp = q
                .finalize_for_key(ROLE11, target.key, outcome, now)
                .unwrap();
            assert_eq!(disp.finding_digest, finding_sha256(&b));
            q.acknowledge_disposition_for_key(
                ROLE11,
                target.key,
                finding_sha256(&disp.encode().unwrap()),
                now,
            )
            .unwrap();
        }
    }
    #[test]
    fn stopped_source_drops_only_unsubmitted_views_and_preserves_feedback_debits() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        let mut o = registered();
        q.reserve(ROLE7, o, FindingMode::Assisted).unwrap();
        q.submit(ROLE7, &wire(), 150).unwrap();
        assert!(
            q.consume(ROLE11, 3, o, FindingMode::Assisted, true)
                .unwrap()
                .request_review
        );
        let original = q
            .finalize_for_key(
                ROLE11,
                ORIGINAL_KEY,
                FindingResolution::IndependentRuleRejected,
                150,
            )
            .unwrap();
        o.scope.snapshot_seq += 1;
        q.reserve(ROLE7, o, FindingMode::Shadow).unwrap();
        assert_eq!(
            q.retire_stopped_source(ROLE7, |_| panic!()),
            Err(Error::Denied)
        );
        q.suspend_role(Role::Security, ROLE7).unwrap();
        assert_eq!(
            q.retire_stopped_source(ROLE7, |_| Err(Error::Busy)),
            Err(Error::Busy)
        );
        assert_eq!(q.occupied(), 2);
        assert_eq!(
            q.retire_stopped_source(ROLE7, |actor| {
                assert_eq!(actor, ROLE7);
                Ok(())
            }),
            Ok(1)
        );
        assert_eq!(q.retire_stopped_source(ROLE7, |_| Ok(())), Ok(0));
        assert_eq!(q.occupied(), 1);
        assert_eq!(q.evaluations, 2);
        assert_eq!(
            q.query_disposition_for_key(ROLE11, ORIGINAL_KEY),
            Ok(original)
        );
        let next = Identity {
            generation: 2,
            ..ROLE7
        };
        q.restore_role(Role::Security, ROLE7, next, 1).unwrap();
        assert_eq!(
            q.retire_stopped_source(ROLE7, |_| panic!()),
            Err(Error::Denied)
        );
        o.scope.security_epoch += 1;
        q.reserve(next, o, FindingMode::Assisted).unwrap();
        let mut retry = wire();
        retry[16..24].copy_from_slice(&o.scope.security_epoch.to_le_bytes());
        retry[32..40].copy_from_slice(&o.scope.snapshot_seq.to_le_bytes());
        q.submit(next, &retry, 150).unwrap();
        let target = q
            .consume(ROLE11, 3, o, FindingMode::Assisted, true)
            .unwrap();
        assert!(!target.request_review);
        assert_ne!(target.key, ORIGINAL_KEY);
        assert_eq!(
            q.finalize_for_key(
                ROLE11,
                target.key,
                FindingResolution::IndependentRuleEntered,
                150
            ),
            Err(Error::Denied)
        );
        q.finalize_for_key(ROLE11, target.key, FindingResolution::Recorded, 150)
            .unwrap();
    }

    #[test]
    fn shadow_and_offline_downgrade_never_enqueue_review() {
        for (registered_mode, current_mode, authorized) in [
            (FindingMode::Shadow, FindingMode::Assisted, true),
            (FindingMode::Assisted, FindingMode::Shadow, true),
            (FindingMode::Assisted, FindingMode::Assisted, false),
            (FindingMode::Assisted, FindingMode::Disabled, true),
        ] {
            let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
            let o = registered();
            q.reserve(ROLE7, o, registered_mode).unwrap();
            q.submit(ROLE7, &wire(), 150).unwrap();
            assert!(
                !q.consume(ROLE11, 3, o, current_mode, authorized)
                    .unwrap()
                    .request_review
            );
        }
    }
    #[test]
    fn finding_review_storage_binds_once_inside_two_protected_pages() {
        assert_eq!(core::mem::size_of::<FindingCustody>(), 8192);
        assert_eq!(core::mem::align_of::<FindingCustody>(), 4096);
        let mut custody = FindingCustody::unbound();
        assert_eq!(
            custody.reserve(ROLE7, registered(), FindingMode::Shadow),
            Err(Error::Denied)
        );
        assert_eq!(custody.bind(ROLE7, ROLE7, 1, 2), Err(Error::Invalid));
        custody.bind(ROLE7, ROLE11, 1, 2).unwrap();
        custody
            .reserve(ROLE7, registered(), FindingMode::Shadow)
            .unwrap();
        assert_eq!(custody.bind(ROLE7, ROLE11, 2, 2), Err(Error::Busy));
        assert_eq!(custody.occupied(), 1);
    }

    #[test]
    fn replacements_fence_old_authority_and_preserve_exact_finding_receipts() {
        let mut custody = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        let original = registered();
        custody
            .reserve(ROLE7, original, FindingMode::Shadow)
            .unwrap();
        custody.submit(ROLE7, &wire(), 150).unwrap();
        custody
            .consume(ROLE11, 3, original, FindingMode::Shadow, false)
            .unwrap();
        let receipt = custody
            .finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::Recorded, 151)
            .unwrap();
        let old_key = FindingKey {
            boot_epoch: 1,
            security_epoch: 2,
            finding_seq: 3,
        };

        custody.suspend_role(Role::Supervisor, ROLE11).unwrap();
        assert_eq!(
            custody.query_disposition_for_key(ROLE11, old_key),
            Err(Error::Denied)
        );
        custody.suspend_role(Role::Security, ROLE7).unwrap();
        assert_eq!(custody.submit(ROLE7, &wire(), 152), Err(Error::Denied));

        let security = Identity {
            generation: 2,
            ..ROLE7
        };
        let supervisor = Identity {
            generation: 2,
            ..ROLE11
        };
        assert_eq!(
            custody.restore_role(Role::Security, ROLE7, security, 2),
            Err(Error::Stale)
        );
        custody
            .restore_role(Role::Security, ROLE7, security, 1)
            .unwrap();
        custody
            .restore_role(Role::Supervisor, ROLE11, supervisor, 1)
            .unwrap();
        assert_eq!(
            custody.query_disposition_for_key(ROLE11, old_key),
            Err(Error::Denied)
        );

        let mut current = original;
        current.scope.security_epoch = 3;
        current.scope.now_ns = 152;
        custody
            .reserve(security, current, FindingMode::Shadow)
            .unwrap();
        let mut finding = wire();
        finding[16..24].copy_from_slice(&3u64.to_le_bytes());
        custody.submit(security, &finding, 152).unwrap();
        // Same sequence in two epochs. The current holder may query the
        // retained generation, but cannot re-admit or change its outcome.
        assert_eq!(
            custody.submit_with_status(security, &wire(), 152),
            Ok(FindingStatus::Finalized)
        );
        assert_eq!(
            custody.submit_with_status(security, &finding, 152),
            Ok(FindingStatus::Pending)
        );
        assert_eq!(
            custody.submit_with_status(ROLE7, &wire(), 152),
            Err(FindingSubmissionError::Rejected(Error::Denied))
        );
        let mut altered = wire();
        altered[67] = 0;
        assert_eq!(
            custody.submit_with_status(security, &altered, 152),
            Err(FindingSubmissionError::Conflict)
        );
        assert_eq!(custody.occupied(), 2);
        assert_eq!(custody.evaluations, 2);
        assert_eq!(
            custody.query_disposition_for_key(supervisor, old_key),
            Ok(receipt)
        );
        assert_eq!(
            custody.query_disposition_for_key(
                supervisor,
                FindingKey {
                    security_epoch: 3,
                    ..old_key
                }
            ),
            Err(Error::NotReady)
        );
        let digest = finding_sha256(&receipt.encode().unwrap());
        custody
            .acknowledge_disposition_for_key(supervisor, old_key, digest, 153)
            .unwrap();
        assert_eq!(
            custody.reap_expired(supervisor, 100 + MAX_FINDING_AGE_NS),
            Ok(1)
        );
        assert_eq!(
            custody.submit(security, &wire(), 100 + MAX_FINDING_AGE_NS),
            Err(Error::Stale)
        );
        assert_eq!(
            custody.submit_with_status(security, &finding, 100 + MAX_FINDING_AGE_NS),
            Ok(FindingStatus::Finalized)
        );
        assert_eq!(custody.occupied(), 1);
    }

    #[test]
    fn old_epoch_first_submission_cannot_poison_current_sequence() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        let original = registered();
        q.reserve(ROLE7, original, FindingMode::Shadow).unwrap();
        q.submit(ROLE7, &wire(), 150).unwrap();
        let mut pending = original;
        pending.scope.snapshot_seq = 5;
        q.reserve(ROLE7, pending, FindingMode::Shadow).unwrap();
        let mut late = wire();
        late[24..32].copy_from_slice(&99u64.to_le_bytes());
        late[32..40].copy_from_slice(&5u64.to_le_bytes());
        let successor = Identity {
            generation: 2,
            ..ROLE7
        };
        q.suspend_role(Role::Security, ROLE7).unwrap();
        q.restore_role(Role::Security, ROLE7, successor, 1).unwrap();
        assert_eq!(q.submit(ROLE7, &late, 151), Err(Error::Denied));
        assert_eq!(q.submit(successor, &wire(), 151), Ok(()));
        assert_eq!(q.high_water, 0);
        assert_eq!(q.submit(successor, &late, 151), Err(Error::Stale));
        assert_eq!((q.high_water, q.occupied(), q.evaluations), (0, 2, 2));
        let mut current = original;
        current.scope.security_epoch = 3;
        current.scope.now_ns = 151;
        q.reserve(successor, current, FindingMode::Shadow).unwrap();
        let mut fresh = wire();
        fresh[16..24].copy_from_slice(&3u64.to_le_bytes());
        fresh[24..32].copy_from_slice(&1u64.to_le_bytes());
        q.submit(successor, &fresh, 151).unwrap();
        assert_eq!(q.submit(successor, &late, 152), Err(Error::Stale));
        assert_eq!((q.high_water, q.occupied(), q.evaluations), (1, 3, 3));
        assert_eq!(
            q.consume(ROLE11, 3, original, FindingMode::Shadow, false),
            Err(Error::Invalid)
        );
        let key = SecurityFinding::decode(&wire()).unwrap().key();
        let receipt = q
            .finalize_for_key(ROLE11, key, FindingResolution::Expired, 190)
            .unwrap();
        assert_eq!(q.query_disposition_for_key(ROLE11, key), Ok(receipt));
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(1));
        assert_eq!(q.occupied(), 2);
        assert_eq!(
            q.acknowledge_disposition_for_key(ROLE11, key, [0; 32], 100 + MAX_FINDING_AGE_NS),
            Err(Error::Denied)
        );
        q.acknowledge_disposition_for_key(
            ROLE11,
            key,
            finding_sha256(&receipt.encode().unwrap()),
            100 + MAX_FINDING_AGE_NS,
        )
        .unwrap();
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(1));
        assert_eq!(q.occupied(), 1);
        assert_eq!(q.query_disposition_for_key(ROLE11, key), Err(Error::Stale));
        assert!(
            q.query_disposition_for_key(
                ROLE11,
                FindingKey {
                    boot_epoch: 1,
                    security_epoch: 3,
                    finding_seq: 1
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn fixed_evaluation_window_and_slots_cannot_be_refilled_by_retries() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        for i in 0..16u64 {
            let mut o = registered();
            o.scope.snapshot_seq = 10 + i;
            o.scope.sampled_ns = 100 + (i / 4) * MAX_FINDING_AGE_NS;
            o.scope.now_ns = o.scope.sampled_ns;
            q.reserve(ROLE7, o, FindingMode::Shadow).unwrap();
            if i % 4 == 3 {
                o.scope.snapshot_seq += 100;
                assert_eq!(
                    q.reserve(ROLE7, o, FindingMode::Shadow),
                    Err(Error::Exhausted)
                );
            }
        }
        assert_eq!(q.occupied(), 16);
        let mut o = registered();
        o.scope.snapshot_seq = 99;
        o.scope.sampled_ns = 4 * MAX_FINDING_AGE_NS + 100;
        o.scope.now_ns = o.scope.sampled_ns;
        assert_eq!(
            q.reserve(ROLE7, o, FindingMode::Shadow),
            Err(Error::Exhausted)
        );
        assert_eq!(q.reap_expired(ROLE7, o.scope.now_ns), Err(Error::Denied));
        assert_eq!(q.reap_expired(ROLE11, o.scope.now_ns), Ok(16));
        q.reserve(ROLE7, o, FindingMode::Shadow).unwrap();
    }

    #[test]
    fn disposition_is_canonical_idempotent_and_retained_until_audit_ack() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        let o = registered();
        q.reserve(ROLE7, o, FindingMode::Shadow).unwrap();
        q.submit(ROLE7, &wire(), 150).unwrap();
        assert!(
            !q.consume(ROLE11, 3, o, FindingMode::Assisted, true)
                .unwrap()
                .request_review
        );
        assert_eq!(
            q.finalize_for_key(
                ROLE11,
                ORIGINAL_KEY,
                FindingResolution::IndependentRuleEntered,
                151
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            q.finalize_for_key(ROLE7, ORIGINAL_KEY, FindingResolution::Recorded, 151),
            Err(Error::Denied)
        );
        let d = q
            .finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::Recorded, 151)
            .unwrap();
        assert_eq!(d.finding_digest, finding_sha256(&wire()));
        let bytes = d.encode().unwrap();
        assert_eq!(FindingDisposition::decode(&bytes), Ok(d));
        for (at, val) in [(4, 1), (6, 0), (48, 5), (50, 7), (52, 1), (120, 1)] {
            let mut bad = bytes;
            bad[at] = val;
            assert!(FindingDisposition::decode(&bad).is_err());
        }
        assert_eq!(
            q.finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::Recorded, 152),
            Ok(d)
        );
        assert_eq!(
            q.finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::IgnoredPolicy, 152),
            Err(Error::Denied)
        );
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(0));
        assert_eq!(q.occupied(), 1);
        assert_eq!(
            q.acknowledge_disposition_for_key(
                ROLE11,
                ORIGINAL_KEY,
                [0; 32],
                100 + MAX_FINDING_AGE_NS
            ),
            Err(Error::Denied)
        );
        q.acknowledge_disposition_for_key(
            ROLE11,
            ORIGINAL_KEY,
            finding_sha256(&bytes),
            100 + MAX_FINDING_AGE_NS,
        )
        .unwrap();
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(1));
        assert_eq!(
            q.query_disposition_for_key(ROLE11, ORIGINAL_KEY),
            Err(Error::Stale)
        );
    }
    #[test]
    fn expired_admitted_finding_is_not_silently_erased() {
        let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
        q.reserve(ROLE7, registered(), FindingMode::Assisted)
            .unwrap();
        q.submit(ROLE7, &wire(), 150).unwrap();
        assert_eq!(q.reap_expired(ROLE11, 190), Ok(0));
        let d = q.query_disposition_for_key(ROLE11, ORIGINAL_KEY).unwrap();
        assert_eq!((d.state, d.reason_code, d.processed_ns), (3, 3, 190));
        assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(0));
        assert_eq!(
            q.finalize_for_key(
                ROLE11,
                ORIGINAL_KEY,
                FindingResolution::IndependentRuleEntered,
                100 + MAX_FINDING_AGE_NS
            ),
            Err(Error::Denied)
        );
        assert_eq!(q.occupied(), 1);
    }

    #[test]
    fn invalid_target_disposition_cannot_reenter_review_before_or_after_audit_ack() {
        for acknowledged in [false, true] {
            let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
            let mut current = registered();
            q.reserve(ROLE7, current, FindingMode::Assisted).unwrap();
            q.submit(ROLE7, &wire(), 150).unwrap();
            let terminal = q
                .finalize_for_key(ROLE11, ORIGINAL_KEY, FindingResolution::InvalidTarget, 151)
                .unwrap();
            let terminal_wire = terminal.encode().unwrap();
            let digest = finding_sha256(&terminal_wire);
            if acknowledged {
                q.acknowledge_disposition_for_key(ROLE11, ORIGINAL_KEY, digest, 152)
                    .unwrap();
            }

            // A delayed review attempt still has matching observation bytes
            // and a live deadline, but the protected consumer has already
            // invalidated this FindingKey. ACK cannot reopen it either.
            current.scope.now_ns = 153;
            assert_eq!(
                q.consume(ROLE11, 3, current, FindingMode::Assisted, true),
                Err(Error::Stale)
            );
            assert_eq!(
                q.query_disposition_for_key(ROLE11, ORIGINAL_KEY)
                    .unwrap()
                    .encode()
                    .unwrap(),
                terminal_wire
            );
            assert_eq!(q.occupied(), 1);
            assert_eq!(
                q.finalize_for_key(
                    ROLE11,
                    ORIGINAL_KEY,
                    FindingResolution::IndependentRuleEntered,
                    154
                ),
                Err(Error::Denied)
            );

            // Keep the context tombstone until its evaluation lifetime ends;
            // unacknowledged terminal evidence must retain its credit longer.
            assert_eq!(q.reap_expired(ROLE11, 190), Ok(0));
            let context_end = 100 + MAX_FINDING_AGE_NS;
            assert_eq!(
                q.reap_expired(ROLE11, context_end),
                Ok(usize::from(acknowledged))
            );
            if !acknowledged {
                assert_eq!(q.occupied(), 1);
                assert_eq!(
                    q.query_disposition_for_key(ROLE11, ORIGINAL_KEY),
                    Ok(terminal)
                );
                q.acknowledge_disposition_for_key(ROLE11, ORIGINAL_KEY, digest, context_end)
                    .unwrap();
                assert_eq!(q.reap_expired(ROLE11, context_end), Ok(1));
            }
            assert_eq!(q.occupied(), 0);
        }
    }

    #[test]
    fn review_targets_distinguish_reused_sequence_after_security_recovery() {
        for mode in [FindingMode::Shadow, FindingMode::Assisted] {
            let mut q = FindingCustody::new(ROLE7, ROLE11, 1, 2).unwrap();
            let old_observation = registered();
            q.reserve(ROLE7, old_observation, mode).unwrap();
            q.submit(ROLE7, &wire(), 150).unwrap();
            let old = q.consume(ROLE11, 3, old_observation, mode, true).unwrap();
            let next = Identity {
                generation: 2,
                ..ROLE7
            };
            q.suspend_role(Role::Security, ROLE7).unwrap();
            q.restore_role(Role::Security, ROLE7, next, 1).unwrap();
            let mut current = old_observation;
            current.scope.security_epoch = 3;
            current.scope.now_ns = 152;
            let mut new_wire = wire();
            new_wire[16..24].copy_from_slice(&3u64.to_le_bytes());
            q.reserve(next, current, mode).unwrap();
            q.submit(next, &new_wire, 152).unwrap();
            let new = q.consume(ROLE11, 3, current, mode, true).unwrap();
            assert_eq!(old.target, new.target);
            assert_eq!(old.evidence_digest, new.evidence_digest);
            assert_ne!(
                old, new,
                "review targets must preserve the admitted full FindingKey"
            );
            assert_eq!(old.key, ORIGINAL_KEY);
            assert_eq!(
                new.key,
                FindingKey {
                    security_epoch: 3,
                    ..ORIGINAL_KEY
                }
            );
            let resolution = if mode == FindingMode::Shadow {
                FindingResolution::Recorded
            } else {
                FindingResolution::IndependentRuleRejected
            };
            for forged in [
                FindingKey {
                    boot_epoch: 2,
                    ..old.key
                },
                FindingKey {
                    security_epoch: 99,
                    ..old.key
                },
                FindingKey {
                    finding_seq: 4,
                    ..old.key
                },
            ] {
                assert_eq!(
                    q.finalize_for_key(ROLE11, forged, resolution, 153),
                    Err(Error::Stale)
                );
            }
            assert_eq!(
                q.finalize_for_key(ROLE7, old.key, resolution, 153),
                Err(Error::Denied)
            );
            let old_disposition = q
                .finalize_for_key(ROLE11, old.key, resolution, 153)
                .unwrap();
            assert_eq!(old_disposition.security_epoch, old.key.security_epoch);
            assert_eq!(old_disposition.finding_digest, finding_sha256(&wire()));
            assert_eq!(
                q.query_disposition_for_key(ROLE11, new.key),
                Err(Error::NotReady)
            );
            assert_eq!(
                q.finalize_for_key(ROLE11, old.key, resolution, 154),
                Ok(old_disposition)
            );
            let new_disposition = q
                .finalize_for_key(ROLE11, new.key, resolution, 155)
                .unwrap();
            assert_eq!(new_disposition.security_epoch, new.key.security_epoch);
            assert_eq!(new_disposition.finding_digest, finding_sha256(&new_wire));
            let digest = finding_sha256(&old_disposition.encode().unwrap());
            assert_eq!(
                q.acknowledge_disposition_for_key(ROLE11, new.key, digest, 156),
                Err(Error::Denied)
            );
            q.acknowledge_disposition_for_key(ROLE11, old.key, digest, 156)
                .unwrap();
            assert_eq!(q.reap_expired(ROLE11, 100 + MAX_FINDING_AGE_NS), Ok(1));
            assert_eq!(
                q.query_disposition_for_key(ROLE11, old.key),
                Err(Error::Stale)
            );
            assert_eq!(
                q.query_disposition_for_key(ROLE11, new.key),
                Ok(new_disposition)
            );
            assert_eq!(
                q.finalize_for_key(ROLE11, old.key, resolution, 100 + MAX_FINDING_AGE_NS),
                Err(Error::Stale)
            );
            assert_eq!(q.occupied(), 1);
        }
    }
}
