//! Candidate-only F04 R7.10 `BufferTransfer` minimal pure model (R3-ICD-005).
//!
//! Sequential, allocation-free source model for the F04 logical interface at
//! `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md` line 53, its
//! "并行与零拷贝" section (31-38), its buffer/data-reference delivery boundary
//! (59-61), and `17_Common_Contracts.md` A03 (41-55) / A10 (93-95).
//!
//! What this model covers:
//!
//! * Every accepted transfer traverses the protected endpoint generation,
//!   buffer view + published version + digest, immutable data-policy version
//!   and tag, current access-scope generation, current access-lease generation,
//!   absolute deadline, bundle generation/credit and (when the source and
//!   destination domains differ) an exact cross-domain gate. Any stale
//!   generation, expired lease/deadline/gate, revoked record, digest mismatch
//!   or missing gate rejects before any lease, gate, credit or output-version
//!   reservation is written. [`TransferModel::start`] and
//!   [`TransferModel::deliver`] re-run the same traversal, so revocation
//!   after acceptance still prevents a new read/delivery.
//! * [`TransferModel::submit`] only reserves one bounded bundle credit, one
//!   transfer record, the named lease/gate (single use) and a strictly newer
//!   `output_version` for that view. It never writes a scope, lease, policy
//!   or permission record. The delivered [`ProtectedReference`] carries only
//!   the protected view/version/digest/policy/tag and the output version; it
//!   has no capability and cannot be exchanged for access in this model.
//!   [`TransferModel::copy_reference`] copies that metadata reference with the
//!   identical data tag (and policy ref/version, digest, view/version); no
//!   permission is enlarged.
//! * The transport state machine is `Submitted -> InFlight -> Delivered ->
//!   Acked`, with terminal `Cancelled` / `Failed` and retained `Unknown`.
//!   A duplicate [`TransferModel::ack`] is idempotent. ACK is a transport
//!   consumption acknowledgement only: it returns the reserved bundle credit
//!   and never writes the separate [`BusinessOutcome`] or [`StopEvidence`]
//!   facts. Pending states can be cancelled or timed out; `Unknown` must be
//!   resolved by an explicit owner fact to `Delivered` (then ACK) or to
//!   `Cancelled` / `Failed`; there is no automatic retry. Terminal states are
//!   immutable ([`TransferModel::retire`] only frees the record slot).
//!
//! Boundaries / non-goals: this is not a gate and has no production caller,
//! syscall number, wire layout, ABI entry, real buffer/backing, DMA, copy of
//! bytes, F02/F03/F09/F12/F13 integration, lock, atomic or memory-order
//! protocol. The caller must serialize every transition in the real F04 gate;
//! these sequential orders do not prove a concurrent protocol. All numbers,
//! tags and times are caller-supplied. The design remains Proposed and formal
//! execution NOT_RUN.

/// Version of this source-level candidate model (not an ABI or wire schema).
pub const BUFFER_TRANSFER_MODEL_VERSION: u16 = 1;

/// Local candidate table bounds, not frozen design values.
pub const MAX_ENDPOINTS: usize = 8;
pub const MAX_VIEWS: usize = 8;
pub const MAX_POLICIES: usize = 8;
pub const MAX_SCOPES: usize = 8;
pub const MAX_LEASES: usize = 8;
pub const MAX_GATES: usize = 8;
pub const MAX_BUNDLES: usize = 8;

/// Result of a refused operation. These are candidate model reasons only; no
/// native errno or syscall status is defined by them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BufferTransferDenial {
    /// A field is zero or malformed (for example an incomplete VersionRef).
    Invalid,
    /// A referenced record is absent from this model instance.
    NotFound,
    /// A current scope/lease/authority binding does not authorize this
    /// transfer, or the endpoint/bundle/gate was closed or revoked.
    Denied,
    /// Source and destination domains differ without a currently valid
    /// cross-domain gate, or the data policy forbids outbound transport.
    CrossDomain,
    /// A generation/version is old, a retired view or consumed lease/gate is
    /// reused, or an output version is not newer than the reserved one.
    Stale,
    /// The absolute deadline or a lease/gate expiry has been reached.
    Expired,
    /// The same transfer key was reused with a different request or fact.
    Conflict,
    /// The bounded transfer table or bundle credit is exhausted.
    Capacity,
    /// The transition is not legal from the current state.
    IllegalState,
}

/// A protected reference with its generation/version half. Both halves are
/// always supplied by the caller; zero is never a valid reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionRef {
    pub reference: u64,
    pub version: u64,
}

impl VersionRef {
    pub const fn new(reference: u64, version: u64) -> Self {
        Self { reference, version }
    }

    /// No optional reference (used only for the same-domain gate field).
    pub const fn none() -> Self {
        Self {
            reference: 0,
            version: 0,
        }
    }

    pub const fn is_none(self) -> bool {
        self.reference == 0 && self.version == 0
    }

    const fn is_complete(self) -> bool {
        self.reference != 0 && self.version != 0
    }
}

/// Destination endpoint (receiver domain), its current generation and
/// whether the owner has closed new admission for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointRecord {
    pub endpoint_ref: u64,
    pub generation: u64,
    pub domain: u64,
    pub closed: bool,
}

/// Immutable data policy version. `tag` is the data marking a transport or
/// copy must carry unchanged; it is not an access right.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataPolicyRecord {
    pub policy_ref: u64,
    pub version: u64,
    pub domain: u64,
    pub tag: u64,
    pub outbound_allowed: bool,
    pub revoked: bool,
}

/// F03 published immutable buffer view. The candidate request names
/// `view_ref` + `version`; `digest` identifies the exact published content.
/// `output_ceiling` is candidate bookkeeping so an old output version cannot
/// be reserved twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferViewRecord {
    pub view_ref: u64,
    pub version: u64,
    pub source_domain: u64,
    pub digest: [u8; 32],
    pub data_policy_ref: u64,
    pub data_policy_version: u64,
    pub published: bool,
    pub retired: bool,
    pub output_ceiling: u64,
}

/// Current access-scope record. It is the candidate "access_scope:Ref"
/// input and is only checked, never created or widened by a transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessScopeRecord {
    pub scope_ref: u64,
    pub generation: u64,
    pub endpoint_ref: u64,
    pub endpoint_generation: u64,
    pub domain: u64,
    pub revoked: bool,
}

/// Current access lease for one published view version. A successful
/// `submit` marks it single-use via `consumed_by`; no transfer creates,
/// extends, reloads or renews a lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessLeaseRecord {
    pub lease_ref: u64,
    pub generation: u64,
    pub scope_ref: u64,
    pub scope_generation: u64,
    pub view_ref: u64,
    pub view_version: u64,
    pub digest: [u8; 32],
    pub data_policy_ref: u64,
    pub data_policy_version: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub consumed_by: Option<u64>,
}

/// Candidate outbound / cross-domain gate. It binds the exact view version,
/// digest, policy version, scope generation, lease generation, endpoint
/// generation and source/destination domains, is single use and expires.
/// It is required only when `view.source_domain != endpoint.domain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrossDomainGateRecord {
    pub gate_ref: u64,
    pub generation: u64,
    pub buffer_view: VersionRef,
    pub digest: [u8; 32],
    pub access_scope: VersionRef,
    pub access_lease: VersionRef,
    pub data_policy: VersionRef,
    pub endpoint: VersionRef,
    pub source_domain: u64,
    pub destination_domain: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub consumed_by: Option<u64>,
}

/// Bounded transport credit bundle. This is a candidate local ledger, not an
/// F12 grant: `credits` are reserved by `submit` and returned exactly once
/// when the transfer reaches a terminal state (including ACK).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportBundleRecord {
    pub bundle_ref: u64,
    pub generation: u64,
    pub credits: u64,
    pub credit_limit: u64,
    pub closed: bool,
}

/// F04.BufferTransfer protected request inputs (R3-ICD-005) plus the
/// candidate bindings named by its R5 extension: `access_lease`,
/// `data_policy_ref`, `output_version` and the outbound gate. `digest` is the
/// content digest traversed with the view version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferRequest {
    pub transfer_ref: u64,
    pub endpoint: VersionRef,
    pub buffer_view: VersionRef,
    pub digest: [u8; 32],
    pub access_scope: VersionRef,
    pub deadline: u64,
    pub bundle: VersionRef,
    pub access_lease: VersionRef,
    pub data_policy: VersionRef,
    pub output_version: u64,
    /// `VersionRef::none()` for a same-domain transfer; a cross-domain
    /// transfer must name the exact gate (ref + generation).
    pub outbound_gate: VersionRef,
}

/// Transport state. `Acked`, `Cancelled` and `Failed` are immutable
/// terminals; `Unknown` is a retained, explicitly resolvable outcome (not
/// terminal, not auto-retried); `Submitted`, `InFlight` and `Delivered` are
/// pending transport states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferState {
    Submitted,
    InFlight,
    Delivered,
    Acked,
    Cancelled,
    Unknown,
    Failed,
}

impl TransferState {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Acked | Self::Cancelled | Self::Failed)
    }

    pub const fn is_pending(self) -> bool {
        matches!(self, Self::Submitted | Self::InFlight | Self::Delivered)
    }

    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Professional-owner business outcome. Kept separate from transport state
/// and never filled by an ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusinessOutcome {
    Unreported,
    Succeeded,
    Failed,
}

/// Physical-stop evidence. Kept separate from transport state and ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopEvidence {
    NotProven,
    ProvenStopped,
}

/// The only payload a delivery transports: a protected reference to the
/// published immutable view version plus its data policy/tag and the output
/// version. It deliberately has no scope, lease, capability or access right.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectedReference {
    pub view_ref: u64,
    pub view_version: u64,
    pub digest: [u8; 32],
    pub data_policy_ref: u64,
    pub data_policy_version: u64,
    pub data_tag: u64,
    pub output_version: u64,
}

/// Metadata of a copied reference. A copy keeps the exact data marking,
/// policy version, digest and view version; it grants no new access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopiedReference {
    pub copy_ref: u64,
    pub source_transport_ref: u64,
    pub view_ref: u64,
    pub view_version: u64,
    pub digest: [u8; 32],
    pub data_policy_ref: u64,
    pub data_policy_version: u64,
    pub data_tag: u64,
    pub output_version: u64,
}

/// Initial acceptance identity returned by `submit`. "transport_ref" is an
/// opaque candidate transport identity, not a syscall handle or wire field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferReceipt {
    pub transfer_ref: u64,
    pub transport_ref: u64,
    pub state: TransferState,
}

/// One accepted transport. `business` and `stop_evidence` are independent
/// owner facts; they are never assigned by `submit`, `start`, `deliver` or
/// `ack`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferRecord {
    pub transfer_ref: u64,
    pub transport_ref: u64,
    pub request: TransferRequest,
    pub state: TransferState,
    /// True only after [`TransferModel::deliver`] confirmed the reference, or
    /// after [`TransferModel::resolve_unknown`] resolved the retained outcome
    /// to `Delivered`. A `reference` snapshot taken while the transfer is
    /// `Unknown` is not a delivery fact and leaves this false.
    pub delivered: bool,
    pub reference: Option<ProtectedReference>,
    pub business: BusinessOutcome,
    pub stop_evidence: StopEvidence,
    pub credit_returned: bool,
}

impl TransferRecord {
    pub const fn receipt(&self) -> TransferReceipt {
        TransferReceipt {
            transfer_ref: self.transfer_ref,
            transport_ref: self.transport_ref,
            state: self.state,
        }
    }
}

/// Result of a (possibly duplicate) consumption acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    Acked,
    AlreadyAcked,
}

/// Owner-supplied resolution of a retained `Unknown` outcome. There is no
/// default and no implicit retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownResolution {
    Delivered,
    Cancelled,
    Failed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ValidationPhase {
    Submit,
    Revalidate(u64),
}

#[derive(Clone, Copy)]
struct ValidatedBinding {
    view_index: usize,
    lease_index: usize,
    bundle_index: usize,
    gate_index: Option<usize>,
}

fn slot_index<T>(slots: &[Option<T>], key: u64, key_of: impl Fn(&T) -> u64) -> Option<usize> {
    slots
        .iter()
        .position(|slot| matches!(slot, Some(record) if key_of(record) == key))
}

fn install<T>(slots: &mut [Option<T>], record: T) -> Result<(), BufferTransferDenial> {
    if let Some(slot) = slots.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(record);
        Ok(())
    } else {
        Err(BufferTransferDenial::Capacity)
    }
}

/// Bounded, sequential F04.BufferTransfer candidate model.
///
/// `TRANSFERS` bounds the accepted-transfer table. Every registry table is
/// bounded by its `MAX_*` constant. No heap allocation, lock or atomic is
/// used. The caller must serialize all calls; this model is not a gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferModel<const TRANSFERS: usize> {
    endpoints: [Option<EndpointRecord>; MAX_ENDPOINTS],
    views: [Option<BufferViewRecord>; MAX_VIEWS],
    policies: [Option<DataPolicyRecord>; MAX_POLICIES],
    scopes: [Option<AccessScopeRecord>; MAX_SCOPES],
    leases: [Option<AccessLeaseRecord>; MAX_LEASES],
    gates: [Option<CrossDomainGateRecord>; MAX_GATES],
    bundles: [Option<TransportBundleRecord>; MAX_BUNDLES],
    transfers: [Option<TransferRecord>; TRANSFERS],
    next_transport_ref: u64,
    next_copy_ref: u64,
}

impl<const TRANSFERS: usize> TransferModel<TRANSFERS> {
    pub const fn new() -> Self {
        Self {
            endpoints: [None; MAX_ENDPOINTS],
            views: [None; MAX_VIEWS],
            policies: [None; MAX_POLICIES],
            scopes: [None; MAX_SCOPES],
            leases: [None; MAX_LEASES],
            gates: [None; MAX_GATES],
            bundles: [None; MAX_BUNDLES],
            transfers: [None; TRANSFERS],
            next_transport_ref: 1,
            next_copy_ref: 1,
        }
    }

    // ---- read-only registry lookups -------------------------------------

    pub fn endpoint(&self, endpoint_ref: u64) -> Option<&EndpointRecord> {
        self.endpoints
            .iter()
            .flatten()
            .find(|record| record.endpoint_ref == endpoint_ref)
    }

    pub fn view(&self, view_ref: u64) -> Option<&BufferViewRecord> {
        self.views
            .iter()
            .flatten()
            .find(|record| record.view_ref == view_ref)
    }

    pub fn policy(&self, policy_ref: u64) -> Option<&DataPolicyRecord> {
        self.policies
            .iter()
            .flatten()
            .find(|record| record.policy_ref == policy_ref)
    }

    pub fn scope(&self, scope_ref: u64) -> Option<&AccessScopeRecord> {
        self.scopes
            .iter()
            .flatten()
            .find(|record| record.scope_ref == scope_ref)
    }

    pub fn lease(&self, lease_ref: u64) -> Option<&AccessLeaseRecord> {
        self.leases
            .iter()
            .flatten()
            .find(|record| record.lease_ref == lease_ref)
    }

    pub fn gate(&self, gate_ref: u64) -> Option<&CrossDomainGateRecord> {
        self.gates
            .iter()
            .flatten()
            .find(|record| record.gate_ref == gate_ref)
    }

    pub fn bundle(&self, bundle_ref: u64) -> Option<&TransportBundleRecord> {
        self.bundles
            .iter()
            .flatten()
            .find(|record| record.bundle_ref == bundle_ref)
    }

    pub fn transfer(&self, transfer_ref: u64) -> Option<&TransferRecord> {
        self.transfers
            .iter()
            .flatten()
            .find(|record| record.transfer_ref == transfer_ref)
    }

    pub fn transfer_count(&self) -> usize {
        self.transfers.iter().flatten().count()
    }

    pub fn lease_count(&self) -> usize {
        self.leases.iter().flatten().count()
    }

    pub fn scope_count(&self) -> usize {
        self.scopes.iter().flatten().count()
    }

    pub fn receipt(&self, transfer_ref: u64) -> Option<TransferReceipt> {
        self.transfer(transfer_ref).map(TransferRecord::receipt)
    }

    /// The delivered protected reference, only after a confirmed delivery.
    /// `Unknown`, `Submitted` and `InFlight` expose no confirmed delivery. A
    /// `Cancelled` record that was delivered before its transport accounting
    /// ended still exposes the reference it handed over.
    pub fn delivered_reference(&self, transfer_ref: u64) -> Option<ProtectedReference> {
        let record = self.transfer(transfer_ref)?;
        record.delivered.then_some(record.reference).flatten()
    }

    // ---- candidate registry installation ---------------------------------

    pub fn register_endpoint(
        &mut self,
        record: EndpointRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.endpoint_ref == 0 || record.generation == 0 || record.domain == 0 {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.endpoint(record.endpoint_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.endpoints, record)
    }

    pub fn register_view(&mut self, record: BufferViewRecord) -> Result<(), BufferTransferDenial> {
        if record.view_ref == 0
            || record.version == 0
            || record.source_domain == 0
            || record.data_policy_ref == 0
            || record.data_policy_version == 0
            || record.digest == [0u8; 32]
        {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.view(record.view_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.views, record)
    }

    pub fn register_policy(
        &mut self,
        record: DataPolicyRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.policy_ref == 0 || record.version == 0 || record.domain == 0 {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.policy(record.policy_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.policies, record)
    }

    pub fn register_scope(
        &mut self,
        record: AccessScopeRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.scope_ref == 0
            || record.generation == 0
            || record.endpoint_ref == 0
            || record.endpoint_generation == 0
            || record.domain == 0
        {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.scope(record.scope_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.scopes, record)
    }

    pub fn register_lease(
        &mut self,
        record: AccessLeaseRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.lease_ref == 0
            || record.generation == 0
            || record.scope_ref == 0
            || record.scope_generation == 0
            || record.view_ref == 0
            || record.view_version == 0
            || record.digest == [0u8; 32]
            || record.data_policy_ref == 0
            || record.data_policy_version == 0
            || record.expires_at == 0
            || record.consumed_by.is_some()
        {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.lease(record.lease_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.leases, record)
    }

    pub fn register_gate(
        &mut self,
        record: CrossDomainGateRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.gate_ref == 0
            || record.generation == 0
            || !record.buffer_view.is_complete()
            || record.digest == [0u8; 32]
            || !record.access_scope.is_complete()
            || !record.access_lease.is_complete()
            || !record.data_policy.is_complete()
            || !record.endpoint.is_complete()
            || record.source_domain == 0
            || record.destination_domain == 0
            || record.source_domain == record.destination_domain
            || record.expires_at == 0
            || record.consumed_by.is_some()
        {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.gate(record.gate_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.gates, record)
    }

    pub fn register_bundle(
        &mut self,
        record: TransportBundleRecord,
    ) -> Result<(), BufferTransferDenial> {
        if record.bundle_ref == 0
            || record.generation == 0
            || record.credit_limit == 0
            || record.credits > record.credit_limit
        {
            return Err(BufferTransferDenial::Invalid);
        }
        if self.bundle(record.bundle_ref).is_some() {
            return Err(BufferTransferDenial::Conflict);
        }
        install(&mut self.bundles, record)
    }

    // ---- candidate owner revocation / publication hooks ------------------

    pub fn revoke_lease(&mut self, lease_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.leases, lease_ref, |record| record.lease_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.leases[index].as_mut() {
            record.revoked = true;
        }
        Ok(())
    }

    pub fn revoke_scope(&mut self, scope_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.scopes, scope_ref, |record| record.scope_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.scopes[index].as_mut() {
            record.revoked = true;
        }
        Ok(())
    }

    pub fn revoke_policy(&mut self, policy_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.policies, policy_ref, |record| record.policy_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.policies[index].as_mut() {
            record.revoked = true;
        }
        Ok(())
    }

    pub fn revoke_gate(&mut self, gate_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.gates, gate_ref, |record| record.gate_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.gates[index].as_mut() {
            record.revoked = true;
        }
        Ok(())
    }

    pub fn close_endpoint(&mut self, endpoint_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.endpoints, endpoint_ref, |record| record.endpoint_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.endpoints[index].as_mut() {
            record.closed = true;
        }
        Ok(())
    }

    /// Candidate F03 owner retirement hook: the published view can no longer
    /// be transported. Existing accepted records are unaffected until their
    /// next traversal revalidation.
    pub fn retire_view(&mut self, view_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.views, view_ref, |record| record.view_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(record) = self.views[index].as_mut() {
            record.retired = true;
        }
        Ok(())
    }

    /// Candidate stand-in for the F03 owner publishing a newer immutable view
    /// version. It does not create a buffer or copy bytes. Old view versions
    /// (and leases that named them) then fail the traversal as `Stale`.
    pub fn publish_view_version(
        &mut self,
        view_ref: u64,
        new_version: u64,
        new_digest: [u8; 32],
    ) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.views, view_ref, |record| record.view_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let view = self.views[index].ok_or(BufferTransferDenial::NotFound)?;
        if new_version <= view.version || new_digest == [0u8; 32] {
            return Err(BufferTransferDenial::Invalid);
        }
        if let Some(record) = self.views[index].as_mut() {
            record.version = new_version;
            record.digest = new_digest;
        }
        Ok(())
    }

    // ---- traversal / validation -----------------------------------------

    fn validate(
        &self,
        request: &TransferRequest,
        now: u64,
        phase: ValidationPhase,
    ) -> Result<ValidatedBinding, BufferTransferDenial> {
        if request.transfer_ref == 0
            || !request.endpoint.is_complete()
            || !request.buffer_view.is_complete()
            || !request.access_scope.is_complete()
            || !request.access_lease.is_complete()
            || !request.data_policy.is_complete()
            || !request.bundle.is_complete()
            || request.deadline == 0
            || request.output_version == 0
            || request.digest == [0u8; 32]
            || (request.outbound_gate.reference == 0) != (request.outbound_gate.version == 0)
        {
            return Err(BufferTransferDenial::Invalid);
        }

        let endpoint_index = slot_index(&self.endpoints, request.endpoint.reference, |record| {
            record.endpoint_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let endpoint = self.endpoints[endpoint_index].ok_or(BufferTransferDenial::NotFound)?;
        if endpoint.generation != request.endpoint.version {
            return Err(BufferTransferDenial::Stale);
        }
        if endpoint.closed {
            return Err(BufferTransferDenial::Denied);
        }

        let view_index = slot_index(&self.views, request.buffer_view.reference, |record| {
            record.view_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let view = self.views[view_index].ok_or(BufferTransferDenial::NotFound)?;
        if view.version != request.buffer_view.version {
            return Err(BufferTransferDenial::Stale);
        }
        if !view.published || view.retired {
            return Err(BufferTransferDenial::Stale);
        }
        if view.digest != request.digest {
            return Err(BufferTransferDenial::Denied);
        }

        let policy_index = slot_index(&self.policies, request.data_policy.reference, |record| {
            record.policy_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let policy = self.policies[policy_index].ok_or(BufferTransferDenial::NotFound)?;
        if policy.version != request.data_policy.version {
            return Err(BufferTransferDenial::Stale);
        }
        if policy.revoked {
            return Err(BufferTransferDenial::Denied);
        }
        if policy.domain != view.source_domain {
            return Err(BufferTransferDenial::Denied);
        }
        if view.data_policy_ref != policy.policy_ref || view.data_policy_version != policy.version {
            return Err(BufferTransferDenial::Stale);
        }

        let scope_index = slot_index(&self.scopes, request.access_scope.reference, |record| {
            record.scope_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let scope = self.scopes[scope_index].ok_or(BufferTransferDenial::NotFound)?;
        if scope.generation != request.access_scope.version {
            return Err(BufferTransferDenial::Stale);
        }
        if scope.revoked {
            return Err(BufferTransferDenial::Denied);
        }
        if scope.endpoint_ref != endpoint.endpoint_ref
            || scope.endpoint_generation != endpoint.generation
            || scope.domain != endpoint.domain
        {
            return Err(BufferTransferDenial::Denied);
        }

        let lease_index = slot_index(&self.leases, request.access_lease.reference, |record| {
            record.lease_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let lease = self.leases[lease_index].ok_or(BufferTransferDenial::NotFound)?;
        if lease.generation != request.access_lease.version {
            return Err(BufferTransferDenial::Stale);
        }
        if lease.revoked {
            return Err(BufferTransferDenial::Denied);
        }
        if lease.scope_ref != scope.scope_ref
            || lease.scope_generation != scope.generation
            || lease.view_ref != view.view_ref
            || lease.view_version != view.version
            || lease.digest != request.digest
            || lease.data_policy_ref != policy.policy_ref
            || lease.data_policy_version != policy.version
        {
            return Err(BufferTransferDenial::Stale);
        }
        if now >= request.deadline || now >= lease.expires_at {
            return Err(BufferTransferDenial::Expired);
        }

        let bundle_index = slot_index(&self.bundles, request.bundle.reference, |record| {
            record.bundle_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let bundle = self.bundles[bundle_index].ok_or(BufferTransferDenial::NotFound)?;
        if bundle.generation != request.bundle.version {
            return Err(BufferTransferDenial::Stale);
        }
        if bundle.closed {
            return Err(BufferTransferDenial::Denied);
        }

        let mut gate_index = None;
        if view.source_domain == endpoint.domain {
            if !request.outbound_gate.is_none() {
                return Err(BufferTransferDenial::Invalid);
            }
        } else {
            if !policy.outbound_allowed || request.outbound_gate.is_none() {
                return Err(BufferTransferDenial::CrossDomain);
            }
            let index = slot_index(&self.gates, request.outbound_gate.reference, |record| {
                record.gate_ref
            })
            .ok_or(BufferTransferDenial::CrossDomain)?;
            let gate = self.gates[index].ok_or(BufferTransferDenial::CrossDomain)?;
            if gate.generation != request.outbound_gate.version {
                return Err(BufferTransferDenial::Stale);
            }
            if gate.revoked {
                return Err(BufferTransferDenial::Denied);
            }
            if now >= gate.expires_at {
                return Err(BufferTransferDenial::Expired);
            }
            match phase {
                ValidationPhase::Submit => {
                    if gate.consumed_by.is_some() {
                        return Err(BufferTransferDenial::Stale);
                    }
                }
                ValidationPhase::Revalidate(transfer_ref) => {
                    if gate.consumed_by != Some(transfer_ref) {
                        return Err(BufferTransferDenial::Stale);
                    }
                }
            }
            if gate.buffer_view != request.buffer_view
                || gate.digest != request.digest
                || gate.access_scope != request.access_scope
                || gate.access_lease != request.access_lease
                || gate.data_policy != request.data_policy
                || gate.endpoint != request.endpoint
                || gate.source_domain != view.source_domain
                || gate.destination_domain != endpoint.domain
            {
                return Err(BufferTransferDenial::Denied);
            }
            gate_index = Some(index);
        }

        match phase {
            ValidationPhase::Submit => {
                if lease.consumed_by.is_some() {
                    return Err(BufferTransferDenial::Stale);
                }
                if bundle.credits == 0 {
                    return Err(BufferTransferDenial::Capacity);
                }
                if request.output_version <= view.output_ceiling {
                    return Err(BufferTransferDenial::Stale);
                }
            }
            ValidationPhase::Revalidate(transfer_ref) => {
                if lease.consumed_by != Some(transfer_ref) {
                    return Err(BufferTransferDenial::Stale);
                }
            }
        }

        Ok(ValidatedBinding {
            view_index,
            lease_index,
            bundle_index,
            gate_index,
        })
    }

    fn build_reference(
        &self,
        request: &TransferRequest,
    ) -> Result<ProtectedReference, BufferTransferDenial> {
        let policy = self
            .policy(request.data_policy.reference)
            .ok_or(BufferTransferDenial::NotFound)?;
        Ok(ProtectedReference {
            view_ref: request.buffer_view.reference,
            view_version: request.buffer_view.version,
            digest: request.digest,
            data_policy_ref: request.data_policy.reference,
            data_policy_version: request.data_policy.version,
            data_tag: policy.tag,
            output_version: request.output_version,
        })
    }

    fn release_credit(&mut self, index: usize) -> Result<(), BufferTransferDenial> {
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if record.credit_returned {
            return Ok(());
        }
        let bundle_index = slot_index(&self.bundles, record.request.bundle.reference, |record| {
            record.bundle_ref
        })
        .ok_or(BufferTransferDenial::NotFound)?;
        let bundle = self.bundles[bundle_index].ok_or(BufferTransferDenial::NotFound)?;
        let credits = bundle
            .credits
            .checked_add(1)
            .ok_or(BufferTransferDenial::Capacity)?;
        if credits > bundle.credit_limit {
            return Err(BufferTransferDenial::Conflict);
        }
        if let Some(slot) = self.bundles[bundle_index].as_mut() {
            slot.credits = credits;
        }
        if let Some(slot) = self.transfers[index].as_mut() {
            slot.credit_returned = true;
        }
        Ok(())
    }

    // ---- the transport state machine ------------------------------------

    /// F04.BufferTransfer admission. Validates the complete traversal, then
    /// atomically (in this sequential model) reserves one transfer record,
    /// one bundle credit, the named lease/gate and a newer output version.
    /// Repeating the identical request returns the original receipt without
    /// consuming anything else; a different request for that key conflicts.
    pub fn submit(
        &mut self,
        request: TransferRequest,
        now: u64,
    ) -> Result<TransferReceipt, BufferTransferDenial> {
        if let Some(existing) = self.transfer(request.transfer_ref) {
            if existing.request == request {
                return Ok(existing.receipt());
            }
            return Err(BufferTransferDenial::Conflict);
        }
        let slot = self
            .transfers
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(BufferTransferDenial::Capacity)?;
        let binding = self.validate(&request, now, ValidationPhase::Submit)?;

        let transport_ref = self.next_transport_ref;
        self.next_transport_ref = transport_ref
            .checked_add(1)
            .ok_or(BufferTransferDenial::Capacity)?;

        if let Some(lease) = self.leases[binding.lease_index].as_mut() {
            lease.consumed_by = Some(request.transfer_ref);
        }
        if let Some(index) = binding.gate_index
            && let Some(gate) = self.gates[index].as_mut()
        {
            gate.consumed_by = Some(request.transfer_ref);
        }
        if let Some(bundle) = self.bundles[binding.bundle_index].as_mut() {
            bundle.credits -= 1;
        }
        if let Some(view) = self.views[binding.view_index].as_mut() {
            view.output_ceiling = request.output_version;
        }
        self.transfers[slot] = Some(TransferRecord {
            transfer_ref: request.transfer_ref,
            transport_ref,
            request,
            state: TransferState::Submitted,
            delivered: false,
            reference: None,
            business: BusinessOutcome::Unreported,
            stop_evidence: StopEvidence::NotProven,
            credit_returned: false,
        });
        Ok(TransferReceipt {
            transfer_ref: request.transfer_ref,
            transport_ref,
            state: TransferState::Submitted,
        })
    }

    /// Begin the actual transport, revalidating every current binding.
    /// Idempotent while already `InFlight`. A revalidation failure leaves the
    /// `Submitted` record untouched (nothing was read).
    pub fn start(
        &mut self,
        transfer_ref: u64,
        now: u64,
    ) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::Submitted => {
                self.validate(
                    &record.request,
                    now,
                    ValidationPhase::Revalidate(transfer_ref),
                )?;
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::InFlight;
                }
                Ok(TransferState::InFlight)
            }
            TransferState::InFlight => Ok(TransferState::InFlight),
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// Confirm that the protected reference was delivered to the endpoint.
    /// The current authorization, lease, view version, policy, deadline,
    /// bundle and cross-domain gate are checked again. Idempotent for a
    /// `Delivered`/`Acked` record: the same reference is returned.
    pub fn deliver(
        &mut self,
        transfer_ref: u64,
        now: u64,
    ) -> Result<ProtectedReference, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::InFlight => {
                self.validate(
                    &record.request,
                    now,
                    ValidationPhase::Revalidate(transfer_ref),
                )?;
                let reference = self.build_reference(&record.request)?;
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::Delivered;
                    slot.delivered = true;
                    slot.reference = Some(reference);
                }
                Ok(reference)
            }
            TransferState::Delivered | TransferState::Acked => {
                record.reference.ok_or(BufferTransferDenial::IllegalState)
            }
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// F04.ResultAck / consumption acknowledgement. Only a delivered
    /// transfer can be acknowledged; a duplicate ACK is idempotent and
    /// returns the reserved credit only once. It never sets the business
    /// outcome or proves physical stop.
    pub fn ack(&mut self, transfer_ref: u64) -> Result<AckOutcome, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::Delivered => {
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::Acked;
                }
                self.release_credit(index)?;
                Ok(AckOutcome::Acked)
            }
            TransferState::Acked => Ok(AckOutcome::AlreadyAcked),
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// Stop the transport accounting for a pending or delivered transfer.
    /// This is a transport terminal only: it does not retract a reference
    /// that was already delivered and does not prove physical stop or any
    /// business outcome. Idempotent for an already `Cancelled` record.
    pub fn cancel(&mut self, transfer_ref: u64) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::Submitted | TransferState::InFlight | TransferState::Delivered => {
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::Cancelled;
                }
                self.release_credit(index)?;
                Ok(TransferState::Cancelled)
            }
            TransferState::Cancelled => Ok(TransferState::Cancelled),
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// Select the terminal `Cancelled` state when the original absolute
    /// deadline has been reached. Pending states (including a delivered but
    /// still unacknowledged transport) can time out. `Unknown` must be
    /// reconciled explicitly and is not timed out here.
    pub fn timeout(
        &mut self,
        transfer_ref: u64,
        now: u64,
    ) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if record.state == TransferState::Cancelled {
            return Ok(TransferState::Cancelled);
        }
        if !record.state.is_pending() {
            return Err(BufferTransferDenial::IllegalState);
        }
        if now < record.request.deadline {
            return Err(BufferTransferDenial::IllegalState);
        }
        if let Some(slot) = self.transfers[index].as_mut() {
            slot.state = TransferState::Cancelled;
        }
        self.release_credit(index)?;
        Ok(TransferState::Cancelled)
    }

    /// Retain an unresolved post-gate outcome as `Unknown`. The reference
    /// snapshot is kept but is not exposed as delivered. The credit remains
    /// held and no automatic retry is created. Idempotent while `Unknown`.
    pub fn mark_unknown(
        &mut self,
        transfer_ref: u64,
    ) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::InFlight => {
                let reference = self.build_reference(&record.request)?;
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::Unknown;
                    slot.reference = Some(reference);
                }
                Ok(TransferState::Unknown)
            }
            TransferState::Unknown => Ok(TransferState::Unknown),
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// Resolve a retained `Unknown` with an explicit owner fact. This is the
    /// only way out of `Unknown`; exactly one resolution is accepted and its
    /// terminal state (or `Delivered`, which then awaits ACK) is final.
    pub fn resolve_unknown(
        &mut self,
        transfer_ref: u64,
        resolution: UnknownResolution,
    ) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if record.state != TransferState::Unknown {
            return Err(BufferTransferDenial::IllegalState);
        }
        let state = match resolution {
            UnknownResolution::Delivered => TransferState::Delivered,
            UnknownResolution::Cancelled => TransferState::Cancelled,
            UnknownResolution::Failed => TransferState::Failed,
        };
        if state == TransferState::Delivered && record.reference.is_none() {
            return Err(BufferTransferDenial::IllegalState);
        }
        if let Some(slot) = self.transfers[index].as_mut() {
            slot.state = state;
            if state == TransferState::Delivered {
                slot.delivered = true;
            }
        }
        if state != TransferState::Delivered {
            self.release_credit(index)?;
        }
        Ok(state)
    }

    /// Record a proven owner failure while in flight. Terminal, immutable and
    /// idempotent for an already `Failed` record.
    pub fn fail(&mut self, transfer_ref: u64) -> Result<TransferState, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        match record.state {
            TransferState::InFlight => {
                if let Some(slot) = self.transfers[index].as_mut() {
                    slot.state = TransferState::Failed;
                }
                self.release_credit(index)?;
                Ok(TransferState::Failed)
            }
            TransferState::Failed => Ok(TransferState::Failed),
            _ => Err(BufferTransferDenial::IllegalState),
        }
    }

    /// Free a terminal transfer's record slot. Lease, gate, output-version
    /// and credit markers are retained, so the protected inputs still cannot
    /// be replayed; the model does not remember retired `transfer_ref` values.
    pub fn retire(&mut self, transfer_ref: u64) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if !record.state.is_terminal() {
            return Err(BufferTransferDenial::IllegalState);
        }
        self.transfers[index] = None;
        Ok(())
    }

    /// Metadata-only copy of a delivered protected reference. It is allowed
    /// only after `Delivered`/`Acked`, carries the identical data tag, policy
    /// version, digest and view version, and never writes a lease, scope,
    /// policy or other permission record.
    pub fn copy_reference(
        &mut self,
        transfer_ref: u64,
    ) -> Result<CopiedReference, BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if !matches!(
            record.state,
            TransferState::Delivered | TransferState::Acked
        ) {
            return Err(BufferTransferDenial::IllegalState);
        }
        let reference = record.reference.ok_or(BufferTransferDenial::IllegalState)?;
        let copy_ref = self.next_copy_ref;
        self.next_copy_ref = copy_ref
            .checked_add(1)
            .ok_or(BufferTransferDenial::Capacity)?;
        Ok(CopiedReference {
            copy_ref,
            source_transport_ref: record.transport_ref,
            view_ref: reference.view_ref,
            view_version: reference.view_version,
            digest: reference.digest,
            data_policy_ref: reference.data_policy_ref,
            data_policy_version: reference.data_policy_version,
            data_tag: reference.data_tag,
            output_version: reference.output_version,
        })
    }

    /// Record a professional-owner business outcome as a fact separate from
    /// transport state. ACK never calls this. Idempotent for the same fact;
    /// a different fact conflicts and never rewrites the stored one.
    pub fn record_business_outcome(
        &mut self,
        transfer_ref: u64,
        outcome: BusinessOutcome,
    ) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        let record = self.transfers[index].ok_or(BufferTransferDenial::NotFound)?;
        if outcome == BusinessOutcome::Unreported {
            return Err(BufferTransferDenial::Invalid);
        }
        if record.business == outcome {
            return Ok(());
        }
        if record.business != BusinessOutcome::Unreported {
            return Err(BufferTransferDenial::Conflict);
        }
        if let Some(slot) = self.transfers[index].as_mut() {
            slot.business = outcome;
        }
        Ok(())
    }

    /// Record separate evidence that physical work has stopped. ACK never
    /// calls this and no transport state implies it.
    pub fn mark_physical_stop_proven(
        &mut self,
        transfer_ref: u64,
    ) -> Result<(), BufferTransferDenial> {
        let index = slot_index(&self.transfers, transfer_ref, |record| record.transfer_ref)
            .ok_or(BufferTransferDenial::NotFound)?;
        if let Some(slot) = self.transfers[index].as_mut() {
            slot.stop_evidence = StopEvidence::ProvenStopped;
        }
        Ok(())
    }
}

impl<const TRANSFERS: usize> Default for TransferModel<TRANSFERS> {
    fn default() -> Self {
        Self::new()
    }
}
