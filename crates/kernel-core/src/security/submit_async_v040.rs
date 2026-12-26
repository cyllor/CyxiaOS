//! Candidate-only, unlinked F04 `SubmitAsync` pure model (R7.10).
//!
//! This module is a sequential, bounded model of the logical F04.SubmitAsync
//! interface in `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md` (25-29 and
//! 46-65), using the logical inputs/outputs of R2-ICD-014
//! (`interface_catalog.csv` line 15) and the R2-ICD-014-N/E/C cases.
//!
//! # What this model says
//!
//! * F04 only transports. The actual object owner decides admission:
//!   [`SubmitAsyncModel::report_owner_state`] supplies `Pending`, `Accepted`,
//!   `Rejected` or `Terminal`. The model never invents an acceptance.
//! * A normal request and a bound unique stream attempt are separate paths.
//!   An ordinary request reads the bundle owner's state. A stream request must
//!   match the one [`SubmitAsyncModel::bind_stream`] attempt and its
//!   `(stream_generation, seq, chunk_digest, immutable_chunk)` tuple.
//! * `request_key` is idempotent for the exact canonical request plus caller.
//!   Reusing it for anything else is [`SubmitDenial::Conflict`]. A stored
//!   accepted reply is a historical fact; current gates are still checked.
//! * Every call rechecks the current caller, endpoint generation, data policy,
//!   immutable input version and (for a stream request) stream generation.
//!   `transport`, `admission` and `delivery_ref` are opaque facts, not access
//!   rights: producing them changes no authorization.
//! * A new chunk consumes one stream credit and must be the next dense seq.
//!   The same seq, digest and immutable chunk returns the recorded published
//!   reference without charging again. A different digest/chunk, a gap or a
//!   wrong binding is `Conflict`; an older generation or an unfindable older
//!   seq is `Stale`.
//! * Only `Accepted` replies carry a transport and an admission. `Pending`,
//!   `Rejected` and `Terminal` never do. `published_seq` and `delivery_ref`
//!   come only from an actual recorded chunk publication; they are not a
//!   success flag and are retained after a terminal stream outcome.
//!
//! There is no production caller and no syscall number, ABI field, gate,
//! scheduler task, real owner object, F02 stream marker, F03 sealed chunk,
//! F12 credit ledger, F13 authorization or F04 native path. All identifiers,
//! digests, capacities and outcomes are model-local inputs, not frozen design
//! values or errno mappings. The design remains Proposed and runtime NOT_RUN.
//! The sequential transition order here is not a concurrent protocol proof.
#![forbid(unsafe_code)]

/// Schema version of this source-level pure model (not a wire schema).
pub const SUBMIT_ASYNC_MODEL_VERSION: u16 = 1;

/// Maximum retained request-key records in one model instance.
pub const MAX_REQUESTS: usize = 8;
/// Maximum registered input version records in one model instance.
pub const MAX_INPUTS: usize = 4;
/// Maximum recorded bundle-owner states in one model instance.
pub const MAX_BUNDLES: usize = 4;
/// Maximum published chunk records (and therefore maximum initial credits)
/// for the one stream generation.
pub const MAX_STREAM_CREDITS: u64 = 8;
const MAX_PUBLISHED_CHUNKS: usize = MAX_STREAM_CREDITS as usize;

/// Endpoint identity plus its generation. An older generation is `Stale`; a
/// different endpoint is `Denied`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointRef {
    pub id: u64,
    pub generation: u64,
}

/// The logical `StableRef`: an input object and the immutable version selected
/// for it. The model does not infer immutability from a caller label; see
/// [`SubmitAsyncModel::register_input`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StableRef {
    pub object: u64,
    pub version: u64,
}

/// A version reference to an F03-sealed immutable chunk. It is an opaque
/// model input, not an F03 layout or validation proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionRef {
    pub object: u64,
    pub version: u64,
}

/// F04's opaque transport identity. It only names the transport record for
/// this submission; it is not a capability and no method treats it as one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportRef(pub u64);

/// F04's transport-level delivery identity for a published stream chunk. It
/// records a delivery fact, never a business result or a physical stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryRef {
    pub stream_binding: u64,
    pub stream_generation: u64,
    pub seq: u64,
}

/// Logical admission status returned by SubmitAsync. `Accepted` means only
/// that the request was admitted; it is not a successful completion, and
/// `Pending`/`Terminal` must not be reported as success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmitStatus {
    Pending,
    Accepted,
    Rejected,
    Terminal,
}

/// State supplied by the actual bundle owner. `Accepted` carries the owner's
/// admission reference; `Pending` is also the value for an unreported bundle.
/// `Terminal` means the owner says the bundle's admission lifecycle is already
/// final; it is not a success outcome. This model copies the state, it does
/// not decide it or mint an admission reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerState {
    Pending,
    Accepted { admission: u64 },
    Rejected,
    Terminal,
}

/// The owner's terminal outcome for a bound stream. Success, failure and
/// cancellation are separate from published chunks and delivery references;
/// no variant retracts an already published prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamOutcome {
    Success,
    Failed,
    Cancelled,
}

/// Why a model operation was refused. These are model-local outcome names,
/// not errno values, permission bits, ABI mappings or wire encodings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitDenial {
    /// A zero/missing required field, or a partial stream tuple.
    Invalid,
    /// No current permission for this caller, a different endpoint, or a
    /// different current data policy.
    Denied,
    /// An endpoint/stream generation, a retired/unknown input version or an
    /// unfindable old stream sequence. Current gates are rechecked on replay.
    Stale,
    /// The request key was reused with another canonical request/caller, a
    /// stream binding/digest/chunk disagrees, the seq is not contiguous, or
    /// the next chunk was not sealed by the bound producer.
    Conflict,
    /// A fixed request/input/bundle table, or the chunk publication table, is
    /// full. Existing records are never evicted.
    Capacity,
    /// A new stream chunk would exceed the bound chunk credit. Duplicate
    /// published chunks do not charge credit.
    Credit,
    /// The stream generation already has a terminal outcome; it admits no
    /// new chunk. Already published sequences remain replayable.
    Closed,
    /// A model-local counter would overflow (state was not changed).
    Exhausted,
}

/// The logical F04.SubmitAsync input. The optional stream fields form one
/// all-or-none tuple: a normal request has none of them, a stream request has
/// all five. Field names mirror R2-ICD-014; values are opaque model inputs.
/// If `data_policy` is present it must equal the current model policy; when
/// omitted, the current caller gate still applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitAsyncRequest {
    pub endpoint: EndpointRef,
    pub request_key: u64,
    pub input: StableRef,
    pub bundle: u64,
    pub stream_binding: Option<u64>,
    pub stream_generation: Option<u64>,
    pub seq: Option<u64>,
    pub chunk_digest: Option<u64>,
    pub immutable_chunk: Option<VersionRef>,
    pub data_policy: Option<u64>,
}

impl SubmitAsyncRequest {
    /// Whether any stream field is present. A partially populated tuple is
    /// refused as [`SubmitDenial::Invalid`] by [`SubmitAsyncModel::submit`].
    pub const fn uses_stream(&self) -> bool {
        self.stream_binding.is_some()
            || self.stream_generation.is_some()
            || self.seq.is_some()
            || self.chunk_digest.is_some()
            || self.immutable_chunk.is_some()
    }

    /// The tuple only when all five stream fields are present. Callers use
    /// this after `submit` has validated the all-or-none shape.
    pub const fn stream_tuple(&self) -> Option<(u64, u64, u64, u64, VersionRef)> {
        match (
            self.stream_binding,
            self.stream_generation,
            self.seq,
            self.chunk_digest,
            self.immutable_chunk,
        ) {
            (Some(binding), Some(generation), Some(seq), Some(digest), Some(chunk)) => {
                Some((binding, generation, seq, digest, chunk))
            }
            _ => None,
        }
    }
}

/// The logical F04.SubmitAsync output. Fields left as `None` were not produced
/// by this call. `transport` and `admission` are present exactly for an
/// `Accepted` reply (including an idempotent replay); `published_seq` and
/// `delivery_ref` are present only for an actually recorded stream chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitReply {
    pub transport: Option<TransportRef>,
    pub admit_status: AdmitStatus,
    pub admission: Option<u64>,
    pub published_seq: Option<u64>,
    pub delivery_ref: Option<DeliveryRef>,
}

impl SubmitReply {
    /// `Accepted` is an admission status only, never a success outcome.
    pub const fn is_accepted(&self) -> bool {
        matches!(self.admit_status, AdmitStatus::Accepted)
    }
}

/// Inspection snapshot of the one bound stream attempt. This is a read-only
/// test/observation view, not an F04 ABI structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamView {
    pub binding: u64,
    pub generation: u64,
    pub admission: u64,
    pub next_seq: u64,
    pub credits_remaining: u64,
    pub sealed: bool,
    pub outcome: Option<StreamOutcome>,
    pub published_chunks: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InputRecord {
    stable: StableRef,
    immutable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BundleRecord {
    bundle: u64,
    state: OwnerState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoredRequest {
    caller: u64,
    request: SubmitAsyncRequest,
    reply: SubmitReply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SealedChunk {
    digest: u64,
    chunk: VersionRef,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PublishedChunk {
    seq: u64,
    digest: u64,
    chunk: VersionRef,
    reply: SubmitReply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StreamRecord {
    binding: u64,
    generation: u64,
    admission: u64,
    next_seq: u64,
    credits_remaining: u64,
    sealed: Option<SealedChunk>,
    published: [Option<PublishedChunk>; MAX_PUBLISHED_CHUNKS],
    outcome: Option<StreamOutcome>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamClass {
    /// A retained seq with the same digest and immutable chunk: return the
    /// recorded reply, not a new publication.
    Published(SubmitReply),
    /// The next sealed chunk with an exact tuple; it may consume one credit.
    NextChunk,
}

/// Sequential bounded pure model for F04.SubmitAsync.
///
/// One instance is scoped to one endpoint generation and one current data
/// policy. The owner, input, request and stream tables are fixed arrays; no
/// allocation, lock, syscall or scheduler call is performed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitAsyncModel {
    endpoint: EndpointRef,
    data_policy: u64,
    authorized_caller: Option<u64>,
    inputs: [Option<InputRecord>; MAX_INPUTS],
    bundles: [Option<BundleRecord>; MAX_BUNDLES],
    requests: [Option<StoredRequest>; MAX_REQUESTS],
    stream: Option<StreamRecord>,
    next_transport_id: u64,
}

impl SubmitAsyncModel {
    /// Empty model for one endpoint generation and current data policy.
    pub const fn new(endpoint: EndpointRef, data_policy: u64) -> Self {
        Self {
            endpoint,
            data_policy,
            authorized_caller: None,
            inputs: [None; MAX_INPUTS],
            bundles: [None; MAX_BUNDLES],
            requests: [None; MAX_REQUESTS],
            stream: None,
            next_transport_id: 1,
        }
    }

    pub const fn endpoint(&self) -> EndpointRef {
        self.endpoint
    }

    pub const fn data_policy(&self) -> u64 {
        self.data_policy
    }

    /// Install the current caller allowed by the real gate. A later
    /// [`Self::revoke_authorization`] removes it; an unauthorized caller is
    /// denied even when it can name a previously returned transport.
    pub fn authorize(&mut self, caller: u64) -> Result<(), SubmitDenial> {
        if caller == 0 {
            return Err(SubmitDenial::Invalid);
        }
        self.authorized_caller = Some(caller);
        Ok(())
    }

    /// Revoke the current caller. This does not alter any stored reply: the
    /// next submit fails the current gate before any replay is served.
    pub fn revoke_authorization(&mut self) {
        self.authorized_caller = None;
    }

    /// Replace the current protected-domain data policy reference. Requests
    /// naming the previous policy (including replays) then fail `Denied`.
    pub fn set_data_policy(&mut self, data_policy: u64) -> Result<(), SubmitDenial> {
        if data_policy == 0 {
            return Err(SubmitDenial::Invalid);
        }
        self.data_policy = data_policy;
        Ok(())
    }

    /// Register an input `(object, version)` as immutable (`immutable ==
    /// true`) or mutable. Only an immutable record satisfies `StableRef`.
    /// Re-registering the same reference with a different immutability is a
    /// conflict; [`Self::retire_input`] removes a version.
    pub fn register_input(
        &mut self,
        input: StableRef,
        immutable: bool,
    ) -> Result<(), SubmitDenial> {
        if input.object == 0 || input.version == 0 {
            return Err(SubmitDenial::Invalid);
        }
        if let Some(record) = self
            .inputs
            .iter()
            .flatten()
            .find(|record| record.stable == input)
            .copied()
        {
            if record.immutable == immutable {
                return Ok(());
            }
            return Err(SubmitDenial::Conflict);
        }
        let slot = self
            .inputs
            .iter()
            .position(Option::is_none)
            .ok_or(SubmitDenial::Capacity)?;
        self.inputs[slot] = Some(InputRecord {
            stable: input,
            immutable,
        });
        Ok(())
    }

    /// Remove an input version record. A later request naming that version is
    /// refused as `Stale`; previously accepted request records are not erased.
    pub fn retire_input(&mut self, input: StableRef) -> Result<(), SubmitDenial> {
        let Some(index) = self
            .inputs
            .iter()
            .position(|record| record.is_some_and(|record| record.stable == input))
        else {
            return Err(SubmitDenial::Stale);
        };
        self.inputs[index] = None;
        Ok(())
    }

    /// Report the actual owner's admission state for a bundle. This is a
    /// model input from the trusted owner side, not a result this model can
    /// decide. A missing state is treated as `Pending`.
    pub fn report_owner_state(
        &mut self,
        bundle: u64,
        state: OwnerState,
    ) -> Result<(), SubmitDenial> {
        if bundle == 0 {
            return Err(SubmitDenial::Invalid);
        }
        if let OwnerState::Accepted { admission } = state
            && admission == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        if let Some(index) = self
            .bundles
            .iter()
            .position(|record| record.is_some_and(|record| record.bundle == bundle))
        {
            self.bundles[index] = Some(BundleRecord { bundle, state });
            return Ok(());
        }
        let slot = self
            .bundles
            .iter()
            .position(Option::is_none)
            .ok_or(SubmitDenial::Capacity)?;
        self.bundles[slot] = Some(BundleRecord { bundle, state });
        Ok(())
    }

    /// Reported owner state for a bundle, or `None` when never reported.
    pub fn owner_state(&self, bundle: u64) -> Option<OwnerState> {
        self.bundles
            .iter()
            .flatten()
            .find(|record| record.bundle == bundle)
            .map(|record| record.state)
    }

    /// Bind the one unique stream attempt for this model: its F02 admission
    /// marker (`binding`), its generation, the owner's existing admission
    /// reference, and the bounded chunk credit. It does not create any of
    /// those facts. A second bind is refused while this generation is open;
    /// after a terminal outcome only a newer generation may replace it.
    pub fn bind_stream(
        &mut self,
        binding: u64,
        generation: u64,
        admission: u64,
        credits: u64,
    ) -> Result<(), SubmitDenial> {
        if binding == 0 || generation == 0 || admission == 0 || credits == 0 {
            return Err(SubmitDenial::Invalid);
        }
        if credits > MAX_STREAM_CREDITS {
            return Err(SubmitDenial::Capacity);
        }
        if let Some(stream) = self.stream {
            if stream.outcome.is_none() {
                return Err(SubmitDenial::Conflict);
            }
            if generation <= stream.generation {
                return Err(SubmitDenial::Stale);
            }
        }
        self.stream = Some(StreamRecord {
            binding,
            generation,
            admission,
            next_seq: 0,
            credits_remaining: credits,
            sealed: None,
            published: [None; MAX_PUBLISHED_CHUNKS],
            outcome: None,
        });
        Ok(())
    }

    /// Register the producer's F03-sealed chunk for the current next seq:
    /// its digest and immutable chunk version. A request must name exactly
    /// this tuple for the next seq. Repeating the same seal is idempotent.
    pub fn seal_next_chunk(&mut self, digest: u64, chunk: VersionRef) -> Result<(), SubmitDenial> {
        if chunk.object == 0 || chunk.version == 0 {
            return Err(SubmitDenial::Invalid);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(SubmitDenial::Stale);
        };
        if stream.outcome.is_some() {
            return Err(SubmitDenial::Closed);
        }
        match stream.sealed {
            Some(sealed) if sealed.digest == digest && sealed.chunk == chunk => Ok(()),
            Some(_) => Err(SubmitDenial::Conflict),
            None => {
                stream.sealed = Some(SealedChunk { digest, chunk });
                Ok(())
            }
        }
    }

    /// Record the owner's terminal stream outcome. This changes no published
    /// chunk or delivery reference; it only closes admission of new chunks.
    pub fn finish_stream(&mut self, outcome: StreamOutcome) -> Result<(), SubmitDenial> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(SubmitDenial::Stale);
        };
        match stream.outcome {
            None => {
                stream.outcome = Some(outcome);
                Ok(())
            }
            Some(existing) if existing == outcome => Ok(()),
            Some(_) => Err(SubmitDenial::Conflict),
        }
    }

    /// Read-only snapshot of the bound stream, if any.
    pub fn stream_view(&self) -> Option<StreamView> {
        self.stream.map(|stream| StreamView {
            binding: stream.binding,
            generation: stream.generation,
            admission: stream.admission,
            next_seq: stream.next_seq,
            credits_remaining: stream.credits_remaining,
            sealed: stream.sealed.is_some(),
            outcome: stream.outcome,
            published_chunks: stream.published.iter().flatten().count(),
        })
    }

    /// Number of retained request-key records (decided and pending alike).
    pub fn request_count(&self) -> usize {
        self.requests.iter().flatten().count()
    }

    /// Copy of the retained reply for a key, if one was recorded.
    pub fn reply_for(&self, request_key: u64) -> Option<SubmitReply> {
        self.requests
            .iter()
            .flatten()
            .find(|record| record.request.request_key == request_key)
            .map(|record| record.reply)
    }

    /// Submit one logical request. All gates are checked before any new
    /// record, transport, credit or publication changes.
    pub fn submit(
        &mut self,
        caller: u64,
        request: &SubmitAsyncRequest,
    ) -> Result<SubmitReply, SubmitDenial> {
        self.check_basic(request)?;
        self.check_access(caller, request)?;

        if let Some(index) = self.request_index(request.request_key) {
            let stored = self.requests[index].expect("request index names a record");
            if stored.caller != caller || stored.request != *request {
                return Err(SubmitDenial::Conflict);
            }
            // A replay is not a cached authorization: current gates still
            // apply (revocation, policy, endpoint generation, retired input
            // or a newer stream generation must not be bypassed).
            self.check_input(request.input)?;
            self.classify_stream(request)?;
            if stored.reply.admit_status == AdmitStatus::Pending {
                let reply = self.owner_reply(request.bundle)?;
                self.requests[index] = Some(StoredRequest { reply, ..stored });
                return Ok(reply);
            }
            return Ok(stored.reply);
        }

        self.check_input(request.input)?;
        let stream_class = self.classify_stream(request)?;

        let slot = self
            .requests
            .iter()
            .position(Option::is_none)
            .ok_or(SubmitDenial::Capacity)?;

        let reply = match stream_class {
            Some(StreamClass::Published(reply)) => reply,
            Some(StreamClass::NextChunk) => self.accept_next_chunk()?,
            None => self.owner_reply(request.bundle)?,
        };

        self.requests[slot] = Some(StoredRequest {
            caller,
            request: *request,
            reply,
        });
        Ok(reply)
    }

    fn request_index(&self, request_key: u64) -> Option<usize> {
        self.requests.iter().position(|record| {
            record.is_some_and(|record| record.request.request_key == request_key)
        })
    }

    fn check_basic(&self, request: &SubmitAsyncRequest) -> Result<(), SubmitDenial> {
        if request.endpoint.id == 0
            || request.endpoint.generation == 0
            || request.request_key == 0
            || request.input.object == 0
            || request.input.version == 0
            || request.bundle == 0
            || request.data_policy == Some(0)
        {
            return Err(SubmitDenial::Invalid);
        }
        let present = [
            request.stream_binding.is_some(),
            request.stream_generation.is_some(),
            request.seq.is_some(),
            request.chunk_digest.is_some(),
            request.immutable_chunk.is_some(),
        ];
        let count = present.iter().filter(|present| **present).count();
        if count != 0 && count != present.len() {
            return Err(SubmitDenial::Invalid);
        }
        if let Some((binding, generation, _, _, chunk)) = request.stream_tuple()
            && (binding == 0 || generation == 0 || chunk.object == 0 || chunk.version == 0)
        {
            return Err(SubmitDenial::Invalid);
        }
        Ok(())
    }

    fn check_access(&self, caller: u64, request: &SubmitAsyncRequest) -> Result<(), SubmitDenial> {
        if caller == 0 {
            return Err(SubmitDenial::Invalid);
        }
        if self.authorized_caller != Some(caller) {
            return Err(SubmitDenial::Denied);
        }
        if request.endpoint.id != self.endpoint.id {
            return Err(SubmitDenial::Denied);
        }
        if request.endpoint.generation != self.endpoint.generation {
            return Err(SubmitDenial::Stale);
        }
        if let Some(data_policy) = request.data_policy
            && data_policy != self.data_policy
        {
            return Err(SubmitDenial::Denied);
        }
        Ok(())
    }

    fn check_input(&self, input: StableRef) -> Result<(), SubmitDenial> {
        let usable = self
            .inputs
            .iter()
            .flatten()
            .any(|record| record.stable == input && record.immutable);
        if usable {
            Ok(())
        } else {
            Err(SubmitDenial::Stale)
        }
    }

    fn classify_stream(
        &self,
        request: &SubmitAsyncRequest,
    ) -> Result<Option<StreamClass>, SubmitDenial> {
        let Some((binding, generation, seq, digest, chunk)) = request.stream_tuple() else {
            return Ok(None);
        };
        let Some(stream) = self.stream else {
            return Err(SubmitDenial::Stale);
        };
        if generation != stream.generation {
            return Err(SubmitDenial::Stale);
        }
        if binding != stream.binding {
            return Err(SubmitDenial::Conflict);
        }
        if let Some(published) = stream
            .published
            .iter()
            .flatten()
            .find(|published| published.seq == seq)
        {
            if published.digest == digest && published.chunk == chunk {
                return Ok(Some(StreamClass::Published(published.reply)));
            }
            return Err(SubmitDenial::Conflict);
        }
        if seq < stream.next_seq {
            return Err(SubmitDenial::Stale);
        }
        if seq > stream.next_seq {
            return Err(SubmitDenial::Conflict);
        }
        if stream.outcome.is_some() {
            return Err(SubmitDenial::Closed);
        }
        let Some(sealed) = stream.sealed else {
            return Err(SubmitDenial::Conflict);
        };
        if sealed.digest != digest || sealed.chunk != chunk {
            return Err(SubmitDenial::Conflict);
        }
        Ok(Some(StreamClass::NextChunk))
    }

    fn allocate_transport(&mut self) -> Result<TransportRef, SubmitDenial> {
        let transport = TransportRef(self.next_transport_id);
        self.next_transport_id = self
            .next_transport_id
            .checked_add(1)
            .ok_or(SubmitDenial::Exhausted)?;
        Ok(transport)
    }

    fn owner_reply(&mut self, bundle: u64) -> Result<SubmitReply, SubmitDenial> {
        let state = self.owner_state(bundle).unwrap_or(OwnerState::Pending);
        let (admit_status, admission) = match state {
            OwnerState::Pending => (AdmitStatus::Pending, None),
            OwnerState::Rejected => (AdmitStatus::Rejected, None),
            OwnerState::Terminal => (AdmitStatus::Terminal, None),
            OwnerState::Accepted { admission } => (AdmitStatus::Accepted, Some(admission)),
        };
        if admit_status != AdmitStatus::Accepted {
            return Ok(SubmitReply {
                transport: None,
                admit_status,
                admission: None,
                published_seq: None,
                delivery_ref: None,
            });
        }
        // Transport and admission exist only for an accepted admission. The
        // admission reference is the owner's; F04 only transports it.
        let transport = self.allocate_transport()?;
        Ok(SubmitReply {
            transport: Some(transport),
            admit_status,
            admission,
            published_seq: None,
            delivery_ref: None,
        })
    }

    fn accept_next_chunk(&mut self) -> Result<SubmitReply, SubmitDenial> {
        let Some(stream) = self.stream else {
            return Err(SubmitDenial::Stale);
        };
        if stream.outcome.is_some() {
            return Err(SubmitDenial::Closed);
        }
        if stream.credits_remaining == 0 {
            return Err(SubmitDenial::Credit);
        }
        let Some(sealed) = stream.sealed else {
            return Err(SubmitDenial::Conflict);
        };
        let seq = stream.next_seq;
        let Ok(index) = usize::try_from(seq) else {
            return Err(SubmitDenial::Capacity);
        };
        if index >= MAX_PUBLISHED_CHUNKS {
            return Err(SubmitDenial::Capacity);
        }
        let next_seq = seq.checked_add(1).ok_or(SubmitDenial::Exhausted)?;

        let transport = self.allocate_transport()?;
        let delivery_ref = DeliveryRef {
            stream_binding: stream.binding,
            stream_generation: stream.generation,
            seq,
        };
        let reply = SubmitReply {
            transport: Some(transport),
            admit_status: AdmitStatus::Accepted,
            admission: Some(stream.admission),
            published_seq: Some(seq),
            delivery_ref: Some(delivery_ref),
        };

        let stream = self.stream.as_mut().expect("stream was checked above");
        stream.published[index] = Some(PublishedChunk {
            seq,
            digest: sealed.digest,
            chunk: sealed.chunk,
            reply,
        });
        stream.next_seq = next_seq;
        stream.credits_remaining -= 1;
        stream.sealed = None;
        Ok(reply)
    }
}
