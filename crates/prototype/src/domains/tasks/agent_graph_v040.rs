//! F02 Agent identity, binding and bounded graph admission. The explicit
//! CPU consumer in [`execution`] uses already-admitted GENERAL workers and
//! the existing scheduler's paired completion supply. Ordinary tasks have
//! no dependency on an Agent, graph, or additional ABI.
//!
//! The model trusts the caller-supplied [`Tenant`], task/agent ownership and
//! time values as already verified facts. It cannot authenticate them. Its
//! only protected property is that a later call in this model rechecks the
//! immutable tuple (tenant, generation, graph version, admission ticket)
//! before accepting it.
//!
//! # Modelled invariants
//!
//! * Creation keys are deduplicated per tenant **while the agent record
//!   exists**. An exact retry returns the same [`AgentRef`] and lifecycle;
//!   the same tenant/key with a different template is a conflict.
//! * Lifecycles are `Preparing -> Ready | Closing` and
//!   `Closing -> Closed`; no other transition is accepted. A retired slot is
//!   minted at the next generation, so the previous [`AgentRef`] is stale.
//! * A task has at most one current binding. A change/unbind must name the
//!   exact current [`BindingRef`], and a change with an old binding requires a
//!   caller-supplied settlement proof. Detached binding records are retained
//!   while outstanding references exist; old-generation acquire/change
//!   attempts are stale, but an exact old reference can still be released.
//! * Graph admission checks non-empty, unique nodes and edges, known edge
//!   endpoints, acyclic topology (`O(V+E)` Kahn pass) and the model's node and
//!   edge storage limits. Node admission references carry the model-minted
//!   ticket and node generation; a changed or guessed tuple is rejected.
//! * Admission is single-shot per pending `(graph, graph_version)` key. The
//!   ticket retains the exact ordered node ids and ordered edges, so a retry
//!   with the same payload returns the same [`GraphAdmission`] and allocates
//!   no second ticket (even when the ticket table is full); a different
//!   payload for that key is `Conflict`. A published version still refuses
//!   a repeat admission with `VersionNotMonotonic`, and a ticket superseded
//!   by a newer publication is stale. Versions above the published one keep
//!   the existing monotonic admission rules.
//! * `GraphRevisionPublish` is a compare-and-swap on the published version:
//!   the expected version must equal the current one, and the proposed
//!   revision must be strictly greater than the current one. Publishing a
//!   revision supersedes only older pending admissions; a pending admission
//!   for a newer revision stays pending.
//! * A phase hint is accepted only for a `General` task on its current
//!   binding, inside its `[observed_at, valid_until)` window and strictly
//!   ahead of the previous observation. Expired/out-of-order updates do not
//!   change the retained hint, task class or rights. There is no API that
//!   gives a hint authority over RT or permissions.
//! * Gang resize requires a matching stop acknowledgement for every removed
//!   member and rejects stale group sync generations. Fixed and RT_STRICT
//!   groups are never resized.
//!
//! # Not modelled (remaining gaps)
//!
//! Authority, supervisor relation, external grants, persistence/recovery
//! and hardware stop proofs remain the trusted owners' responsibility. The
//! creation-key idempotency horizon ends when a closed generation is retired;
//! durable replay across retirement is not provided. Node admission
//! references are validated values, not cryptographic capabilities: a copied
//! valid reference remains valid. The phase-hint TTL and all bounds are model
//! constants only and are not frozen deployment parameters. The published
//! bundle is retained for exact worker admission. Node generation is the
//! admission-ticket serial, not a wire-format field.

pub mod execution;

/// Version of this source-level candidate model.
pub const AGENT_GRAPH_MODEL_VERSION: u16 = 1;

/// Host-model fixed storage bounds. These are not P-F02-01/02/04 values and
/// they are not a deployment limit.
pub const MAX_AGENT_SLOTS: usize = 8;
pub const MAX_TASK_SLOTS: usize = 8;
pub const MAX_BINDING_RECORDS: usize = 16;
pub const MAX_GRAPH_TICKETS: usize = 8;
pub const MAX_PUBLISHED_GRAPHS: usize = 4;
pub const MAX_GRAPH_NODES: usize = 8;
pub const MAX_GRAPH_EDGES: usize = 16;
pub const MAX_GANGS: usize = 4;
pub const MAX_GANG_MEMBERS: usize = 4;

/// Host-model refusal causes. These are not wire error numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentGraphError {
    /// A zero id/generation/tenant, an empty or malformed input, or an
    /// impossible time window.
    Invalid,
    /// The tenant does not own the agent/task/graph or its binding.
    Auth,
    /// Fixed host-model storage is full.
    Capacity,
    /// The named object does not exist in this model.
    NotFound,
    /// A generation, revision or admission belongs to an older epoch.
    Stale,
    /// A duplicate creation payload or conflicting identity claim.
    Conflict,
    /// An agent lifecycle transition is not allowed from the current state.
    Lifecycle,
    /// An agent is no longer Ready to accept a new binding or reference.
    NotReady,
    /// The task already has a current binding.
    AlreadyBound,
    /// There is no outstanding reference to release.
    NoOutstandingReference,
    /// A closing agent still has a live binding or outstanding reference.
    OutstandingReferences,
    /// A binding change with an old binding needs its exact settlement proof.
    SettlementRequired,
    /// A graph must contain at least one node.
    EmptyGraph,
    /// A node id appears twice in one admitted revision.
    DuplicateNode,
    /// An ordered edge appears twice in one admitted revision.
    DuplicateEdge,
    /// An edge names a node that is not in the admitted revision.
    UnknownNode,
    /// The revision contains a cycle (including a self-edge).
    Cycle,
    /// More nodes or edges than this host model can store.
    GraphTooLarge,
    /// The proposed graph revision is not strictly newer.
    VersionNotMonotonic,
    /// The expected graph version does not equal the published one.
    CasConflict,
    /// The admission ticket was already published or superseded.
    AdmissionNotPending,
    /// The hint's validity window has already elapsed.
    HintExpired,
    /// The hint is not strictly newer than the retained observation.
    HintOutOfOrder,
    /// Only General tasks may receive a phase hint.
    HintDenied,
    /// A removed gang member has no exact stop acknowledgement.
    StopRequired,
    /// A stop acknowledgement is for the wrong membership/sync generation,
    /// is duplicated, or names a member that is not being removed.
    InvalidStopAck,
    /// Fixed and RT_STRICT groups cannot be resized in this model.
    FixedGang,
    /// A model counter would overflow.
    GenerationExhausted,
}

/// Caller-supplied tenant. The real protected owner would authenticate this;
/// this model only compares its fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tenant {
    pub principal: u64,
    pub resource_domain: u64,
}

impl Tenant {
    pub const fn is_valid(self) -> bool {
        self.principal != 0 && self.resource_domain != 0
    }
}

/// Agent handle. `aid` is a 1-based host-model slot id. The generation starts
/// at one for a fresh slot and is raised whenever a retired slot is reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentRef {
    pub aid: u64,
    pub generation: u64,
}

/// Stable creation intent. Deduplication is scoped to `(tenant, key)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationIntent {
    pub key: u64,
    pub template: u64,
}

/// Requested lifecycle states. `Active`/`Quiescing` from the design table are
/// intentionally not invented here: this slice only fences the minimal
/// create/close sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentLifecycle {
    Preparing,
    Ready,
    Closing,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentCreate {
    pub agent: AgentRef,
    pub lifecycle: AgentLifecycle,
    pub created: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentView {
    pub agent: AgentRef,
    pub tenant: Tenant,
    pub intent: CreationIntent,
    pub lifecycle: AgentLifecycle,
}

/// Task handle. Its generation is checked before every task operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskRef {
    pub id: u64,
    pub generation: u64,
}

/// Task class. Only `General` can consume a phase hint in this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskClass {
    General,
    RtSoft,
    RtStrict,
}

/// A binding identity is one task generation plus a monotonically minted
/// binding generation. The binding generation is never reused per task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingRef {
    pub task: TaskRef,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingState {
    Active,
    Detached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingView {
    pub binding: BindingRef,
    pub agent: AgentRef,
    pub tenant: Tenant,
    pub state: BindingState,
    pub outstanding_refs: u32,
}

/// Opaque, caller-supplied settlement witness for a binding change. This
/// model checks only that it names the old binding and has a non-zero token;
/// it cannot prove that CPU accounting actually settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettlementProof {
    pub binding: BindingRef,
    pub token: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskView {
    pub task: TaskRef,
    pub tenant: Tenant,
    pub class: TaskClass,
    pub rights: u64,
    pub current_binding: Option<BindingRef>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphNode {
    pub id: u64,
}

/// Directed edge predecessor (`from`) -> dependent (`to`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphEdge {
    pub from: u64,
    pub to: u64,
}

/// Model-minted ticket identity. A caller can construct these fields, but
/// only a tuple matching the stored ticket is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphAdmission {
    pub ticket: u64,
    pub graph: u64,
    pub graph_version: u64,
}

/// Node admission reference. `node_generation` is minted from the ticket
/// serial by this model and is checked together with the graph version,
/// ticket and node id on every use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeAdmissionRef {
    pub ticket: u64,
    pub graph: u64,
    pub graph_version: u64,
    pub node: u64,
    pub node_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeView {
    pub node: NodeAdmissionRef,
    pub published: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphView {
    pub graph: u64,
    pub tenant: Tenant,
    pub version: u64,
    pub node_count: usize,
    pub edge_count: usize,
}

/// Phase carried only as an advisory hint. It grants nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Prefill,
    Decode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhaseHintView {
    pub binding: BindingRef,
    pub phase: Phase,
    pub version: u64,
    pub observed_at: u64,
    pub valid_until: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GangPolicy {
    Resizable,
    Fixed,
    RtStrict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GangRef {
    pub gang: u64,
    pub sync_generation: u64,
}

/// Caller-supplied acknowledgement for one removed member. Membership
/// generation must match the group's pre-resize sync generation. It is a
/// witness input, not a real stop proof checked against hardware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberStopAck {
    pub member: u64,
    pub membership_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GangView {
    pub gang: u64,
    pub tenant: Tenant,
    pub policy: GangPolicy,
    pub sync_generation: u64,
    pub member_count: usize,
    pub members: [u64; MAX_GANG_MEMBERS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TicketState {
    Pending,
    Published,
    Superseded,
}

#[derive(Clone, Copy)]
struct AgentRecord {
    agent: AgentRef,
    tenant: Tenant,
    intent: CreationIntent,
    lifecycle: AgentLifecycle,
}

#[derive(Clone, Copy)]
struct AgentSlot {
    record: Option<AgentRecord>,
    last_generation: u64,
}

#[derive(Clone, Copy)]
struct HintRecord {
    binding: BindingRef,
    phase: Phase,
    version: u64,
    observed_at: u64,
    valid_until: u64,
}

#[derive(Clone, Copy)]
struct TaskRecord {
    task: TaskRef,
    tenant: Tenant,
    class: TaskClass,
    rights: u64,
    current_binding: Option<BindingRef>,
    next_binding_generation: u64,
    hint: Option<HintRecord>,
}

impl TaskRecord {
    fn prepare_binding(&mut self, agent: AgentRef) -> Result<BindingRecord, AgentGraphError> {
        let binding = BindingRef {
            task: self.task,
            generation: self.next_binding_generation,
        };
        self.next_binding_generation = binding
            .generation
            .checked_add(1)
            .ok_or(AgentGraphError::GenerationExhausted)?;
        self.current_binding = Some(binding);
        self.hint = None;
        Ok(BindingRecord {
            binding,
            agent,
            tenant: self.tenant,
            state: BindingState::Active,
            outstanding_refs: 0,
        })
    }
}

#[derive(Clone, Copy)]
struct BindingRecord {
    binding: BindingRef,
    agent: AgentRef,
    tenant: Tenant,
    state: BindingState,
    outstanding_refs: u32,
}

#[derive(Clone, Copy)]
struct GraphTicket {
    ticket: u64,
    graph: u64,
    graph_version: u64,
    tenant: Tenant,
    state: TicketState,
    nodes: [u64; MAX_GRAPH_NODES],
    node_count: usize,
    edge_from: [u64; MAX_GRAPH_EDGES],
    edge_to: [u64; MAX_GRAPH_EDGES],
    edge_count: usize,
}

impl GraphTicket {
    /// Exact comparison digest of the admission payload: ordered node ids
    /// and ordered directed edges. It is a fixed-size snapshot, not a hash,
    /// so two different payloads can never collide into the same key.
    fn same_payload(&self, nodes: &[GraphNode], edges: &[GraphEdge]) -> bool {
        if self.node_count != nodes.len() || self.edge_count != edges.len() {
            return false;
        }
        let mut i = 0;
        while i < nodes.len() {
            if self.nodes[i] != nodes[i].id {
                return false;
            }
            i += 1;
        }
        i = 0;
        while i < edges.len() {
            if self.edge_from[i] != edges[i].from || self.edge_to[i] != edges[i].to {
                return false;
            }
            i += 1;
        }
        true
    }

    fn admission(&self) -> GraphAdmission {
        GraphAdmission {
            ticket: self.ticket,
            graph: self.graph,
            graph_version: self.graph_version,
        }
    }
}

#[derive(Clone, Copy)]
struct GraphRecord {
    graph: u64,
    tenant: Tenant,
    version: u64,
    bundle: u64,
    cpu_claimed: bool,
    node_count: usize,
    edge_count: usize,
}

#[derive(Clone, Copy)]
struct GangRecord {
    gang: u64,
    tenant: Tenant,
    policy: GangPolicy,
    sync_generation: u64,
    members: [u64; MAX_GANG_MEMBERS],
    member_count: usize,
}

/// Fixed owner storage. The execution slice holds references to existing
/// workers, never a second scheduler or private CPU credit.
pub struct AgentGraphModel {
    agents: [AgentSlot; MAX_AGENT_SLOTS],
    tasks: [Option<TaskRecord>; MAX_TASK_SLOTS],
    bindings: [Option<BindingRecord>; MAX_BINDING_RECORDS],
    tickets: [Option<GraphTicket>; MAX_GRAPH_TICKETS],
    graphs: [Option<GraphRecord>; MAX_PUBLISHED_GRAPHS],
    gangs: [Option<GangRecord>; MAX_GANGS],
    next_ticket: u64,
    execution: Option<execution::Run>,
}

impl Default for AgentGraphModel {
    fn default() -> Self {
        Self::new()
    }
}

fn node_position(nodes: &[GraphNode], id: u64) -> Option<usize> {
    let mut i = 0;
    while i < nodes.len() {
        if nodes[i].id == id {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn graph_shape_ok(nodes: &[GraphNode], edges: &[GraphEdge]) -> Result<(), AgentGraphError> {
    if nodes.is_empty() {
        return Err(AgentGraphError::EmptyGraph);
    }
    if nodes.len() > MAX_GRAPH_NODES || edges.len() > MAX_GRAPH_EDGES {
        return Err(AgentGraphError::GraphTooLarge);
    }
    let mut i = 0;
    while i < nodes.len() {
        if nodes[i].id == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let mut j = 0;
        while j < i {
            if nodes[j].id == nodes[i].id {
                return Err(AgentGraphError::DuplicateNode);
            }
            j += 1;
        }
        i += 1;
    }
    i = 0;
    while i < edges.len() {
        let from = node_position(nodes, edges[i].from).ok_or(AgentGraphError::UnknownNode)?;
        let to = node_position(nodes, edges[i].to).ok_or(AgentGraphError::UnknownNode)?;
        if from == to {
            return Err(AgentGraphError::Cycle);
        }
        let mut j = 0;
        while j < i {
            if edges[j].from == edges[i].from && edges[j].to == edges[i].to {
                return Err(AgentGraphError::DuplicateEdge);
            }
            j += 1;
        }
        i += 1;
    }

    // Kahn's bounded pass. Every predecessor is counted once because
    // duplicate edges were rejected above.
    let mut indegree = [0usize; MAX_GRAPH_NODES];
    let mut e = 0;
    while e < edges.len() {
        let to = node_position(nodes, edges[e].to).ok_or(AgentGraphError::UnknownNode)?;
        indegree[to] += 1;
        e += 1;
    }
    let mut done = [false; MAX_GRAPH_NODES];
    let mut processed = 0usize;
    loop {
        let mut next = None;
        let mut n = 0;
        while n < nodes.len() {
            if !done[n] && indegree[n] == 0 {
                next = Some(n);
                break;
            }
            n += 1;
        }
        let Some(n) = next else { break };
        done[n] = true;
        processed += 1;
        let mut k = 0;
        while k < edges.len() {
            if edges[k].from == nodes[n].id {
                let to = node_position(nodes, edges[k].to).ok_or(AgentGraphError::UnknownNode)?;
                indegree[to] = indegree[to].saturating_sub(1);
            }
            k += 1;
        }
    }
    if processed != nodes.len() {
        return Err(AgentGraphError::Cycle);
    }
    Ok(())
}

impl AgentGraphModel {
    pub const fn new() -> Self {
        Self {
            agents: [AgentSlot {
                record: None,
                last_generation: 0,
            }; MAX_AGENT_SLOTS],
            tasks: [None; MAX_TASK_SLOTS],
            bindings: [None; MAX_BINDING_RECORDS],
            tickets: [None; MAX_GRAPH_TICKETS],
            graphs: [None; MAX_PUBLISHED_GRAPHS],
            gangs: [None; MAX_GANGS],
            next_ticket: 0,
            execution: None,
        }
    }

    // ---- Agent identity -------------------------------------------------

    fn agent_index(&self, agent: AgentRef) -> Result<usize, AgentGraphError> {
        if agent.aid == 0 || agent.generation == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let index = (agent.aid - 1) as usize;
        if index >= MAX_AGENT_SLOTS {
            return Err(AgentGraphError::NotFound);
        }
        match self.agents[index].record {
            Some(record) if record.agent.generation == agent.generation => Ok(index),
            _ => Err(AgentGraphError::Stale),
        }
    }

    fn agent_record(&self, agent: AgentRef) -> Result<AgentRecord, AgentGraphError> {
        let index = self.agent_index(agent)?;
        self.agents[index].record.ok_or(AgentGraphError::Stale)
    }

    /// Create an agent or replay an existing creation intent.
    ///
    /// A new agent starts in `Preparing` and is not bindable. An exact retry
    /// always returns the same `AgentRef` and current lifecycle until the
    /// closed generation is retired.
    pub fn create_agent(
        &mut self,
        actor: Tenant,
        intent: CreationIntent,
    ) -> Result<AgentCreate, AgentGraphError> {
        if !actor.is_valid() || intent.key == 0 || intent.template == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < MAX_AGENT_SLOTS {
            if let Some(record) = self.agents[i].record {
                if record.tenant == actor && record.intent.key == intent.key {
                    if record.intent == intent {
                        return Ok(AgentCreate {
                            agent: record.agent,
                            lifecycle: record.lifecycle,
                            created: false,
                        });
                    }
                    return Err(AgentGraphError::Conflict);
                }
            }
            i += 1;
        }
        let mut free = None;
        let mut i = 0;
        while i < MAX_AGENT_SLOTS {
            if self.agents[i].record.is_none() {
                free = Some(i);
                break;
            }
            i += 1;
        }
        let index = free.ok_or(AgentGraphError::Capacity)?;
        let generation = self.agents[index]
            .last_generation
            .checked_add(1)
            .ok_or(AgentGraphError::GenerationExhausted)?;
        let agent = AgentRef {
            aid: index as u64 + 1,
            generation,
        };
        self.agents[index] = AgentSlot {
            record: Some(AgentRecord {
                agent,
                tenant: actor,
                intent,
                lifecycle: AgentLifecycle::Preparing,
            }),
            last_generation: generation,
        };
        Ok(AgentCreate {
            agent,
            lifecycle: AgentLifecycle::Preparing,
            created: true,
        })
    }

    /// Commit preparation. Only `Preparing -> Ready` is accepted.
    pub fn finish_agent_creation(
        &mut self,
        actor: Tenant,
        agent: AgentRef,
    ) -> Result<(), AgentGraphError> {
        let index = self.agent_index(agent)?;
        let mut record = self.agents[index].record.ok_or(AgentGraphError::Stale)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.lifecycle != AgentLifecycle::Preparing {
            return Err(AgentGraphError::Lifecycle);
        }
        record.lifecycle = AgentLifecycle::Ready;
        self.agents[index].record = Some(record);
        Ok(())
    }

    /// Stop new admission. `Preparing` may also be closed for failed creation
    /// cleanup; `Closing` and `Closed` cannot be closed twice.
    pub fn begin_agent_close(
        &mut self,
        actor: Tenant,
        agent: AgentRef,
    ) -> Result<(), AgentGraphError> {
        let index = self.agent_index(agent)?;
        let mut record = self.agents[index].record.ok_or(AgentGraphError::Stale)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if !matches!(
            record.lifecycle,
            AgentLifecycle::Preparing | AgentLifecycle::Ready
        ) {
            return Err(AgentGraphError::Lifecycle);
        }
        record.lifecycle = AgentLifecycle::Closing;
        self.agents[index].record = Some(record);
        Ok(())
    }

    fn agent_has_obligations(&self, agent: AgentRef) -> bool {
        let mut i = 0;
        while i < MAX_BINDING_RECORDS {
            if let Some(record) = self.bindings[i] {
                if record.agent == agent
                    && (record.state == BindingState::Active || record.outstanding_refs != 0)
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// Finish closing only when no live binding or outstanding reference to
    /// this exact agent generation remains. This is not a retired proof.
    pub fn finish_agent_close(
        &mut self,
        actor: Tenant,
        agent: AgentRef,
    ) -> Result<(), AgentGraphError> {
        let index = self.agent_index(agent)?;
        let mut record = self.agents[index].record.ok_or(AgentGraphError::Stale)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.lifecycle != AgentLifecycle::Closing {
            return Err(AgentGraphError::Lifecycle);
        }
        if self.agent_has_obligations(agent) {
            return Err(AgentGraphError::OutstandingReferences);
        }
        record.lifecycle = AgentLifecycle::Closed;
        self.agents[index].record = Some(record);
        Ok(())
    }

    /// Model-only slot release (not an F02 interface). A `Closed` agent with
    /// no obligation can release its slot; a later creation reuses it with a
    /// strictly higher generation, making the old `AgentRef` stale. Creation
    /// key dedupe covers the record lifetime, not retirement.
    pub fn retire_agent(&mut self, actor: Tenant, agent: AgentRef) -> Result<(), AgentGraphError> {
        let index = self.agent_index(agent)?;
        let record = self.agents[index].record.ok_or(AgentGraphError::Stale)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.lifecycle != AgentLifecycle::Closed {
            return Err(AgentGraphError::Lifecycle);
        }
        if self.agent_has_obligations(agent) {
            return Err(AgentGraphError::OutstandingReferences);
        }
        self.agents[index].record = None;
        Ok(())
    }

    pub fn agent_view(&self, actor: Tenant, agent: AgentRef) -> Result<AgentView, AgentGraphError> {
        let record = self.agent_record(agent)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        Ok(AgentView {
            agent: record.agent,
            tenant: record.tenant,
            intent: record.intent,
            lifecycle: record.lifecycle,
        })
    }

    // ---- Tasks and bindings --------------------------------------------

    fn task_index(&self, task: TaskRef) -> Result<usize, AgentGraphError> {
        if task.id == 0 || task.generation == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < MAX_TASK_SLOTS {
            if let Some(record) = self.tasks[i] {
                if record.task.id == task.id {
                    return if record.task.generation == task.generation {
                        Ok(i)
                    } else {
                        Err(AgentGraphError::Stale)
                    };
                }
            }
            i += 1;
        }
        Err(AgentGraphError::NotFound)
    }

    fn task_record(&self, task: TaskRef) -> Result<TaskRecord, AgentGraphError> {
        let index = self.task_index(task)?;
        self.tasks[index].ok_or(AgentGraphError::NotFound)
    }

    fn binding_index(&self, binding: BindingRef) -> Result<usize, AgentGraphError> {
        let mut i = 0;
        while i < MAX_BINDING_RECORDS {
            if let Some(record) = self.bindings[i] {
                if record.binding == binding {
                    return Ok(i);
                }
            }
            i += 1;
        }
        Err(AgentGraphError::NotFound)
    }

    fn free_binding_slot(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAX_BINDING_RECORDS {
            if self.bindings[i].is_none() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Register ownership of an existing TaskRef for this model. A task id
    /// cannot be registered twice; its generation is part of the handle.
    pub fn register_task(
        &mut self,
        actor: Tenant,
        task: TaskRef,
        class: TaskClass,
        rights: u64,
    ) -> Result<(), AgentGraphError> {
        if !actor.is_valid() || task.id == 0 || task.generation == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < MAX_TASK_SLOTS {
            if let Some(record) = self.tasks[i] {
                if record.task.id == task.id {
                    return Err(AgentGraphError::Conflict);
                }
            }
            i += 1;
        }
        let mut free = None;
        let mut i = 0;
        while i < MAX_TASK_SLOTS {
            if self.tasks[i].is_none() {
                free = Some(i);
                break;
            }
            i += 1;
        }
        let index = free.ok_or(AgentGraphError::Capacity)?;
        self.tasks[index] = Some(TaskRecord {
            task,
            tenant: actor,
            class,
            rights,
            current_binding: None,
            next_binding_generation: 1,
            hint: None,
        });
        Ok(())
    }

    pub fn task_view(&self, actor: Tenant, task: TaskRef) -> Result<TaskView, AgentGraphError> {
        let record = self.task_record(task)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        Ok(TaskView {
            task: record.task,
            tenant: record.tenant,
            class: record.class,
            rights: record.rights,
            current_binding: record.current_binding,
        })
    }

    fn install_binding(
        &mut self,
        task_index: usize,
        agent: AgentRef,
    ) -> Result<BindingRef, AgentGraphError> {
        let index = self.free_binding_slot().ok_or(AgentGraphError::Capacity)?;
        let task = self.tasks[task_index]
            .as_mut()
            .ok_or(AgentGraphError::NotFound)?;
        let record = task.prepare_binding(agent)?;
        self.bindings[index] = Some(record);
        Ok(record.binding)
    }

    /// Bind an agent to an unbound task. The agent must be `Ready` and the
    /// task must belong to the same tenant. A task has one current binding.
    pub fn bind_agent(
        &mut self,
        actor: Tenant,
        agent: AgentRef,
        task: TaskRef,
    ) -> Result<BindingRef, AgentGraphError> {
        if !actor.is_valid() {
            return Err(AgentGraphError::Invalid);
        }
        let agent_record = self.agent_record(agent)?;
        if agent_record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        let task_index = self.task_index(task)?;
        let task_record = self.task_record(task)?;
        if task_record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if task_record.current_binding.is_some() {
            return Err(AgentGraphError::AlreadyBound);
        }
        if agent_record.lifecycle != AgentLifecycle::Ready {
            return Err(AgentGraphError::NotReady);
        }
        if self
            .execution
            .as_ref()
            .is_some_and(|run| run.agent() == agent)
        {
            return Err(AgentGraphError::OutstandingReferences);
        }
        self.install_binding(task_index, agent)
    }

    /// Compare the expected binding with the task's current binding, check the
    /// settlement proof for an old binding, then replace or clear it. The old
    /// binding is detached but retained (with its outstanding reference count).
    pub fn change_binding(
        &mut self,
        actor: Tenant,
        task: TaskRef,
        expected: Option<BindingRef>,
        new_agent: Option<AgentRef>,
        settlement: Option<SettlementProof>,
    ) -> Result<Option<BindingRef>, AgentGraphError> {
        if !actor.is_valid() {
            return Err(AgentGraphError::Invalid);
        }
        let task_index = self.task_index(task)?;
        let record = self.task_record(task)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.current_binding != expected {
            return Err(AgentGraphError::Stale);
        }
        if expected.is_none() && new_agent.is_none() {
            return Err(AgentGraphError::Invalid);
        }
        if let Some(old) = expected {
            if self.execution.as_ref().is_some_and(|run| run.owns(old)) {
                return Err(AgentGraphError::OutstandingReferences);
            }
            let proof = settlement.ok_or(AgentGraphError::SettlementRequired)?;
            if proof.token == 0 || proof.binding != old {
                return Err(AgentGraphError::SettlementRequired);
            }
            let old_index = self
                .binding_index(old)
                .map_err(|_| AgentGraphError::Stale)?;
            let old_record = self.bindings[old_index].ok_or(AgentGraphError::Stale)?;
            if old_record.state != BindingState::Active {
                return Err(AgentGraphError::Stale);
            }
        }
        if let Some(agent) = new_agent {
            let agent_record = self.agent_record(agent)?;
            if agent_record.tenant != actor {
                return Err(AgentGraphError::Auth);
            }
            if agent_record.lifecycle != AgentLifecycle::Ready {
                return Err(AgentGraphError::NotReady);
            }
            if self
                .execution
                .as_ref()
                .is_some_and(|run| run.agent() == agent)
            {
                return Err(AgentGraphError::OutstandingReferences);
            }
            if self.free_binding_slot().is_none() {
                return Err(AgentGraphError::Capacity);
            }
            if self.tasks[task_index].map_or(true, |task| task.next_binding_generation == u64::MAX)
            {
                return Err(AgentGraphError::GenerationExhausted);
            }
        }
        if let Some(old) = expected {
            let index = self
                .binding_index(old)
                .map_err(|_| AgentGraphError::Stale)?;
            if let Some(binding) = self.bindings[index].as_mut() {
                binding.state = BindingState::Detached;
            }
        }
        if let Some(agent) = new_agent {
            return Ok(Some(self.install_binding(task_index, agent)?));
        }
        let mutable = self.tasks[task_index]
            .as_mut()
            .ok_or(AgentGraphError::NotFound)?;
        mutable.current_binding = None;
        mutable.hint = None;
        Ok(None)
    }

    fn active_binding_indices(
        &self,
        actor: Tenant,
        binding: BindingRef,
    ) -> Result<(usize, usize), AgentGraphError> {
        let task_index = self.task_index(binding.task)?;
        let record = self.task_record(binding.task)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.current_binding != Some(binding) {
            return Err(AgentGraphError::Stale);
        }
        let binding_index = self.binding_index(binding)?;
        let binding_record = self.bindings[binding_index].ok_or(AgentGraphError::Stale)?;
        if binding_record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if binding_record.state != BindingState::Active {
            return Err(AgentGraphError::Stale);
        }
        let agent_record = self.agent_record(binding_record.agent)?;
        if agent_record.lifecycle != AgentLifecycle::Ready {
            return Err(AgentGraphError::NotReady);
        }
        Ok((task_index, binding_index))
    }

    /// Acquire a reference to the current active binding. This is the model's
    /// stand-in for work that was accepted before a later unbind; it keeps the
    /// old binding record alive until every reference is released.
    pub fn acquire_binding_ref(
        &mut self,
        actor: Tenant,
        binding: BindingRef,
    ) -> Result<u32, AgentGraphError> {
        let (_, binding_index) = self.active_binding_indices(actor, binding)?;
        let record = self.bindings[binding_index]
            .as_mut()
            .ok_or(AgentGraphError::Stale)?;
        record.outstanding_refs = record
            .outstanding_refs
            .checked_add(1)
            .ok_or(AgentGraphError::Capacity)?;
        Ok(record.outstanding_refs)
    }

    /// Release an exact historical reference. This intentionally works on a
    /// detached binding: those are the unfinished references that must be
    /// retained after an unbind/change. A new-generation acquire is stale.
    pub fn release_binding_ref(
        &mut self,
        actor: Tenant,
        binding: BindingRef,
    ) -> Result<u32, AgentGraphError> {
        let index = self.binding_index(binding)?;
        let record = self.bindings[index].ok_or(AgentGraphError::NotFound)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.outstanding_refs == 0 {
            return Err(AgentGraphError::NoOutstandingReference);
        }
        let mutable = self.bindings[index]
            .as_mut()
            .ok_or(AgentGraphError::NotFound)?;
        mutable.outstanding_refs -= 1;
        Ok(mutable.outstanding_refs)
    }

    pub fn binding_view(
        &self,
        actor: Tenant,
        binding: BindingRef,
    ) -> Result<BindingView, AgentGraphError> {
        let index = self.binding_index(binding)?;
        let record = self.bindings[index].ok_or(AgentGraphError::NotFound)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        Ok(BindingView {
            binding: record.binding,
            agent: record.agent,
            tenant: record.tenant,
            state: record.state,
            outstanding_refs: record.outstanding_refs,
        })
    }

    // ---- Phase hints ---------------------------------------------------

    /// Advisory phase hint for the current binding of a General task. RT
    /// classes are refused; no hint path exists that can alter class/rights.
    pub fn update_phase_hint(
        &mut self,
        actor: Tenant,
        binding: BindingRef,
        phase: Phase,
        observed_at: u64,
        valid_until: u64,
        now: u64,
    ) -> Result<u64, AgentGraphError> {
        if !actor.is_valid() {
            return Err(AgentGraphError::Invalid);
        }
        if valid_until <= observed_at || observed_at > now {
            return Err(AgentGraphError::Invalid);
        }
        if now >= valid_until {
            return Err(AgentGraphError::HintExpired);
        }
        let (task_index, _) = self.active_binding_indices(actor, binding)?;
        let task = self.tasks[task_index].ok_or(AgentGraphError::NotFound)?;
        if task.class != TaskClass::General {
            return Err(AgentGraphError::HintDenied);
        }
        let next_version = match task.hint {
            Some(hint) => {
                if observed_at <= hint.observed_at {
                    return Err(AgentGraphError::HintOutOfOrder);
                }
                hint.version
                    .checked_add(1)
                    .ok_or(AgentGraphError::GenerationExhausted)?
            }
            None => 1,
        };
        let mutable = self.tasks[task_index]
            .as_mut()
            .ok_or(AgentGraphError::NotFound)?;
        mutable.hint = Some(HintRecord {
            binding,
            phase,
            version: next_version,
            observed_at,
            valid_until,
        });
        Ok(next_version)
    }

    /// Current advisory hint, or `None` when absent, detached or outside its
    /// `[observed_at, valid_until)` window. It never returns an authority.
    pub fn phase_hint(
        &self,
        actor: Tenant,
        task: TaskRef,
        now: u64,
    ) -> Result<Option<PhaseHintView>, AgentGraphError> {
        let record = self.task_record(task)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if record.class != TaskClass::General {
            return Ok(None);
        }
        let Some(hint) = record.hint else {
            return Ok(None);
        };
        if record.current_binding != Some(hint.binding) {
            return Ok(None);
        }
        if now < hint.observed_at || now >= hint.valid_until {
            return Ok(None);
        }
        Ok(Some(PhaseHintView {
            binding: hint.binding,
            phase: hint.phase,
            version: hint.version,
            observed_at: hint.observed_at,
            valid_until: hint.valid_until,
        }))
    }

    // ---- Bounded graph admission / revision publication ----------------

    fn ticket_index(&self, ticket: u64) -> Result<usize, AgentGraphError> {
        if ticket == 0 {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < MAX_GRAPH_TICKETS {
            if let Some(record) = self.tickets[i] {
                if record.ticket == ticket {
                    return Ok(i);
                }
            }
            i += 1;
        }
        Err(AgentGraphError::NotFound)
    }

    fn graph_index(&self, graph: u64) -> Option<usize> {
        let mut i = 0;
        while i < MAX_PUBLISHED_GRAPHS {
            if let Some(record) = self.graphs[i] {
                if record.graph == graph {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    fn graph_owner(&self, graph: u64) -> Option<Tenant> {
        if let Some(index) = self.graph_index(graph) {
            return self.graphs[index].map(|record| record.tenant);
        }
        let mut i = 0;
        while i < MAX_GRAPH_TICKETS {
            if let Some(record) = self.tickets[i] {
                if record.graph == graph {
                    return Some(record.tenant);
                }
            }
            i += 1;
        }
        None
    }

    /// Admit a bounded immutable graph revision and mint node admission
    /// references for it. Only the ticket is created here; a matching
    /// `publish_graph` CAS exposes the revision.
    ///
    /// A retry for the same pending `(graph, graph_version)` with the same
    /// ordered nodes and edges returns the original [`GraphAdmission`]
    /// without allocating another ticket. A different payload for that key
    /// is `Conflict`. A version at or below the published one is still
    /// refused as `VersionNotMonotonic`.
    pub fn admit_graph(
        &mut self,
        actor: Tenant,
        graph: u64,
        graph_version: u64,
        nodes: &[GraphNode],
        edges: &[GraphEdge],
    ) -> Result<GraphAdmission, AgentGraphError> {
        if !actor.is_valid() || graph == 0 || graph_version == 0 {
            return Err(AgentGraphError::Invalid);
        }
        if let Some(owner) = self.graph_owner(graph) {
            if owner != actor {
                return Err(AgentGraphError::Auth);
            }
        }
        if let Some(index) = self.graph_index(graph) {
            if let Some(record) = self.graphs[index] {
                if graph_version <= record.version {
                    return Err(AgentGraphError::VersionNotMonotonic);
                }
            }
        }
        // One pending admission per (graph, graph_version): the retained
        // payload is the exact digest. The same payload reuses the same
        // ticket; a different payload for that key is refused instead of
        // minting a second candidate. Published versions were already
        // refused by the monotonic check above.
        let mut pending = None;
        let mut i = 0;
        while i < MAX_GRAPH_TICKETS {
            if let Some(ticket) = self.tickets[i] {
                if ticket.tenant == actor
                    && ticket.state == TicketState::Pending
                    && ticket.graph == graph
                    && ticket.graph_version == graph_version
                {
                    pending = Some(ticket);
                    break;
                }
            }
            i += 1;
        }
        if let Some(ticket) = pending {
            if ticket.same_payload(nodes, edges) {
                return Ok(ticket.admission());
            }
            return Err(AgentGraphError::Conflict);
        }
        graph_shape_ok(nodes, edges)?;
        let mut free = None;
        i = 0;
        while i < MAX_GRAPH_TICKETS {
            if self.tickets[i].is_none() {
                free = Some(i);
                break;
            }
            i += 1;
        }
        let index = free.ok_or(AgentGraphError::Capacity)?;
        let ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or(AgentGraphError::GenerationExhausted)?;
        let mut ids = [0u64; MAX_GRAPH_NODES];
        let mut n = 0;
        while n < nodes.len() {
            ids[n] = nodes[n].id;
            n += 1;
        }
        let mut edge_from = [0u64; MAX_GRAPH_EDGES];
        let mut edge_to = [0u64; MAX_GRAPH_EDGES];
        let mut e = 0;
        while e < edges.len() {
            edge_from[e] = edges[e].from;
            edge_to[e] = edges[e].to;
            e += 1;
        }
        self.next_ticket = ticket;
        self.tickets[index] = Some(GraphTicket {
            ticket,
            graph,
            graph_version,
            tenant: actor,
            state: TicketState::Pending,
            nodes: ids,
            node_count: nodes.len(),
            edge_from,
            edge_to,
            edge_count: edges.len(),
        });
        Ok(GraphAdmission {
            ticket,
            graph,
            graph_version,
        })
    }

    /// Mint a node admission reference from an existing ticket. A node not in
    /// that ticket, another tenant or a mismatched ticket is rejected.
    pub fn admitted_node_ref(
        &self,
        actor: Tenant,
        admission: GraphAdmission,
        node: u64,
    ) -> Result<NodeAdmissionRef, AgentGraphError> {
        let index = self.ticket_index(admission.ticket)?;
        let ticket = self.tickets[index].ok_or(AgentGraphError::NotFound)?;
        if ticket.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if ticket.graph != admission.graph || ticket.graph_version != admission.graph_version {
            return Err(AgentGraphError::Stale);
        }
        if ticket.state == TicketState::Superseded {
            return Err(AgentGraphError::Stale);
        }
        let mut found = false;
        let mut i = 0;
        while i < ticket.node_count {
            if ticket.nodes[i] == node {
                found = true;
                break;
            }
            i += 1;
        }
        if !found {
            return Err(AgentGraphError::NotFound);
        }
        Ok(NodeAdmissionRef {
            ticket: ticket.ticket,
            graph: ticket.graph,
            graph_version: ticket.graph_version,
            node,
            node_generation: ticket.ticket,
        })
    }

    /// Recheck a node admission tuple against the stored ticket. A bare node
    /// id is not accepted: the graph version, ticket and minted node
    /// generation must all match, and a superseded ticket is stale.
    pub fn validate_node_ref(
        &self,
        actor: Tenant,
        node: NodeAdmissionRef,
    ) -> Result<NodeView, AgentGraphError> {
        let index = self.ticket_index(node.ticket)?;
        let ticket = self.tickets[index].ok_or(AgentGraphError::NotFound)?;
        if ticket.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if ticket.state == TicketState::Superseded {
            return Err(AgentGraphError::Stale);
        }
        if ticket.graph != node.graph
            || ticket.graph_version != node.graph_version
            || ticket.ticket != node.node_generation
        {
            return Err(AgentGraphError::Stale);
        }
        let mut found = false;
        let mut i = 0;
        while i < ticket.node_count {
            if ticket.nodes[i] == node.node {
                found = true;
                break;
            }
            i += 1;
        }
        if !found {
            return Err(AgentGraphError::NotFound);
        }
        Ok(NodeView {
            node,
            published: ticket.state == TicketState::Published,
        })
    }

    /// Publish an admitted ticket with compare-and-swap on the currently
    /// published version. The proposed version must be strictly greater.
    /// Any other pending ticket for this graph at or below the winner is
    /// superseded; a pending ticket for a newer revision stays pending.
    pub fn publish_graph(
        &mut self,
        actor: Tenant,
        graph: u64,
        expected_version: u64,
        admission: GraphAdmission,
        bundle: u64,
    ) -> Result<GraphView, AgentGraphError> {
        if !actor.is_valid() || graph == 0 || bundle == 0 {
            return Err(AgentGraphError::Invalid);
        }
        if let Some(owner) = self.graph_owner(graph) {
            if owner != actor {
                return Err(AgentGraphError::Auth);
            }
        }
        let ticket_index = self.ticket_index(admission.ticket)?;
        let ticket = self.tickets[ticket_index].ok_or(AgentGraphError::NotFound)?;
        if ticket.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if ticket.graph != graph || admission.graph != graph {
            return Err(AgentGraphError::Stale);
        }
        if ticket.graph_version != admission.graph_version {
            return Err(AgentGraphError::Stale);
        }
        let current = match self.graph_index(graph) {
            Some(index) => self.graphs[index].map_or(0, |record| record.version),
            None => 0,
        };
        if expected_version != current {
            return Err(AgentGraphError::CasConflict);
        }
        if self
            .execution
            .as_ref()
            .is_some_and(|run| run.graph() == graph)
        {
            return Err(AgentGraphError::OutstandingReferences);
        }
        match ticket.state {
            TicketState::Pending => {}
            TicketState::Superseded => return Err(AgentGraphError::Stale),
            TicketState::Published => return Err(AgentGraphError::AdmissionNotPending),
        }
        if ticket.graph_version <= current {
            return Err(AgentGraphError::VersionNotMonotonic);
        }
        let target = match self.graph_index(graph) {
            Some(index) => index,
            None => {
                let mut free = None;
                let mut i = 0;
                while i < MAX_PUBLISHED_GRAPHS {
                    if self.graphs[i].is_none() {
                        free = Some(i);
                        break;
                    }
                    i += 1;
                }
                free.ok_or(AgentGraphError::Capacity)?
            }
        };
        let view = GraphView {
            graph,
            tenant: actor,
            version: ticket.graph_version,
            node_count: ticket.node_count,
            edge_count: ticket.edge_count,
        };
        self.graphs[target] = Some(GraphRecord {
            graph,
            tenant: actor,
            version: ticket.graph_version,
            bundle,
            cpu_claimed: false,
            node_count: ticket.node_count,
            edge_count: ticket.edge_count,
        });
        self.tickets[ticket_index]
            .as_mut()
            .ok_or(AgentGraphError::NotFound)?
            .state = TicketState::Published;
        let mut i = 0;
        while i < MAX_GRAPH_TICKETS {
            if i != ticket_index {
                if let Some(other) = self.tickets[i].as_mut() {
                    if other.graph == graph
                        && other.state == TicketState::Pending
                        && other.graph_version <= ticket.graph_version
                    {
                        other.state = TicketState::Superseded;
                    }
                }
            }
            i += 1;
        }
        Ok(view)
    }

    pub fn graph_view(&self, actor: Tenant, graph: u64) -> Result<GraphView, AgentGraphError> {
        let index = self.graph_index(graph).ok_or(AgentGraphError::NotFound)?;
        let record = self.graphs[index].ok_or(AgentGraphError::NotFound)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        Ok(GraphView {
            graph: record.graph,
            tenant: record.tenant,
            version: record.version,
            node_count: record.node_count,
            edge_count: record.edge_count,
        })
    }

    // ---- Minimal gang membership model ---------------------------------

    fn gang_record(&self, gang: u64) -> Option<GangRecord> {
        let mut i = 0;
        while i < MAX_GANGS {
            if let Some(record) = self.gangs[i] {
                if record.gang == gang {
                    return Some(record);
                }
            }
            i += 1;
        }
        None
    }

    /// Register a fixed membership group. Initial `sync_generation` is one.
    pub fn register_gang(
        &mut self,
        actor: Tenant,
        gang: u64,
        policy: GangPolicy,
        members: &[u64],
    ) -> Result<GangRef, AgentGraphError> {
        if !actor.is_valid() || gang == 0 || members.is_empty() || members.len() > MAX_GANG_MEMBERS
        {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < members.len() {
            if members[i] == 0 {
                return Err(AgentGraphError::Invalid);
            }
            let mut j = 0;
            while j < i {
                if members[j] == members[i] {
                    return Err(AgentGraphError::Invalid);
                }
                j += 1;
            }
            i += 1;
        }
        if self.gang_record(gang).is_some() {
            return Err(AgentGraphError::Conflict);
        }
        let mut free = None;
        let mut i = 0;
        while i < MAX_GANGS {
            if self.gangs[i].is_none() {
                free = Some(i);
                break;
            }
            i += 1;
        }
        let index = free.ok_or(AgentGraphError::Capacity)?;
        let mut ids = [0u64; MAX_GANG_MEMBERS];
        let mut n = 0;
        while n < members.len() {
            ids[n] = members[n];
            n += 1;
        }
        self.gangs[index] = Some(GangRecord {
            gang,
            tenant: actor,
            policy,
            sync_generation: 1,
            members: ids,
            member_count: members.len(),
        });
        Ok(GangRef {
            gang,
            sync_generation: 1,
        })
    }

    pub fn gang_view(&self, actor: Tenant, gang: u64) -> Result<GangView, AgentGraphError> {
        let record = self.gang_record(gang).ok_or(AgentGraphError::NotFound)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        Ok(GangView {
            gang: record.gang,
            tenant: record.tenant,
            policy: record.policy,
            sync_generation: record.sync_generation,
            member_count: record.member_count,
            members: record.members,
        })
    }

    fn member_present(members: &[u64], member: u64) -> bool {
        let mut i = 0;
        while i < members.len() {
            if members[i] == member {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Resize a resizable group. Every old member absent from `new_members`
    /// must have exactly one `MemberStopAck` for the old sync generation; on
    /// any missing/invalid ack the group stays at the old generation. No
    /// budget or real stop proof exists in this model.
    pub fn resize_gang(
        &mut self,
        actor: Tenant,
        current: GangRef,
        new_members: &[u64],
        stop_acks: &[MemberStopAck],
    ) -> Result<GangRef, AgentGraphError> {
        if !actor.is_valid() {
            return Err(AgentGraphError::Invalid);
        }
        let record = self
            .gang_record(current.gang)
            .ok_or(AgentGraphError::NotFound)?;
        if record.tenant != actor {
            return Err(AgentGraphError::Auth);
        }
        if current.sync_generation != record.sync_generation {
            return Err(AgentGraphError::CasConflict);
        }
        if record.policy != GangPolicy::Resizable {
            return Err(AgentGraphError::FixedGang);
        }
        if new_members.is_empty() || new_members.len() > MAX_GANG_MEMBERS {
            return Err(AgentGraphError::Invalid);
        }
        let mut i = 0;
        while i < new_members.len() {
            if new_members[i] == 0 {
                return Err(AgentGraphError::Invalid);
            }
            let mut j = 0;
            while j < i {
                if new_members[j] == new_members[i] {
                    return Err(AgentGraphError::Invalid);
                }
                j += 1;
            }
            i += 1;
        }
        let old = &record.members[..record.member_count];
        let mut a = 0;
        while a < stop_acks.len() {
            let ack = stop_acks[a];
            if ack.member == 0
                || !Self::member_present(old, ack.member)
                || Self::member_present(new_members, ack.member)
                || ack.membership_generation != record.sync_generation
            {
                return Err(AgentGraphError::InvalidStopAck);
            }
            let mut b = 0;
            while b < a {
                if stop_acks[b].member == ack.member {
                    return Err(AgentGraphError::InvalidStopAck);
                }
                b += 1;
            }
            a += 1;
        }
        let mut removed_count = 0usize;
        i = 0;
        while i < old.len() {
            if !Self::member_present(new_members, old[i]) {
                removed_count += 1;
                let mut found = false;
                let mut j = 0;
                while j < stop_acks.len() {
                    if stop_acks[j].member == old[i] {
                        found = true;
                    }
                    j += 1;
                }
                if !found {
                    return Err(AgentGraphError::StopRequired);
                }
            }
            i += 1;
        }
        if stop_acks.len() != removed_count {
            return Err(AgentGraphError::InvalidStopAck);
        }
        let next_sync = record
            .sync_generation
            .checked_add(1)
            .ok_or(AgentGraphError::GenerationExhausted)?;
        let mut ids = [0u64; MAX_GANG_MEMBERS];
        let mut n = 0;
        while n < new_members.len() {
            ids[n] = new_members[n];
            n += 1;
        }
        let mut index = 0;
        while index < MAX_GANGS {
            if let Some(slot) = self.gangs[index].as_mut() {
                if slot.gang == current.gang {
                    slot.members = ids;
                    slot.member_count = new_members.len();
                    slot.sync_generation = next_sync;
                    break;
                }
            }
            index += 1;
        }
        Ok(GangRef {
            gang: current.gang,
            sync_generation: next_sync,
        })
    }
}
