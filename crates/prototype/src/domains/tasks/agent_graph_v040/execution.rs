//! Explicitly supervised, fixed CPU graph workers. All scheduling actions
//! use the same scheduler and dispatch gate as ordinary GENERAL tasks.
use super::*;
use crate::domains::{
    Error, ObjectKey,
    tasks::{
        BusinessReceipt, CompletionReceipt, CompletionSupply, CompletionTurn, RunState, Scheduler,
        SpawnAdmission, SpawnRequest, SpawnState,
        compute_result_v040::{
            Caller, CommitOutcome, CommitValue, ComputeResultModel, NodeRef, NodeTicket,
            TerminalKind,
        },
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuGraphGrant {
    pub actor: Tenant,
    pub group: ObjectKey,
    pub agent: AgentRef,
    pub admission: GraphAdmission,
    pub bundle: u64,
    pub authority_generation: u64,
    pub budget_generation: u64,
    pub parallelism: usize,
    pub deadline_ns: u64,
}

/// Only explicitly delegated children may be removed at graph close. The
/// admission owner's receipts remain authoritative for creation and occupancy.
struct Children {
    requests: [SpawnRequest; MAX_GRAPH_NODES],
    detached: u8,
    released: u8,
}

fn created(admission: &SpawnAdmission, request: SpawnRequest) -> Result<ObjectKey, Error> {
    if admission.request(request.caller, request.request_id)? != request {
        return Err(Error::Conflict);
    }
    match admission.query(request.caller, request.request_id)? {
        SpawnState::Created(key) => Ok(key),
        SpawnState::Queued | SpawnState::Unknown => Err(Error::Busy),
        SpawnState::Cancelled | SpawnState::Failed(_) => Err(Error::Stale),
    }
}

pub(super) struct Run {
    grant: CpuGraphGrant,
    bindings: [BindingRef; MAX_GRAPH_NODES],
    count: usize,
    nodes: [u64; MAX_GRAPH_NODES],
    predecessors: [u8; MAX_GRAPH_NODES],
    issued: u8,
    children: Option<Children>,
    results: ComputeResultModel,
    values: [Option<u64>; MAX_GRAPH_NODES],
}
impl Run {
    pub(super) fn owns(&self, binding: BindingRef) -> bool {
        self.bindings[..self.count].contains(&binding)
    }
    pub(super) fn agent(&self) -> AgentRef {
        self.grant.agent
    }
    pub(super) fn graph(&self) -> u64 {
        self.grant.admission.graph
    }
}

/// Supplied by the context owner after a paired dispatch. A returned error
/// is explicit. An unknown result or stop must retain custody with the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuCompletion {
    pub supply: CompletionSupply,
    pub turn: CompletionTurn,
    pub execution_cpu: usize,
    pub business: BusinessReceipt,
    pub completion: CompletionReceipt,
    /// Inline immutable scalar on success, None for a failed worker.
    pub result: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuNode {
    pub terminal: Option<TerminalKind>,
    pub result_version: u64,
    pub value: Option<u64>,
    pub physical_stop: bool,
    pub delivered: bool,
}

impl CpuGraphGrant {
    fn caller(self) -> Caller {
        Caller {
            principal: self.actor.principal,
            auth_generation: self.authority_generation,
        }
    }
}

fn key(binding: BindingRef) -> ObjectKey {
    ObjectKey {
        id: binding.task.id,
        generation: binding.task.generation,
    }
}

impl Run {
    fn ticket(&self, index: usize) -> NodeTicket {
        NodeTicket {
            node: NodeRef {
                graph: self.graph(),
                node: self.nodes[index],
            },
            node_generation: self.grant.admission.ticket,
        }
    }

    fn node(&self, id: u64) -> Result<usize, Error> {
        self.nodes[..self.count]
            .iter()
            .position(|&n| n == id)
            .ok_or(Error::Stale)
    }

    fn view(&self, index: usize) -> Result<CpuNode, Error> {
        let node = self
            .results
            .node_view(self.grant.caller(), self.ticket(index))
            .map_err(|_| Error::Stale)?;
        Ok(CpuNode {
            terminal: node.terminal,
            result_version: node.result_version,
            value: self.values[index],
            physical_stop: node.physical_stop,
            delivered: node.delivered,
        })
    }
}

impl AgentGraphModel {
    fn run_mut(&mut self, grant: CpuGraphGrant) -> Result<&mut Run, Error> {
        self.execution
            .as_mut()
            .filter(|run| run.grant == grant)
            .ok_or(Error::Stale)
    }

    /// Adopt only ordinary children created by this exact caller. The owner
    /// holds both gates and authorizes the delegation of cleanup responsibility.
    /// A graph over borrowed workers cannot acquire that authority on retry.
    pub fn activate_spawned_cpu_graph(
        &mut self,
        scheduler: &Scheduler,
        admission: &SpawnAdmission,
        grant: CpuGraphGrant,
        requests: &[SpawnRequest],
        authorize: impl FnOnce(&CpuGraphGrant, &[BindingRef], &[SpawnRequest]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if requests.is_empty() || requests.len() > MAX_GRAPH_NODES {
            return Err(Error::Format);
        }
        if let Some(run) = &self.execution {
            if run.grant == grant
                && run
                    .children
                    .as_ref()
                    .is_some_and(|children| &children.requests[..run.count] == requests)
            {
                return Ok(());
            }
            return Err(Error::Busy);
        }
        let mut workers = [TaskRef {
            id: 0,
            generation: 0,
        }; MAX_GRAPH_NODES];
        for (i, &request) in requests.iter().enumerate() {
            if request.group != grant.group
                || request.recovery
                || request.caller != requests[0].caller
            {
                return Err(Error::Auth);
            }
            let child = created(admission, request)?;
            workers[i] = TaskRef {
                id: child.id,
                generation: child.generation,
            };
        }
        let mut children = Children {
            requests: [requests[0]; MAX_GRAPH_NODES],
            detached: 0,
            released: 0,
        };
        children.requests[..requests.len()].copy_from_slice(requests);
        self.activate_cpu_graph(
            scheduler,
            grant,
            &workers[..requests.len()],
            |grant, bindings| authorize(grant, bindings, requests),
        )?;
        self.run_mut(grant)?.children = Some(children);
        Ok(())
    }

    /// Commit PREPARING -> READY, ordered bindings and the graph together.
    /// Workers must already be registered, admitted and parked by their owner.
    /// The caller holds the scheduler and graph gate together. It must check
    /// current authority, budget generation, and permitted width in authorize.
    /// A refused request never consumes the publication or queues a worker.
    pub fn activate_cpu_graph(
        &mut self,
        scheduler: &Scheduler,
        grant: CpuGraphGrant,
        workers: &[TaskRef],
        authorize: impl FnOnce(&CpuGraphGrant, &[BindingRef]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if let Some(run) = &self.execution {
            if run.grant == grant
                && run.bindings[..run.count]
                    .iter()
                    .map(|binding| binding.task)
                    .eq(workers.iter().copied())
            {
                return Ok(());
            }
            return Err(Error::Busy);
        }
        let count = workers.len();
        if count == 0
            || count > MAX_GRAPH_NODES
            || !(1..=count).contains(&grant.parallelism)
            || grant.authority_generation == 0
            || grant.budget_generation == 0
        {
            return Err(Error::Format);
        }
        if scheduler.last_now_ns() >= grant.deadline_ns {
            return Err(Error::Expired);
        }
        let index = self
            .graph_index(grant.admission.graph)
            .ok_or(Error::Stale)?;
        let graph = self.graphs[index].ok_or(Error::Stale)?;
        let slot = self
            .ticket_index(grant.admission.ticket)
            .map_err(|_| Error::Stale)?;
        let published = self.tickets[slot].ok_or(Error::Stale)?;
        if graph.cpu_claimed
            || graph.tenant != grant.actor
            || graph.bundle != grant.bundle
            || graph.version != grant.admission.graph_version
            || published.tenant != grant.actor
            || published.state != TicketState::Published
            || published.admission() != grant.admission
            || count != published.node_count
        {
            return Err(Error::Stale);
        }
        let ai = self.agent_index(grant.agent).map_err(|_| Error::Stale)?;
        let mut agent = self.agents[ai].record.ok_or(Error::Stale)?;
        if agent.tenant != grant.actor || agent.lifecycle != AgentLifecycle::Preparing {
            return Err(Error::Auth);
        }
        let mut run = Run {
            grant,
            bindings: [BindingRef {
                task: workers[0],
                generation: 0,
            }; MAX_GRAPH_NODES],
            count,
            nodes: published.nodes,
            predecessors: [0; MAX_GRAPH_NODES],
            issued: 0,
            children: None,
            results: ComputeResultModel::new(),
            values: [None; MAX_GRAPH_NODES],
        };
        // Stage only binding changes, never a copy of Scheduler or CPU credit.
        let mut tasks = self.tasks;
        let mut bindings = self.bindings;
        for (i, &worker) in workers.iter().enumerate() {
            let ti = self.task_index(worker).map_err(|_| Error::Stale)?;
            let task = tasks[ti].as_mut().ok_or(Error::Stale)?;
            if task.tenant != grant.actor || task.class != TaskClass::General {
                return Err(Error::Auth);
            }
            if task.current_binding.is_some() {
                return Err(Error::Conflict);
            }
            let slot = bindings
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(Error::Capacity)?;
            let record = task
                .prepare_binding(grant.agent)
                .map_err(|_| Error::Overflow)?;
            run.bindings[i] = record.binding;
            *slot = Some(record);
            if scheduler.settled_general_worker(grant.group, key(record.binding))?
                != RunState::Blocked
            {
                return Err(Error::Busy);
            }
            let ticket = run.ticket(i);
            run.results
                .admit_node(grant.caller(), ticket.node, ticket.node_generation)
                .map_err(|_| Error::Conflict)?;
        }
        for i in 0..published.edge_count {
            let source = run.node(published.edge_from[i])?;
            let target = run.node(published.edge_to[i])?;
            run.predecessors[target] |= 1 << source;
        }
        authorize(&grant, &run.bindings[..count])?;
        agent.lifecycle = AgentLifecycle::Ready;
        self.graphs[index].as_mut().ok_or(Error::Stale)?.cpu_claimed = true;
        self.tasks = tasks;
        self.bindings = bindings;
        self.agents[ai].record = Some(agent);
        self.execution = Some(run);
        Ok(())
    }

    /// Issue each worker at most once. Only completed, charged successes
    /// satisfy incoming edges. The width includes dispatched and queued work.
    pub fn wake_cpu_graph(
        &mut self,
        scheduler: &mut Scheduler,
        grant: CpuGraphGrant,
        now: u64,
        authorize: impl FnOnce(&CpuGraphGrant, &[BindingRef]) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if self
            .agent_view(grant.actor, grant.agent)
            .map_err(|_| Error::Stale)?
            .lifecycle
            != AgentLifecycle::Ready
        {
            return Err(Error::Stale);
        }
        let run = self.run_mut(grant)?;
        if now < scheduler.last_now_ns() {
            return Err(Error::Range);
        }
        if now >= grant.deadline_ns {
            return Err(Error::Expired);
        }
        let mut room = grant.parallelism;
        let mut successful = 0u8;
        for i in 0..run.count {
            if run.issued & (1 << i) != 0 {
                match run.view(i)?.terminal {
                    None => room = room.checked_sub(1).ok_or(Error::Conflict)?,
                    Some(TerminalKind::Success) => successful |= 1 << i,
                    Some(_) => {}
                }
            }
        }
        let mut intents = [None; MAX_GRAPH_NODES];
        for (i, intent) in intents[..run.count].iter_mut().enumerate() {
            if room == 0 {
                break;
            }
            if run.issued & (1 << i) == 0 && run.predecessors[i] & !successful == 0 {
                let worker = key(run.bindings[i]);
                if scheduler.settled_general_worker(grant.group, worker)? != RunState::Blocked {
                    return Err(Error::Busy);
                }
                *intent = Some(worker);
                room -= 1;
            }
        }
        authorize(&grant, &run.bindings[..run.count])?;
        let ack = scheduler.wake_retained_batch(&intents[..run.count], now)?;
        run.issued |= ack;
        Ok(ack.count_ones() as usize)
    }

    /// Settle physical costs even after revocation or cancellation. A stale
    /// publication cannot overwrite the unique terminal or release a successor.
    pub fn finish_cpu_node(
        &mut self,
        scheduler: &mut Scheduler,
        grant: CpuGraphGrant,
        receipt: CpuCompletion,
        authorize: impl FnOnce(&CpuGraphGrant, &[BindingRef]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let closing = self
            .agent_view(grant.actor, grant.agent)
            .map_err(|_| Error::Stale)?
            .lifecycle
            != AgentLifecycle::Ready;
        let run = self.run_mut(grant)?;
        let dispatch = receipt.supply.dispatch();
        let i = run.bindings[..run.count]
            .iter()
            .position(|&binding| key(binding) == dispatch.thread)
            .ok_or(Error::Stale)?;
        if dispatch.group != grant.group
            || run.issued & (1 << i) == 0
            || scheduler.active(receipt.execution_cpu) != Some(dispatch)
            || run.view(i)?.physical_stop
        {
            return Err(Error::Stale);
        }
        let state = receipt.business.state;
        if !receipt.business.ran_workload && (receipt.result.is_some() || state == RunState::Exited)
        {
            return Err(Error::Conflict);
        }
        if state == RunState::Runnable || !receipt.supply.is_stopped(scheduler)? {
            return Err(Error::NotReady);
        }
        receipt.supply.check_completion_receipt(
            receipt.execution_cpu,
            receipt.turn,
            receipt.completion,
        )?;
        let paid = receipt.supply.settle(
            scheduler,
            receipt.execution_cpu,
            receipt.turn,
            receipt.business,
            receipt.completion,
        );
        if paid.is_err() && paid != Err(Error::Budget) {
            return paid;
        }
        if scheduler.settled_general_worker(grant.group, dispatch.thread)? != state {
            return Err(Error::Busy);
        }
        let actor = grant.caller();
        let ticket = run.ticket(i);
        run.results
            .record_physical_stop(actor, ticket)
            .map_err(|_| Error::Conflict)?;
        if closing {
            run.results
                .cancel_result(actor, ticket, 0)
                .map_err(|_| Error::Conflict)?;
            return paid;
        }
        let publication = paid.and_then(|_| {
            if scheduler.last_now_ns() >= grant.deadline_ns {
                return Err(Error::Expired);
            }
            authorize(&grant, &run.bindings[..run.count])
        });
        let value = if publication.is_ok() && receipt.result.is_some() {
            CommitValue::Success
        } else {
            CommitValue::Error
        };
        let outcome = run
            .results
            .commit_result(actor, ticket, 0, value)
            .map_err(|_| Error::Conflict)?;
        if let CommitOutcome::Committed {
            terminal: TerminalKind::Success,
            ..
        } = outcome
        {
            run.values[i] = receipt.result;
        }
        publication
    }

    pub fn cpu_node(&self, grant: CpuGraphGrant, node: u64) -> Result<CpuNode, Error> {
        let run = self
            .execution
            .as_ref()
            .filter(|run| run.grant == grant)
            .ok_or(Error::Stale)?;
        run.view(run.node(node)?)
    }

    /// The delivery owner acknowledges a specific result version, independently
    /// of physical stop. Duplicate acknowledgements do not consume more credit.
    pub fn ack_cpu_node(
        &mut self,
        grant: CpuGraphGrant,
        node: u64,
        version: u64,
    ) -> Result<(), Error> {
        let run = self.run_mut(grant)?;
        let i = run.node(node)?;
        let view = run.view(i)?;
        if view.terminal.is_none() || view.result_version != version {
            return Err(Error::Stale);
        }
        run.results
            .record_delivery(grant.caller(), run.ticket(i))
            .map_err(|_| Error::Stale)
    }

    /// Close intake before cancelling open nodes. Active grants and pending
    /// completion turns keep custody. The task owner retains its parked threads.
    pub fn close_cpu_graph(
        &mut self,
        scheduler: &mut Scheduler,
        grant: CpuGraphGrant,
        now: u64,
    ) -> Result<(), Error> {
        self.quiesce_cpu_graph(scheduler, grant, now)?;
        if self.run_mut(grant)?.children.is_some() {
            return Err(Error::Busy);
        }
        self.release_cpu_bindings(grant)
    }

    /// Drain a delegated group through the same scheduler removal and
    /// SpawnAdmission::exited used by task cleanup. The context owner must
    /// finish its IPC, VM and capability teardown in cleanup. Busy retains
    /// the live creation slot. A retry resumes only incomplete cleanup.
    pub fn close_spawned_cpu_graph(
        &mut self,
        scheduler: &mut Scheduler,
        admission: &mut SpawnAdmission,
        grant: CpuGraphGrant,
        now: u64,
        mut cleanup: impl FnMut(ObjectKey) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let run = self.run_mut(grant)?;
        let children = run.children.as_ref().ok_or(Error::Auth)?;
        // Check every creation before acting on any member. A different
        // caller, reused id or unresolved creation cannot release a slot.
        for i in 0..run.count {
            if children.released & (1 << i) == 0
                && created(admission, children.requests[i])? != key(run.bindings[i])
            {
                return Err(Error::Stale);
            }
        }
        self.quiesce_cpu_graph(scheduler, grant, now)?;
        let run = self.run_mut(grant)?;
        let children = run.children.as_mut().ok_or(Error::Auth)?;
        let mut deferred = None;
        for i in 0..run.count {
            let bit = 1 << i;
            if children.released & bit != 0 {
                continue;
            }
            let worker = key(run.bindings[i]);
            if children.detached & bit == 0 {
                scheduler.remove(worker)?;
                children.detached |= bit;
            }
            // A contended resource owner cannot hold up unrelated members.
            match cleanup(worker) {
                Ok(()) => {
                    admission.exited(worker)?;
                    children.released |= bit;
                }
                Err(e @ (Error::Busy | Error::Again | Error::NotReady)) => {
                    deferred.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(e) = deferred {
            return Err(e);
        }
        self.release_cpu_bindings(grant)
    }

    fn quiesce_cpu_graph(
        &mut self,
        scheduler: &mut Scheduler,
        grant: CpuGraphGrant,
        now: u64,
    ) -> Result<(), Error> {
        if now < scheduler.last_now_ns() {
            return Err(Error::Range);
        }
        self.run_mut(grant)?;
        if self
            .agent_view(grant.actor, grant.agent)
            .map_err(|_| Error::Stale)?
            .lifecycle
            == AgentLifecycle::Ready
        {
            self.begin_agent_close(grant.actor, grant.agent)
                .map_err(|_| Error::Stale)?;
        }
        let run = self.run_mut(grant)?;
        let actor = grant.caller();
        let mut pending = false;
        for i in 0..run.count {
            if run
                .children
                .as_ref()
                .is_some_and(|children| children.detached & (1 << i) != 0)
            {
                continue;
            }
            let ticket = run.ticket(i);
            run.results
                .cancel_result(actor, ticket, 0)
                .map_err(|_| Error::Conflict)?;
            let worker = key(run.bindings[i]);
            match scheduler.settled_general_worker(grant.group, worker) {
                Err(Error::Busy) => {
                    pending = true;
                    continue;
                }
                Err(e) => return Err(e),
                Ok(RunState::Runnable) => scheduler.set_runnable(worker, false, now)?,
                Ok(RunState::Blocked | RunState::Exited) => {}
            }
            run.results
                .record_physical_stop(actor, ticket)
                .map_err(|_| Error::Conflict)?;
            pending |= !run.view(i)?.delivered;
        }
        if pending {
            return Err(Error::Busy);
        }
        let run = self.execution.as_ref().ok_or(Error::Stale)?;
        if self.bindings.iter().flatten().any(|record| {
            record.agent == grant.agent
                && (record.outstanding_refs != 0
                    || (record.state == BindingState::Active && !run.owns(record.binding)))
        }) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    fn release_cpu_bindings(&mut self, grant: CpuGraphGrant) -> Result<(), Error> {
        let run = self.execution.as_ref().ok_or(Error::Stale)?;
        for slot in &mut self.tasks {
            let Some(task) = slot else { continue };
            if task.current_binding.is_some_and(|b| run.owns(b)) {
                if run.children.is_some() {
                    *slot = None;
                } else {
                    task.current_binding = None;
                    task.hint = None;
                }
            }
        }
        // Borrowed workers retain their monotonic next_binding_generation.
        // Delegated children have exited and their task keys are retired.
        for slot in &mut self.bindings {
            if slot.is_some_and(|record| run.owns(record.binding)) {
                *slot = None;
            }
        }
        self.execution = None;
        self.finish_agent_close(grant.actor, grant.agent)
            .map_err(|_| Error::Busy)
    }
}
