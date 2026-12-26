//! Host tests for the candidate-only, unlinked F02 agent/graph pure model.
//!
//! These tests exercise `domains::tasks::agent_graph_v040` directly. They are
//! not native/QEMU evidence, not an F02 integration result, and not a gate:
//! no default `Scheduler` path, dispatcher, syscall, F12 budget or F13 grant
//! calls this model. R7.10 remains Proposed and the design runtime NOT_RUN.
//! Every bound and token below belongs to this host model only.

use cyxia_prototype::domains::tasks::agent_graph_v040::*;

const T1: Tenant = Tenant {
    principal: 1,
    resource_domain: 1,
};
const T2: Tenant = Tenant {
    principal: 2,
    resource_domain: 1,
};

fn intent(key: u64, template: u64) -> CreationIntent {
    CreationIntent { key, template }
}

fn task(id: u64) -> TaskRef {
    TaskRef { id, generation: 1 }
}

fn node(id: u64) -> GraphNode {
    GraphNode { id }
}

fn edge(from: u64, to: u64) -> GraphEdge {
    GraphEdge { from, to }
}

fn ready_agent(model: &mut AgentGraphModel, tenant: Tenant, key: u64, template: u64) -> AgentRef {
    let created = model.create_agent(tenant, intent(key, template)).unwrap();
    model.finish_agent_creation(tenant, created.agent).unwrap();
    created.agent
}

fn register_general(model: &mut AgentGraphModel, tenant: Tenant, id: u64) -> TaskRef {
    let t = task(id);
    model
        .register_task(tenant, t, TaskClass::General, 0b101)
        .unwrap();
    t
}

#[test]
fn agent_create_key_lifecycle_and_generation_are_fenced() {
    let mut model = AgentGraphModel::new();
    let first = model.create_agent(T1, intent(7, 3)).unwrap();
    assert!(first.created);
    assert_eq!(first.lifecycle, AgentLifecycle::Preparing);
    assert_eq!(
        first.agent,
        AgentRef {
            aid: 1,
            generation: 1
        }
    );

    // Exact retry is the same key/result; a different payload is a conflict.
    let retry = model.create_agent(T1, intent(7, 3)).unwrap();
    assert!(!retry.created);
    assert_eq!(retry.agent, first.agent);
    assert_eq!(retry.lifecycle, AgentLifecycle::Preparing);
    assert_eq!(
        model.create_agent(T1, intent(7, 4)).unwrap_err(),
        AgentGraphError::Conflict
    );
    assert_eq!(
        model.create_agent(T1, intent(0, 4)).unwrap_err(),
        AgentGraphError::Invalid
    );

    // Creation keys are tenant-scoped and another tenant cannot touch T1's
    // handle. Likewise another tenant can create its own key-7 record.
    let other = model.create_agent(T2, intent(7, 3)).unwrap();
    assert!(other.created);
    assert_ne!(other.agent, first.agent);
    assert_eq!(
        model.finish_agent_creation(T2, first.agent).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(
        model.agent_view(T2, first.agent).unwrap_err(),
        AgentGraphError::Auth
    );

    // A Preparing agent is not bindable.
    let t = register_general(&mut model, T1, 11);
    assert_eq!(
        model.bind_agent(T1, first.agent, t).unwrap_err(),
        AgentGraphError::NotReady
    );

    model.finish_agent_creation(T1, first.agent).unwrap();
    assert_eq!(
        model.finish_agent_creation(T1, first.agent).unwrap_err(),
        AgentGraphError::Lifecycle
    );
    let ready_retry = model.create_agent(T1, intent(7, 3)).unwrap();
    assert_eq!(ready_retry.agent, first.agent);
    assert_eq!(ready_retry.lifecycle, AgentLifecycle::Ready);
    assert!(!ready_retry.created);

    model.begin_agent_close(T1, first.agent).unwrap();
    assert_eq!(
        model.agent_view(T1, first.agent).unwrap().lifecycle,
        AgentLifecycle::Closing
    );
    assert_eq!(
        model.finish_agent_creation(T1, first.agent).unwrap_err(),
        AgentGraphError::Lifecycle
    );
    model.finish_agent_close(T1, first.agent).unwrap();
    assert_eq!(
        model.agent_view(T1, first.agent).unwrap().lifecycle,
        AgentLifecycle::Closed
    );
    assert_eq!(
        model.create_agent(T1, intent(7, 3)).unwrap().lifecycle,
        AgentLifecycle::Closed
    );
    model.retire_agent(T1, first.agent).unwrap();

    // The closed slot was retired. The old generation is stale before and
    // after a fresh intent reuses the slot at the next generation.
    assert_eq!(
        model.agent_view(T1, first.agent).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model.finish_agent_creation(T1, first.agent).unwrap_err(),
        AgentGraphError::Stale
    );
    let reborn = model.create_agent(T1, intent(8, 3)).unwrap();
    assert!(reborn.created);
    assert_eq!(reborn.agent.aid, first.agent.aid);
    assert_eq!(reborn.agent.generation, first.agent.generation + 1);
    assert_eq!(
        model.finish_agent_creation(T1, first.agent).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model.retire_agent(T1, reborn.agent).unwrap_err(),
        AgentGraphError::Lifecycle
    );

    // PREPARING can be cleaned up through CLOSING (failed-creation path).
    model.begin_agent_close(T2, other.agent).unwrap();
    model.finish_agent_close(T2, other.agent).unwrap();
    assert_eq!(
        model.agent_view(T2, other.agent).unwrap().lifecycle,
        AgentLifecycle::Closed
    );
}

#[test]
fn binding_is_exclusive_retains_refs_and_rejects_old_generations() {
    let mut model = AgentGraphModel::new();
    let a1 = ready_agent(&mut model, T1, 21, 1);
    let a2 = ready_agent(&mut model, T1, 22, 1);
    let t = register_general(&mut model, T1, 31);

    let b1 = model.bind_agent(T1, a1, t).unwrap();
    assert_eq!(b1.generation, 1);
    assert_eq!(model.task_view(T1, t).unwrap().current_binding, Some(b1));
    assert_eq!(
        model.bind_agent(T1, a2, t).unwrap_err(),
        AgentGraphError::AlreadyBound
    );
    assert_eq!(
        model.bind_agent(T2, a1, t).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(
        model.acquire_binding_ref(T2, b1).unwrap_err(),
        AgentGraphError::Auth
    );

    // An old binding change needs the exact settlement proof.
    assert_eq!(
        model
            .change_binding(T1, t, Some(b1), Some(a2), None)
            .unwrap_err(),
        AgentGraphError::SettlementRequired
    );
    assert_eq!(
        model
            .change_binding(
                T1,
                t,
                Some(b1),
                Some(a2),
                Some(SettlementProof {
                    binding: b1,
                    token: 0
                }),
            )
            .unwrap_err(),
        AgentGraphError::SettlementRequired
    );

    // Two in-flight references survive the binding change in the old record.
    assert_eq!(model.acquire_binding_ref(T1, b1), Ok(1));
    assert_eq!(model.acquire_binding_ref(T1, b1), Ok(2));
    let proof_b1 = SettlementProof {
        binding: b1,
        token: 9,
    };
    let b2 = model
        .change_binding(T1, t, Some(b1), Some(a2), Some(proof_b1))
        .unwrap()
        .unwrap();
    assert!(b2.generation > b1.generation);
    assert_eq!(model.task_view(T1, t).unwrap().current_binding, Some(b2));
    assert_eq!(
        model.acquire_binding_ref(T1, b1).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model
            .change_binding(T1, t, Some(b1), None, Some(proof_b1))
            .unwrap_err(),
        AgentGraphError::Stale
    );

    let old = model.binding_view(T1, b1).unwrap();
    assert_eq!(old.state, BindingState::Detached);
    assert_eq!(old.agent, a1);
    assert_eq!(old.outstanding_refs, 2);
    assert_eq!(model.release_binding_ref(T1, b1), Ok(1));
    assert_eq!(model.release_binding_ref(T1, b1), Ok(0));
    assert_eq!(
        model.release_binding_ref(T1, b1).unwrap_err(),
        AgentGraphError::NoOutstandingReference
    );
    assert_eq!(
        model.binding_view(T1, b1).unwrap().state,
        BindingState::Detached
    );
    assert_eq!(
        model.acquire_binding_ref(T1, b1).unwrap_err(),
        AgentGraphError::Stale
    );

    // Unbind also advances the binding generation; old b2 is now stale.
    let proof_b2 = SettlementProof {
        binding: b2,
        token: 5,
    };
    assert_eq!(
        model
            .change_binding(T1, t, Some(b2), None, Some(proof_b2))
            .unwrap(),
        None
    );
    assert_eq!(model.task_view(T1, t).unwrap().current_binding, None);
    assert_eq!(
        model.acquire_binding_ref(T1, b2).unwrap_err(),
        AgentGraphError::Stale
    );
    let b3 = model.bind_agent(T1, a1, t).unwrap();
    assert!(b3.generation > b2.generation);
    assert_eq!(
        model.acquire_binding_ref(T1, b2).unwrap_err(),
        AgentGraphError::Stale
    );

    // Closing blocks new references but retains an accepted one after the
    // binding is detached and moved to another Ready agent.
    assert_eq!(model.acquire_binding_ref(T1, b3), Ok(1));
    model.begin_agent_close(T1, a1).unwrap();
    assert_eq!(
        model.finish_agent_close(T1, a1).unwrap_err(),
        AgentGraphError::OutstandingReferences
    );
    assert_eq!(
        model.acquire_binding_ref(T1, b3).unwrap_err(),
        AgentGraphError::NotReady
    );
    let proof_b3 = SettlementProof {
        binding: b3,
        token: 7,
    };
    let b4 = model
        .change_binding(T1, t, Some(b3), Some(a2), Some(proof_b3))
        .unwrap()
        .unwrap();
    assert_eq!(
        model.finish_agent_close(T1, a1).unwrap_err(),
        AgentGraphError::OutstandingReferences
    );
    assert_eq!(model.release_binding_ref(T1, b3), Ok(0));
    model.finish_agent_close(T1, a1).unwrap();
    assert_eq!(
        model.agent_view(T1, a1).unwrap().lifecycle,
        AgentLifecycle::Closed
    );
    assert_eq!(
        model.acquire_binding_ref(T1, b3).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(model.acquire_binding_ref(T1, b4), Ok(1));
    assert_eq!(
        model
            .change_binding(
                T2,
                t,
                Some(b4),
                None,
                Some(SettlementProof {
                    binding: b4,
                    token: 1
                }),
            )
            .unwrap_err(),
        AgentGraphError::Auth
    );
}

#[test]
fn graph_admit_is_bounded_acyclic_and_node_refs_are_checked() {
    let mut model = AgentGraphModel::new();
    let nodes = [node(1), node(2), node(3)];
    let edges = [edge(1, 2), edge(1, 3), edge(2, 3)];

    assert_eq!(
        model.admit_graph(T1, 7, 1, &[], &[]).unwrap_err(),
        AgentGraphError::EmptyGraph
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &[node(1), node(1)], &[])
            .unwrap_err(),
        AgentGraphError::DuplicateNode
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &nodes, &[edge(1, 2), edge(1, 2)])
            .unwrap_err(),
        AgentGraphError::DuplicateEdge
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &nodes, &[edge(1, 9)])
            .unwrap_err(),
        AgentGraphError::UnknownNode
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &[node(1)], &[edge(1, 1)])
            .unwrap_err(),
        AgentGraphError::Cycle
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &nodes, &[edge(1, 2), edge(2, 1)])
            .unwrap_err(),
        AgentGraphError::Cycle
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &nodes, &[edge(1, 2), edge(2, 3), edge(3, 1)])
            .unwrap_err(),
        AgentGraphError::Cycle
    );
    assert_eq!(
        model.admit_graph(T1, 7, 0, &nodes, &edges).unwrap_err(),
        AgentGraphError::Invalid
    );

    let too_many_nodes: Vec<GraphNode> = (1..=(MAX_GRAPH_NODES as u64 + 1)).map(node).collect();
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &too_many_nodes, &[])
            .unwrap_err(),
        AgentGraphError::GraphTooLarge
    );
    let too_many_edges: Vec<GraphEdge> = (0..=MAX_GRAPH_EDGES).map(|_| edge(1, 1)).collect();
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &[node(1)], &too_many_edges)
            .unwrap_err(),
        AgentGraphError::GraphTooLarge
    );

    let v1 = model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap();
    let nodes1: Vec<NodeAdmissionRef> = (1..=3)
        .map(|id| model.admitted_node_ref(T1, v1, id).unwrap())
        .collect();
    for r in &nodes1 {
        assert!(model.validate_node_ref(T1, *r).is_ok());
    }
    let mut forged = nodes1[0];
    forged.node = 9;
    assert_eq!(
        model.validate_node_ref(T1, forged).unwrap_err(),
        AgentGraphError::NotFound
    );
    forged = nodes1[0];
    forged.ticket += 1000;
    assert_eq!(
        model.validate_node_ref(T1, forged).unwrap_err(),
        AgentGraphError::NotFound
    );
    forged = nodes1[0];
    forged.graph_version = 2;
    assert_eq!(
        model.validate_node_ref(T1, forged).unwrap_err(),
        AgentGraphError::Stale
    );
    forged = nodes1[0];
    forged.node_generation += 1;
    assert_eq!(
        model.validate_node_ref(T1, forged).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model.validate_node_ref(T2, nodes1[0]).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(
        model.admitted_node_ref(T2, v1, 1).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(
        model.admitted_node_ref(T1, v1, 9).unwrap_err(),
        AgentGraphError::NotFound
    );

    let g1 = model.publish_graph(T1, 7, 0, v1, 0xabc).unwrap();
    assert_eq!(g1.version, 1);
    assert_eq!(g1.node_count, 3);
    assert_eq!(g1.edge_count, 3);
    assert!(model.validate_node_ref(T1, nodes1[0]).unwrap().published);
    assert_eq!(
        model.publish_graph(T1, 7, 1, v1, 0xabc).unwrap_err(),
        AgentGraphError::AdmissionNotPending
    );
    assert_eq!(
        model.publish_graph(T1, 7, 0, v1, 0).unwrap_err(),
        AgentGraphError::Invalid
    );

    // Revision 2 is admitted once. Repeating the same (graph, version) with
    // the same payload returns the same ticket; a different payload for the
    // pending key conflicts and mints nothing.
    let a2 = model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap();
    assert_eq!(model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap(), a2);
    assert_eq!(
        model
            .admit_graph(T1, 7, 2, &nodes, &[edge(1, 2), edge(1, 3)])
            .unwrap_err(),
        AgentGraphError::Conflict
    );
    let ref_a2 = model.admitted_node_ref(T1, a2, 1).unwrap();
    let g2 = model.publish_graph(T1, 7, 1, a2, 0xdef).unwrap();
    assert_eq!(g2.version, 2);
    // After publication the ticket is no longer pending: the same version
    // is refused and cannot be published a second time.
    assert_eq!(
        model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap_err(),
        AgentGraphError::VersionNotMonotonic
    );
    assert_eq!(
        model.publish_graph(T1, 7, 2, a2, 0xdef).unwrap_err(),
        AgentGraphError::AdmissionNotPending
    );
    assert!(model.validate_node_ref(T1, ref_a2).unwrap().published);

    // A pending revision with a stale expected version is a CAS conflict and
    // stays pending for the correct retry. Published old revisions stay valid.
    let v3 = model.admit_graph(T1, 7, 3, &nodes, &edges).unwrap();
    assert_eq!(
        model.publish_graph(T1, 7, 1, v3, 0x111).unwrap_err(),
        AgentGraphError::CasConflict
    );
    let g3 = model.publish_graph(T1, 7, 2, v3, 0x111).unwrap();
    assert_eq!(g3.version, 3);
    assert!(model.validate_node_ref(T1, nodes1[0]).is_ok());
    assert_eq!(
        model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap_err(),
        AgentGraphError::VersionNotMonotonic
    );
    assert_eq!(
        model.admit_graph(T2, 7, 4, &nodes, &edges).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(model.graph_view(T2, 7).unwrap_err(), AgentGraphError::Auth);
    assert_eq!(
        model.publish_graph(T2, 7, 3, v3, 0x111).unwrap_err(),
        AgentGraphError::Auth
    );
    let published = model.graph_view(T1, 7).unwrap();
    assert_eq!((published.version, published.node_count), (3, 3));
}

#[test]
fn graph_admit_same_key_dedupes_only_the_exact_payload() {
    let mut model = AgentGraphModel::new();
    let nodes = [node(1), node(2), node(3), node(4)];
    let edges = [edge(1, 2), edge(1, 3), edge(2, 4)];

    let first = model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap();
    let retry = model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap();
    assert_eq!(retry, first);
    // Reuse is the same admission: the node references and their minted
    // ticket generation do not change.
    for id in 1..=4 {
        assert_eq!(
            model.admitted_node_ref(T1, first, id).unwrap(),
            model.admitted_node_ref(T1, retry, id).unwrap()
        );
    }

    // The digest covers ordered node ids and ordered edges. Reordering the
    // nodes, changing the edges, or shortening a list is a conflict.
    let reordered = [node(1), node(3), node(2), node(4)];
    assert_eq!(
        model.admit_graph(T1, 7, 2, &reordered, &edges).unwrap_err(),
        AgentGraphError::Conflict
    );
    let other_edges = [edge(1, 2), edge(1, 4), edge(2, 3)];
    assert_eq!(
        model
            .admit_graph(T1, 7, 2, &nodes, &other_edges)
            .unwrap_err(),
        AgentGraphError::Conflict
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 2, &nodes, &edges[..2])
            .unwrap_err(),
        AgentGraphError::Conflict
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 2, &nodes[..3], &edges)
            .unwrap_err(),
        AgentGraphError::Conflict
    );

    // A different version is a different key: it gets its own pending
    // ticket and does not disturb the earlier admission.
    let next = model.admit_graph(T1, 7, 3, &nodes, &edges).unwrap();
    assert_ne!(next.ticket, first.ticket);
    assert_eq!(model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap(), first);
    assert_eq!(model.admit_graph(T1, 7, 3, &nodes, &edges).unwrap(), next);

    // Tenant ownership is checked before the dedupe scan.
    assert_eq!(
        model.admit_graph(T2, 7, 2, &nodes, &edges).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(
        model.admitted_node_ref(T2, first, 1).unwrap_err(),
        AgentGraphError::Auth
    );
}

#[test]
fn graph_admit_dedupe_keeps_capacity_and_post_publish_rules() {
    let mut model = AgentGraphModel::new();
    let nodes = [node(1), node(2)];
    let edges = [edge(1, 2)];
    let first = model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap();

    // Duplicate admits do not spend ticket serials and do not take the slot
    // a new key needs.
    for _ in 0..(MAX_GRAPH_TICKETS * 4) {
        assert_eq!(model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap(), first);
    }
    let mut top = model.admit_graph(T1, 7, 2, &nodes, &edges).unwrap();
    assert_eq!(top.ticket, first.ticket + 1);
    for version in 3..=(MAX_GRAPH_TICKETS as u64) {
        top = model.admit_graph(T1, 7, version, &nodes, &edges).unwrap();
        assert_eq!(top.ticket, first.ticket + version - 1);
    }
    // The table is now exactly full. Duplicate admits still return the same
    // ticket; a conflicting payload conflicts before the capacity check and
    // genuine new demand is refused unaffected.
    for _ in 0..(MAX_GRAPH_TICKETS * 4) {
        assert_eq!(model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap(), first);
    }
    assert_eq!(
        model
            .admit_graph(T1, 7, MAX_GRAPH_TICKETS as u64 + 1, &nodes, &edges)
            .unwrap_err(),
        AgentGraphError::Capacity
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, 1, &nodes, &[edge(2, 1)])
            .unwrap_err(),
        AgentGraphError::Conflict
    );

    // Publishing the highest pending revision supersedes every older
    // pending ticket and does not return a ticket slot.
    let first_node = model.admitted_node_ref(T1, first, 1).unwrap();
    let gtop = model.publish_graph(T1, 7, 0, top, 1).unwrap();
    assert_eq!(gtop.version, MAX_GRAPH_TICKETS as u64);
    assert_eq!(
        model.validate_node_ref(T1, first_node).unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model.admit_graph(T1, 7, 1, &nodes, &edges).unwrap_err(),
        AgentGraphError::VersionNotMonotonic
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, MAX_GRAPH_TICKETS as u64, &nodes, &edges)
            .unwrap_err(),
        AgentGraphError::VersionNotMonotonic
    );
    assert_eq!(
        model.publish_graph(T1, 7, 0, top, 1).unwrap_err(),
        AgentGraphError::CasConflict
    );
    assert_eq!(
        model
            .publish_graph(T1, 7, MAX_GRAPH_TICKETS as u64, top, 1)
            .unwrap_err(),
        AgentGraphError::AdmissionNotPending
    );
    assert_eq!(
        model
            .admit_graph(T1, 7, MAX_GRAPH_TICKETS as u64 + 1, &nodes, &edges)
            .unwrap_err(),
        AgentGraphError::Capacity
    );
    assert_eq!(
        model.graph_view(T1, 7).unwrap().version,
        MAX_GRAPH_TICKETS as u64
    );

    // A pending newer revision survives a lower publication, is still
    // deduplicated, and its CAS still publishes exactly once.
    let mut model = AgentGraphModel::new();
    let low = model.admit_graph(T1, 9, 1, &nodes, &edges).unwrap();
    let high = model.admit_graph(T1, 9, 2, &nodes, &edges).unwrap();
    let g1 = model.publish_graph(T1, 9, 0, low, 1).unwrap();
    assert_eq!(g1.version, 1);
    let high_node = model.admitted_node_ref(T1, high, 1).unwrap();
    assert!(!model.validate_node_ref(T1, high_node).unwrap().published);
    assert_eq!(model.admit_graph(T1, 9, 2, &nodes, &edges).unwrap(), high);
    let g2 = model.publish_graph(T1, 9, 1, high, 1).unwrap();
    assert_eq!(g2.version, 2);
    assert_eq!(
        model.admit_graph(T1, 9, 2, &nodes, &edges).unwrap_err(),
        AgentGraphError::VersionNotMonotonic
    );
    assert_eq!(
        model.publish_graph(T1, 9, 2, high, 1).unwrap_err(),
        AgentGraphError::AdmissionNotPending
    );
    assert!(model.validate_node_ref(T1, high_node).unwrap().published);
}

#[test]
fn phase_hint_is_only_a_general_task_hint_and_expiry_changes_nothing() {
    let mut model = AgentGraphModel::new();
    let a1 = ready_agent(&mut model, T1, 41, 1);
    let t = register_general(&mut model, T1, 51);
    let b1 = model.bind_agent(T1, a1, t).unwrap();
    let before = model.task_view(T1, t).unwrap();
    assert_eq!(before.class, TaskClass::General);
    assert_eq!(before.rights, 0b101);
    assert!(model.phase_hint(T1, t, 10).unwrap().is_none());

    let v1 = model
        .update_phase_hint(T1, b1, Phase::Prefill, 10, 30, 10)
        .unwrap();
    assert_eq!(v1, 1);
    let hint = model.phase_hint(T1, t, 10).unwrap().unwrap();
    assert_eq!(hint.phase, Phase::Prefill);
    assert_eq!(hint.version, 1);
    assert_eq!(hint.binding, b1);
    assert_eq!(model.phase_hint(T1, t, 30).unwrap(), None);

    // Expired and out-of-order updates leave the retained hint, class and
    // rights exactly as they were.
    assert_eq!(
        model
            .update_phase_hint(T1, b1, Phase::Decode, 20, 30, 31)
            .unwrap_err(),
        AgentGraphError::HintExpired
    );
    let after_expired = model.phase_hint(T1, t, 12).unwrap().unwrap();
    assert_eq!(after_expired.phase, Phase::Prefill);
    assert_eq!(after_expired.version, 1);
    assert_eq!(
        model
            .update_phase_hint(T1, b1, Phase::Decode, 9, 100, 12)
            .unwrap_err(),
        AgentGraphError::HintOutOfOrder
    );
    assert_eq!(
        model
            .update_phase_hint(T1, b1, Phase::Decode, 10, 100, 12)
            .unwrap_err(),
        AgentGraphError::HintOutOfOrder
    );
    let after_stale = model.task_view(T1, t).unwrap();
    assert_eq!(after_stale.class, before.class);
    assert_eq!(after_stale.rights, before.rights);

    let v2 = model
        .update_phase_hint(T1, b1, Phase::Decode, 11, 50, 12)
        .unwrap();
    assert_eq!(v2, 2);
    assert_eq!(
        model.phase_hint(T1, t, 49).unwrap().unwrap().phase,
        Phase::Decode
    );
    assert_eq!(model.phase_hint(T1, t, 50).unwrap(), None);
    assert_eq!(
        model
            .update_phase_hint(T2, b1, Phase::Prefill, 20, 60, 20)
            .unwrap_err(),
        AgentGraphError::Auth
    );
    let after_valid = model.task_view(T1, t).unwrap();
    assert_eq!(after_valid.class, before.class);
    assert_eq!(after_valid.rights, before.rights);

    // RT classes never accept a phase hint, and their task view is unchanged.
    let rt = task(52);
    model
        .register_task(T1, rt, TaskClass::RtStrict, 0b1001)
        .unwrap();
    let a2 = ready_agent(&mut model, T1, 42, 1);
    let rt_binding = model.bind_agent(T1, a2, rt).unwrap();
    assert_eq!(
        model
            .update_phase_hint(T1, rt_binding, Phase::Decode, 10, 30, 10)
            .unwrap_err(),
        AgentGraphError::HintDenied
    );
    let rt_view = model.task_view(T1, rt).unwrap();
    assert_eq!(rt_view.class, TaskClass::RtStrict);
    assert_eq!(rt_view.rights, 0b1001);
    assert!(model.phase_hint(T1, rt, 10).unwrap().is_none());

    // A binding change drops the old hint; the old binding is stale for a
    // new hint and no hint authority transfers to the next binding.
    let a3 = ready_agent(&mut model, T1, 43, 1);
    let proof = SettlementProof {
        binding: b1,
        token: 11,
    };
    let b2 = model
        .change_binding(T1, t, Some(b1), Some(a3), Some(proof))
        .unwrap()
        .unwrap();
    assert!(model.phase_hint(T1, t, 13).unwrap().is_none());
    assert_eq!(
        model
            .update_phase_hint(T1, b1, Phase::Prefill, 20, 60, 20)
            .unwrap_err(),
        AgentGraphError::Stale
    );
    assert_eq!(
        model
            .update_phase_hint(T1, b2, Phase::Prefill, 20, 60, 20)
            .unwrap(),
        1
    );
}

#[test]
fn gang_resize_requires_stop_ack_for_every_removed_member() {
    let mut model = AgentGraphModel::new();
    let g1 = model
        .register_gang(T1, 61, GangPolicy::Resizable, &[1, 2])
        .unwrap();
    assert_eq!(g1.sync_generation, 1);
    let view1 = model.gang_view(T1, 61).unwrap();
    assert_eq!(view1.member_count, 2);
    assert_eq!(&view1.members[..2], &[1, 2]);

    // Missing stop proof: rejected and membership/generation unchanged.
    assert_eq!(
        model.resize_gang(T1, g1, &[2, 3], &[]).unwrap_err(),
        AgentGraphError::StopRequired
    );
    let unchanged = model.gang_view(T1, 61).unwrap();
    assert_eq!(unchanged.sync_generation, 1);
    assert_eq!(&unchanged.members[..2], &[1, 2]);

    assert_eq!(
        model
            .resize_gang(
                T1,
                g1,
                &[2, 3],
                &[MemberStopAck {
                    member: 1,
                    membership_generation: 2,
                }],
            )
            .unwrap_err(),
        AgentGraphError::InvalidStopAck
    );
    assert_eq!(
        model
            .resize_gang(
                T1,
                g1,
                &[2, 3],
                &[MemberStopAck {
                    member: 2,
                    membership_generation: 1,
                }],
            )
            .unwrap_err(),
        AgentGraphError::InvalidStopAck
    );
    let g2 = model
        .resize_gang(
            T1,
            g1,
            &[2, 3],
            &[MemberStopAck {
                member: 1,
                membership_generation: 1,
            }],
        )
        .unwrap();
    assert_eq!(g2.sync_generation, 2);
    assert_eq!(&model.gang_view(T1, 61).unwrap().members[..2], &[2, 3]);

    // The old sync generation is stale for a new resize.
    assert_eq!(
        model
            .resize_gang(
                T1,
                g1,
                &[2, 3],
                &[MemberStopAck {
                    member: 1,
                    membership_generation: 1,
                }],
            )
            .unwrap_err(),
        AgentGraphError::CasConflict
    );
    let g3 = model
        .resize_gang(
            T1,
            g2,
            &[2],
            &[MemberStopAck {
                member: 3,
                membership_generation: 2,
            }],
        )
        .unwrap();
    assert_eq!(g3.sync_generation, 3);
    // Adding a member has no removed old member to stop in this minimal model.
    let g4 = model.resize_gang(T1, g3, &[2, 4], &[]).unwrap();
    assert_eq!(g4.sync_generation, 4);
    assert_eq!(&model.gang_view(T1, 61).unwrap().members[..2], &[2, 4]);

    assert_eq!(
        model.resize_gang(T2, g4, &[2], &[]).unwrap_err(),
        AgentGraphError::Auth
    );
    assert_eq!(model.gang_view(T2, 61).unwrap_err(), AgentGraphError::Auth);
    assert_eq!(
        model
            .register_gang(T1, 61, GangPolicy::Resizable, &[1])
            .unwrap_err(),
        AgentGraphError::Conflict
    );

    let fixed = model
        .register_gang(T1, 62, GangPolicy::Fixed, &[1])
        .unwrap();
    assert_eq!(
        model.resize_gang(T1, fixed, &[1, 2], &[]).unwrap_err(),
        AgentGraphError::FixedGang
    );
    let rt = model
        .register_gang(T1, 63, GangPolicy::RtStrict, &[1, 2])
        .unwrap();
    assert_eq!(
        model
            .resize_gang(
                T1,
                rt,
                &[1],
                &[MemberStopAck {
                    member: 2,
                    membership_generation: 1,
                }],
            )
            .unwrap_err(),
        AgentGraphError::FixedGang
    );
}
