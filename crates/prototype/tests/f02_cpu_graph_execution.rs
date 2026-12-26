//! Host tests drive the same scheduler, wake, stop and accounting gates as
//! signed roots. The stop callback here represents a trusted context owner.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        BusinessReceipt, CompletionReceipt, CompletionSupply, CpuLayout, ExecutionStop, RunState,
        Scheduler, ThreadSpec,
        agent_graph_v040::{execution::*, *},
        compute_result_v040::TerminalKind,
    },
};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 7,
    }
}
fn prepare() -> (Scheduler, AgentGraphModel, CpuGraphGrant, [TaskRef; 3]) {
    let mut s = Scheduler::new();
    let group = key(90);
    s.register_group(group).unwrap();
    let mut owner = AgentGraphModel::new();
    let actor = Tenant {
        principal: 2,
        resource_domain: 9,
    };
    let agent = owner
        .create_agent(
            actor,
            CreationIntent {
                key: 100,
                template: 3,
            },
        )
        .unwrap()
        .agent;
    let bindings = core::array::from_fn(|i| {
        let task = key(10 + i as u64);
        s.admit(
            ThreadSpec {
                key: task,
                group,
                cpu: i as u16,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: 10_000_000,
            },
            layout(),
            1,
        )
        .unwrap();
        s.set_runnable(task, false, 1).unwrap();
        let reference = TaskRef {
            id: task.id,
            generation: task.generation,
        };
        owner
            .register_task(actor, reference, TaskClass::General, 1)
            .unwrap();
        reference
    });
    let nodes = [1, 2, 3].map(|id| GraphNode { id });
    let edges = [GraphEdge { from: 1, to: 3 }, GraphEdge { from: 2, to: 3 }];
    let admission = owner.admit_graph(actor, 11, 1, &nodes, &edges).unwrap();
    owner.publish_graph(actor, 11, 0, admission, 51).unwrap();
    let grant = CpuGraphGrant {
        actor,
        group,
        agent,
        admission,
        bundle: 51,
        authority_generation: 4,
        budget_generation: 3,
        parallelism: 2,
        deadline_ns: 1_000_000,
    };
    (s, owner, grant, bindings)
}

fn approve(_: &CpuGraphGrant, _: &[BindingRef]) -> Result<(), Error> {
    Ok(())
}

fn reserve(s: &mut Scheduler, cpu: usize, now: u64) -> CompletionSupply {
    CompletionSupply::reserve(s, cpu, layout(), now, 20_000, 100_000, 5_000)
        .unwrap()
        .unwrap()
}

fn finish(
    s: &mut Scheduler,
    owner: &mut AgentGraphModel,
    grant: CpuGraphGrant,
    supply: CompletionSupply,
    now: u64,
    value: u64,
) -> Result<(), Error> {
    let receipt = measured(s, supply, now, ExecutionStop::Returned, Some(value));
    owner.finish_cpu_node(s, grant, receipt, approve)
}
fn measured(
    s: &mut Scheduler,
    supply: CompletionSupply,
    now: u64,
    stop: ExecutionStop,
    result: Option<u64>,
) -> CpuCompletion {
    supply.confirm_stop(s, |_| Ok(stop)).unwrap();
    let cpu = supply.dispatch().cpu as usize;
    let turn = supply.begin_completion(s, cpu, layout(), now).unwrap();
    let ran_workload = stop == ExecutionStop::Returned;
    CpuCompletion {
        supply,
        turn,
        execution_cpu: cpu,
        business: BusinessReceipt {
            actual_ns: if ran_workload { 5 } else { 0 },
            state: RunState::Blocked,
            finished_ns: now,
            ran_workload,
        },
        completion: CompletionReceipt {
            actual_ns: 2,
            finished_ns: now + 2,
        },
        result,
    }
}

#[test]
fn release_only_paid_predecessors_and_retire_after_delivery() {
    let (mut s, mut owner, grant, bindings) = prepare();
    owner
        .activate_cpu_graph(&s, grant, &bindings, approve)
        .unwrap();
    assert_eq!(s.group_threads(grant.group).unwrap(), (3, 0));
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 2, approve), Ok(2));
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 2, approve), Ok(0));
    let left = reserve(&mut s, 0, 3);
    let right = reserve(&mut s, 1, 4);
    assert!(s.dispatch(2, layout(), 5, 100).unwrap().is_none());
    finish(&mut s, &mut owner, grant, left, 10, 42).unwrap();
    assert_eq!(owner.cpu_node(grant, 1).unwrap().value, Some(42));
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 12, approve), Ok(0));
    finish(&mut s, &mut owner, grant, right, 20, 43).unwrap();
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 22, approve), Ok(1));
    let last = reserve(&mut s, 2, 23);
    finish(&mut s, &mut owner, grant, last, 30, 85).unwrap();
    assert_eq!(owner.close_cpu_graph(&mut s, grant, 32), Err(Error::Busy));
    assert_eq!(
        owner
            .agent_view(grant.actor, grant.agent)
            .unwrap()
            .lifecycle,
        AgentLifecycle::Closing
    );
    for id in 1..=3 {
        let node = owner.cpu_node(grant, id).unwrap();
        assert_eq!(node.terminal, Some(TerminalKind::Success));
        assert_eq!(node.result_version, 1);
        assert_eq!(owner.ack_cpu_node(grant, id, 0), Err(Error::Stale));
        owner.ack_cpu_node(grant, id, 1).unwrap();
        assert_eq!(s.thread_cpu_ns(key(9 + id)), Ok(5));
    }
    owner.close_cpu_graph(&mut s, grant, 33).unwrap();
    assert_eq!(
        owner
            .agent_view(grant.actor, grant.agent)
            .unwrap()
            .lifecycle,
        AgentLifecycle::Closed
    );
    assert_eq!(
        owner.wake_cpu_graph(&mut s, grant, 34, approve),
        Err(Error::Stale)
    );
    assert_eq!(s.group_threads(grant.group).unwrap(), (3, 0));
    owner.retire_agent(grant.actor, grant.agent).unwrap();
}

#[test]
fn denial_stale_identity_and_live_credit_fence_graph_transitions() {
    let (mut s, mut owner, grant, bindings) = prepare();
    for bad in [
        CpuGraphGrant {
            group: key(88),
            ..grant
        },
        CpuGraphGrant { bundle: 3, ..grant },
    ] {
        assert!(
            owner
                .activate_cpu_graph(&s, bad, &bindings, approve)
                .is_err()
        );
    }
    assert_eq!(
        owner.activate_cpu_graph(&s, grant, &bindings, |_, _| Err(Error::Auth)),
        Err(Error::Auth)
    );
    assert_eq!(
        owner
            .agent_view(grant.actor, grant.agent)
            .unwrap()
            .lifecycle,
        AgentLifecycle::Preparing
    );
    for task in bindings {
        assert_eq!(
            owner.task_view(grant.actor, task).unwrap().current_binding,
            None
        );
    }
    let mut duplicates = bindings;
    duplicates[1] = bindings[0];
    assert!(
        owner
            .activate_cpu_graph(&s, grant, &duplicates, approve)
            .is_err()
    );
    owner
        .activate_cpu_graph(&s, grant, &bindings, approve)
        .unwrap();
    assert_eq!(
        owner.wake_cpu_graph(&mut s, grant, 2, |_, _| Err(Error::Auth)),
        Err(Error::Auth)
    );
    assert_eq!(s.group_threads(grant.group).unwrap(), (3, 0));
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 3, approve), Ok(2));
    let running = reserve(&mut s, 0, 4);
    assert_eq!(owner.close_cpu_graph(&mut s, grant, 5), Err(Error::Busy));
    assert!(s.dispatch(1, layout(), 5, 100).unwrap().is_none());
    assert_eq!(s.active(0), Some(running.dispatch()));
    assert!(owner.wake_cpu_graph(&mut s, grant, 6, approve).is_err());
    finish(&mut s, &mut owner, grant, running, 12, 99).unwrap();
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(5));
    assert_eq!(owner.cpu_node(grant, 1).unwrap().value, None);
    for id in 1..=3 {
        assert_eq!(
            owner.cpu_node(grant, id).unwrap().terminal,
            Some(TerminalKind::Cancelled)
        );
        owner.ack_cpu_node(grant, id, 1).unwrap();
    }
    owner.close_cpu_graph(&mut s, grant, 15).unwrap();
}

#[test]
fn invalid_batch_is_atomic_and_blocked_sibling_keeps_its_notification() {
    let (mut s, _, grant, _) = prepare();
    for intents in [
        [Some(key(10)), Some(key(10))],
        [Some(key(10)), Some(key(999))],
    ] {
        assert!(s.wake_retained_batch(&intents, 2).is_err());
        assert_eq!(s.group_threads(grant.group).unwrap(), (3, 0));
    }
    assert_eq!(s.wake_retained_batch(&[Some(key(10))], 2), Ok(1));
    let running = reserve(&mut s, 0, 3);
    assert_eq!(
        s.wake_retained_batch(&[Some(key(10)), Some(key(11))], 4),
        Ok(2)
    );
    assert_eq!(s.active(0), Some(running.dispatch()));
}

#[test]
fn revocation_and_unknown_measurement_do_not_publish_or_charge_twice() {
    let (mut s, mut owner, mut grant, workers) = prepare();
    grant.parallelism = 1;
    owner
        .activate_cpu_graph(&s, grant, &workers, |request, bindings| {
            assert_eq!(request.budget_generation, 3);
            assert_eq!(bindings.len(), 3);
            assert!(bindings.iter().all(|binding| binding.generation == 1));
            Ok(())
        })
        .unwrap();
    owner
        .activate_cpu_graph(&s, grant, &workers, |_, _| {
            panic!("same graph debited twice")
        })
        .unwrap();
    let binding = owner
        .task_view(grant.actor, workers[0])
        .unwrap()
        .current_binding
        .unwrap();
    assert_eq!(
        owner.change_binding(
            grant.actor,
            workers[0],
            Some(binding),
            None,
            Some(SettlementProof { binding, token: 2 })
        ),
        Err(AgentGraphError::OutstandingReferences)
    );
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 2, approve), Ok(1));
    let left = reserve(&mut s, 0, 3);
    let receipt = measured(&mut s, left, 10, ExecutionStop::Returned, Some(42));
    let mut incomplete = receipt;
    incomplete.completion.actual_ns = 0;
    assert_eq!(
        owner.finish_cpu_node(&mut s, grant, incomplete, approve),
        Err(Error::NotReady)
    );
    assert_eq!(s.active(0), Some(left.dispatch()));
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(0));
    assert_eq!(owner.cpu_node(grant, 1).unwrap().terminal, None);
    let stale = CpuGraphGrant {
        budget_generation: 4,
        ..grant
    };
    assert_eq!(
        owner.finish_cpu_node(&mut s, stale, receipt, approve),
        Err(Error::Stale)
    );
    assert_eq!(s.active(0), Some(left.dispatch()));
    assert_eq!(
        owner.finish_cpu_node(&mut s, grant, receipt, |_, _| Err(Error::Auth)),
        Err(Error::Auth)
    );
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(5));
    assert_eq!(owner.cpu_node(grant, 1).unwrap().value, None);
    assert_eq!(
        owner.cpu_node(grant, 1).unwrap().terminal,
        Some(TerminalKind::Error)
    );
    assert_eq!(
        owner.finish_cpu_node(&mut s, grant, receipt, approve),
        Err(Error::Stale)
    );
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(5));
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 13, approve), Ok(1));
    let right = reserve(&mut s, 1, 14);
    finish(&mut s, &mut owner, grant, right, 20, 77).unwrap();
    assert_eq!(owner.wake_cpu_graph(&mut s, grant, 23, approve), Ok(0));
    assert!(s.dispatch(2, layout(), 24, 100).unwrap().is_none());
}

#[test]
fn no_entry_is_settled_after_cancel_and_cannot_cross_a_recreated_agent() {
    let (mut s, mut owner, grant, workers) = prepare();
    owner
        .activate_cpu_graph(&s, grant, &workers, approve)
        .unwrap();
    let binding = owner
        .task_view(grant.actor, workers[0])
        .unwrap()
        .current_binding
        .unwrap();
    owner.acquire_binding_ref(grant.actor, binding).unwrap();
    owner.wake_cpu_graph(&mut s, grant, 2, approve).unwrap();
    let left = reserve(&mut s, 0, 3);
    assert_eq!(owner.close_cpu_graph(&mut s, grant, 4), Err(Error::Busy));
    assert!(!owner.cpu_node(grant, 1).unwrap().physical_stop);
    for node in 1..=3 {
        owner.ack_cpu_node(grant, node, 1).unwrap();
    }
    let receipt = measured(&mut s, left, 5, ExecutionStop::NotEntered, None);
    owner
        .finish_cpu_node(&mut s, grant, receipt, |_, _| {
            panic!("cancellation cannot republish")
        })
        .unwrap();
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(0));
    assert!(owner.cpu_node(grant, 1).unwrap().physical_stop);
    assert_eq!(owner.close_cpu_graph(&mut s, grant, 8), Err(Error::Busy));
    owner.release_binding_ref(grant.actor, binding).unwrap();
    owner.close_cpu_graph(&mut s, grant, 9).unwrap();
    owner.retire_agent(grant.actor, grant.agent).unwrap();
    let new_agent = owner
        .create_agent(
            grant.actor,
            CreationIntent {
                key: 101,
                template: 3,
            },
        )
        .unwrap()
        .agent;
    assert_eq!(new_agent.aid, grant.agent.aid);
    assert!(new_agent.generation > grant.agent.generation);
    let mut next = CpuGraphGrant {
        agent: new_agent,
        ..grant
    };
    assert_eq!(
        owner.activate_cpu_graph(&s, next, &workers, approve),
        Err(Error::Stale)
    );
    let nodes = [1, 2, 3].map(|id| GraphNode { id });
    next.admission = owner.admit_graph(grant.actor, 11, 2, &nodes, &[]).unwrap();
    owner
        .publish_graph(grant.actor, 11, 1, next.admission, 51)
        .unwrap();
    owner
        .activate_cpu_graph(&s, next, &workers, approve)
        .unwrap();
    assert_eq!(
        owner.finish_cpu_node(&mut s, grant, receipt, approve),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.finish_cpu_node(&mut s, next, receipt, approve),
        Err(Error::Stale)
    );
    assert_eq!(owner.cpu_node(next, 1).unwrap().terminal, None);
    assert_eq!(owner.ack_cpu_node(grant, 1, 1), Err(Error::Stale));
}

#[test]
fn expired_publication_preserves_debit_and_cannot_reopen_work() {
    let (mut s, mut owner, mut grant, workers) = prepare();
    grant.deadline_ns = 12;
    owner
        .activate_cpu_graph(&s, grant, &workers, approve)
        .unwrap();
    owner.wake_cpu_graph(&mut s, grant, 2, approve).unwrap();
    let left = reserve(&mut s, 0, 3);
    assert_eq!(
        finish(&mut s, &mut owner, grant, left, 10, 40),
        Err(Error::Expired)
    );
    assert_eq!(s.thread_cpu_ns(key(10)), Ok(5));
    assert_eq!(owner.cpu_node(grant, 1).unwrap().value, None);
    assert_eq!(
        owner.wake_cpu_graph(&mut s, grant, 13, approve),
        Err(Error::Expired)
    );
    assert_eq!(owner.close_cpu_graph(&mut s, grant, 14), Err(Error::Busy));
    assert_eq!(s.group_threads(grant.group).unwrap(), (3, 0));
}

mod spawned {
    use super::*;
    use cyxia_prototype::domains::tasks::{
        CreateOutcome, SpawnAdmission, SpawnRequest, SpawnState, TaskBackend,
    };

    fn adopt(
        grant: &CpuGraphGrant,
        bindings: &[BindingRef],
        requests: &[SpawnRequest],
    ) -> Result<(), Error> {
        if requests.len() != bindings.len()
            || requests.iter().any(|req| {
                req.caller != key(33)
                    || req.package != key(22)
                    || req.group != grant.group
                    || req.recovery
            })
        {
            return Err(Error::Auth);
        }
        Ok(())
    }

    struct Backend<'a>(&'a mut Scheduler);
    impl TaskBackend for Backend<'_> {
        fn authorize(&mut self, req: &SpawnRequest) -> Result<(), Error> {
            if req.caller != key(33) || req.package != key(22) || req.recovery {
                return Err(Error::Auth);
            }
            Ok(())
        }
        fn create(&mut self, req: &SpawnRequest) -> CreateOutcome {
            let worker = key(100 + req.request_id);
            self.0
                .admit(
                    ThreadSpec {
                        key: worker,
                        group: req.group,
                        cpu: (req.request_id - 1) as u16,
                        allowed_mask: 3,
                        minimum_ns: 0,
                        budget_ns: 10_000_000,
                    },
                    layout(),
                    1,
                )
                .unwrap();
            self.0.set_runnable(worker, false, 1).unwrap();
            CreateOutcome::Created(worker)
        }
    }

    fn setup() -> (
        Scheduler,
        SpawnAdmission,
        AgentGraphModel,
        CpuGraphGrant,
        [SpawnRequest; 2],
    ) {
        let mut s = Scheduler::new();
        let mut spawn = SpawnAdmission::new();
        let group = key(90);
        s.register_group(group).unwrap();
        spawn.register_group(group).unwrap();
        let mut owner = AgentGraphModel::new();
        let actor = Tenant {
            principal: 2,
            resource_domain: 9,
        };
        let agent = owner
            .create_agent(
                actor,
                CreationIntent {
                    key: 33,
                    template: 7,
                },
            )
            .unwrap()
            .agent;
        let requests = [1, 2].map(|request_id| {
            let request = SpawnRequest {
                caller: key(33),
                package: key(22),
                request_id,
                group,
                payload_hash: [request_id as u8; 32],
                recovery: false,
            };
            let mut backend = Backend(&mut s);
            assert_eq!(
                spawn.submit(request, 1, &mut backend),
                Ok(SpawnState::Queued)
            );
            let Some((_, SpawnState::Created(task))) = spawn.service_one(1, &mut backend).unwrap()
            else {
                panic!()
            };
            owner
                .register_task(
                    actor,
                    TaskRef {
                        id: task.id,
                        generation: task.generation,
                    },
                    TaskClass::General,
                    1,
                )
                .unwrap();
            request
        });
        let admission = owner
            .admit_graph(
                actor,
                11,
                1,
                &[GraphNode { id: 1 }, GraphNode { id: 2 }],
                &[GraphEdge { from: 1, to: 2 }],
            )
            .unwrap();
        owner.publish_graph(actor, 11, 0, admission, 51).unwrap();
        let grant = CpuGraphGrant {
            actor,
            group,
            agent,
            admission,
            bundle: 51,
            authority_generation: 4,
            budget_generation: 3,
            parallelism: 2,
            deadline_ns: 100_000,
        };
        (s, spawn, owner, grant, requests)
    }

    #[test]
    fn exact_creation_exit_and_retryable_cleanup_keep_each_occupied_slot_until_proven() {
        let (mut s, mut spawn, mut owner, grant, requests) = setup();
        let mut wrong = requests;
        wrong[1].payload_hash[0] ^= 1;
        assert_eq!(
            owner.activate_spawned_cpu_graph(&s, &spawn, grant, &wrong, adopt),
            Err(Error::Conflict)
        );
        assert_eq!(spawn.stats().live, 2);
        owner
            .activate_spawned_cpu_graph(&s, &spawn, grant, &requests, adopt)
            .unwrap();
        assert_eq!(owner.wake_cpu_graph(&mut s, grant, 2, approve), Ok(1));
        let first = reserve(&mut s, 0, 3);
        let mut receipt = measured(&mut s, first, 10, ExecutionStop::Returned, Some(14));
        receipt.business.state = RunState::Exited;
        owner
            .finish_cpu_node(&mut s, grant, receipt, approve)
            .unwrap();
        assert_eq!(
            s.group_resource_observation(grant.group, 12)
                .unwrap()
                .exited_retained,
            1
        );
        assert_eq!(owner.wake_cpu_graph(&mut s, grant, 13, approve), Ok(1));
        let last = reserve(&mut s, 1, 14);
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 15, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(spawn.stats().live, 2);
        owner.ack_cpu_node(grant, 1, 1).unwrap();
        owner.ack_cpu_node(grant, 2, 1).unwrap();
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 16, |_| panic!()),
            Err(Error::Busy)
        );
        let mut late = measured(&mut s, last, 20, ExecutionStop::Returned, Some(99));
        late.business.state = RunState::Exited;
        owner.finish_cpu_node(&mut s, grant, late, approve).unwrap();
        assert_eq!(
            owner.cpu_node(grant, 2).unwrap().terminal,
            Some(TerminalKind::Cancelled)
        );
        assert_eq!(owner.cpu_node(grant, 2).unwrap().value, None);
        assert_eq!(owner.close_cpu_graph(&mut s, grant, 23), Err(Error::Busy));
        let mut calls = Vec::new();
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 24, |task| {
                calls.push(task);
                if task == key(101) {
                    Err(Error::Busy)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Busy)
        );
        assert_eq!(spawn.stats().live, 1);
        assert_eq!(spawn.retire_closed_caller(key(33)), Err(Error::Busy));
        assert_eq!(s.group_threads(grant.group).unwrap(), (0, 0));
        // The old general slot may already have a newer generation.
        let replacement = ObjectKey {
            id: 101,
            generation: 8,
        };
        s.admit(
            ThreadSpec {
                key: replacement,
                group: grant.group,
                cpu: 0,
                allowed_mask: 3,
                minimum_ns: 0,
                budget_ns: 10_000_000,
            },
            layout(),
            24,
        )
        .unwrap();
        owner
            .close_spawned_cpu_graph(&mut s, &mut spawn, grant, 25, |task| {
                calls.push(task);
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, vec![key(101), key(102), key(101)]);
        assert_eq!(s.thread_cpu_ns(replacement), Ok(0));
        assert_eq!(s.group_threads(grant.group).unwrap(), (1, 1));
        assert_eq!(s.stats().actual_ns, 10);
        assert_eq!(spawn.stats().live, 0);
        assert_eq!(spawn.query(key(33), 1), Ok(SpawnState::Created(key(101))));
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 26, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(spawn.retire_closed_caller(key(33)), Ok(2));
    }

    #[test]
    fn historical_created_receipt_cannot_bind_reopen_or_release_a_worker() {
        for bound in [false, true] {
            let (mut s, mut spawn, mut owner, grant, requests) = setup();
            if bound {
                owner
                    .activate_spawned_cpu_graph(&s, &spawn, grant, &requests, adopt)
                    .unwrap();
            }
            spawn.exited(key(101)).unwrap();
            assert_eq!(spawn.query(key(33), 1), Ok(SpawnState::Created(key(101))));
            assert_eq!(
                owner.activate_spawned_cpu_graph(&s, &spawn, grant, &requests, |_, _, _| panic!()),
                Err(Error::Stale)
            );
            if bound {
                assert_eq!(
                    owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 2, |_| panic!()),
                    Err(Error::Stale)
                );
            }
            assert_eq!(spawn.stats().live, 1);
            assert_eq!(s.group_threads(grant.group).unwrap(), (2, 0));
        }
    }

    #[test]
    fn cancelled_queued_and_unissued_children_return_only_their_own_slots() {
        let (mut s, mut spawn, mut owner, grant, requests) = setup();
        owner
            .activate_spawned_cpu_graph(&s, &spawn, grant, &requests, adopt)
            .unwrap();
        owner.wake_cpu_graph(&mut s, grant, 2, approve).unwrap();
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 3, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(s.group_threads(grant.group).unwrap(), (2, 0));
        assert_eq!(spawn.stats().live, 2);
        for id in [1, 2] {
            owner.ack_cpu_node(grant, id, 1).unwrap();
        }
        let mut wrong = SpawnAdmission::new();
        assert!(
            owner
                .close_spawned_cpu_graph(&mut s, &mut wrong, grant, 4, |_| panic!())
                .is_err()
        );
        assert_eq!(s.group_threads(grant.group).unwrap(), (2, 0));
        owner
            .close_spawned_cpu_graph(&mut s, &mut spawn, grant, 4, |_| Ok(()))
            .unwrap();
        assert_eq!(spawn.stats().live, 0);
        assert_eq!(s.stats().actual_ns, 0);
        assert_eq!(s.group_threads(grant.group).unwrap(), (0, 0));
    }

    #[test]
    fn borrowed_workers_never_gain_the_cleanup_authority_of_spawned_children() {
        let (mut s, mut spawn, mut owner, grant, requests) = setup();
        let workers = [101, 102].map(|id| TaskRef { id, generation: 7 });
        owner
            .activate_cpu_graph(&s, grant, &workers, approve)
            .unwrap();
        assert_eq!(
            owner.activate_spawned_cpu_graph(&s, &spawn, grant, &requests, adopt),
            Err(Error::Busy)
        );
        assert_eq!(
            owner.close_spawned_cpu_graph(&mut s, &mut spawn, grant, 2, |_| panic!()),
            Err(Error::Auth)
        );
        assert_eq!(spawn.stats().live, 2);
        assert_eq!(owner.wake_cpu_graph(&mut s, grant, 3, approve), Ok(1));
    }

    #[test]
    fn queued_creation_and_unapproved_child_cannot_be_adopted() {
        let (mut s, mut spawn, mut owner, grant, requests) = setup();
        let pending = SpawnRequest {
            request_id: 3,
            ..requests[1]
        };
        assert_eq!(
            spawn.submit(pending, 1, &mut Backend(&mut s)),
            Ok(SpawnState::Queued)
        );
        let pending_group = [requests[0], pending];
        assert_eq!(
            owner.activate_spawned_cpu_graph(&s, &spawn, grant, &pending_group, adopt),
            Err(Error::Busy)
        );
        assert_eq!(
            spawn.cancel(pending.caller, pending.request_id),
            Ok(SpawnState::Cancelled)
        );
        assert_eq!(
            owner.activate_spawned_cpu_graph(&s, &spawn, grant, &pending_group, adopt),
            Err(Error::Stale)
        );
        assert_eq!(
            owner.activate_spawned_cpu_graph(&s, &spawn, grant, &requests, |_, _, _| Err(
                Error::Auth
            )),
            Err(Error::Auth)
        );
        assert_eq!(
            owner
                .agent_view(grant.actor, grant.agent)
                .unwrap()
                .lifecycle,
            AgentLifecycle::Preparing
        );
        assert_eq!(s.group_threads(grant.group).unwrap(), (2, 0));
        assert_eq!(spawn.stats().live, 2);
    }
}
