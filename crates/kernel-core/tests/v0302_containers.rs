#![cfg(feature = "v0302-candidate")]

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        authority::Endpoint,
        budget::{
            BudgetLedger, Cadence, Error as BudgetError, GrantKey, GrantRegistry, Limit, Shard,
        },
        container::{Admission, ContainerBudget, Error, TurnRequest},
        time::Instant,
        topology::{CpuRef, CpuTopology, Qualification, Requirements},
    },
};

const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const PARENT: Identity = identity(1);
const HOLDER: Endpoint = Endpoint {
    subject: identity(2),
    capability: identity(3),
};

const fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn grant(id: u64) -> GrantKey {
    GrantKey {
        boot_epoch: EPOCH,
        grant: identity(id),
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    }
}

fn limits(cpu_ns: u64, parallel: usize) -> Limit {
    Limit { cpu_ns, parallel }
}

fn ledgers(id: u64) -> (BudgetLedger<2, 2>, BudgetLedger<0, 1>) {
    GrantRegistry::<1>::new(EPOCH)
        .register(
            grant(id),
            EPOCH,
            Cadence {
                timebase: EPOCH,
                anchor_ns: 0,
                period_ns: NonZeroU64::new(100).unwrap(),
            },
            limits(160, 3),
            limits(20, 1),
            now(),
        )
        .unwrap()
}

fn now() -> Instant {
    Instant {
        timebase: EPOCH,
        time: TimeNs(0),
    }
}

fn online() -> (CpuTopology<3>, [CpuRef; 3]) {
    let mut topology = CpuTopology::new(0, EPOCH);
    let cpus = [0, 0x8000, 0x100_0000].map(|id| {
        let cpu = topology.discover(id, 1).unwrap();
        topology
            .qualify(Qualification {
                cpu,
                protection_verified: true,
                clock_verified: true,
                resources_reserved: true,
                code_ack: EPOCH,
            })
            .unwrap();
        cpu
    });
    (topology, cpus)
}

fn requirements(partition: &[CpuRef]) -> Requirements<'_> {
    Requirements {
        features: 1,
        code_generation: EPOCH,
        affinity: None,
        partition: Some(partition),
    }
}

fn admission(id: u64, cpus: &[CpuRef], limit: Limit) -> Admission<'_> {
    Admission {
        parent_scope: PARENT,
        scope: Shard {
            id: identity(id),
            owner_epoch: EPOCH,
        },
        holder: HOLDER,
        cpus,
        limit,
    }
}

fn request(cpu: CpuRef) -> TurnRequest {
    TurnRequest {
        holder: HOLDER,
        cpu,
        now: now(),
        requested_ns: 100,
    }
}

#[test]
fn two_containers_share_the_parent_time_and_permits() {
    let (topology, cpus) = online();
    let supply = requirements(&cpus);
    let (mut parent, mut recovery) = ledgers(4);
    let first = admission(5, &cpus[..2], limits(90, 1));
    let second = admission(6, &cpus[1..], limits(50, 1));
    let a = ContainerBudget::admit(&mut parent, &topology, supply, first, |key, candidate| {
        assert_eq!(
            (key, candidate.parent_scope, candidate.scope),
            (grant(4), PARENT, first.scope)
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        ContainerBudget::admit(
            &mut parent,
            &topology,
            supply,
            Admission {
                limit: limits(51, 1),
                ..second
            },
            |_, _| Ok(()),
        )
        .err(),
        Some(Error::Budget(BudgetError::Capacity))
    );
    let b = ContainerBudget::admit(&mut parent, &topology, supply, second, |_, _| Ok(())).unwrap();
    assert_eq!(parent.account(None).unwrap().limit, limits(0, 0));
    assert_eq!(recovery.account(None).unwrap().limit, limits(20, 1));
    assert_eq!(
        ContainerBudget::admit(&mut recovery, &topology, supply, first, |_, _| panic!()).err(),
        Some(Error::Unauthorized)
    );

    let turn_a = a
        .reserve(&mut parent, &topology, supply, request(cpus[0]), |_, _| {
            Ok(())
        })
        .unwrap();
    assert_eq!(turn_a.reserved_ns(), 90);
    assert_eq!(
        a.reserve(&mut parent, &topology, supply, request(cpus[1]), |_, _| Ok(
            ()
        )),
        Err(Error::Budget(BudgetError::Capacity))
    );
    let turn_b = b
        .reserve(&mut parent, &topology, supply, request(cpus[1]), |_, _| {
            Ok(())
        })
        .unwrap();
    assert_eq!(turn_b.reserved_ns(), 50);
    parent.cancel(turn_a, cpus[0]).unwrap();
    parent.cancel(turn_b, cpus[1]).unwrap();
}

#[test]
fn scope_authorization_and_cpu_eligibility_are_rechecked() {
    let (mut topology, cpus) = online();
    let (mut parent, _) = ledgers(4);
    let admitted = admission(5, &cpus[..1], limits(40, 1));
    let supply = requirements(&cpus);
    assert_eq!(
        ContainerBudget::admit(
            &mut parent,
            &topology,
            requirements(&cpus[1..]),
            admitted,
            |_, _| Ok(())
        )
        .err(),
        Some(Error::Ineligible)
    );
    assert_eq!(
        ContainerBudget::admit(
            &mut parent,
            &topology,
            supply,
            Admission {
                cpus: &[],
                ..admitted
            },
            |_, _| panic!()
        )
        .err(),
        Some(Error::Invalid)
    );
    assert_eq!(parent.account(None).unwrap().limit, limits(140, 2));
    let child =
        ContainerBudget::admit(&mut parent, &topology, supply, admitted, |_, _| Ok(())).unwrap();
    let (mut foreign, _) = ledgers(7);
    assert_eq!(
        child.reserve(
            &mut foreign,
            &topology,
            supply,
            request(cpus[0]),
            |_, _| panic!()
        ),
        Err(Error::Unauthorized)
    );
    let old_holder = Endpoint {
        capability: identity(8),
        ..HOLDER
    };
    assert_eq!(
        child.reserve(
            &mut parent,
            &topology,
            supply,
            TurnRequest {
                holder: old_holder,
                ..request(cpus[0])
            },
            |_, _| panic!()
        ),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        child.reserve(
            &mut parent,
            &topology,
            supply,
            request(cpus[0]),
            |_, _| Err(Error::Unauthorized)
        ),
        Err(Error::Unauthorized)
    );
    topology.begin_drain(cpus[0]).unwrap();
    for cpu in cpus {
        assert_eq!(
            child.reserve(&mut parent, &topology, supply, request(cpu), |_, _| Ok(())),
            Err(Error::Ineligible)
        );
    }
    assert_eq!(
        parent.account(Some(admitted.scope)).unwrap().available_ns(),
        40
    );
}
