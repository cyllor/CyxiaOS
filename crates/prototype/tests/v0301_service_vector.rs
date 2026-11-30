//! D08: independent read-only vector progress under a persistently busy service.
use cyxia_prototype::domains::tasks::*;
use cyxia_prototype::domains::{Error, ObjectKey, PolicyStamp};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}

#[derive(Default)]
struct Backend {
    calls: Vec<(u64, Vec<u64>)>,
    busy: Option<Error>,
    partial: bool,
}
impl ServiceBackend for Backend {
    fn validate_object(&mut self, _: ObjectKey, _: u16) -> Result<(), Error> {
        Ok(())
    }
    fn call_batch(
        &mut self,
        service: ObjectKey,
        items: &[ResolvedItem],
        results: &mut [Option<Result<u64, Error>>],
    ) -> Result<(), Error> {
        self.calls
            .push((service.id, items.iter().map(|i| i.tag).collect()));
        if service == key(50) {
            if let Some(error) = self.busy {
                if self.partial {
                    results[0] = Some(Ok(items[0].object.id));
                }
                return Err(error);
            }
        }
        for (item, result) in items.iter().zip(results) {
            *result = Some(Ok(item.object.id));
        }
        Ok(())
    }
}
fn setup(batch: u8, services: &[u64]) -> (ServiceBatch, Vec<ServiceItem>) {
    let mut service = ServiceBatch::new();
    service
        .install(batch, PolicyStamp::new(1, 0, 0).unwrap(), 0)
        .unwrap();
    let items = services
        .iter()
        .enumerate()
        .map(|(i, &owner)| {
            let op = if owner == 50 {
                FILE_STAT_BY_CAP
            } else {
                TASK_QUERY_BY_CAP
            };
            ServiceItem {
                op,
                flags: 0,
                cap: service
                    .grant(
                        key(1),
                        key(100 + i as u64),
                        key(owner),
                        if op == FILE_STAT_BY_CAP { 1 } else { 2 },
                    )
                    .unwrap(),
                object_gen: 1,
                tag: 900 + i as u64,
            }
        })
        .collect();
    (service, items)
}

#[test]
fn busy_service_does_not_block_other_service_in_full_vector() {
    // All supported batch sizes and retryable transport statuses. A single
    // available item follows fifteen unavailable ones in the original vector.
    for batch in [1, 2, 4, 8] {
        for error in [Error::Busy, Error::Again, Error::NotReady] {
            let mut owners = [50; MAX_VECTOR];
            owners[MAX_VECTOR - 1] = 51;
            let (mut service, items) = setup(batch, &owners);
            let mut backend = Backend {
                busy: Some(error),
                ..Default::default()
            };
            let mut vector = service.submit(key(1), &items, 3, 0).unwrap();
            assert_eq!(
                service.step(&mut vector, 1, &mut backend).unwrap(),
                ServiceStep {
                    ipc_calls: 1,
                    completed: 0,
                    remaining: 16
                }
            );
            assert_eq!(service.policy_receipt(), 0);
            assert_eq!(
                service.step(&mut vector, 2, &mut backend).unwrap(),
                ServiceStep {
                    ipc_calls: 1,
                    completed: 1,
                    remaining: 15
                },
                "batch={batch} error={error:?}"
            );
            assert_eq!(backend.calls[1], (51, vec![915]));
            assert_eq!(
                vector.results()[15],
                ItemCompletion {
                    tag: 915,
                    status: ItemStatus::Value(115)
                }
            );
            assert_eq!(service.policy_receipt(), 1);
            service.step(&mut vector, 3, &mut backend).unwrap();
            assert_eq!(backend.calls.len(), 2);
            assert!(
                vector.results()[..15]
                    .iter()
                    .all(|r| r.status == ItemStatus::TimedOut)
            );
            assert_eq!(vector.results()[15].status, ItemStatus::Value(115));
        }
    }
}

#[test]
fn rotation_preserves_partial_results_revocation_cancellation_and_original_deadline() {
    let (mut service, items) = setup(4, &[50, 50, 51, 50, 52, 50]);
    let mut backend = Backend {
        busy: Some(Error::Busy),
        partial: true,
        ..Default::default()
    };
    let mut vector = service.submit(key(1), &items, 10, 0).unwrap();
    service.step(&mut vector, 1, &mut backend).unwrap();
    let first = vector.results()[0];
    assert_eq!(first.status, ItemStatus::Value(100));
    service.revoke(key(1), items[1].cap).unwrap();
    assert_eq!(vector.cancel(903), Ok(ItemStatus::Cancelled));
    service.step(&mut vector, 2, &mut backend).unwrap();
    assert_eq!(backend.calls[1].0, 51);
    assert_eq!(vector.results()[2].status, ItemStatus::Value(102));
    service.step(&mut vector, 3, &mut backend).unwrap();
    // Both healthy services must finish despite the unavailable first owner.
    assert!(
        vector.results()[4].status == ItemStatus::Value(104)
            || vector.results()[5].status == ItemStatus::Value(105)
    );
    service.step(&mut vector, 4, &mut backend).unwrap();
    assert_eq!(vector.results()[4].status, ItemStatus::Value(104));
    assert_eq!(vector.results()[0], first);
    assert_eq!(vector.results()[1].status, ItemStatus::Error(Error::Auth));
    assert_eq!(vector.results()[3].status, ItemStatus::Cancelled);
    assert_eq!(
        backend
            .calls
            .iter()
            .flat_map(|(_, tags)| tags)
            .filter(|&&t| t == 900)
            .count(),
        1
    );
    service.step(&mut vector, 10, &mut backend).unwrap();
    assert!(vector.complete());
}

#[test]
fn rotation_is_per_vector_and_never_spends_more_than_one_batch_per_step() {
    let (mut service, items) = setup(2, &[50, 50, 51, 52, 50]);
    let mut backend = Backend {
        busy: Some(Error::Busy),
        ..Default::default()
    };
    let mut left = service.submit(key(1), &items, 100, 0).unwrap();
    let mut right = service.submit(key(1), &items, 100, 0).unwrap();
    for (now, owner) in [(1, 50), (2, 50), (3, 51), (4, 51)] {
        let vector = if now % 2 == 1 { &mut left } else { &mut right };
        let before = backend.calls.len();
        assert_eq!(
            service.step(vector, now, &mut backend).unwrap().ipc_calls,
            1
        );
        assert_eq!(backend.calls.len(), before + 1);
        assert_eq!(backend.calls.last().unwrap().0, owner);
        assert!(backend.calls.last().unwrap().1.len() <= 2);
    }
}

struct SelectiveRetryBackend {
    ready_tag: u64,
    retry: Error,
    calls: usize,
}
impl ServiceBackend for SelectiveRetryBackend {
    fn validate_object(&mut self, _: ObjectKey, _: u16) -> Result<(), Error> {
        Ok(())
    }
    fn call_batch(
        &mut self,
        _: ObjectKey,
        items: &[ResolvedItem],
        results: &mut [Option<Result<u64, Error>>],
    ) -> Result<(), Error> {
        self.calls += 1;
        for (item, result) in items.iter().zip(results) {
            *result = Some(if item.tag == self.ready_tag {
                Ok(item.object.id)
            } else {
                Err(self.retry)
            });
        }
        Ok(())
    }
}

#[test]
fn two_retrying_services_cannot_starve_a_ready_item_in_either_service() {
    for batch in [1u8, 2, 4, 8] {
        for retry in [Error::Busy, Error::Again, Error::NotReady] {
            let mut owners = vec![50; usize::from(batch) + 1];
            owners.push(51);
            let (mut service, items) = setup(batch, &owners);
            let mut backend = SelectiveRetryBackend {
                ready_tag: 900 + u64::from(batch),
                retry,
                calls: 0,
            };
            let mut vector = service.submit(key(1), &items, 5, 0).unwrap();
            for now in 1..=3 {
                assert_eq!(
                    service
                        .step(&mut vector, now, &mut backend)
                        .unwrap()
                        .ipc_calls,
                    1
                );
            }
            assert_eq!(
                vector.results()[usize::from(batch)].status,
                ItemStatus::Value(100 + u64::from(batch)),
                "batch={batch}, retry={retry:?}"
            );
            assert_eq!(backend.calls, 3);
            service.step(&mut vector, 5, &mut backend).unwrap();
            assert!(vector.complete());
            assert_eq!(backend.calls, 3);
        }
    }
}

#[test]
fn every_ready_tag_has_an_attempt_within_one_full_vector_round() {
    // In each case exactly one request is ready; all other valid requests
    // remain retryable, including neighbours using its same service.
    for batch in [1u8, 2, 4, 8] {
        for pattern in 0..4 {
            let owners: Vec<_> = (0..MAX_VECTOR)
                .map(|i| match pattern {
                    0 => 50 + (i % 2) as u64,
                    1 => {
                        if i < 9 {
                            50
                        } else {
                            51
                        }
                    }
                    2 => {
                        if i == 0 {
                            51
                        } else {
                            50
                        }
                    }
                    _ => 50 + (i % 3) as u64,
                })
                .collect();
            for ready in 0..MAX_VECTOR {
                let (mut service, items) = setup(batch, &owners);
                let mut backend = SelectiveRetryBackend {
                    ready_tag: 900 + ready as u64,
                    retry: Error::Again,
                    calls: 0,
                };
                let mut vector = service.submit(key(1), &items, 100, 0).unwrap();
                for now in 1..=MAX_VECTOR as u64 {
                    let before = backend.calls;
                    let step = service.step(&mut vector, now, &mut backend).unwrap();
                    assert!(step.ipc_calls <= 1);
                    assert_eq!(backend.calls - before, step.ipc_calls);
                    if vector.results()[ready].status != ItemStatus::Pending {
                        break;
                    }
                }
                assert_eq!(
                    vector.results()[ready].status,
                    ItemStatus::Value(100 + ready as u64),
                    "batch={batch} pattern={pattern} ready={ready}"
                );
                service.step(&mut vector, 100, &mut backend).unwrap();
                assert_eq!(
                    vector.results()[ready].status,
                    ItemStatus::Value(100 + ready as u64)
                );
                assert!(vector.complete());
            }
        }
    }
}
