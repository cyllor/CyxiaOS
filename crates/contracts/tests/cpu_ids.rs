use cyxia_contracts::cpu::{CpuIds, IdError};

#[test]
fn sparse_ids_keep_firmware_order_except_boot() {
    let mut ids = CpuIds::<u64, 5>::default();
    for id in [u64::MAX, 7, 0, 9_000_000_000, 3] {
        ids.insert(id).unwrap();
    }
    ids.put_boot_first(9_000_000_000).unwrap();
    assert_eq!(ids.as_slice(), &[9_000_000_000, u64::MAX, 7, 0, 3]);
    assert_eq!(ids.slot(0), Some(3));
    assert_eq!(ids.slot(1), None);
}

#[test]
fn invalid_transitions_leave_the_inventory_unchanged() {
    let mut ids = CpuIds::<u64, 2>::default();
    ids.insert(17).unwrap();
    ids.insert(99).unwrap();
    let before = ids;
    assert_eq!(ids.insert(17), Err(IdError::Duplicate));
    assert_eq!(ids.insert(101), Err(IdError::Capacity));
    assert_eq!(ids.put_boot_first(0), Err(IdError::MissingBoot));
    assert_eq!(ids, before);
}

#[test]
fn zero_capacity_rejects_without_indexing() {
    let mut ids = CpuIds::<u64, 0>::default();
    assert_eq!(ids.insert(1), Err(IdError::Capacity));
    assert_eq!(ids.put_boot_first(1), Err(IdError::MissingBoot));
    assert!(ids.as_slice().is_empty());
}
