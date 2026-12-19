use cyxia_contracts::CpuId;
use cyxia_contracts::cpu::{CpuSlot, CpuSlotTable, IdError};

#[test]
fn sparse_identifiers_resolve_through_their_dense_slot() {
    let mut table = CpuSlotTable::<4>::new();
    for id in [CpuId(7), CpuId(0), CpuId(42), CpuId(9)] {
        table.insert(id).unwrap();
    }
    assert_eq!(table.len(), 4);
    assert!(!table.is_empty());
    assert_eq!(table.ids(), &[CpuId(7), CpuId(0), CpuId(42), CpuId(9)]);
    assert_eq!(table.slot(CpuId(7)).map(CpuSlot::index), Some(0));
    assert_eq!(table.slot(CpuId(0)).map(CpuSlot::index), Some(1));
    assert_eq!(table.slot(CpuId(42)).map(CpuSlot::index), Some(2));
    assert_eq!(table.slot(CpuId(9)).map(CpuSlot::index), Some(3));
    assert_eq!(table.slot(CpuId(8)), None);
    assert_eq!(table.id(CpuSlot::from_index(1)), Some(CpuId(0)));
    assert_eq!(table.id(CpuSlot::from_index(4)), None);
    assert_eq!(
        table.iter().collect::<Vec<_>>(),
        vec![
            (CpuSlot::from_index(0), CpuId(7)),
            (CpuSlot::from_index(1), CpuId(0)),
            (CpuSlot::from_index(2), CpuId(42)),
            (CpuSlot::from_index(3), CpuId(9)),
        ]
    );
}

#[test]
fn boot_identifier_can_move_to_slot_zero() {
    let mut table = CpuSlotTable::<4>::new();
    for id in [CpuId(3), CpuId(0), CpuId(11)] {
        table.insert(id).unwrap();
    }
    table.put_boot_first(CpuId(11)).unwrap();
    assert_eq!(table.ids(), &[CpuId(11), CpuId(3), CpuId(0)]);
    assert_eq!(table.slot(CpuId(11)).map(CpuSlot::index), Some(0));
    assert_eq!(table.slot(CpuId(0)).map(CpuSlot::index), Some(2));
    assert_eq!(table.put_boot_first(CpuId(99)), Err(IdError::MissingBoot));
    assert_eq!(table.ids(), &[CpuId(11), CpuId(3), CpuId(0)]);
}

#[test]
fn rejected_inserts_leave_the_table_unchanged() {
    let mut table = CpuSlotTable::<2>::default();
    assert_eq!(table.insert(CpuId(1)), Ok(CpuSlot::from_index(0)));
    assert_eq!(table.insert(CpuId(1)), Err(IdError::Duplicate));
    assert_eq!(table.len(), 1);
    assert_eq!(table.insert(CpuId(2)), Ok(CpuSlot::from_index(1)));
    assert_eq!(table.insert(CpuId(3)), Err(IdError::Capacity));
    assert_eq!(table.ids(), &[CpuId(1), CpuId(2)]);

    let mut empty = CpuSlotTable::<0>::new();
    assert!(empty.is_empty());
    assert_eq!(empty.insert(CpuId(1)), Err(IdError::Capacity));
    assert_eq!(empty.id(CpuSlot::from_index(0)), None);
}

#[test]
fn legacy_business_index_is_checked_at_both_ends() {
    assert_eq!(CpuSlot::from_index(0).reserved_zero_index(3), None);
    assert_eq!(CpuSlot::from_index(1).reserved_zero_index(3), Some(0));
    assert_eq!(CpuSlot::from_index(2).reserved_zero_index(3), Some(1));
    assert_eq!(CpuSlot::from_index(3).reserved_zero_index(3), Some(2));
    assert_eq!(CpuSlot::from_index(4).reserved_zero_index(3), None);
    assert_eq!(CpuSlot::from_index(usize::MAX).reserved_zero_index(3), None);
    assert_eq!(CpuSlot::from_index(1).reserved_zero_index(0), None);
    assert_eq!(CpuSlot::from_index(0).reserved_zero_index(0), None);
}
