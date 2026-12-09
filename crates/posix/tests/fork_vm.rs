//! Host metadata checks; the guest fork probe checks private physical backing.
use cyxia_posix::{
    Errno,
    vm::{BASE, PAGE_COUNT, PAGE_SIZE, PageBatch, Vm},
};

#[test]
fn fixed_reservations_preserve_holes_and_reject_overlap_without_changes() {
    let mut vm = Vm::new();
    let mut batch = PageBatch::new();
    let start = BASE + 7 * PAGE_SIZE as u64;
    vm.allocate_at_into(start, 3, &mut batch).unwrap();
    assert_eq!((batch.start(), batch.page_count()), (start, 3));
    assert_eq!(vm.validate(BASE, 1), Err(Errno::Fault));
    let used = vm.used();
    assert_eq!(
        vm.allocate_at_into(start - PAGE_SIZE as u64, 2, &mut batch),
        Err(Errno::Busy)
    );
    assert_eq!(batch.page_count(), 0);
    assert_eq!(vm.used(), used);
    assert_eq!(vm.validate(start - PAGE_SIZE as u64, 1), Err(Errno::Fault));
    assert_eq!(vm.permissions(start), Ok(3));
    vm.allocate_into(2, &mut batch).unwrap();
    assert_eq!(batch.start(), BASE);
    assert_eq!(vm.used(), 5);
}

#[test]
fn fixed_reservations_check_the_complete_window_and_clear_stale_receipts() {
    let mut vm = Vm::new();
    let mut batch = PageBatch::new();
    let last = BASE + (PAGE_COUNT - 1) as u64 * PAGE_SIZE as u64;
    vm.allocate_at_into(last, 1, &mut batch).unwrap();
    for (address, pages) in [(last, 2), (BASE + 1, 1), (u64::MAX, 1), (BASE, 0)] {
        assert_eq!(
            vm.allocate_at_into(address, pages, &mut batch),
            Err(Errno::Inval)
        );
        assert_eq!((batch.start(), batch.page_count()), (0, 0));
        assert_eq!(vm.used(), 1);
    }
    vm.unmap_into(last, 1, &mut batch).unwrap();
    assert_eq!(vm.used(), 0);
    assert_eq!(vm.largest_free_run(), PAGE_COUNT);
}

#[test]
fn fork_copies_none_readonly_and_seal_policy_without_sharing_mutable_metadata() {
    let (mut parent, mut child) = (Vm::new(), Vm::new());
    let mut batch = PageBatch::new();
    let start = BASE + 5 * PAGE_SIZE as u64;
    parent.allocate_at_into(start, 3, &mut batch).unwrap();
    parent.protect(start, PAGE_SIZE, 0).unwrap();
    parent
        .seal_readonly(start + PAGE_SIZE as u64, PAGE_SIZE)
        .unwrap();
    child.allocate_at_into(start, 3, &mut batch).unwrap();
    child.inherit_protections(&parent, start, 3).unwrap();
    assert_eq!(child.validate_access(start, 1, false), Err(Errno::Fault));
    assert_eq!(
        child.protect(start + PAGE_SIZE as u64, PAGE_SIZE, 3),
        Err(Errno::Access)
    );
    child
        .protect(start + 2 * PAGE_SIZE as u64, PAGE_SIZE, 1)
        .unwrap();
    assert_eq!(parent.permissions(start + 2 * PAGE_SIZE as u64), Ok(3));
    parent.unmap_into(start, 3, &mut batch).unwrap();
    assert_eq!(child.used(), 3);
    assert_eq!(child.permissions(start + PAGE_SIZE as u64), Ok(1));
}

#[test]
fn inheritance_validates_both_complete_ranges_before_changing_permissions() {
    let (mut parent, mut child) = (Vm::new(), Vm::new());
    let mut batch = PageBatch::new();
    parent.allocate_into(1, &mut batch).unwrap();
    parent.protect(BASE, PAGE_SIZE, 0).unwrap();
    child.allocate_into(2, &mut batch).unwrap();
    assert_eq!(
        child.inherit_protections(&parent, BASE, 2),
        Err(Errno::Fault)
    );
    assert_eq!(child.permissions(BASE), Ok(3));
    assert_eq!(
        child.inherit_protections(&parent, BASE + 1, 1),
        Err(Errno::Inval)
    );
    assert_eq!(child.permissions(BASE), Ok(3));
}
