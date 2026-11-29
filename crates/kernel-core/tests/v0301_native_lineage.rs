use cyxia_kernel_core::security::{Error, cap_record_v3::check_selector_lineage};

#[test]
fn native_lineage_requires_exact_current_root() {
    let rows = [(12, 10), (14, 12), (16, 14)];
    let lookup = |cap| {
        rows.iter()
            .find(|r| r.0 == cap)
            .map(|r| r.1)
            .ok_or(Error::Stale)
    };
    assert_eq!(check_selector_lineage(10, 16, lookup), Ok(()));
    assert_eq!(check_selector_lineage(11, 16, lookup), Err(Error::Stale));
    assert_eq!(check_selector_lineage(10, 10, lookup), Err(Error::Invalid));
}

#[test]
fn native_lineage_rejects_missing_or_reparented_ancestor() {
    assert_eq!(
        check_selector_lineage(10, 16, |cap| match cap {
            16 => Ok(14),
            _ => Err(Error::Stale),
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        check_selector_lineage(10, 16, |cap| Ok(cap)),
        Err(Error::Stale)
    );
    assert_eq!(
        check_selector_lineage(10, 16, |cap| Ok(cap + 1)),
        Err(Error::Stale)
    );
    assert_eq!(
        check_selector_lineage(10, 16, |_| Err(Error::Conflict)),
        Err(Error::Conflict)
    );
}

#[test]
fn native_lineage_bounds_owner_lookups() {
    let mut calls = 0;
    assert_eq!(
        check_selector_lineage(10, 18, |cap| {
            calls += 1;
            Ok(cap - 1)
        }),
        Ok(())
    );
    assert_eq!(calls, 8);
    calls = 0;
    assert_eq!(
        check_selector_lineage(10, 19, |cap| {
            calls += 1;
            Ok(cap - 1)
        }),
        Err(Error::Stale)
    );
    assert_eq!(calls, 8);
}
