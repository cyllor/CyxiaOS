use super::*;

const PAGE: u64 = 4096;
const HUGE: u64 = 256 * 1024 * 1024 * 1024 / PAGE;

#[test]
fn huge_retirement_and_completion_credits_depend_on_bounded_live_extents() {
    let original = VirtualReservation::<8>::new(7, HUGE).unwrap();
    assert_eq!(original.live_runs(), 1);
    let split = original.removed(10..20).unwrap();
    assert_eq!(split.live_runs(), 2);
    let retired = split.retired();
    assert_eq!(retired.live_runs(), 0);
    assert_eq!(retired.active_pages(), 0);
    assert_eq!(retired.start(), original.start());
    assert_eq!(retired.pages(), original.pages());
    assert!(!retired.owns(7));
    assert!(!retired.owns(7 + HUGE - 1));
    assert_eq!(retired.retired(), retired);
    assert_eq!(original.active_pages(), HUGE);
}

#[test]
fn huge_unbacked_reservation_has_bounded_metadata_and_no_page_records() {
    let region = VirtualReservation::<8>::new(0, HUGE).unwrap();
    let states = SparsePages::<u64, 8>::new();
    assert_eq!(region.pages(), HUGE);
    assert_eq!(region.active_pages(), HUGE);
    assert!(region.owns(0));
    assert!(region.owns(HUGE - 1));
    assert!(!region.owns(HUGE));
    assert!(states.is_empty());
    assert_eq!(states.free_capacity(), 8);
    assert!(core::mem::size_of::<VirtualReservation<8>>() <= 256);
}

#[test]
fn first_last_pages_and_byte_offsets_are_checked() {
    let region = VirtualReservation::<8>::new(100, 8).unwrap();
    assert_eq!(region.start(), 100);
    assert_eq!(region.range(0, 1, PAGE), Ok(0..1));
    assert_eq!(region.range(7 * PAGE, 1, PAGE), Ok(7..8));
    assert_eq!(region.range(8 * PAGE, 1, PAGE), Err(Error::Invalid));
    assert_eq!(region.range(PAGE - 1, 1, PAGE), Err(Error::Invalid));
    assert_eq!(region.range(0, 0, PAGE), Err(Error::Invalid));
    assert_eq!(region.range(0, 1, 0), Err(Error::Invalid));
    assert_eq!(region.range(0, 1, 3), Err(Error::Invalid));
    assert!(!region.owns(99));
    assert!(region.owns(107));
    assert!(!region.owns(108));
}

#[test]
fn partial_remove_is_precomputed_without_changing_the_live_anchor() {
    let before = VirtualReservation::<8>::new(100, 8).unwrap();
    let after = before.removed(2..5).unwrap();
    assert_eq!(before.active_pages(), 8);
    assert_eq!(after.start(), 100);
    assert_eq!(after.pages(), 8);
    assert_eq!(after.active_pages(), 5);
    assert!(after.owns(101));
    assert!(!after.owns(102));
    assert!(after.owns(105));
    assert_eq!(after.range(2 * PAGE, 1, PAGE), Err(Error::Stale));
    assert_eq!(after.range(PAGE, 5, PAGE), Err(Error::Stale));
    assert_eq!(after.removed(1..6), Err(Error::Stale));
}

#[test]
fn full_release_retains_original_descriptor_and_holes_stay_stale() {
    let original = VirtualReservation::<2>::new(100, 8).unwrap();
    let fragmented = original.removed(2..5).unwrap();
    let emptied = fragmented.removed(0..2).unwrap().removed(5..8).unwrap();
    assert_eq!(emptied.start(), 100);
    assert_eq!(emptied.pages(), 8);
    assert_eq!(emptied.active_pages(), 0);
    assert!(!emptied.owns(100));
    assert_eq!(emptied.range(0, 1, PAGE), Err(Error::Stale));
    assert_eq!(emptied.overlaps(100, 8), Ok(false));
    assert_eq!(original.removed(0..8).unwrap().active_pages(), 0);
}

#[test]
fn split_exhaustion_preserves_every_live_range() {
    let original = VirtualReservation::<1>::new(10, 8).unwrap();
    assert_eq!(original.removed(2..4), Err(Error::Capacity));
    assert_eq!(original.active_pages(), 8);
    for page in 10..18 {
        assert!(original.owns(page));
    }
    let prefix_removed = original.removed(0..2).unwrap();
    assert_eq!(prefix_removed.active_pages(), 6);
    assert!(prefix_removed.owns(12));
    let suffix_removed = original.removed(6..8).unwrap();
    assert_eq!(suffix_removed.active_pages(), 6);
    assert!(!suffix_removed.owns(16));
}

#[test]
fn invalid_and_overflowing_ranges_are_rejected() {
    assert_eq!(VirtualReservation::<1>::new(0, 0), Err(Error::Invalid));
    assert_eq!(VirtualReservation::<0>::new(0, 1), Err(Error::Capacity));
    assert_eq!(
        VirtualReservation::<1>::new(u64::MAX, 1),
        Err(Error::Invalid)
    );
    let region = VirtualReservation::<2>::new(u64::MAX - 8, 8).unwrap();
    assert_eq!(region.overlaps(u64::MAX - 1, 2), Err(Error::Invalid));
    assert_eq!(region.overlaps(0, 0), Err(Error::Invalid));
    assert_eq!(region.removed(4..4), Err(Error::Invalid));
    assert_eq!(region.removed(4..9), Err(Error::Invalid));
    assert_eq!(
        region.range(u64::MAX - 4095, u64::MAX, PAGE),
        Err(Error::Invalid)
    );
}

#[test]
fn half_open_intervals_allow_adjacency_and_hole_reuse() {
    let region = VirtualReservation::<4>::new(10, 8)
        .unwrap()
        .removed(2..5)
        .unwrap();
    assert_eq!(region.overlaps(0, 10), Ok(false));
    assert_eq!(region.overlaps(18, 10), Ok(false));
    assert_eq!(region.overlaps(12, 3), Ok(false));
    assert_eq!(region.overlaps(11, 2), Ok(true));
    assert_eq!(region.overlaps(14, 2), Ok(true));
}

#[test]
fn first_fit_jumps_over_huge_extents_and_handles_no_space() {
    let regions = [
        Some(VirtualReservation::<8>::new(0, HUGE).unwrap()),
        Some(VirtualReservation::<8>::new(HUGE + 2, 2).unwrap()),
    ];
    assert_eq!(first_fit(HUGE + 16, 3, &regions), Ok(HUGE + 4));
    assert_eq!(first_fit(HUGE + 6, 3, &regions), Err(Error::Exhausted));
    assert_eq!(first_fit(HUGE, 1, &regions), Err(Error::Invalid));
}

#[test]
fn first_fit_reuses_live_holes_without_reusing_reservation_identity() {
    let first = VirtualReservation::<4>::new(0, 8)
        .unwrap()
        .removed(2..5)
        .unwrap();
    let reused = VirtualReservation::<4>::new(2, 3).unwrap();
    assert_eq!(first_fit(16, 3, &[Some(first)]), Ok(2));
    assert_eq!(first_fit(16, 3, &[Some(first), Some(reused)]), Ok(8));
    assert_eq!(first.range(2 * PAGE, 3, PAGE), Err(Error::Stale));
    assert_eq!(reused.range(0, 3, PAGE), Ok(0..3));
}

#[test]
fn first_fit_handles_overlapping_input_extents_and_exact_edges() {
    let regions = [
        Some(VirtualReservation::<2>::new(2, 4).unwrap()),
        Some(VirtualReservation::<2>::new(4, 4).unwrap()),
        Some(VirtualReservation::<2>::new(11, 2).unwrap()),
    ];
    assert_eq!(first_fit(16, 3, &regions), Ok(8));
    assert_eq!(first_fit(16, 2, &regions), Ok(0));
    assert_eq!(first_fit::<2>(0, 1, &[]), Err(Error::Invalid));
    assert_eq!(first_fit::<2>(16, 0, &[]), Err(Error::Invalid));
    assert_eq!(first_fit::<2>(16, 17, &[]), Err(Error::Exhausted));
    assert_eq!(first_fit::<2>(16, 16, &[]), Ok(0));
}

#[test]
fn sparse_keys_include_the_reservation_identity() {
    let mut pages = SparsePages::<u64, 2>::new();
    pages.insert(0, 0, 11).unwrap();
    pages.insert(1, 0, 22).unwrap();
    assert_eq!(pages.get(0, 0), Some(&11));
    assert_eq!(pages.get(1, 0), Some(&22));
    assert_eq!(pages.remove(0, 0), Some(11));
    assert_eq!(pages.get(0, 0), None);
    assert_eq!(pages.get(1, 0), Some(&22));
}

#[test]
fn insert_rejects_duplicates_and_upsert_explicitly_returns_the_old_value() {
    let mut pages = SparsePages::<u64, 2>::new();
    pages.insert(0, 4, 11).unwrap();
    assert_eq!(pages.insert(0, 4, 99), Err(Error::Conflict));
    assert_eq!(pages.get(0, 4), Some(&11));
    assert_eq!(pages.upsert(0, 4, 22), Ok(Some(11)));
    assert_eq!(pages.upsert(0, 5, 33), Ok(None));
    let before = pages;
    assert_eq!(pages.insert(0, 6, 44), Err(Error::Capacity));
    assert_eq!(pages.upsert(0, 6, 44), Err(Error::Capacity));
    assert_eq!(pages, before);
}

#[test]
fn batch_capacity_counts_only_missing_keys_without_scanning_virtual_pages() {
    let mut pages = SparsePages::<u64, 3>::new();
    pages.insert(1, 3, 33).unwrap();
    pages.insert(9, 4, 44).unwrap();
    let before = pages;
    assert_eq!(pages.can_insert_range(1, 3..5), Ok(()));
    assert_eq!(pages.can_insert_range(1, 0..HUGE), Err(Error::Capacity));
    assert_eq!(pages.can_insert_range(1, 0..u64::MAX), Err(Error::Capacity));
    assert_eq!(pages.can_insert_range(1, 3..3), Err(Error::Invalid));
    assert_eq!(pages, before);
}

#[test]
fn sparse_page_can_retain_an_anonymous_commitment_and_owned_mapping() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct State {
        reserved: Option<u64>,
        mapping: Option<u64>,
    }
    let mut pages = SparsePages::<State, 8>::new();
    pages
        .insert(
            1,
            HUGE - 1,
            State {
                reserved: Some(11),
                mapping: Some(22),
            },
        )
        .unwrap();
    assert_eq!(pages.len(), 1);
    pages.get_mut(1, HUGE - 1).unwrap().mapping = None;
    assert_eq!(pages.get(1, HUGE - 1).unwrap().reserved, Some(11));
    assert_eq!(
        pages.iter().next().map(|(r, p, _)| (r, p)),
        Some((1, HUGE - 1))
    );
}

#[test]
fn sparse_iteration_and_reuse_visit_only_stored_keys() {
    let mut pages = SparsePages::<u64, 2>::new();
    pages.insert(2, 0, 1).unwrap();
    pages.insert(2, HUGE - 1, 2).unwrap();
    for (_, _, value) in pages.iter_mut() {
        *value += 10;
    }
    assert_eq!(pages.get(2, 0), Some(&11));
    assert_eq!(pages.get(2, HUGE - 1), Some(&12));
    assert_eq!(pages.free_capacity(), 0);
    assert_eq!(pages.remove(2, 0), Some(11));
    pages.insert(3, 0, 33).unwrap();
    assert_eq!(pages.get(2, 0), None);
    assert_eq!(pages.get(3, 0), Some(&33));
    assert_eq!(pages.iter().count(), 2);
}

#[test]
fn zero_sparse_capacity_is_an_explicit_bounded_refusal() {
    let mut pages = SparsePages::<u64, 0>::new();
    assert_eq!(pages.insert(0, 0, 1), Err(Error::Capacity));
    assert_eq!(pages.can_insert_range(0, 0..1), Err(Error::Capacity));
    assert_eq!(pages.remove(0, 0), None);
    assert!(pages.is_empty());
}
