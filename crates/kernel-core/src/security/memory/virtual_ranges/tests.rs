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
fn aligned_fit_stays_inside_the_selected_process_class() {
    let rows = [
        VirtualReservation::<4>::new(0, 7).unwrap(),
        VirtualReservation::<4>::new(8, 16)
            .unwrap()
            .removed(8..12)
            .unwrap(),
        VirtualReservation::<4>::new(32, 8).unwrap(),
    ];
    let fit = |range, count, alignment| {
        first_fit_aligned_regions(40, range, count, alignment, rows.iter())
    };
    assert_eq!(fit(7..32, 4, 8), Ok(16));
    assert_eq!(fit(7..32, 5, 8), Ok(24));
    assert_eq!(fit(7..32, 9, 8), Err(Error::Exhausted));
    assert_eq!(fit(7..32, 4, 3), Err(Error::Invalid));
    assert_eq!(fit(7..41, 4, 8), Err(Error::Invalid));
    assert_eq!(fit(32..32, 1, 1), Err(Error::Invalid));
    assert_eq!(
        first_fit_aligned_regions(u64::MAX, u64::MAX - 1..u64::MAX, 1, 4, rows.iter()),
        Err(Error::Exhausted),
    );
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

fn draw(word: u64) -> [u8; 8] {
    word.to_le_bytes()
}

#[test]
fn randomized_fit_samples_uniform_aligned_slots_without_mapping() {
    // Window 16 pages, need 4, alignment 4 -> slots = (16-4)/4+1 = 4. Four
    // divides 2^64 evenly, so every draw is admitted (no incomplete group).
    let empty: [Option<VirtualReservation<2>>; 0] = [];
    assert_eq!(randomized_fit(16, 4, 4, &[draw(0), draw(1)], &empty), Ok(0));
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(3), draw(0)], &empty),
        Ok(12)
    );
    // Window 12 -> slots = 3, which does not divide 2^64: the incomplete final
    // group (u64::MAX) is rejected, then the next distinct draw places.
    assert_eq!(
        randomized_fit(12, 4, 4, &[draw(u64::MAX), draw(2)], &empty),
        Ok(8)
    );
}

#[test]
fn randomized_fit_fails_closed_on_insufficient_entropy() {
    let empty: [Option<VirtualReservation<2>>; 0] = [];
    // Empty draw stream.
    assert_eq!(randomized_fit(16, 4, 4, &[], &empty), Err(Error::Exhausted));
    // A single draw is below the distinct floor even though the slot is free.
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(0)], &empty),
        Err(Error::Exhausted)
    );
    // Sixteen identical draws model a stuck source: still fail closed.
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(1); 16], &empty),
        Err(Error::Exhausted)
    );
    // Only the first MAX_ASLR_ATTEMPTS draws count; a later distinct draw does
    // not rescue an insufficient prefix.
    let mut draws = [draw(1); 17];
    draws[16] = draw(2);
    assert_eq!(
        randomized_fit(16, 4, 4, &draws, &empty),
        Err(Error::Exhausted)
    );
}

#[test]
fn randomized_fit_refuses_zero_entropy_window_and_no_space() {
    let empty: [Option<VirtualReservation<2>>; 0] = [];
    // Exact-fit window has a single slot: zero placement entropy.
    assert_eq!(
        randomized_fit(4, 4, 4, &[draw(0), draw(1)], &empty),
        Err(Error::Exhausted)
    );
    assert_eq!(
        randomized_fit(16, 17, 4, &[draw(0), draw(1)], &empty),
        Err(Error::Exhausted)
    );
    for (window, need, align) in [(0, 4, 4), (16, 0, 4), (16, 4, 0)] {
        assert_eq!(
            randomized_fit(window, need, align, &[draw(0), draw(1)], &empty),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn randomized_fit_never_returns_a_colliding_base_and_never_falls_back() {
    // Live extent covers slots 0 and 1 (pages 0..8); only slots 2/3 are free.
    let regions = [Some(VirtualReservation::<2>::new(0, 8).unwrap())];
    // Draws selecting colliding slots are rejected; a free slot is admitted.
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(0), draw(2)], &regions),
        Ok(8)
    );
    // Every considered draw collides -> Exhausted, NOT a deterministic base.
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(0), draw(1)], &regions),
        Err(Error::Exhausted)
    );
    // A region outside the window is invalid geometry.
    let outside = [Some(VirtualReservation::<2>::new(12, 8).unwrap())];
    assert_eq!(
        randomized_fit(16, 4, 4, &[draw(0), draw(1)], &outside),
        Err(Error::Invalid)
    );
}

#[test]
fn randomized_fit_respects_live_holes_and_alignment_like_first_fit() {
    let fragmented = VirtualReservation::<4>::new(0, 8)
        .unwrap()
        .removed(2..5)
        .unwrap();
    // Hole pages 2..5 (3 pages). alignment 1, need 3, window 16 -> many slots;
    // the only non-colliding 3-page extent is the hole at page 2.
    let regions = [Some(fragmented)];
    assert_eq!(
        randomized_fit(16, 3, 1, &[draw(2), draw(0)], &regions),
        Ok(2)
    );
    // first_fit remains deterministic and is explicitly not the ASLR path.
    assert_eq!(first_fit(16, 3, &regions), Ok(2));
}

#[test]
fn scoped_pages_keep_same_region_page_separate_and_share_capacity() {
    let a = SparsePageScope::for_slot(0, 64).unwrap();
    let b = SparsePageScope::for_slot(1, 64).unwrap();
    let mut pages = SparsePages::<u64, 2>::new();
    pages.scoped(a).insert(3, 9, 11).unwrap();
    pages.scoped(b).insert(3, 9, 22).unwrap();
    assert_eq!(pages.scoped(a).get(3, 9), Some(&11));
    assert_eq!(pages.scoped(b).get(3, 9), Some(&22));
    assert_eq!(pages.scoped(a).free_capacity(), 0);
    assert_eq!(pages.scoped(b).insert(4, 0, 33), Err(Error::Capacity));
    assert_eq!(pages.scoped(a).remove(3, 9), Some(11));
    assert!(!pages.scope_is_empty(b));
    assert!(pages.scope_is_empty(a));
    assert_eq!(pages.scoped(b).get(3, 9), Some(&22));
}

#[test]
fn scoped_pages_bound_physical_windows_and_do_not_escape_region_namespace() {
    let a = SparsePageScope::for_slot(0, 64).unwrap();
    let b = SparsePageScope::for_slot(1, 64).unwrap();
    let mut pages = SparsePages::<u64, 4>::new();
    pages.scoped(b).insert(0, 0, 1).unwrap();
    pages.scoped(a).insert(0, 0, 2).unwrap();
    assert_eq!(pages.scoped(a).slot_window(0, 1).unwrap().count(), 0);
    assert_eq!(pages.scoped(a).slot_window(1, 1).unwrap().count(), 1);
    assert!(pages.scoped(a).slot_window(4, 1).is_err());
    assert_eq!(pages.scoped(a).insert(64, 0, 3), Err(Error::Invalid));
    assert_eq!(pages.scoped(a).get(64, 0), None);
    assert_eq!(SparsePageScope::for_slot(1, 0), Err(Error::Invalid));
    assert_eq!(
        SparsePageScope::for_slot(usize::MAX, 2),
        Err(Error::Capacity)
    );
}

#[cfg(any(
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-group-arena-trial"
))]
#[test]
fn compact_keys_refuse_out_of_range_without_aliasing_other_spaces() {
    let mut states = SparsePages::<u64, 3>::new();
    let end = 1_u64 << 32;
    states.insert(0, 0, 11).unwrap();
    states.insert(1, end - 1, 12).unwrap();
    assert_eq!(
        states.can_insert_range(0, end..end + 1),
        Err(Error::Capacity)
    );
    assert_eq!(states.insert(0, end, 99), Err(Error::Capacity));
    assert_eq!(states.upsert(end as usize, 0, 99), Err(Error::Capacity));
    assert!(states.remove(end as usize, 0).is_none());
    assert!(states.get(0, end).is_none());
    assert_eq!(states.get(0, 0), Some(&11));
    assert_eq!(states.get(1, end - 1), Some(&12));
    assert_eq!(states.len(), 2);
}

#[cfg(feature = "v0303-browser-image-trial")]
#[test]
fn browser_image_slots_reject_truncation_before_and_during_insert() {
    let mut rows = SparsePages::<u8, 3>::new();
    let last_slot = usize::from(u16::MAX);
    let last_page = u64::from(u32::MAX);
    rows.insert(0, 0, 7).unwrap();
    rows.can_insert_range(last_slot, last_page..last_page + 1)
        .unwrap();
    rows.insert(last_slot, last_page, 9).unwrap();
    for (slot, page) in [(last_slot + 1, 0), (0, last_page + 1)] {
        assert_eq!(
            rows.can_insert_range(slot, page..page + 1),
            Err(Error::Capacity)
        );
        assert_eq!(rows.insert(slot, page, 11), Err(Error::Capacity));
        assert_eq!(rows.upsert(slot, page, 13), Err(Error::Capacity));
        assert_eq!(rows.get(slot, page), None);
    }
    assert_eq!(rows.get(0, 0), Some(&7));
    assert_eq!(rows.get(last_slot, last_page), Some(&9));
    assert_eq!(rows.len(), 2);
}

#[cfg(feature = "v0303-group-arena-trial")]
#[test]
fn arena_compact_keys_check_both_fields_before_effects() {
    let last_region = if cfg!(feature = "v0303-browser-image-trial") {
        usize::from(u16::MAX)
    } else {
        u32::MAX as usize
    };
    let last_page = u64::from(u32::MAX);
    let mut pages = SparsePages::<u64, 4>::new();
    pages.insert(0, 0, 7).unwrap();
    pages
        .can_insert_range(last_region, last_page..last_page + 1)
        .unwrap();
    pages.insert(last_region, last_page, u64::MAX).unwrap();
    assert_eq!(pages.get(last_region, last_page), Some(&u64::MAX));
    let before = pages;
    for (region, page) in [(last_region + 1, 0), (0, last_page + 1)] {
        assert_eq!(
            pages.can_insert_range(region, page..page + 1),
            Err(Error::Capacity)
        );
        assert_eq!(pages.insert(region, page, 11), Err(Error::Capacity));
        assert_eq!(pages.upsert(region, page, 13), Err(Error::Capacity));
        assert_eq!(pages.get(region, page), None);
        assert_eq!(pages.get_mut(region, page), None);
        assert_eq!(pages.remove(region, page), None);
        assert_eq!(pages, before);
    }
    assert!(
        pages
            .iter()
            .map(|(r, p, v)| (r, p, *v))
            .eq([(0, 0, 7), (last_region, last_page, u64::MAX)])
    );
    for (_, _, value) in pages.iter_mut() {
        *value = value.wrapping_sub(1);
    }
    assert_eq!(pages.remove(last_region, last_page), Some(u64::MAX - 1));
    assert_eq!(pages.get(0, 0), Some(&6));
}

#[cfg(feature = "v0303-group-arena-trial")]
#[test]
fn arena_scope_encoding_overflow_cannot_alias_a_live_scope() {
    let last_region = if cfg!(feature = "v0303-browser-image-trial") {
        usize::from(u16::MAX)
    } else {
        u32::MAX as usize
    };
    let valid = SparsePageScope::for_slot(last_region / 64, 64).unwrap();
    let outside = SparsePageScope::for_slot(last_region / 64 + 1, 64).unwrap();
    let low = SparsePageScope::for_slot(0, 64).unwrap();
    let mut pages = SparsePages::<u64, 4>::new();
    pages.scoped(low).insert(0, 0, 17).unwrap();
    pages.scoped(valid).insert(63, 0, 19).unwrap();
    let before = pages;
    for withheld in [0, 1] {
        let mut view = pages.scoped_reserving(outside, withheld).unwrap();
        assert_eq!(view.can_insert_range(0, 0..1), Err(Error::Capacity));
        assert_eq!(view.insert(0, 0, 23), Err(Error::Capacity));
        assert_eq!(view.upsert(0, 0, 29), Err(Error::Capacity));
        assert_eq!(view.get(0, 0), None);
        assert_eq!(view.get_mut(0, 0), None);
        assert_eq!(view.remove(0, 0), None);
        assert_eq!(view.iter().count(), 0);
        assert_eq!(view.slot_window(0, 4).unwrap().count(), 0);
    }
    assert_eq!(pages, before);
    assert!(pages.scope_is_empty(outside));
    assert!(!pages.scope_is_empty(valid));
}

#[cfg(feature = "v0303-group-arena-trial")]
#[test]
fn arena_all_2048_rows_preserve_three_scopes_and_full_values() {
    // The deployed three-root Profile keeps all 2,048 shared rows. Values are
    // opaque to SparsePages; high generation/identity bits must survive each
    // lookup, replacement, physical-window iteration and removal unchanged.
    type Value = (u64, u64, u64);
    let mut pages = SparsePages::<Value, 2048>::new();
    let scopes = core::array::from_fn::<_, 3, _>(|n| SparsePageScope::for_slot(n, 64).unwrap());
    let key = |n: usize| (n % 3, (n / 3) % 64, HUGE - 1 - (n / 192) as u64);
    let value = |n: usize| {
        (
            u64::MAX - n as u64,
            1_u64 << 63 | n as u64,
            0xfeed_cafe_0000_0000 | n as u64,
        )
    };
    for n in 0..2048 {
        let (slot, region, page) = key(n);
        pages
            .scoped(scopes[slot])
            .insert(region, page, value(n))
            .unwrap();
    }
    assert_eq!(pages.len(), 2048);
    assert_eq!(pages.free_capacity(), 0);
    assert_eq!(
        pages.scoped(scopes[2]).insert(63, 0, value(2048)),
        Err(Error::Capacity)
    );
    let (slot, region, page) = key(2047);
    assert_eq!(
        pages.scoped(scopes[slot]).insert(region, page, value(0)),
        Err(Error::Conflict)
    );
    assert_eq!(
        pages.scoped(scopes[slot]).upsert(region, page, value(2047)),
        Ok(Some(value(2047)))
    );
    for n in 0..2048 {
        let (slot, region, page) = key(n);
        assert_eq!(
            pages.scoped(scopes[slot]).get(region, page),
            Some(&value(n))
        );
        let observed = pages.slot_window(n, 1).unwrap().next().unwrap();
        assert_eq!(
            (observed.0, observed.1, *observed.2),
            (slot * 64 + region, page, value(n))
        );
    }
    for n in 0..2048 {
        let (slot, region, page) = key(n);
        assert_eq!(
            pages.scoped(scopes[slot]).remove(region, page),
            Some(value(n))
        );
    }
    assert_eq!(pages.free_capacity(), 2048);
    assert!(scopes.into_iter().all(|scope| pages.scope_is_empty(scope)));
}

#[cfg(not(any(
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-group-arena-trial"
)))]
#[test]
fn ordinary_sparse_keys_keep_the_full_uncompressed_domain() {
    let mut pages = SparsePages::<u64, 2>::new();
    pages.insert(usize::MAX, u64::MAX, 31).unwrap();
    assert_eq!(pages.get(usize::MAX, u64::MAX), Some(&31));
    assert_eq!(pages.remove(usize::MAX, u64::MAX), Some(31));
}
