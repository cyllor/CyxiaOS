use super::*;

#[test]
fn browser_trial_geometry_matches_complete_v8_reservation_without_changing_default() {
    use crate::security::memory::browser_layout::BrowserLayout;
    let layout = BrowserLayout::trial_v1();
    let range = layout.v8().reservation;
    let region =
        AnonymousRegion::new(AnonymousGeometry::BrowserTrial256GiBV1, range.start).unwrap();
    assert_eq!(region.base(), range.start);
    assert_eq!(region.end(), range.end);
    assert_eq!(region.pages(), 67_108_864);
    assert_eq!(
        region.page_address(region.pages() - 1),
        Some(range.end - PAGE_BYTES)
    );
    assert_eq!(region.page_address(region.pages()), None);
    assert_eq!(ANONYMOUS_WINDOW, (64 << 30)..(256 << 30));
    assert_eq!(
        AnonymousRegion::new(AnonymousGeometry::Legacy2MiB, range.end - EL0_LEAF_BYTES),
        Err(Error::Invalid)
    );
    for base in [
        range.start - EL0_LEAF_BYTES,
        range.start + EL0_LEAF_BYTES,
        range.start + (4 << 30),
    ] {
        assert_eq!(
            AnonymousRegion::new(AnonymousGeometry::BrowserTrial256GiBV1, base),
            Err(Error::Invalid)
        );
    }
    for word in [0u64, 1, u64::MAX] {
        assert_eq!(
            select_anonymous_region(
                &[word.to_le_bytes()],
                AnonymousGeometry::BrowserTrial256GiBV1
            ),
            Ok(region)
        );
    }
}

#[test]
fn anonymous_geometry_legacy_keeps_old_extent_and_selector() {
    assert_eq!(EL0_LEAF_BYTES, 2 * 1024 * 1024);
    for word in [0, 1, 51_117, ANONYMOUS_LEAVES - 1, u64::MAX] {
        let draw = [word.to_le_bytes()];
        assert_eq!(
            select_anonymous_region(&draw, AnonymousGeometry::Legacy2MiB).map(|r| r.base()),
            select_anonymous_aperture(&draw)
        );
    }
    let last = ANONYMOUS_WINDOW.end - EL0_LEAF_BYTES;
    let region = AnonymousRegion::new(AnonymousGeometry::Legacy2MiB, last).unwrap();
    assert_eq!(region.geometry(), AnonymousGeometry::Legacy2MiB);
    assert_eq!(region.base(), last);
    assert_eq!(region.end(), ANONYMOUS_WINDOW.end);
    assert_eq!(region.pages(), 512);
    assert!(valid_anonymous_aperture(last));
}

#[test]
fn anonymous_geometry_trial_accepts_complete_first_and_last_extent() {
    let bytes = 2 << 30;
    let first =
        AnonymousRegion::new(AnonymousGeometry::Trial2GiBV1, ANONYMOUS_WINDOW.start).unwrap();
    let last =
        AnonymousRegion::new(AnonymousGeometry::Trial2GiBV1, ANONYMOUS_WINDOW.end - bytes).unwrap();
    assert_eq!(first.geometry(), AnonymousGeometry::Trial2GiBV1);
    assert_eq!(first.end() - first.base(), bytes);
    assert_eq!(first.pages(), 524_288);
    assert_eq!(last.end(), ANONYMOUS_WINDOW.end);
    // Two-MiB-aligned placement may cross three distinct L1 entries.
    let shifted = AnonymousRegion::new(
        AnonymousGeometry::Trial2GiBV1,
        first.base() + EL0_LEAF_BYTES,
    )
    .unwrap();
    assert_eq!(((shifted.end() - 1) >> 30) - (shifted.base() >> 30), 2);
    assert_ne!(first, shifted);
}

#[test]
fn anonymous_geometry_rejects_alignment_overflow_and_partial_extents() {
    for geometry in [
        AnonymousGeometry::Legacy2MiB,
        AnonymousGeometry::Trial2GiBV1,
    ] {
        for base in [
            0,
            ANONYMOUS_WINDOW.start - EL0_LEAF_BYTES,
            ANONYMOUS_WINDOW.start + 4096,
            ANONYMOUS_WINDOW.end,
            u64::MAX,
            u64::MAX & !(EL0_LEAF_BYTES - 1),
        ] {
            assert_eq!(AnonymousRegion::new(geometry, base), Err(Error::Invalid));
        }
    }
    let old_last = ANONYMOUS_WINDOW.end - EL0_LEAF_BYTES;
    assert!(AnonymousRegion::new(AnonymousGeometry::Legacy2MiB, old_last).is_ok());
    assert_eq!(
        AnonymousRegion::new(AnonymousGeometry::Trial2GiBV1, old_last),
        Err(Error::Invalid)
    );
    assert_eq!(
        AnonymousRegion::new(
            AnonymousGeometry::Trial2GiBV1,
            ANONYMOUS_WINDOW.end - (2 << 30) + EL0_LEAF_BYTES
        ),
        Err(Error::Invalid)
    );
}

#[test]
fn anonymous_geometry_page_address_and_contains_are_exact_half_open_bounds() {
    for geometry in [
        AnonymousGeometry::Legacy2MiB,
        AnonymousGeometry::Trial2GiBV1,
    ] {
        let region = AnonymousRegion::new(geometry, ANONYMOUS_WINDOW.start).unwrap();
        assert_eq!(region.page_address(0), Some(region.base()));
        assert_eq!(
            region.page_address(region.pages() - 1),
            Some(region.end() - PAGE_BYTES)
        );
        assert_eq!(region.page_address(region.pages()), None);
        assert_eq!(region.page_address(u64::MAX), None);
        assert!(!region.contains(region.base() - 1));
        assert!(region.contains(region.base()));
        assert!(region.contains(region.end() - 1));
        assert!(!region.contains(region.end()));
        assert!(!region.contains(u64::MAX));
    }
}

#[test]
fn anonymous_geometry_trial_selects_uniform_complete_slots() {
    let slots = (ANONYMOUS_WINDOW.end - ANONYMOUS_WINDOW.start - (2 << 30)) / EL0_LEAF_BYTES + 1;
    for (word, expected) in [
        (0, ANONYMOUS_WINDOW.start),
        (slots - 1, ANONYMOUS_WINDOW.end - (2 << 30)),
        (slots, ANONYMOUS_WINDOW.start),
    ] {
        let region =
            select_anonymous_region(&[word.to_le_bytes()], AnonymousGeometry::Trial2GiBV1).unwrap();
        assert_eq!(region.base(), expected);
        assert_eq!(region.end(), expected + (2 << 30));
    }
}

#[test]
fn anonymous_geometry_selection_keeps_bounded_rejection_sampling() {
    for geometry in [
        AnonymousGeometry::Legacy2MiB,
        AnonymousGeometry::Trial2GiBV1,
    ] {
        let mut draws = [u64::MAX.to_le_bytes(); 17];
        draws[16] = 0u64.to_le_bytes();
        assert_eq!(
            select_anonymous_region(&draws, geometry),
            Err(Error::Exhausted)
        );
        draws[15] = draws[16];
        assert_eq!(
            select_anonymous_region(&draws, geometry).map(|r| r.base()),
            Ok(ANONYMOUS_WINDOW.start)
        );
        assert_eq!(
            select_anonymous_region(&[], geometry),
            Err(Error::Exhausted)
        );
    }
}
