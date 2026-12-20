//! Candidate windows for native business address spaces.

use super::{Error, PAGE_BYTES, ROLE_STACK_BYTES};
use core::ops::Range;

pub const PIE_WINDOW: Range<u64> = 0x0000_0001_0000_0000..0x0000_0008_0000_0000;
pub const ANONYMOUS_WINDOW: Range<u64> = 0x0000_0010_0000_0000..0x0000_0040_0000_0000;
pub const STACK_TOP_WINDOW: Range<u64> = 0x0000_0060_0000_0000..0x0000_0070_0000_0000;
pub const EL0_LEAF_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_RANDOM_ATTEMPTS: usize = 16;
/// Minimum aligned placement slots for an ASLR candidate (>= 1 bit of freedom).
/// The fixed 256 GiB browser trial window has a single slot and zero placement
/// entropy, so it must fail closed rather than claim randomization. CANDIDATE
/// policy floor, not a frozen BrowserProfile value.
pub const MIN_ASLR_PLACEMENT_SLOTS: u64 = 2;
/// Minimum pairwise-distinct draws among the considered attempts; an empty or
/// stuck entropy source fails closed. CANDIDATE policy floor.
pub const MIN_ASLR_DISTINCT_DRAWS: usize = 2;

const STACK_BYTES: u64 = ROLE_STACK_BYTES as u64;
const STACK_TOPS_PER_LEAF: u64 = (EL0_LEAF_BYTES - STACK_BYTES) / PAGE_BYTES;
const STACK_TOPS: u64 =
    (STACK_TOP_WINDOW.end - STACK_TOP_WINDOW.start) / EL0_LEAF_BYTES * STACK_TOPS_PER_LEAF - 1;
const ANONYMOUS_LEAVES: u64 = (ANONYMOUS_WINDOW.end - ANONYMOUS_WINDOW.start) / EL0_LEAF_BYTES;

/// Explicit native anonymous-address geometry. This is an internal adapter
/// choice, not an extension of the frozen task-service grant's wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnonymousGeometry {
    Legacy2MiB,
    Trial2GiBV1,
    /// Fixed complete V8 reservation for the explicit bounded trial only.
    /// This does not change ANONYMOUS_WINDOW or authorize a production grant.
    BrowserTrial256GiBV1,
    /// Whole sparse process aperture. The bootstrap PIE and its main stack
    /// stay in their own random windows on either side. The VM owner must
    /// select an authorized subrange before reserving or publishing a leaf.
    BrowserProcess352GiBV2,
}

impl AnonymousGeometry {
    pub const fn sparse_browser(self) -> bool {
        matches!(
            self,
            Self::BrowserTrial256GiBV1 | Self::BrowserProcess352GiBV2
        )
    }

    pub const fn bytes(self) -> u64 {
        match self {
            Self::Legacy2MiB => EL0_LEAF_BYTES,
            Self::Trial2GiBV1 => 2 << 30,
            Self::BrowserTrial256GiBV1 => 256 << 30,
            Self::BrowserProcess352GiBV2 => 352 << 30,
        }
    }

    pub const fn window(self) -> Range<u64> {
        match self {
            Self::BrowserTrial256GiBV1 => (64 << 30)..(320 << 30),
            Self::BrowserProcess352GiBV2 => (32 << 30)..(384 << 30),
            _ => ANONYMOUS_WINDOW,
        }
    }

    const fn alignment(self) -> u64 {
        match self {
            Self::BrowserTrial256GiBV1 | Self::BrowserProcess352GiBV2 => 4 << 30,
            _ => EL0_LEAF_BYTES,
        }
    }
}

/// A checked complete extent inside the existing anonymous placement window.
/// Holding a region supplies geometry only: it grants no VA ownership,
/// physical commitment, table budget or right to change descriptors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnonymousRegion {
    geometry: AnonymousGeometry,
    base: u64,
}

impl AnonymousRegion {
    pub fn new(geometry: AnonymousGeometry, base: u64) -> Result<Self, Error> {
        let window = geometry.window();
        if !base.is_multiple_of(geometry.alignment())
            || !window.contains(&base)
            || base
                .checked_add(geometry.bytes())
                .is_none_or(|end| end > window.end)
        {
            return Err(Error::Invalid);
        }
        Ok(Self { geometry, base })
    }

    pub const fn geometry(self) -> AnonymousGeometry {
        self.geometry
    }

    pub const fn base(self) -> u64 {
        self.base
    }

    pub const fn end(self) -> u64 {
        // The private constructor checked this addition and the whole extent.
        self.base + self.geometry.bytes()
    }

    pub const fn pages(self) -> u64 {
        self.geometry.bytes() / PAGE_BYTES
    }

    pub const fn contains(self, address: u64) -> bool {
        address >= self.base && address < self.end()
    }

    pub fn page_address(self, page: u64) -> Option<u64> {
        if page >= self.pages() {
            return None;
        }
        page.checked_mul(PAGE_BYTES)?.checked_add(self.base)
    }
}

/// Uniform bounded sampling over bases whose entire selected extent fits.
/// The legacy selector below retains its original 2 MiB behavior.
pub fn select_anonymous_region(
    draws: &[[u8; 8]],
    geometry: AnonymousGeometry,
) -> Result<AnonymousRegion, Error> {
    let window = geometry.window();
    let slots = (window.end - window.start - geometry.bytes()) / geometry.alignment() + 1;
    select(draws, |draw| {
        let index = slot(u64::from_le_bytes(*draw), slots)?;
        AnonymousRegion::new(geometry, window.start + index * geometry.alignment()).ok()
    })
}

/// Bounded ASLR candidate over the existing geometry windows (CANDIDATE).
///
/// Fails closed (`Exhausted`) when the window offers fewer than
/// `MIN_ASLR_PLACEMENT_SLOTS` aligned slots (zero placement entropy, e.g. the
/// fixed 256 GiB browser trial window), the draw stream is empty or has fewer
/// than `MIN_ASLR_DISTINCT_DRAWS` distinct words among the considered attempts,
/// or every bounded attempt is rejected. It never falls back to a deterministic
/// base. The existing `select_anonymous_region` / `select_anonymous_aperture`
/// selectors and the default grant geometry are unchanged; this grants no VA
/// ownership, physical commitment or production authorization.
pub fn select_anonymous_region_aslr(
    draws: &[[u8; 8]],
    geometry: AnonymousGeometry,
) -> Result<AnonymousRegion, Error> {
    let window = geometry.window();
    let slots = (window.end - window.start - geometry.bytes()) / geometry.alignment() + 1;
    if slots < MIN_ASLR_PLACEMENT_SLOTS {
        return Err(Error::Exhausted);
    }
    let mut words = [0u64; MAX_RANDOM_ATTEMPTS];
    let mut count = 0usize;
    for draw in draws.iter().take(MAX_RANDOM_ATTEMPTS) {
        words[count] = u64::from_le_bytes(*draw);
        count += 1;
    }
    if count == 0 {
        return Err(Error::Exhausted);
    }
    let mut distinct = 0usize;
    for i in 0..count {
        let mut duplicate = false;
        for j in 0..i {
            if words[i] == words[j] {
                duplicate = true;
                break;
            }
        }
        if !duplicate {
            distinct += 1;
        }
    }
    if distinct < MIN_ASLR_DISTINCT_DRAWS {
        return Err(Error::Exhausted);
    }
    select(draws, |draw| {
        let index = slot(u64::from_le_bytes(*draw), slots)?;
        AnonymousRegion::new(geometry, window.start + index * geometry.alignment()).ok()
    })
}

fn select<const BYTES: usize, T>(
    draws: &[[u8; BYTES]],
    place: impl FnMut(&[u8; BYTES]) -> Option<T>,
) -> Result<T, Error> {
    draws
        .iter()
        .take(MAX_RANDOM_ATTEMPTS)
        .find_map(place)
        .ok_or(Error::Exhausted)
}

fn slot(word: u64, count: u64) -> Option<u64> {
    // Reject the final incomplete group so every slot has the same probability.
    let index = word % count;
    (word - index <= u64::MAX - (count - 1)).then_some(index)
}

fn valid_image_size(image_bytes: u64) -> bool {
    (1..=EL0_LEAF_BYTES).contains(&image_bytes) && image_bytes.is_multiple_of(PAGE_BYTES)
}

pub fn validate_image_and_stack(image: u64, stack_top: u64, image_bytes: u64) -> bool {
    if !valid_image_size(image_bytes)
        || !PIE_WINDOW.contains(&image)
        || !image.is_multiple_of(EL0_LEAF_BYTES)
        || image + image_bytes > PIE_WINDOW.end
    {
        return false;
    }
    validate_stack(stack_top)
}

/// Both position-independent and fixed-address images need a guard page
/// and a complete randomized stack within a single leaf table.
pub fn validate_stack(stack_top: u64) -> bool {
    if !STACK_TOP_WINDOW.contains(&stack_top) || !stack_top.is_multiple_of(PAGE_BYTES) {
        return false;
    }
    let guard = stack_top - STACK_BYTES - PAGE_BYTES;
    guard >= STACK_TOP_WINDOW.start && guard / EL0_LEAF_BYTES == (stack_top - 1) / EL0_LEAF_BYTES
}

pub fn select_image_and_stack(draws: &[[u8; 16]], image_bytes: u64) -> Result<(u64, u64), Error> {
    if !valid_image_size(image_bytes) {
        return Err(Error::Invalid);
    }
    select(draws, |draw| place_pair(draw, PIE_WINDOW.end, image_bytes))
}

/// The signed browser bootstrap is confined to ImageLoader, leaving the
/// separate libc partition untouched. Both words must vary before use.
pub fn select_browser_image_and_stack(
    draws: &[[u8; 16]],
    image_bytes: u64,
) -> Result<(u64, u64), Error> {
    if !valid_image_size(image_bytes) {
        return Err(Error::Invalid);
    }
    let mut choices = draws
        .iter()
        .take(MAX_RANDOM_ATTEMPTS)
        .filter_map(|draw| place_pair(draw, 16 << 30, image_bytes));
    let first = choices.next().ok_or(Error::Exhausted)?;
    let mut image_choice = false;
    let mut stack_choice = false;
    for (image, stack) in choices {
        image_choice |= image != first.0;
        stack_choice |= stack != first.1;
        if image_choice && stack_choice {
            return Ok(first);
        }
    }
    Err(Error::Exhausted)
}

fn place_pair(draw: &[u8; 16], image_end: u64, image_bytes: u64) -> Option<(u64, u64)> {
    let image_slots = (image_end - PIE_WINDOW.start - image_bytes) / EL0_LEAF_BYTES + 1;
    let image_slot = slot(
        u64::from_le_bytes(draw[..8].try_into().unwrap()),
        image_slots,
    )?;
    let stack_slot = slot(
        u64::from_le_bytes(draw[8..].try_into().unwrap()),
        STACK_TOPS,
    )?;
    let image = PIE_WINDOW.start + image_slot * EL0_LEAF_BYTES;
    let stack_top = STACK_TOP_WINDOW.start
        + stack_slot / STACK_TOPS_PER_LEAF * EL0_LEAF_BYTES
        + (stack_slot % STACK_TOPS_PER_LEAF + 1) * PAGE_BYTES
        + STACK_BYTES;
    Some((image, stack_top))
}

/// One private leaf table backs the signed task group's checked VM operations.
pub fn valid_anonymous_aperture(base: u64) -> bool {
    ANONYMOUS_WINDOW.contains(&base)
        && base.is_multiple_of(EL0_LEAF_BYTES)
        && base + EL0_LEAF_BYTES <= ANONYMOUS_WINDOW.end
}

pub fn select_anonymous_aperture(draws: &[[u8; 8]]) -> Result<u64, Error> {
    select(draws, |draw| {
        let index = slot(u64::from_le_bytes(*draw), ANONYMOUS_LEAVES)?;
        Some(ANONYMOUS_WINDOW.start + index * EL0_LEAF_BYTES)
    })
}

#[cfg(test)]
mod geometry_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_pair_needs_independent_variation_and_stays_below_libc() {
        let first = pair_draw(0, 0);
        for stuck in [pair_draw(0, 1), pair_draw(1, 0), pair_draw(6144, 1), first] {
            assert_eq!(
                select_browser_image_and_stack(&[first, stuck], PAGE_BYTES),
                Err(Error::Exhausted)
            );
        }
        let draws = [pair_draw(6143, 8), first];
        let (base, stack) = select_browser_image_and_stack(&draws, EL0_LEAF_BYTES).unwrap();
        assert_eq!(base + EL0_LEAF_BYTES, 16 << 30);
        assert!(validate_image_and_stack(base, stack, EL0_LEAF_BYTES));
    }

    fn pair_draw(image: u64, stack: u64) -> [u8; 16] {
        let mut draw = [0; 16];
        draw[..8].copy_from_slice(&image.to_le_bytes());
        draw[8..].copy_from_slice(&stack.to_le_bytes());
        draw
    }

    #[test]
    fn native_pie_covers_first_and_last_frozen_slot() {
        let image_bytes = 65_536;
        let first = select_image_and_stack(&[pair_draw(0, 0)], image_bytes).unwrap();
        let last = select_image_and_stack(&[pair_draw(14_335, 0)], image_bytes).unwrap();
        assert_eq!(first.0, 4 << 30);
        assert_eq!(last.0, (32 << 30) - 2_097_152);
        assert!(validate_image_and_stack(last.0, last.1, image_bytes));
        assert!(!validate_image_and_stack(32 << 30, last.1, image_bytes));
        assert!(!validate_image_and_stack(
            first.0 + 4096,
            first.1,
            image_bytes
        ));
    }

    #[test]
    fn native_stack_excludes_window_end_and_keeps_one_private_guard_page() {
        let image_bytes = 65_536;
        let first = select_image_and_stack(&[pair_draw(0, 0)], image_bytes).unwrap();
        let last = select_image_and_stack(&[pair_draw(0, 32_768 * 504 - 2)], image_bytes).unwrap();
        assert_eq!(first.1, (384 << 30) + 9 * 4096);
        assert_eq!(last.1, (448 << 30) - 4096);
        assert!(validate_image_and_stack(last.0, last.1, image_bytes));
        for top in [(384 << 30) + 8 * 4096, first.1 - 1, 448 << 30] {
            assert!(!validate_image_and_stack(first.0, top, image_bytes));
        }
    }

    #[test]
    fn signed_task_aperture_is_aligned_and_inside_the_frozen_window() {
        assert_eq!(
            select_anonymous_aperture(&[0u64.to_le_bytes()]),
            Ok(64 << 30)
        );
        let last = (256 << 30) - 2_097_152;
        assert_eq!(
            select_anonymous_aperture(&[98_303u64.to_le_bytes()]),
            Ok(last)
        );
        assert!(valid_anonymous_aperture(last));
        assert!(!valid_anonymous_aperture(256 << 30));
        assert!(!valid_anonymous_aperture((64 << 30) + 4096));
    }

    #[test]
    fn native_placement_stops_after_sixteen_rejected_draws() {
        let rejected = pair_draw(u64::MAX, 0);
        let candidate = pair_draw(9, 21);
        let mut words = [rejected; 17];
        words[16] = candidate;
        assert_eq!(
            select_image_and_stack(&words, 65_536),
            Err(Error::Exhausted)
        );
        words[15] = candidate;
        assert!(select_image_and_stack(&words, 65_536).is_ok());

        let mut draws = [u64::MAX.to_le_bytes(); 17];
        draws[16] = 0u64.to_le_bytes();
        assert_eq!(select_anonymous_aperture(&draws), Err(Error::Exhausted));
        draws[15] = draws[16];
        assert_eq!(select_anonymous_aperture(&draws), Ok(64 << 30));
        assert_eq!(select_anonymous_aperture(&[]), Err(Error::Exhausted));
    }
}
