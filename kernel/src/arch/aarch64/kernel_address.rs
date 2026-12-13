//! Checked VA to PA conversion for pinned AArch64 kernel memory.

use core::ptr;
use cyxia_platform_virt::{RAM_BASE, USER_RAM_END};

use super::HIGH;

#[cfg(feature = "v020-el1-kaslr")]
struct RelocatedImage {
    base: u64,
    first_pa: u64,
    end_pa: u64,
}

#[cfg(feature = "v020-el1-kaslr")]
fn relocated_image() -> Option<RelocatedImage> {
    use cyxia_platform_virt::{
        ENTRY, KASLR_BASE, KERNEL_POOL_END, RANDOM_ALIGNMENT, kernel_image_base,
    };

    unsafe extern "C" {
        static el1_kaslr_slide: u8;
        static __text_phys_start: u8;
        static __guard_phys: u8;
    }
    // SAFETY: the fixed boot reservation publishes this word after the
    // relocated leaves and their permissions. The commit writes it only
    // once on CPU0 before any PSCI CPU_ON. Zero denotes fixed recovery.
    let slide_pa = ptr::addr_of!(el1_kaslr_slide) as u64;
    let slide =
        unsafe { ptr::without_provenance::<u64>((HIGH + slide_pa) as usize).read_volatile() };
    if slide == 0 {
        return None;
    }
    let first_pa = ptr::addr_of!(__text_phys_start) as u64;
    let end_pa = ptr::addr_of!(__guard_phys) as u64;
    if first_pa < ENTRY || end_pa > KERNEL_POOL_END {
        return None;
    }
    let base = (HIGH + first_pa).wrapping_add(slide);
    let offset = base.checked_sub(KASLR_BASE)?;
    let slot = u16::try_from(offset / RANDOM_ALIGNMENT).ok()?;
    (kernel_image_base(slot, end_pa.checked_sub(first_pa)?) == Some(base)).then_some(
        RelocatedImage {
            base,
            first_pa,
            end_pa,
        },
    )
}

#[cfg(feature = "v020-el1-kaslr")]
pub(crate) fn relocation_active() -> bool {
    relocated_image().is_some()
}

/// Translate one complete kernel RAM span. Device mappings and spans that
/// straddle either virtual alias are rejected before any ownership checks.
pub(crate) fn ram_pa(va: u64, len: u64) -> Option<u64> {
    let end = va.checked_add(len)?;
    if va >= HIGH + RAM_BASE && end <= HIGH + USER_RAM_END {
        return Some(va - HIGH);
    }
    #[cfg(feature = "v020-el1-kaslr")]
    if let Some(image) = relocated_image() {
        let offset = va.checked_sub(image.base)?;
        let pa = image.first_pa.checked_add(offset)?;
        if pa.checked_add(len)? <= image.end_pa {
            return Some(pa);
        }
    }
    None
}

#[cfg(any(
    feature = "smp-selftest",
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) fn direct_leaf(pa: u64) -> *mut u64 {
    unsafe extern "C" {
        static ram_l3: u8;
    }
    assert!(pa.is_multiple_of(4096) && (RAM_BASE..USER_RAM_END).contains(&pa));
    let first = (HIGH + ptr::addr_of!(ram_l3) as u64) as usize;
    ptr::without_provenance_mut(first + (((pa - RAM_BASE) / 4096) as usize) * 8)
}

#[cfg(feature = "smp-selftest")]
#[derive(Clone, Copy)]
pub(crate) struct PageAliases {
    direct: *mut u64,
    #[cfg(feature = "v020-el1-kaslr")]
    image: Option<*mut u64>,
}

#[cfg(feature = "smp-selftest")]
impl PageAliases {
    pub(crate) fn for_page(pa: u64) -> Self {
        #[cfg(feature = "v020-el1-kaslr")]
        let image = relocated_image()
            .filter(|span| (span.first_pa..span.end_pa).contains(&pa))
            .map(|span| {
                unsafe extern "C" {
                    static el1_kaslr_l3: u8;
                }
                let first = HIGH + ptr::addr_of!(el1_kaslr_l3) as u64;
                let entry = first + ((pa - span.first_pa) / 4096) * 8;
                ptr::without_provenance_mut(entry as usize)
            });
        Self {
            direct: direct_leaf(pa),
            #[cfg(feature = "v020-el1-kaslr")]
            image,
        }
    }

    /// # Safety
    /// The caller owns the pinned frame and excludes concurrent PTE writers.
    /// For role pages both kernel aliases must have the same rights.
    pub(crate) unsafe fn read(self) -> Option<u64> {
        let descriptor = unsafe { self.direct.read_volatile() };
        #[cfg(feature = "v020-el1-kaslr")]
        if self
            .image
            .is_some_and(|leaf| unsafe { leaf.read_volatile() } != descriptor)
        {
            return None;
        }
        Some(descriptor)
    }

    /// # Safety
    /// The caller exclusively owns every alias for this frame. Its BBM and
    /// TLB protocol must break both entries before making a valid replacement.
    pub(crate) unsafe fn write(self, descriptor: u64) {
        unsafe { self.direct.write_volatile(descriptor) };
        #[cfg(feature = "v020-el1-kaslr")]
        if let Some(leaf) = self.image {
            unsafe { leaf.write_volatile(descriptor) };
        }
    }
}
