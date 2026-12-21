//! Bind finite process-VM deployment capacity to real hardware and this build.
//!
//! These are internal admission inputs, not a new ABI or resource authority.
//! The caller supplies observed pool capacity and the actual owner/continuation
//! storage size. Passing this check neither allocates frames nor grants access;
//! current authorization, FrameMeta and TableBudget remain authoritative.
use super::super::Error;
use super::PAGE_SIZE;
use super::vm_budget::Limits;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardwareCapabilities {
    pub user_va_bits: u8,
    pub page_bytes: u64,
    /// Capacity of the canonical pool used for data and dynamic table pages.
    /// This is not a free-page observation or a reservation of that capacity.
    pub pool_pages: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImplementationLimits {
    pub vm: Limits,
    pub region_slots: u16,
    /// Aggregate sparse page-state slots present in a build.
    /// Widened from u16 on 2026-12-22 (T13 option-A prerequisite): a V4 entry
    /// span of 86,987 pages (and a full startup span of 93,803) does not fit
    /// u16::MAX = 65,535. This is a representation change only; the compiled
    /// slot count is still the selected profile value.
    pub sparse_pages: u32,
    pub receipt_slots: u16,
    pub transition_pages: u16,
    pub backing_objects: u16,
    pub mapping_references: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeploymentProfile {
    pub revision: u32,
    pub vm: Limits,
    pub region_slots: u16,
    /// Requested sparse page-state slots; see `ImplementationLimits::sparse_pages`.
    pub sparse_pages: u32,
    pub receipt_slots: u16,
    /// Physically preallocated receipt slots unavailable to ordinary admission.
    /// Existing per-obligation completion checks remain necessary as well.
    pub completion_receipts: u16,
    pub transition_pages: u16,
    pub backing_objects: u16,
    pub mapping_references: u16,
    /// Includes the entire selected reservation and guards, never a nested cage.
    pub required_reservation_bytes: u64,
}

impl DeploymentProfile {
    /// The signed browser image can hold 14 MiB of combined ELF, anonymous and
    /// JIT pages. The separately signed table budget still applies in full.
    pub const fn browser_image_v6() -> Self {
        let mut profile = Self::browser_resident_trial_v5();
        profile.revision = 6;
        profile.sparse_pages = 3584;
        profile.vm.committed_pages = profile.sparse_pages as u64 + 8;
        profile
    }

    /// Single-process browser implementation with compact native page rows.
    /// This is a storage ceiling, not a signed grant. Lower grants continue
    /// to bind physical admission. Group and V4 budgets stay independent.
    pub const fn browser_resident_trial_v5() -> Self {
        let mut profile = Self::browser_process_trial_v4(false);
        profile.revision = 5;
        profile.sparse_pages = 2304;
        profile.vm.committed_pages = profile.sparse_pages as u64 + 8;
        profile
    }

    /// Process layout trial. Widen the virtual aperture only. No growth of
    /// physical commitments, sparse slots, table pages or receipt capacity.
    /// A signed group quota can further restrict the aggregate VA budget.
    pub const fn browser_process_trial_v4(group: bool) -> Self {
        let mut profile = if group {
            Self::browser_group_capacity_trial_v3()
        } else {
            Self::browser_capacity_trial_v2()
        };
        profile.revision = 4;
        profile.vm.virtual_pages = ((352 << 30) / PAGE_SIZE) * if group { 3 } else { 1 };
        profile
    }

    /// Three ordinary AS headers share all sparse metadata. Fixed roots and
    /// dynamic paths together consume the unchanged group total of 128 pages.
    /// This finite structural profile does not qualify a browser workload.
    pub const fn browser_group_capacity_trial_v3() -> Self {
        let mut profile = Self::browser_capacity_trial_v2();
        profile.revision = 3;
        profile.vm.virtual_pages *= 3;
        profile.vm.page_table_pages = 128;
        profile
    }
    /// Finite 8 MiB page-state envelope, independently versioned from the
    /// eight-page mechanism fixture. Not a measured Chromium workload or a
    /// physical reservation; signed grants and real RAM still bound admission.
    pub const fn browser_capacity_trial_v2() -> Self {
        Self {
            revision: 2,
            vm: Limits {
                virtual_pages: (256 << 30) / PAGE_SIZE,
                committed_pages: 2048 + 8,
                page_table_pages: 123,
                // Sub-limit only: the native boot also charges all actual
                // bytes to the unchanged 512 KiB KernelMetadata row.
                metadata_bytes: 448 * 1024,
            },
            region_slots: 64,
            sparse_pages: 2048,
            receipt_slots: 128,
            completion_receipts: 32,
            transition_pages: 8,
            backing_objects: 4,
            mapping_references: 32,
            required_reservation_bytes: 256 << 30,
        }
    }

    /// Explicit finite diagnostic configuration, not a Chromium workload claim.
    /// The caller still intersects its grants with these structural maxima.
    pub const fn bounded_trial_v1() -> Self {
        Self {
            revision: 1,
            vm: Limits {
                virtual_pages: (256 << 30) / PAGE_SIZE,
                committed_pages: 16,
                page_table_pages: 123,
                metadata_bytes: 64 * 1024,
            },
            region_slots: 16,
            sparse_pages: 8,
            receipt_slots: 64,
            completion_receipts: 16,
            transition_pages: 8,
            backing_objects: 4,
            mapping_references: 32,
            required_reservation_bytes: 256 << 30,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundVmCapacity {
    profile: DeploymentProfile,
}

fn valid_limits(limits: Limits) -> bool {
    limits.virtual_pages != 0
        && limits.page_table_pages != 0
        && limits.metadata_bytes != 0
        && limits.virtual_pages.checked_mul(PAGE_SIZE).is_some()
        && limits.committed_pages.checked_mul(PAGE_SIZE).is_some()
        && limits.page_table_pages.checked_mul(PAGE_SIZE).is_some()
}

impl BoundVmCapacity {
    pub fn bind(
        hardware: HardwareCapabilities,
        implementation: ImplementationLimits,
        profile: DeploymentProfile,
        actual_metadata_bytes: u64,
    ) -> Result<Self, Error> {
        Self::bind_for_spaces(hardware, implementation, profile, actual_metadata_bytes, 1)
    }

    /// Hardware bounds each root; virtual responsibility is aggregated across
    /// the explicitly admitted roots without multiplying physical supply.
    pub fn bind_for_spaces(
        hardware: HardwareCapabilities,
        implementation: ImplementationLimits,
        profile: DeploymentProfile,
        actual_metadata_bytes: u64,
        address_spaces: u16,
    ) -> Result<Self, Error> {
        if !(13..=63).contains(&hardware.user_va_bits)
            || !(1..=3).contains(&address_spaces)
            || hardware.page_bytes != PAGE_SIZE
            || hardware.pool_pages == 0
            || hardware.pool_pages.checked_mul(PAGE_SIZE).is_none()
            || profile.revision == 0
            || !valid_limits(implementation.vm)
            || !valid_limits(profile.vm)
            || actual_metadata_bytes == 0
            || profile.required_reservation_bytes == 0
            || !profile.required_reservation_bytes.is_multiple_of(PAGE_SIZE)
            || implementation.region_slots == 0
            || implementation.sparse_pages == 0
            || implementation.receipt_slots == 0
            || implementation.transition_pages == 0
            || implementation.backing_objects == 0
            || implementation.mapping_references == 0
            || profile.region_slots == 0
            || profile.sparse_pages == 0
            || profile.receipt_slots == 0
            || profile.transition_pages == 0
            || profile.backing_objects == 0
            || profile.mapping_references == 0
            || profile.completion_receipts < profile.transition_pages
            || profile.completion_receipts >= profile.receipt_slots
        {
            return Err(Error::Invalid);
        }
        if profile.vm.virtual_pages > implementation.vm.virtual_pages
            || profile.vm.committed_pages > implementation.vm.committed_pages
            || profile.vm.page_table_pages > implementation.vm.page_table_pages
            || profile.vm.metadata_bytes > implementation.vm.metadata_bytes
            || profile.region_slots > implementation.region_slots
            || profile.sparse_pages > implementation.sparse_pages
            || profile.receipt_slots > implementation.receipt_slots
            || profile.transition_pages > implementation.transition_pages
            || u32::from(profile.transition_pages) > profile.sparse_pages
            || profile.backing_objects > implementation.backing_objects
            || profile.mapping_references > implementation.mapping_references
            || profile.mapping_references < profile.backing_objects
            || actual_metadata_bytes > profile.vm.metadata_bytes
            || profile.vm.virtual_pages
                > ((1u64 << hardware.user_va_bits) / PAGE_SIZE)
                    .checked_mul(u64::from(address_spaces))
                    .ok_or(Error::Capacity)?
            || profile.required_reservation_bytes > 1u64 << hardware.user_va_bits
            || profile.required_reservation_bytes / PAGE_SIZE > profile.vm.virtual_pages
            || profile
                .vm
                .committed_pages
                .checked_add(profile.vm.page_table_pages)
                .is_none_or(|pages| pages > hardware.pool_pages)
        {
            return Err(Error::Capacity);
        }
        Ok(Self { profile })
    }

    pub const fn vm_limits(self) -> Limits {
        self.profile.vm
    }

    pub const fn profile(self) -> DeploymentProfile {
        self.profile
    }

    pub const fn ordinary_receipts(self) -> u16 {
        self.profile.receipt_slots - self.profile.completion_receipts
    }

    pub const fn completion_receipts(self) -> u16 {
        self.profile.completion_receipts
    }

    /// Ordinary requests must leave the independently provisioned tail intact.
    /// Only the trusted owner may choose its completion/retirement path.
    pub fn check_ordinary_receipt(self, retained: usize) -> Result<(), Error> {
        if retained >= usize::from(self.ordinary_receipts()) {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }

    pub fn check_completion_receipt(self, retained: usize) -> Result<(), Error> {
        if retained >= usize::from(self.profile.receipt_slots) {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardware() -> HardwareCapabilities {
        HardwareCapabilities {
            user_va_bits: 39,
            page_bytes: PAGE_SIZE,
            pool_pages: 256,
        }
    }

    fn implementation() -> ImplementationLimits {
        let p = DeploymentProfile::bounded_trial_v1();
        ImplementationLimits {
            vm: p.vm,
            region_slots: p.region_slots,
            sparse_pages: p.sparse_pages,
            receipt_slots: p.receipt_slots,
            transition_pages: p.transition_pages,
            backing_objects: p.backing_objects,
            mapping_references: p.mapping_references,
        }
    }

    fn bind(profile: DeploymentProfile) -> Result<BoundVmCapacity, Error> {
        BoundVmCapacity::bind(hardware(), implementation(), profile, 48 * 1024)
    }

    #[test]
    fn complete_reservation_and_physical_supply_remain_separate() {
        let capacity = bind(DeploymentProfile::bounded_trial_v1()).unwrap();
        assert_eq!(capacity.vm_limits().virtual_pages, 67_108_864);
        assert_eq!(capacity.vm_limits().committed_pages, 16);
        assert_eq!(capacity.vm_limits().page_table_pages, 123);
        assert_eq!(capacity.ordinary_receipts(), 48);
        assert_eq!(capacity.completion_receipts(), 16);
    }

    #[test]
    fn exhausted_ordinary_capacity_preserves_completion_tail() {
        let capacity = bind(DeploymentProfile::bounded_trial_v1()).unwrap();
        capacity.check_ordinary_receipt(47).unwrap();
        assert_eq!(capacity.check_ordinary_receipt(48), Err(Error::Capacity));
        capacity.check_completion_receipt(48).unwrap();
        capacity.check_completion_receipt(63).unwrap();
        assert_eq!(capacity.check_completion_receipt(64), Err(Error::Capacity));
        assert_eq!(
            capacity.check_completion_receipt(usize::MAX),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn each_resource_dimension_rejects_a_larger_deployment() {
        for dimension in 0..4 {
            let mut p = DeploymentProfile::bounded_trial_v1();
            match dimension {
                0 => p.vm.virtual_pages += 1,
                1 => p.vm.committed_pages += 1,
                2 => p.vm.page_table_pages += 1,
                _ => p.vm.metadata_bytes += 1,
            }
            assert_eq!(bind(p), Err(Error::Capacity));
        }
    }

    #[test]
    fn each_structural_limit_rejects_a_larger_deployment() {
        for dimension in 0..6 {
            let mut p = DeploymentProfile::bounded_trial_v1();
            match dimension {
                0 => p.region_slots += 1,
                1 => p.sparse_pages += 1,
                2 => p.receipt_slots += 1,
                3 => p.transition_pages += 1,
                4 => p.backing_objects += 1,
                _ => p.mapping_references += 1,
            }
            assert_eq!(bind(p), Err(Error::Capacity));
        }
    }

    #[test]
    fn wide_sparse_page_counts_are_representable_without_changing_current_profiles() {
        // 2026-12-22 T13 option-A prerequisite. The measured V4 `content_shell`
        // entry ELF alone spans 86,987 pages, the startup closure 93,803 and
        // all ELF objects at most 99,218. u16::MAX (65,535) could not name any
        // of those budgets. Widening to u32 is representation only: the
        // selected profiles, their arrays and the hard aggregate metadata gate
        // are intentionally unchanged.
        let current = DeploymentProfile::browser_image_v6();
        assert_eq!(current.sparse_pages, 3584);
        assert_eq!(current.vm.committed_pages, 3592);
        assert_eq!(
            DeploymentProfile::browser_resident_trial_v5().sparse_pages,
            2304
        );
        assert_eq!(
            DeploymentProfile::browser_capacity_trial_v2().sparse_pages,
            2048
        );
        assert_eq!(DeploymentProfile::bounded_trial_v1().sparse_pages, 8);

        for pages in [65_536u32, 86_987, 93_803, 99_152, 99_218] {
            let implementation = ImplementationLimits {
                // A build that actually declares this many slots would carry a
                // matching committed-page ceiling; admission still rejects a
                // deployment that asks for more than the build storage.
                vm: Limits {
                    committed_pages: u64::from(pages) + 8,
                    ..current.vm
                },
                region_slots: current.region_slots,
                sparse_pages: pages,
                receipt_slots: current.receipt_slots,
                transition_pages: current.transition_pages,
                backing_objects: current.backing_objects,
                mapping_references: current.mapping_references,
            };
            let mut requested = current;
            requested.sparse_pages = pages;
            requested.vm.committed_pages = u64::from(pages) + 8;
            let hardware = HardwareCapabilities {
                user_va_bits: 39,
                page_bytes: PAGE_SIZE,
                pool_pages: requested.vm.committed_pages + requested.vm.page_table_pages,
            };
            let bound =
                BoundVmCapacity::bind(hardware, implementation, requested, 48 * 1024).unwrap();
            assert_eq!(bound.profile().sparse_pages, pages);
            assert_eq!(bound.vm_limits().committed_pages, u64::from(pages) + 8);

            // The wider type does not weaken admission: a deployment that asks
            // for one page more than the build's slot storage is still refused.
            let mut over = requested;
            over.sparse_pages = pages + 1;
            assert_eq!(
                BoundVmCapacity::bind(hardware, implementation, over, 48 * 1024),
                Err(Error::Capacity)
            );
            // Nor does it bypass the hardware data+table supply bound.
            let tight = HardwareCapabilities {
                pool_pages: hardware.pool_pages - 1,
                ..hardware
            };
            assert_eq!(
                BoundVmCapacity::bind(tight, implementation, requested, 48 * 1024),
                Err(Error::Capacity)
            );
        }
    }

    #[test]
    fn real_storage_pool_and_hardware_width_are_required() {
        let p = DeploymentProfile::bounded_trial_v1();
        assert_eq!(
            BoundVmCapacity::bind(hardware(), implementation(), p, p.vm.metadata_bytes + 1),
            Err(Error::Capacity)
        );
        assert_eq!(
            BoundVmCapacity::bind(
                HardwareCapabilities {
                    pool_pages: 138,
                    ..hardware()
                },
                implementation(),
                p,
                1
            ),
            Err(Error::Capacity)
        );
        assert_eq!(
            BoundVmCapacity::bind(
                HardwareCapabilities {
                    user_va_bits: 37,
                    ..hardware()
                },
                implementation(),
                p,
                1
            ),
            Err(Error::Capacity)
        );
        for page_bytes in [0, 16384] {
            assert_eq!(
                BoundVmCapacity::bind(
                    HardwareCapabilities {
                        page_bytes,
                        ..hardware()
                    },
                    implementation(),
                    p,
                    1
                ),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn overflow_empty_completion_and_incomplete_reservations_fail() {
        for value in [0, u64::MAX] {
            let mut p = DeploymentProfile::bounded_trial_v1();
            p.vm.virtual_pages = value;
            assert_eq!(bind(p), Err(Error::Invalid));
        }
        for reserve in [0, 7, 64, 65] {
            let mut p = DeploymentProfile::bounded_trial_v1();
            p.completion_receipts = reserve;
            assert_eq!(bind(p), Err(Error::Invalid));
        }
        let mut p = DeploymentProfile::bounded_trial_v1();
        p.required_reservation_bytes = 1376 << 30;
        assert_eq!(bind(p), Err(Error::Capacity));
    }

    #[test]
    fn browser_process_aperture_is_not_a_physical_or_table_budget_grant() {
        for group in [false, true] {
            let profile = DeploymentProfile::browser_process_trial_v4(group);
            let mut baseline = if group {
                DeploymentProfile::browser_group_capacity_trial_v3()
            } else {
                DeploymentProfile::browser_capacity_trial_v2()
            };
            baseline.revision = 4;
            baseline.vm.virtual_pages = (352 << 30) / PAGE_SIZE * if group { 3 } else { 1 };
            assert_eq!(profile, baseline);
            assert_eq!(profile.required_reservation_bytes, 256 << 30);
        }
    }

    #[test]
    fn three_root_virtual_accounting_does_not_multiply_physical_supply() {
        let profile = DeploymentProfile::browser_group_capacity_trial_v3();
        let implementation = ImplementationLimits {
            vm: profile.vm,
            region_slots: profile.region_slots,
            sparse_pages: profile.sparse_pages,
            receipt_slots: profile.receipt_slots,
            transition_pages: profile.transition_pages,
            backing_objects: profile.backing_objects,
            mapping_references: profile.mapping_references,
        };
        let hardware = HardwareCapabilities {
            user_va_bits: 38,
            page_bytes: PAGE_SIZE,
            pool_pages: profile.vm.committed_pages + profile.vm.page_table_pages,
        };
        assert_eq!(
            BoundVmCapacity::bind(hardware, implementation, profile, 1),
            Err(Error::Capacity)
        );
        let bound =
            BoundVmCapacity::bind_for_spaces(hardware, implementation, profile, 1, 3).unwrap();
        assert_eq!(bound.vm_limits().virtual_pages, 3 * (256 << 30) / PAGE_SIZE);
        assert_eq!(bound.vm_limits().committed_pages, 2056);
        assert_eq!(bound.vm_limits().page_table_pages, 128);
        assert_eq!(
            BoundVmCapacity::bind_for_spaces(
                HardwareCapabilities {
                    pool_pages: hardware.pool_pages - 1,
                    ..hardware
                },
                implementation,
                profile,
                1,
                3
            ),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn each_root_reservation_still_fits_real_hardware_width() {
        let profile = DeploymentProfile::browser_group_capacity_trial_v3();
        let implementation = ImplementationLimits {
            vm: profile.vm,
            region_slots: profile.region_slots,
            sparse_pages: profile.sparse_pages,
            receipt_slots: profile.receipt_slots,
            transition_pages: profile.transition_pages,
            backing_objects: profile.backing_objects,
            mapping_references: profile.mapping_references,
        };
        let hardware = HardwareCapabilities {
            user_va_bits: 38,
            page_bytes: PAGE_SIZE,
            pool_pages: 4096,
        };
        let wider = DeploymentProfile {
            required_reservation_bytes: 512 << 30,
            ..profile
        };
        assert_eq!(
            BoundVmCapacity::bind_for_spaces(hardware, implementation, wider, 1, 3),
            Err(Error::Capacity)
        );
        for count in [0, 4, u16::MAX] {
            assert_eq!(
                BoundVmCapacity::bind_for_spaces(hardware, implementation, profile, 1, count),
                Err(Error::Invalid)
            );
        }
    }
}
