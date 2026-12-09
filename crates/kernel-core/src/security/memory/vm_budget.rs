//! Four independent finite admission dimensions for the actual native owner.
//!
//! This object has no counters, free lists, frame handles or refund operation.
//! Usage comes from the owner's live regions/sparse frame responsibilities,
//! canonical TableBudget and actual fixed metadata size. FrameMeta remains the
//! only physical authority. A successful check cannot prove release or TLB ACK.
use super::super::Error;
use super::PAGE_SIZE;
use crate::control_plane::Identity;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub virtual_pages: u64,
    /// Includes reserved commitments and allocated data frames, counted once.
    /// Shared references and page-table frames have their own native owners.
    pub committed_pages: u64,
    pub page_table_pages: u64,
    /// Real fixed owner storage, including unused preallocated slots/padding.
    pub metadata_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub virtual_pages: u64,
    pub committed_pages: u64,
    pub page_table_pages: u64,
    pub metadata_bytes: u64,
}

impl Usage {
    pub const ZERO: Self = Self {
        virtual_pages: 0,
        committed_pages: 0,
        page_table_pages: 0,
        metadata_bytes: 0,
    };

    /// A pure virtual extent (reservation, guard or reserved window): it charges
    /// virtual pages only and implies no physical commitment, page-table frame
    /// or metadata growth. Guard pages are never committable through this path.
    pub const fn virtual_only(virtual_pages: u64) -> Self {
        Self {
            virtual_pages,
            committed_pages: 0,
            page_table_pages: 0,
            metadata_bytes: 0,
        }
    }
}

/// Bound to the authenticated native subject, never to CPU number or ABI input.
pub struct VmBudget {
    owner: Identity,
    limits: Limits,
}

impl VmBudget {
    pub fn new(owner: Identity, limits: Limits) -> Result<Self, Error> {
        if !owner.valid()
            || limits.virtual_pages == 0
            || limits.page_table_pages == 0
            || limits.metadata_bytes == 0
            || limits.virtual_pages.checked_mul(PAGE_SIZE).is_none()
            || limits.committed_pages.checked_mul(PAGE_SIZE).is_none()
            || limits.page_table_pages.checked_mul(PAGE_SIZE).is_none()
        {
            return Err(Error::Invalid);
        }
        Ok(Self { owner, limits })
    }

    pub const fn limits(&self) -> Limits {
        self.limits
    }

    pub fn check(&self, owner: Identity, usage: Usage) -> Result<(), Error> {
        if owner.id != self.owner.id {
            return Err(Error::Unauthorized);
        }
        if owner.generation != self.owner.generation {
            return Err(Error::Stale);
        }
        if usage.virtual_pages > self.limits.virtual_pages
            || usage.committed_pages > self.limits.committed_pages
            || usage.page_table_pages > self.limits.page_table_pages
            || usage.metadata_bytes > self.limits.metadata_bytes
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    /// Read-only all-dimensions preflight under the actual owner's gate.
    /// The caller must not publish any resource before every dimension passes.
    pub fn preflight(&self, owner: Identity, current: Usage, added: Usage) -> Result<Usage, Error> {
        self.check(owner, current)?;
        let next = Usage {
            virtual_pages: current
                .virtual_pages
                .checked_add(added.virtual_pages)
                .ok_or(Error::Capacity)?,
            committed_pages: current
                .committed_pages
                .checked_add(added.committed_pages)
                .ok_or(Error::Capacity)?,
            page_table_pages: current
                .page_table_pages
                .checked_add(added.page_table_pages)
                .ok_or(Error::Capacity)?,
            metadata_bytes: current
                .metadata_bytes
                .checked_add(added.metadata_bytes)
                .ok_or(Error::Capacity)?,
        };
        self.check(owner, next)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OWNER: Identity = Identity {
        id: 7,
        generation: 9,
    };
    fn limits() -> Limits {
        Limits {
            virtual_pages: (256 << 30) / PAGE_SIZE,
            committed_pages: 16,
            page_table_pages: 123,
            metadata_bytes: 32 * 1024,
        }
    }
    fn baseline() -> Usage {
        Usage {
            virtual_pages: 0,
            committed_pages: 8,
            page_table_pages: 5,
            metadata_bytes: 32 * 1024,
        }
    }

    #[test]
    fn full_virtual_reservation_requires_no_matching_physical_commitment() {
        let budget = VmBudget::new(OWNER, limits()).unwrap();
        let full = budget
            .preflight(
                OWNER,
                baseline(),
                Usage {
                    virtual_pages: (256 << 30) / PAGE_SIZE,
                    ..Usage::ZERO
                },
            )
            .unwrap();
        assert_eq!(full.committed_pages, 8);
        assert_eq!(full.page_table_pages, 5);
        assert_eq!(full.metadata_bytes, 32 * 1024);
        assert_eq!(
            budget.preflight(
                OWNER,
                full,
                Usage {
                    virtual_pages: 1,
                    ..Usage::ZERO
                }
            ),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn each_dimension_refuses_independently_without_mutating_usage() {
        let budget = VmBudget::new(OWNER, limits()).unwrap();
        let current = baseline();
        for added in [
            Usage {
                virtual_pages: limits().virtual_pages + 1,
                ..Usage::ZERO
            },
            Usage {
                committed_pages: 9,
                ..Usage::ZERO
            },
            Usage {
                page_table_pages: 119,
                ..Usage::ZERO
            },
            Usage {
                metadata_bytes: 1,
                ..Usage::ZERO
            },
        ] {
            assert_eq!(
                budget.preflight(OWNER, current, added),
                Err(Error::Capacity)
            );
            assert_eq!(current, baseline());
            budget.check(OWNER, current).unwrap();
        }
    }

    #[test]
    fn identity_generation_overflow_and_zero_resource_contracts_reject() {
        let budget = VmBudget::new(OWNER, limits()).unwrap();
        assert_eq!(
            budget.check(Identity { id: 8, ..OWNER }, baseline()),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            budget.check(
                Identity {
                    generation: 10,
                    ..OWNER
                },
                baseline()
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            budget.preflight(
                OWNER,
                baseline(),
                Usage {
                    committed_pages: u64::MAX,
                    ..Usage::ZERO
                }
            ),
            Err(Error::Capacity)
        );
        assert!(
            VmBudget::new(
                OWNER,
                Limits {
                    virtual_pages: u64::MAX,
                    ..limits()
                }
            )
            .is_err()
        );
        assert!(
            VmBudget::new(
                OWNER,
                Limits {
                    metadata_bytes: 0,
                    ..limits()
                }
            )
            .is_err()
        );
        assert!(VmBudget::new(Identity { id: 0, ..OWNER }, limits()).is_err());
    }

    #[test]
    fn zero_physical_limit_allows_only_unbacked_reservations() {
        let budget = VmBudget::new(
            OWNER,
            Limits {
                committed_pages: 0,
                ..limits()
            },
        )
        .unwrap();
        budget
            .preflight(
                OWNER,
                Usage::ZERO,
                Usage {
                    virtual_pages: limits().virtual_pages,
                    ..Usage::ZERO
                },
            )
            .unwrap();
        assert_eq!(
            budget.preflight(
                OWNER,
                Usage::ZERO,
                Usage {
                    committed_pages: 1,
                    ..Usage::ZERO
                }
            ),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn virtual_only_extent_charges_no_physical_at_browser_scale() {
        let budget = VmBudget::new(OWNER, limits()).unwrap();
        let reservation = Usage::virtual_only((256 << 30) / PAGE_SIZE);
        assert_eq!(reservation.committed_pages, 0);
        assert_eq!(reservation.page_table_pages, 0);
        assert_eq!(reservation.metadata_bytes, 0);
        let next = budget.preflight(OWNER, baseline(), reservation).unwrap();
        assert_eq!(next.virtual_pages, (256 << 30) / PAGE_SIZE);
        assert_eq!(next.committed_pages, baseline().committed_pages);
        assert_eq!(next.page_table_pages, baseline().page_table_pages);
        assert_eq!(next.metadata_bytes, baseline().metadata_bytes);
        // One more virtual page exceeds the bound; physical supply is unchanged.
        assert_eq!(
            budget.preflight(OWNER, next, Usage::virtual_only(1)),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn guard_virtual_size_cannot_be_derived_into_physical_commitment() {
        let budget = VmBudget::new(OWNER, limits()).unwrap();
        let guard = Usage::virtual_only((64 << 30) / PAGE_SIZE);
        // Reserving a guard virtually commits nothing.
        let next = budget.preflight(OWNER, baseline(), guard).unwrap();
        assert_eq!(next.committed_pages, baseline().committed_pages);
        // Charging the guard's full virtual size as physical commitment is
        // refused: a large reservation never implies matching physical supply.
        let wrongly_committed = Usage {
            virtual_pages: (64 << 30) / PAGE_SIZE,
            committed_pages: (64 << 30) / PAGE_SIZE,
            ..Usage::ZERO
        };
        assert_eq!(
            budget.preflight(OWNER, baseline(), wrongly_committed),
            Err(Error::Capacity)
        );
    }
}
