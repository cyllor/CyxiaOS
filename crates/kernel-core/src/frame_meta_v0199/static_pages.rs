//! Read-only provenance for one registered, unowned permanent page.

use super::{Error, FrameMeta, Ledger, PAGE, PERMANENT, StaticClass};

/// A page in a typed static registration of one canonical ledger instance.
///
/// This is provenance only. It neither allocates a frame, pins a dynamic
/// allocation, grants a mapping, nor identifies a page-table owner. A native
/// owner must additionally prove its exact backing and purpose, and revalidate
/// the proof under the ledger gate before every protected operation. In
/// particular, a later static DMA claim invalidates this proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticPage {
    table: u32,
    index: u32,
    class: StaticClass,
}

impl Ledger<'_> {
    /// Confirm a full, aligned page in the requested registered static class.
    /// A merely reserved arena, an unregistered gap, and a pool mirror convey
    /// no such authority. Unlike `statically_pinned`, this proof requires the
    /// exact unowned permanent row, so permanently assigned DMA pages reject.
    pub fn static_page(&self, physical: u64, class: StaticClass) -> Result<StaticPage, Error> {
        if !physical.is_multiple_of(PAGE) {
            return Err(Error::Invalid);
        }
        let end = physical.checked_add(PAGE).ok_or(Error::Invalid)?;
        if !self.statically_pinned(physical..end, class) {
            return Err(Error::Unauthorized);
        }
        // statically_pinned confirmed the complete page lies in this table.
        let index = ((physical - self.base) / PAGE) as usize;
        if self.rows[index] != FrameMeta::unowned(PERMANENT, 0) {
            return Err(Error::Conflict);
        }
        Ok(StaticPage {
            table: self.table,
            index: index as u32,
            class,
        })
    }

    /// Revalidate against the same never-reused ledger registration and its
    /// current canonical row. This operation does not alter accounting.
    pub fn validate_static_page(&self, page: StaticPage) -> Result<u64, Error> {
        if page.table != self.table || page.index as usize >= self.rows.len() {
            return Err(Error::Stale);
        }
        let physical = self
            .base
            .checked_add(u64::from(page.index) * PAGE)
            .ok_or(Error::Invalid)?;
        let current = self.static_page(physical, page.class)?;
        if current != page {
            return Err(Error::Stale);
        }
        Ok(physical)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::super::{
        COUNT, Error, FrameMeta, Ledger, Owner, PAGE, PERMANENT, POOL_BYTES, RAM_BYTES,
        StaticClass, StaticRegion, TABLE_BYTES,
    };
    use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};

    const BASE: u64 = 0x4000_0000;

    fn region(start: u64, len: u64) -> MemoryRegion {
        MemoryRegion {
            start: PhysAddr(start),
            len,
            kind: RegionKind::Reserved,
        }
    }

    fn registered(start: u64, len: u64, class: StaticClass) -> StaticRegion {
        StaticRegion {
            region: region(start, len),
            class,
        }
    }

    #[test]
    fn proof_is_read_only_and_keeps_the_registered_class() {
        let mut rows = [FrameMeta::ZERO; 5];
        let classes = [
            StaticClass::Arena,
            StaticClass::Metadata,
            StaticClass::Control,
            StaticClass::Progress,
            StaticClass::Firmware,
        ];
        let regions = core::array::from_fn::<_, 5, _>(|i| {
            registered(BASE + i as u64 * PAGE, PAGE, classes[i])
        });
        let ledger = Ledger::initialize_static_sparse(&mut rows, BASE, &regions).unwrap();
        let before = ledger.inventory().unwrap();
        let original = ledger.rows.to_vec();
        for (i, class) in classes.into_iter().enumerate() {
            let physical = BASE + i as u64 * PAGE;
            let proof = ledger.static_page(physical, class).unwrap();
            assert_eq!(ledger.validate_static_page(proof), Ok(physical));
            assert_eq!(ledger.static_page(physical, class), Ok(proof));
        }
        assert_eq!(ledger.inventory().unwrap(), before);
        assert_eq!(ledger.rows, original);
        assert_eq!(core::mem::size_of::<FrameMeta>(), 40);
    }

    #[test]
    fn proof_refuses_wrong_class_sparse_gaps_and_bad_geometry() {
        let mut rows = [FrameMeta::ZERO; 3];
        let ledger = Ledger::initialize_static_sparse(
            &mut rows,
            BASE,
            &[registered(BASE + PAGE, PAGE, StaticClass::Arena)],
        )
        .unwrap();
        assert_eq!(
            ledger.static_page(BASE + PAGE, StaticClass::Metadata),
            Err(Error::Unauthorized)
        );
        for physical in [BASE - PAGE, BASE, BASE + 2 * PAGE, BASE + 3 * PAGE] {
            assert_eq!(
                ledger.static_page(physical, StaticClass::Arena),
                Err(Error::Unauthorized)
            );
        }
        for physical in [BASE + 1, BASE + PAGE - 1, u64::MAX, u64::MAX - PAGE + 1] {
            assert_eq!(
                ledger.static_page(physical, StaticClass::Arena),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn proof_is_bound_to_the_never_reused_ledger_registration() {
        let mut first_rows = [FrameMeta::ZERO; 1];
        let mut second_rows = [FrameMeta::ZERO; 1];
        let regions = [registered(BASE, PAGE, StaticClass::Arena)];
        let first = Ledger::initialize_static(&mut first_rows, BASE, &regions).unwrap();
        let second = Ledger::initialize_static(&mut second_rows, BASE, &regions).unwrap();
        let proof = first.static_page(BASE, StaticClass::Arena).unwrap();
        assert_eq!(second.validate_static_page(proof), Err(Error::Stale));
        assert_ne!(second.static_page(BASE, StaticClass::Arena).unwrap(), proof);
        assert_eq!(first.validate_static_page(proof), Ok(BASE));
    }

    #[test]
    fn dma_claim_invalidates_an_existing_proof_and_refuses_a_new_one() {
        let mut rows = [FrameMeta::ZERO; 1];
        let mut ledger = Ledger::initialize_static(
            &mut rows,
            BASE,
            &[registered(BASE, PAGE, StaticClass::Arena)],
        )
        .unwrap();
        let proof = ledger.static_page(BASE, StaticClass::Arena).unwrap();
        let owner = Owner {
            slot: 0x8000_0000,
            generation: 1,
        };
        ledger.claim_static_dma(BASE..BASE + PAGE, owner).unwrap();
        let dma = ledger.inventory().unwrap();
        assert!(ledger.statically_pinned(BASE..BASE + PAGE, StaticClass::Arena));
        assert!(ledger.confirms_static_dma(BASE..BASE + PAGE, owner));
        assert_eq!(
            ledger.static_page(BASE, StaticClass::Arena),
            Err(Error::Conflict)
        );
        assert_eq!(ledger.validate_static_page(proof), Err(Error::Conflict));
        assert_eq!(ledger.inventory().unwrap(), dma);
    }

    #[test]
    fn proof_refuses_every_noncanonical_permanent_row() {
        let mut rows = [FrameMeta::ZERO; 1];
        let ledger = Ledger::initialize_static(
            &mut rows,
            BASE,
            &[registered(BASE, PAGE, StaticClass::Arena)],
        )
        .unwrap();
        let proof = ledger.static_page(BASE, StaticClass::Arena).unwrap();
        let permanent = FrameMeta::unowned(PERMANENT, 0);
        let mut invalid = [permanent; 8];
        invalid[0].owner_slot = 1;
        invalid[1].owner_generation = 1;
        invalid[2].frame_generation = 1;
        invalid[3].flags |= super::super::DIRTY;
        invalid[4].refcnt = 1;
        invalid[5].pin_count = 1;
        invalid[6].dma_inflight = 1;
        invalid[7].share_count = 1;
        for row in invalid {
            ledger.rows[0] = row;
            assert!(ledger.static_page(BASE, StaticClass::Arena).is_err());
            assert!(ledger.validate_static_page(proof).is_err());
            assert_eq!(ledger.rows[0], row);
        }
        ledger.rows[0] = permanent;
        assert_eq!(ledger.validate_static_page(proof), Ok(BASE));
    }

    #[test]
    fn ordinary_ledger_requires_an_explicit_typed_static_registration() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let fixed = [
            region(BASE, 64 * 1024 * 1024),
            region(BASE + 64 * 1024 * 1024, TABLE_BYTES as u64),
            region(BASE + 74 * 1024 * 1024, POOL_BYTES),
            region(BASE + 82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(
            &mut rows,
            MemoryRegion {
                kind: RegionKind::Ram,
                ..region(BASE, RAM_BYTES)
            },
            fixed,
            &[],
        )
        .unwrap();
        assert_eq!(
            ledger.static_page(BASE, StaticClass::Arena),
            Err(Error::Unauthorized)
        );
        ledger
            .register_arena_statics(&[registered(BASE, PAGE, StaticClass::Arena)])
            .unwrap();
        let proof = ledger.static_page(BASE, StaticClass::Arena).unwrap();
        assert_eq!(ledger.validate_static_page(proof), Ok(BASE));
        assert_eq!(
            ledger.static_page(BASE + 90 * 1024 * 1024, StaticClass::Arena),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn pool_mirror_never_grants_static_page_authority() {
        let mut rows = [FrameMeta::ZERO; 2];
        let ledger = Ledger::initialize_pool(
            &mut rows,
            BASE,
            &[MemoryRegion {
                kind: RegionKind::Ram,
                ..region(BASE, PAGE * 2)
            }],
            &[region(BASE, PAGE)],
        )
        .unwrap();
        for physical in [BASE, BASE + PAGE] {
            assert_eq!(
                ledger.static_page(physical, StaticClass::Arena),
                Err(Error::Unauthorized)
            );
        }
    }
}
