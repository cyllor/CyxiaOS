//! Host metadata benchmark. No physical mappings, page writes or recorder.
//! Run the same example with both versions of the allocator in release mode.
use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind, TaskId};
use cyxia_kernel_core::frames::{
    FrameError, FrameMeta, FramePool, FreeFrameIndex, PageZeroer, RevokeComplete,
};
use std::{hint::black_box, time::Instant};

struct Zero;
impl PageZeroer for Zero {
    fn zero(&mut self, address: PhysAddr) -> Result<(), FrameError> {
        black_box(address);
        Ok(())
    }
}

fn measure(pages: usize, indexed: bool, case: &str, mut run: impl FnMut()) {
    let mut rounds = 1;
    loop {
        let start = Instant::now();
        for _ in 0..rounds {
            run();
        }
        if start.elapsed().as_millis() >= 2 || rounds >= 1 << 20 {
            break;
        }
        rounds *= 2;
    }
    for _ in 0..11 {
        let start = Instant::now();
        for _ in 0..rounds {
            run();
        }
        let ns = start.elapsed().as_nanos();
        println!("{pages},{indexed},{case},{rounds},{ns}");
    }
}

fn exercise(pages: usize, indexed: bool) {
    let owner = TaskId::new(1).unwrap();
    let ram = MemoryRegion {
        start: PhysAddr(4096),
        len: pages as u64 * 4096,
        kind: RegionKind::Ram,
    };
    let mut rows = vec![FrameMeta::EMPTY; pages];
    let mut index = FreeFrameIndex::EMPTY;
    let mut pool = FramePool::from_memory(&[ram], &[], &mut rows).unwrap();
    if indexed {
        pool.attach_free_index(&mut index).unwrap();
    }
    let mut handles: Vec<_> = (0..pages)
        .map(|_| pool.alloc_zeroed(owner, &mut Zero).unwrap())
        .collect();
    for (case, tail) in [("recycle", false), ("recycle_last", true)] {
        let mut next = if tail { pages - 1 } else { 0 };
        measure(pages, indexed, case, || {
            let pool = black_box(&mut pool);
            let h = handles[next];
            pool.begin_revoke(h, owner).unwrap();
            // SAFETY: synthetic frames have no mappings or DMA users.
            pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
                .unwrap();
            handles[next] = pool.alloc_zeroed(owner, &mut Zero).unwrap();
            assert_eq!(handles[next].index(), next);
            if !tail {
                next = (next + 1) % pages;
            }
        });
    }
    for (case, error) in [
        ("full", FrameError::Exhausted),
        ("revoking", FrameError::Again),
    ] {
        if error == FrameError::Again {
            pool.begin_revoke(handles[pages - 1], owner).unwrap();
        }
        measure(pages, indexed, &format!("zeroed_{case}"), || {
            assert_eq!(
                black_box(&mut pool).alloc_zeroed(owner, &mut Zero),
                Err(error)
            );
        });
        measure(pages, indexed, &format!("clean_{case}"), || {
            assert_eq!(black_box(&mut pool).alloc_clean(owner), Err(error));
        });
    }
}

fn main() {
    println!("pages,indexed,case,rounds,elapsed_ns");
    for pages in [64, 4096, 65536] {
        for indexed in [false, true] {
            exercise(pages, indexed);
        }
    }
}
