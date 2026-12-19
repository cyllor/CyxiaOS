//! Host-only measurement for the fixed sparse-page table. The layout itself
//! is part of the native kernel metadata contract; this example only measures
//! lookup/insert/range-preflight costs and never changes that layout.

use cyxia_kernel_core::security::memory::virtual_ranges::SparsePages;
use std::hint::black_box;
use std::time::Instant;

const N: usize = 3584;
const REGIONS: usize = 1;
const SAMPLES: usize = 15;

fn key(index: usize) -> (usize, u64) {
    let region = index % REGIONS;
    (region, (index / REGIONS) as u64 * 7)
}

fn measure() {
    // Fill one table, then probe lookups spread across all occupied slots.
    let mut pages = SparsePages::<u64, N>::new();
    let start = Instant::now();
    for i in 0..N {
        let (region, page) = key(i);
        pages.insert(region, page, i as u64).unwrap();
    }
    let fill_ns = start.elapsed().as_nanos();
    assert_eq!(pages.len(), N);

    let start = Instant::now();
    let mut found = 0u64;
    for round in 0..64u64 {
        for i in 0..N {
            let (region, page) = key((i + round as usize * 97) % N);
            found = found.wrapping_add(pages.get(region, page).copied().unwrap_or(0));
        }
    }
    let get_ns = start.elapsed().as_nanos();
    black_box(found);

    // Upsert a different set of keys into a fresh table. This exercises the
    // "lookup then insert" route without changing the existing keys.
    let start = Instant::now();
    let mut fresh = SparsePages::<u64, N>::new();
    for i in 0..N {
        let (region, page) = key(i + N);
        fresh.upsert(region, page, i as u64).unwrap();
    }
    let upsert_ns = start.elapsed().as_nanos();

    // Preflighting a range that is already wholly present.
    let start = Instant::now();
    let mut valid = 0u64;
    for _ in 0..64 {
        for i in 0..N {
            let (region, page) = key(i);
            if pages.can_insert_range(region, page..page + 1).is_ok() {
                valid += 1;
            }
        }
    }
    let range_ns = start.elapsed().as_nanos();
    black_box(valid);
    black_box(&fresh);

    println!(
        "fill_ns={fill_ns} get64_ns={get_ns} upsert_fill_ns={upsert_ns} range64_ns={range_ns} pages_bytes={}",
        core::mem::size_of::<SparsePages<u64, N>>()
    );
}

fn main() {
    for sample in 0..SAMPLES {
        print!("sample={sample} ");
        measure();
    }
}
