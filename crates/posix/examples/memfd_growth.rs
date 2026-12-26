//! Host metadata comparison. Excludes grants, page clearing and page tables.
//! Run with cargo run --release -p cyxia-posix --example memfd_growth
//! and repeat with --features fusion-chromium-internet.
use cyxia_posix::shared_memory::{BACKING_PAGES, Backings, Batch, OBJECT_PAGES, PAGE_SIZE};
use std::{hint::black_box, mem::size_of, time::Instant};

fn main() {
    let mut pool = Backings::new();
    let mut batch = Batch::new();
    for _ in 0..BACKING_PAGES / OBJECT_PAGES - 1 {
        let h = pool.create(false).unwrap();
        pool.resize(h, OBJECT_PAGES * PAGE_SIZE, &mut batch)
            .unwrap();
    }
    let h = pool.create(false).unwrap();
    let mut samples = [0; 9];
    for elapsed in &mut samples {
        let start = Instant::now();
        for n in 1..=OBJECT_PAGES {
            black_box(&mut pool)
                .resize(h, n * PAGE_SIZE, &mut batch)
                .unwrap();
            assert_eq!(
                batch.iter().next(),
                Some(BACKING_PAGES - OBJECT_PAGES + n - 1)
            );
        }
        *elapsed = start.elapsed().as_nanos();
        assert_eq!(pool.free_pages(), 0);
        pool.resize(h, 0, &mut batch).unwrap();
    }
    samples.sort_unstable();
    println!(
        "backing_pages={BACKING_PAGES} metadata_bytes={} grows={OBJECT_PAGES} median_total_ns={}",
        size_of::<Backings>(),
        samples[4]
    );
}
