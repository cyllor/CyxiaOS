//! Host-only journal measurement: a metadata-heavy log followed by reads of a
//! business block (which cannot be present in the REDO index). This measures
//! only the table-scan component around an in-memory block read.

use cyxia_prototype::journal::{self, AfterImage, BlockDevice, Journal};
use cyxia_prototype::storage::{BITMAP_START, BLOCK_SIZE, FIRST_BUSINESS_BLOCK, TOTAL_BLOCKS};
use std::collections::HashMap;
use std::hint::black_box;
use std::time::Instant;

type Block = [u8; BLOCK_SIZE];

struct MemDisk {
    blocks: HashMap<u32, Box<Block>>,
}

impl MemDisk {
    fn new() -> Self {
        Self {
            blocks: HashMap::new(),
        }
    }
}

impl BlockDevice for MemDisk {
    type Error = ();
    fn block_count(&self) -> u32 {
        TOTAL_BLOCKS
    }
    fn read_block(&mut self, block: u32, output: &mut Block) -> Result<(), ()> {
        match self.blocks.get(&block) {
            Some(bytes) => output.copy_from_slice(&bytes[..]),
            None => output.fill(0),
        }
        Ok(())
    }
    fn write_block(&mut self, block: u32, bytes: &Block) -> Result<(), ()> {
        self.blocks.insert(block, Box::new(*bytes));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

fn main() {
    let mut scratch = [0u8; 2 * BLOCK_SIZE];
    let mut disk = MemDisk::new();
    journal::format(&mut disk, [7; 16], &mut scratch).unwrap();
    let mut journal = Journal::new();
    journal.mount(&mut disk, &mut scratch).unwrap();
    let payload = [0x5a; BLOCK_SIZE];
    let mut count = 0usize;
    for index in 0..1024u32 {
        let change = AfterImage {
            home_block: BITMAP_START + index,
            bytes: &payload,
        };
        if journal.commit(&mut disk, &[change], &mut scratch).is_err() {
            break;
        }
        count += 1;
    }
    assert_eq!(count, 1024, "expected a metadata-heavy journal fixture");
    let business = FIRST_BUSINESS_BLOCK + 7;
    let mut out = [0u8; BLOCK_SIZE];
    for _ in 0..100 {
        journal
            .read_block(&mut disk, business, &mut out, &mut scratch)
            .unwrap();
    }
    let start = Instant::now();
    for _ in 0..50_000 {
        journal
            .read_block(&mut disk, business, &mut out, &mut scratch)
            .unwrap();
        black_box(out[0]);
    }
    let read_ns = start.elapsed().as_nanos();
    println!(
        "entries={count} read_business_50k_ns={read_ns} per_call_ns={:.2}",
        read_ns as f64 / 50_000.0
    );
}
