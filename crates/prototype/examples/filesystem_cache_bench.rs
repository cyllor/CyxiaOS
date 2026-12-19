//! Host-only cold/hot file-cache microbenchmark over a real host FileSystem,
//! journal and in-memory block device. It is not a native/QEMU timing claim.

use cyxia_prototype::boot::BootSession;
use cyxia_prototype::domains::filesystem::{FileSystem, OpenMode};
use cyxia_prototype::journal::{self, BlockDevice, Journal};
use cyxia_prototype::storage::{BLOCK_SIZE, TOTAL_BLOCKS};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

const FILE_BYTES: usize = 1024 * 1024;
const CHUNK: usize = 65536;
const PASSES: usize = 8;

#[derive(Default)]
struct Disk {
    durable: BTreeMap<u32, Box<[u8; BLOCK_SIZE]>>,
    pending: BTreeMap<u32, Box<[u8; BLOCK_SIZE]>>,
}

impl BlockDevice for Disk {
    type Error = ();
    fn block_count(&self) -> u32 {
        TOTAL_BLOCKS
    }
    fn read_block(&mut self, block: u32, out: &mut [u8; BLOCK_SIZE]) -> Result<(), ()> {
        if let Some(bytes) = self
            .pending
            .get(&block)
            .or_else(|| self.durable.get(&block))
        {
            out.copy_from_slice(bytes.as_ref());
        } else {
            out.fill(0);
        }
        Ok(())
    }
    fn write_block(&mut self, block: u32, bytes: &[u8; BLOCK_SIZE]) -> Result<(), ()> {
        self.pending.insert(block, Box::new(*bytes));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.durable.append(&mut self.pending);
        Ok(())
    }
}

fn fixture() -> (Disk, Journal) {
    let mut disk = Disk::default();
    let mut scratch = [0u8; 2 * BLOCK_SIZE];
    journal::format(&mut disk, [7; 16], &mut scratch).unwrap();
    let mut journal = Journal::new();
    journal.mount(&mut disk, &mut scratch).unwrap();
    BootSession::new()
        .allocate(
            &mut journal,
            &mut disk,
            &mut scratch,
            &mut [[0; BLOCK_SIZE]; 4],
        )
        .unwrap();
    (disk, journal)
}

fn main() {
    let child = std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(run)
        .unwrap();
    child.join().unwrap();
}

fn run() {
    let (mut disk, mut journal) = fixture();
    let mut scratch = [0u8; 2 * BLOCK_SIZE];
    let payload = [0x5a; CHUNK];

    let mut fs = Box::new(FileSystem::<4096>::new());
    fs.mount(&mut journal, &mut disk, &mut scratch).unwrap();
    fs.initialize_business(&mut journal, &mut disk, &mut scratch)
        .unwrap();
    fs.set_cache_partition(4096, 16).unwrap();
    fs.create("/bench", &mut journal, &mut disk, &mut scratch)
        .unwrap();
    let h = fs
        .open(
            "/bench",
            OpenMode::ReadWrite,
            &mut journal,
            &mut disk,
            &mut scratch,
        )
        .unwrap();
    for offset in (0..FILE_BYTES).step_by(CHUNK) {
        fs.write(
            h,
            offset as u64,
            &payload,
            &mut journal,
            &mut disk,
            &mut scratch,
        )
        .unwrap();
    }
    fs.fsync(h, &mut journal, &mut disk, &mut scratch).unwrap();
    fs.close(h).unwrap();
    drop(fs);

    let mut fs = Box::new(FileSystem::<4096>::new());
    fs.mount(&mut journal, &mut disk, &mut scratch).unwrap();
    fs.set_cache_partition(192, 16).unwrap();
    let h = fs
        .open(
            "/bench",
            OpenMode::Read,
            &mut journal,
            &mut disk,
            &mut scratch,
        )
        .unwrap();
    let mut out = [0u8; CHUNK];
    let start = Instant::now();
    let mut bytes = 0usize;
    for _ in 0..PASSES {
        for offset in (0..FILE_BYTES).step_by(CHUNK) {
            let n = fs
                .read(
                    h,
                    offset as u64,
                    &mut out,
                    1_000_000_000,
                    &mut journal,
                    &mut disk,
                    &mut scratch,
                )
                .unwrap();
            bytes += n;
            black_box(out[0]);
        }
    }
    let elapsed = start.elapsed().as_nanos();
    let demand_start = Instant::now();
    let mut demand = 0usize;
    for _ in 0..PASSES {
        for offset in (0..FILE_BYTES).step_by(CHUNK) {
            let need = fs
                .read_io_demand(h, offset as u64, CHUNK, 1_000_000_000, false)
                .unwrap();
            demand += usize::from(need);
            black_box(need);
        }
    }
    let demand_elapsed = demand_start.elapsed().as_nanos();
    let m = fs.metrics();
    println!(
        "passes={PASSES} bytes={bytes} elapsed_ns={elapsed} per_page_ns={:.2} cache_hits={} cache_misses={} read_bytes={} demand_calls={} demand_true={demand} demand_elapsed_ns={demand_elapsed} demand_per_call_ns={:.2}",
        elapsed as f64 / bytes as f64 * BLOCK_SIZE as f64,
        m.cache_hits,
        m.cache_misses,
        m.read_bytes,
        PASSES * (FILE_BYTES / CHUNK),
        demand_elapsed as f64 / (PASSES * (FILE_BYTES / CHUNK)) as f64
    );
}
