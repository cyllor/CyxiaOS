//! Host-only comparison for directory enumeration, idle inotify and RAMFS encoding.
//! Run the same source and build profile on each revision. No timing gate.
use cyxia_ai_fs::{FileSystem, Path, checkpoint::MAX_BYTES};
use cyxia_posix::{O_DIRECTORY, OpenDescriptions, Process};
use std::{hint::black_box, mem::size_of, time::Instant};

fn median_ns(iterations: u32, mut operation: impl FnMut()) -> u128 {
    let mut samples = [0; 7];
    operation();
    for elapsed in &mut samples {
        let start = Instant::now();
        for _ in 0..iterations {
            operation();
        }
        *elapsed = start.elapsed().as_nanos();
    }
    samples.sort_unstable();
    samples[3] / u128::from(iterations)
}

fn main() {
    let mut fs = FileSystem::new();
    let objects = OpenDescriptions::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let dir = process.open(&mut fs, "/", O_DIRECTORY, 0).unwrap();
    for i in 0..48 {
        fs.mkdir(Path::resolve(Path::ROOT, &format!("/d{i:02}")).unwrap())
            .unwrap();
    }
    let mut entries = [0; 4096];
    let list = median_ns(10_000, || {
        process.lseek(&fs, dir, 2, 0).unwrap();
        let bytes = process.getdents(&mut fs, dir, &[], &mut entries).unwrap();
        assert_eq!(bytes, 48 * 24);
        black_box(&entries[..bytes]);
    });
    let idle = median_ns(1_000_000, || {
        black_box(&objects).observe_filesystem(black_box(&fs));
    });
    process.close_all(&mut fs).unwrap();

    let mut sparse = FileSystem::new();
    for name in ["/a", "/b", "/c", "/d"] {
        sparse
            .write(Path::resolve(Path::ROOT, name).unwrap(), &[1; 128], false)
            .unwrap();
    }
    let mut image = vec![0; MAX_BYTES];
    let encode = median_ns(100_000, || {
        let bytes = black_box(&sparse).write_snapshot(&mut image).unwrap();
        assert_eq!(bytes, 992);
        black_box(&image[..bytes]);
    });
    println!(
        "ofd_bytes={} list_ns={list} idle_ns={idle} snapshot_ns={encode}",
        size_of::<OpenDescriptions>()
    );
}
