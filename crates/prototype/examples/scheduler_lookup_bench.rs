//! Host-only lookup microbenchmark for the public scheduler key query.
//! It does not establish guest timing, lock contention or worst-case bounds.

use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, MAX_THREADS, SCHEDULER_METADATA_LIMIT_BYTES, Scheduler, ThreadSpec},
};
use std::{hint::black_box, time::Instant};

const ROUNDS: usize = 20_000;
const SAMPLES: usize = 15;
const LAYOUT: CpuLayout = CpuLayout {
    business_mask: u64::MAX,
    healthy_mask: u64::MAX,
    generation: 1,
};

fn key(slot: usize) -> ObjectKey {
    ObjectKey {
        id: slot as u64 + 1,
        generation: 1,
    }
}

fn main() {
    let mut s = Scheduler::new();
    s.register_group(key(0)).unwrap();
    for slot in 0..MAX_THREADS {
        s.admit(
            ThreadSpec {
                key: key(slot),
                group: key(0),
                cpu: 0,
                allowed_mask: LAYOUT.business_mask,
                minimum_ns: 0,
                budget_ns: 64_000_000 / MAX_THREADS as u64,
            },
            LAYOUT,
            0,
        )
        .unwrap();
    }
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut lookup = || {
        state = state.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
        let key = key(black_box((state >> 32) as usize % MAX_THREADS));
        let affinity = s.thread_affinity(black_box(key)).unwrap();
        black_box(affinity);
    };
    for _ in 0..1_000 {
        lookup();
    }
    let mut samples = [0u128; SAMPLES];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ROUNDS {
            lookup();
        }
        *sample = start.elapsed().as_nanos();
    }
    samples.sort_unstable();
    println!(
        "thread_affinity median_ns_per_call={:.2} min_ns={} max_ns={} scheduler_bytes={}",
        samples[SAMPLES / 2] as f64 / ROUNDS as f64,
        samples[0] as f64 / ROUNDS as f64,
        samples[SAMPLES - 1] as f64 / ROUNDS as f64,
        core::mem::size_of::<Scheduler>()
    );
    println!("scheduler_metadata_limit={SCHEDULER_METADATA_LIMIT_BYTES} bytes");
}
