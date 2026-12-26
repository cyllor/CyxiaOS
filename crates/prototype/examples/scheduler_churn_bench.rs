//! Host-only admission/removal churn benchmark for the scheduler index.
//! It measures the full provisioned table lifecycle without guest execution.

use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, MAX_THREADS, Scheduler, ThreadSpec},
};
use std::{hint::black_box, time::Instant};

const SAMPLES: usize = 501;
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
    let mut admit = [0u128; SAMPLES];
    let mut remove = [0u128; SAMPLES];
    for sample_index in 0..SAMPLES {
        let mut s = Scheduler::new();
        s.register_group(key(0)).unwrap();
        let start = Instant::now();
        for slot in 0..MAX_THREADS {
            s.admit(
                ThreadSpec {
                    key: key(slot),
                    group: key(0),
                    cpu: 0,
                    allowed_mask: LAYOUT.business_mask,
                    minimum_ns: 0,
                    budget_ns: 100,
                },
                LAYOUT,
                0,
            )
            .unwrap();
        }
        admit[sample_index] = start.elapsed().as_nanos();
        let start = Instant::now();
        for step in 0..MAX_THREADS {
            let slot = (step * 37 + 13) % MAX_THREADS;
            s.remove(black_box(key(slot))).unwrap();
        }
        remove[sample_index] = start.elapsed().as_nanos();
        black_box(&s);
    }
    for values in [&mut admit, &mut remove] {
        values.sort_unstable();
    }
    println!(
        "samples={SAMPLES} admit_median_ns={} remove_median_ns={} remove_range_ns={}..{}",
        admit[SAMPLES / 2],
        remove[SAMPLES / 2],
        remove[0],
        remove[SAMPLES - 1]
    );
}
