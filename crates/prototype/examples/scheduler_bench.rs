//! Host-only scheduler costs. Run the same example at both revisions with
//! cargo run --locked --release -p cyxia-prototype --example scheduler_bench.
use cyxia_prototype::domains::{
    ObjectKey, WINDOW_NS,
    tasks::{CpuLayout, MAX_THREADS, RunState, Scheduler, ThreadSpec},
};
use std::{hint::black_box, time::Instant};

const ROUNDS: u64 = 20_000;
const SAMPLES: usize = 15;
const WARMUP: u64 = 1_000;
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

#[derive(Clone, Copy, Debug)]
enum Load {
    Single,
    Sparse,
    Distributed,
    Dense,
    Rollover,
    Service,
}

fn measure(load: Load) {
    let mut s = Scheduler::new();
    let last = MAX_THREADS - 1;
    s.register_group(key(0)).unwrap();
    let count = if matches!(load, Load::Single) {
        1
    } else {
        MAX_THREADS
    };
    for slot in 0..count {
        let cpu = if matches!(load, Load::Distributed) {
            (slot % u64::BITS as usize) as u16
        } else {
            0
        };
        s.admit(
            ThreadSpec {
                key: key(slot),
                group: key(0),
                cpu,
                allowed_mask: LAYOUT.business_mask,
                minimum_ns: 0,
                budget_ns: 64_000_000 / MAX_THREADS as u64,
            },
            LAYOUT,
            0,
        )
        .unwrap();
    }
    if matches!(load, Load::Sparse | Load::Rollover | Load::Service) {
        for slot in 0..last {
            s.remove(key(slot)).unwrap();
        }
    }
    let service = matches!(load, Load::Service);
    if service {
        s.set_runnable(key(last), false, 0).unwrap();
    }
    let step = if matches!(load, Load::Rollover) {
        WINDOW_NS
    } else {
        1
    };
    let mut now = 0;
    let mut turn = || {
        let scheduler = black_box(&mut s);
        let grant = if service {
            scheduler.dispatch_service(key(last), 63, LAYOUT, now, 1)
        } else {
            scheduler.dispatch(0, LAYOUT, now, 1)
        }
        .unwrap()
        .unwrap();
        let state = if service {
            RunState::Blocked
        } else {
            RunState::Runnable
        };
        scheduler
            .complete(black_box(grant), 1, state, now + 1)
            .unwrap();
        now += step;
    };
    for _ in 0..WARMUP {
        turn();
    }
    let mut samples = [0; SAMPLES];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ROUNDS {
            turn();
        }
        *sample = start.elapsed().as_nanos();
    }
    assert_eq!(s.stats().actual_ns, WARMUP + ROUNDS * SAMPLES as u64);
    println!("{load:?} batch_ns={samples:?}");
    samples.sort_unstable();
    println!(
        "{load:?} median_ns_per_turn={:.2}",
        samples[SAMPLES / 2] as f64 / ROUNDS as f64
    );
}

fn main() {
    println!(
        "host scheduler_bytes={} rounds={ROUNDS} samples={SAMPLES}",
        size_of::<Scheduler>()
    );
    for load in [
        Load::Single,
        Load::Sparse,
        Load::Distributed,
        Load::Dense,
        Load::Rollover,
        Load::Service,
    ] {
        measure(load);
    }
}
