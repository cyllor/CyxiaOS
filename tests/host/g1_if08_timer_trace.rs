// Host-only producer. The Python checker owns all expected results.
use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TimeNs};
use cyxia_kernel_core::v0302::{
    time::{Error, Instant, Timer, TimerClass, TimerKey},
    topology::{CpuTopology, Qualification, Requirements},
};

const ONE: NonZeroU64 = NonZeroU64::MIN;

fn record<T>(event: &str, result: Result<T, Error>) -> Option<T> {
    match result {
        Ok(value) => {
            println!("{event} Ok");
            Some(value)
        }
        Err(error) => {
            println!("{event} {error:?}");
            None
        }
    }
}

fn main() {
    let mut cpus = CpuTopology::<1>::new(0, ONE);
    let cpu = cpus.discover(0, 1).unwrap();
    cpus.qualify(Qualification {
        cpu,
        protection_verified: true,
        clock_verified: true,
        resources_reserved: true,
        code_ack: ONE,
    })
    .unwrap();
    let req = Requirements {
        features: 1,
        code_generation: ONE,
        affinity: None,
        partition: None,
    };
    let key = |generation| TimerKey {
        id: ONE,
        generation: Generation::new(generation).unwrap(),
    };
    let at = |ns| Instant {
        timebase: ONE,
        time: TimeNs(ns),
    };
    let arm = |owner: &mut Timer| owner.arm(&cpus, req, cpu, at(10), TimerClass::HardDeadline);
    let mut t = Timer::new(key(1));
    println!("IF08-host-v1");
    println!("new:1 Created");
    let a = record("arm:a", arm(&mut t)).unwrap();
    record("cancel:a", t.cancel(a));
    let b = record("arm:b", arm(&mut t)).unwrap();
    record("start:a", t.start_callback(a, cpu, at(10)));
    let pin = record("retain:b", t.retain_backend(b)).unwrap();
    let cb = record("start:b", t.start_callback(b, cpu, at(10))).unwrap();
    record("cancel:b", t.cancel(b));
    let x = record("post:b:x", t.queue_work(cb)).unwrap();
    record("rearm:x:c", t.rearm_from_work(x, &cpus, req, at(20)));
    record("run:x", t.start_work(x));
    record("return:b", t.finish_callback(cb));
    record("post:b:y", t.queue_work(cb));
    let c = record("rearm:x:c", t.rearm_from_work(x, &cpus, req, at(20))).unwrap();
    let cc = record("start:c", t.start_callback(c, cpu, at(20))).unwrap();
    let y = record("post:c:y", t.queue_work(cc)).unwrap();
    record("run:y", t.start_work(y));
    let close = t.begin_shutdown();
    println!("close:1 Issued");
    let poll = |t: &Timer| println!("poll:1 {:?}", t.poll_shutdown(close).unwrap());
    poll(&t);
    println!("retry:1 {}", t.begin_shutdown() == close);
    record("arm:d", arm(&mut t));
    record("post:c:z", t.queue_work(cc));
    record("rearm:x:d", t.rearm_from_work(x, &cpus, req, at(30)));
    record("retire:1", t.retire(close));
    record("return:c", t.finish_callback(cc));
    record("finish:x", t.finish_work(x));
    poll(&t);
    record("run:y", t.start_work(y));
    record("finish:x", t.finish_work(x));
    record("rearm:y:d", t.rearm_from_work(y, &cpus, req, at(30)));
    poll(&t);
    record("finish:y", t.finish_work(y));
    poll(&t);
    record("retire:1", t.retire(close));
    record("release:b", t.release_backend(pin));
    poll(&t);
    record("retire:1", t.retire(close));
    poll(&t);
    record("start:c", t.start_callback(c, cpu, at(30)));
    record("arm:d", arm(&mut t));
    record("retire:1", t.retire(close));
    let mut next = Timer::new(key(2));
    println!("new:2 Created");
    let e = record("arm:e", arm(&mut next)).unwrap();
    record("start:a", next.start_callback(a, cpu, at(10)));
    let shutdown = next.begin_shutdown();
    println!("close:2 Issued");
    record("old_ticket:1", next.poll_shutdown(close));
    println!("poll:2 {:?}", next.poll_shutdown(shutdown).unwrap());
    record("cancel:e", next.cancel(e));
    println!("poll:2 {:?}", next.poll_shutdown(shutdown).unwrap());
    record("retire:2", next.retire(shutdown));
    // Exercise each remaining owner in isolation. An unrelated DMA or
    // hardware reference must not mask a missing callback/work check.
    for generation in 3..=5 {
        let mut owner = Timer::new(key(generation));
        println!("new:{generation} Created");
        let timer = record("arm:f", arm(&mut owner)).unwrap();
        let callback = record("start:f", owner.start_callback(timer, cpu, at(10))).unwrap();
        let work = if generation == 3 {
            None
        } else {
            let work = record("post:f:w", owner.queue_work(callback)).unwrap();
            record("return:f", owner.finish_callback(callback));
            if generation == 5 {
                record("run:w", owner.start_work(work));
            }
            Some(work)
        };
        let ticket = owner.begin_shutdown();
        println!("close:{generation} Issued");
        println!(
            "poll:{generation} {:?}",
            owner.poll_shutdown(ticket).unwrap()
        );
        record(&format!("retire:{generation}"), owner.retire(ticket));
        match work {
            None => record("return:f", owner.finish_callback(callback)),
            Some(w) if generation == 4 => record("withdraw:w", owner.cancel_work(w)),
            Some(w) => record("finish:w", owner.finish_work(w)),
        };
        println!(
            "poll:{generation} {:?}",
            owner.poll_shutdown(ticket).unwrap()
        );
        record(&format!("retire:{generation}"), owner.retire(ticket));
    }
    println!("END");
}
