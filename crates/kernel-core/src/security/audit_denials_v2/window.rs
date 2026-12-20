//! V0.30.1 candidate F13: protected cumulative denial observation.
//! Reuse the existing reason mapping and row format, not a second counter.
//! Each sample must be copied by the authenticated single CPU writer (or
//! after a proved quiescent handoff). No live cross-core reference is used.
//! Group slots require the existing registry to bind the same generation and
//! establish an initial watermark; slot reuse must not expose old counts.
//! This module does not implement native writer handoff or role11 delivery.
use super::{DENY_REASON_COUNT, DenialCounters, Error};
use cyxia_contracts::CPU_CAPACITY;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subject {
    System,
    Group { slot: usize, generation: u64 },
}

#[derive(Clone, Copy)]
pub struct Sample {
    cpu: usize,
    boot: u64,
    version: u64,
    subject: Subject,
    counts: [u64; DENY_REASON_COUNT],
    overflow: u32,
}

/// Version and generation are protected registry/observation values, not EL0
/// arguments. Call under the producer's short copy gate.
pub fn sample(
    counters: &DenialCounters,
    cpu: usize,
    boot: u64,
    version: u64,
    subject: Subject,
) -> Result<Sample, Error> {
    if cpu >= CPU_CAPACITY || boot == 0 || version == 0 {
        return Err(Error::Invalid);
    }
    let row = match subject {
        Subject::System => counters.system(),
        Subject::Group { slot, generation } => {
            if generation == 0 {
                return Err(Error::Invalid);
            }
            counters.group(slot).ok_or(Error::Invalid)?
        }
    };
    Ok(Sample {
        cpu,
        boot,
        version,
        subject,
        counts: *row.counters(),
        overflow: row.overflow(),
    })
}

#[derive(Debug, Eq, PartialEq)]
pub struct Delta {
    counts: [u64; DENY_REASON_COUNT],
    missing: u32,
}

impl Delta {
    /// Lower bounds for saturated reasons, exact for others.
    pub fn counts(&self) -> &[u64; DENY_REASON_COUNT] {
        &self.counts
    }

    /// Sticky producer loss or saturated aggregation. Never interpret such
    /// a reason as a complete increment.
    pub fn missing(&self) -> u32 {
        self.missing
    }
}

/// The consumer retains the last four samples; aggregation never clears a
/// producer. Exactly one sample from each fixed CPU is required.
pub fn delta(old: &[Sample; CPU_CAPACITY], new: &[Sample; CPU_CAPACITY]) -> Result<Delta, Error> {
    let mut total = [0u128; DENY_REASON_COUNT];
    let mut missing = 0u32;
    for cpu in 0..CPU_CAPACITY {
        let a = &old[cpu];
        let b = &new[cpu];
        if a.cpu != cpu
            || b.cpu != cpu
            || a.boot != old[0].boot
            || b.boot != a.boot
            || a.subject != old[0].subject
            || b.subject != a.subject
            || b.version < a.version
            || a.overflow & !b.overflow != 0
            || (a.version == b.version && (a.counts != b.counts || a.overflow != b.overflow))
        {
            return Err(Error::Stale);
        }
        missing |= a.overflow | b.overflow;
        for (i, sum) in total.iter_mut().enumerate() {
            let n = b.counts[i].checked_sub(a.counts[i]).ok_or(Error::Stale)?;
            *sum = sum.checked_add(u128::from(n)).ok_or(Error::Capacity)?;
        }
    }
    let counts = core::array::from_fn(|i| {
        u64::try_from(total[i]).unwrap_or_else(|_| {
            missing |= 1u32 << i;
            u64::MAX
        })
    });
    Ok(Delta { counts, missing })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_cpu_delta_uses_existing_reason_mapping_and_never_resets() {
        let mut counters: [DenialCounters; CPU_CAPACITY] =
            core::array::from_fn(|_| DenialCounters::new());
        let old =
            core::array::from_fn(|cpu| sample(&counters[cpu], cpu, 1, 1, Subject::System).unwrap());
        for c in &mut counters {
            c.record_system(-1);
            c.record_system(i64::MIN);
            c.record_system(0);
        }
        let new =
            core::array::from_fn(|cpu| sample(&counters[cpu], cpu, 1, 2, Subject::System).unwrap());
        let result = delta(&old, &new).unwrap();
        assert_eq!(result.counts()[1], CPU_CAPACITY as u64);
        assert_eq!(result.counts()[31], CPU_CAPACITY as u64);
        assert_eq!(result.missing(), 0);
        assert_eq!(counters[0].system().counters()[1], 1);
    }

    #[test]
    fn cpu_subject_boot_and_version_mismatch_are_rejected() {
        let c = DenialCounters::new();
        let old = core::array::from_fn(|cpu| sample(&c, cpu, 1, 1, Subject::System).unwrap());
        let mut new = old;
        new[2].cpu = 1;
        assert_eq!(delta(&old, &new).err(), Some(Error::Stale));
        new = old;
        new[2].boot = 2;
        assert_eq!(delta(&old, &new).err(), Some(Error::Stale));
        new = old;
        new[2].subject = Subject::Group {
            slot: 0,
            generation: 1,
        };
        assert_eq!(delta(&old, &new).err(), Some(Error::Stale));
        new = old;
        new[2].counts[1] = 1;
        assert_eq!(delta(&old, &new).err(), Some(Error::Stale));
        assert_eq!(
            sample(&c, CPU_CAPACITY, 1, 1, Subject::System).err(),
            Some(Error::Invalid)
        );
    }

    #[test]
    fn saturation_and_counter_rollback_are_visible() {
        let c = DenialCounters::new();
        let old = core::array::from_fn(|cpu| sample(&c, cpu, 1, 1, Subject::System).unwrap());
        let mut new = old;
        for row in &mut new {
            row.version = 2;
            row.counts[1] = u64::MAX;
        }
        new[0].overflow = 1 << 1;
        let d = delta(&old, &new).unwrap();
        assert_eq!(d.counts()[1], u64::MAX);
        assert_eq!(d.missing(), 1 << 1);
        assert_eq!(delta(&new, &old).err(), Some(Error::Stale));
        let mut next = new;
        next[0].version = 3;
        next[0].overflow = 0;
        assert_eq!(delta(&new, &next).err(), Some(Error::Stale));
    }
}
