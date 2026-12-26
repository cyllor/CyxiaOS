//! Rank actual worker debits. A hint never substitutes for authorization.
pub(super) fn select<T>(
    mut load: [Option<u64>; 3],
    next: usize,
    mut authorize: impl FnMut(usize) -> Option<T>,
) -> Option<T> {
    for _ in 0..load.len() {
        let slot = (0..load.len())
            .map(|offset| (next + offset) % load.len())
            .filter_map(|slot| load[slot].map(|debit| (slot, debit)))
            .min_by_key(|&(_, debit)| debit)?
            .0;
        load[slot] = None;
        if let Some(proof) = authorize(slot) {
            return Some(proof);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn least_spent_then_round_robin_including_holes() {
        for first in 0..3 {
            assert_eq!(select([Some(4); 3], first, Some), Some(first));
            assert_eq!(select([Some(4), None, Some(1)], first, Some), Some(2));
        }
        assert_eq!(select([None; 3], 0, Some), None);
    }
    #[test]
    fn stale_hint_is_skipped_once() {
        let mut attempts = Vec::new();
        let result = select([Some(9), Some(4), Some(6)], 0, |cpu| {
            attempts.push(cpu);
            (cpu == 0).then_some(cpu)
        });
        assert_eq!(attempts, [1, 2, 0]);
        assert_eq!(result, Some(0));
    }
}

/// Maintain an estimate only. Never replace a debit or advance a clock.
/// One transient peak must not starve every later console turn.
#[derive(Default)]
pub(crate) struct GapHistory {
    completed: [u64; 8],
    next: usize,
}

impl GapHistory {
    pub(crate) fn record(&mut self, cost: u64) {
        self.completed[self.next] = cost;
        self.next = (self.next + 1) % self.completed.len();
    }

    pub(crate) fn peak(&self) -> u64 {
        self.completed.iter().copied().max().unwrap_or(0)
    }
}

#[test]
fn a_peak_expires_only_after_eight_more_completed_samples() {
    let mut history = GapHistory::default();
    assert_eq!(history.peak(), 0);
    history.record(1_900_000);
    for _ in 0..7 {
        history.record(800_000);
        assert_eq!(history.peak(), 1_900_000);
    }
    history.record(1_600_000);
    assert_eq!(history.peak(), 1_600_000);
    for _ in 0..8 {
        history.record(100_000);
    }
    assert_eq!(history.peak(), 100_000);
}

pub(super) const WITHDRAW_NS: u64 = 10_000_000;
pub(super) const RETURN_MARGIN_NS: u64 = 6_000_000;

/// A due ticket may already have been claimed. Avoid spinning on that
/// boundary while a worker finishes. Collection alone can revoke a ticket.
pub(super) fn next_check(
    now: u64,
    fallback: Option<u64>,
    flights: impl Iterator<Item = (u64, u64)>,
) -> u64 {
    let retry = now.saturating_add(4_000_000);
    let due = |at: u64| if at <= now { retry } else { at };
    flights.fold(
        fallback.map_or(u64::MAX, due),
        |wake, (issued, deadline)| {
            let withdraw = issued
                .saturating_add(WITHDRAW_NS)
                .min(deadline.saturating_sub(RETURN_MARGIN_NS));
            wake.min(due(withdraw).min(deadline))
        },
    )
}

#[test]
fn collect_at_earliest_boundary_without_spinning_on_a_claimed_ticket() {
    let ms = 1_000_000;
    let one = || [(ms, 51 * ms)].into_iter();
    assert_eq!(next_check(3 * ms, Some(8 * ms), one()), 8 * ms);
    assert_eq!(next_check(3 * ms, None, one()), 11 * ms);
    assert_eq!(next_check(11 * ms, None, one()), 15 * ms);
    let pair = || [(ms, 51 * ms), (2 * ms, 15 * ms)].into_iter();
    assert_eq!(next_check(4 * ms, None, pair()), 9 * ms);
    assert_eq!(next_check(9 * ms, None, pair()), 11 * ms);
    assert_eq!(next_check(13 * ms, None, pair()), 15 * ms);
}
