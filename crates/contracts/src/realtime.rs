//! Pure timing contracts shared by the native scheduler and RT analysis.
//! These values grant no authority, CPU credit, or strict timing qualification.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractError {
    Invalid,
    BeforeAnchor,
    Overflow,
}

/// One immutable RT_SOFT periodic contract. `budget_ns` caps the complete
/// measured CPU work of one job, including attributable kernel execution.
/// The normal scheduler's thread and physical CPU budgets remain additional
/// limits; this contract never supplies a second pool of CPU credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicContract {
    pub anchor_ns: u64,
    pub period_ns: u64,
    pub deadline_ns: u64,
    pub budget_ns: u64,
    /// Higher values dispatch first; zero is not an admitted RT priority.
    pub priority: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    /// Zero-based nominal release index, independent of observation time.
    pub index: u64,
    pub nominal_ns: u64,
    pub deadline_ns: u64,
    pub next_release_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NominalRelease {
    pub index: u64,
    pub nominal_ns: u64,
}

pub fn nominal_release(
    anchor_ns: u64,
    period_ns: u64,
    now_ns: u64,
) -> Result<NominalRelease, ContractError> {
    if period_ns == 0 {
        return Err(ContractError::Invalid);
    }
    let elapsed = now_ns
        .checked_sub(anchor_ns)
        .ok_or(ContractError::BeforeAnchor)?;
    Ok(NominalRelease {
        index: elapsed / period_ns,
        nominal_ns: now_ns - elapsed % period_ns,
    })
}

impl PeriodicContract {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.period_ns == 0
            || self.deadline_ns == 0
            || self.deadline_ns > self.period_ns
            || self.budget_ns == 0
            || self.budget_ns > self.deadline_ns
            || self.priority == 0
        {
            return Err(ContractError::Invalid);
        }
        self.anchor_ns
            .checked_add(self.period_ns)
            .ok_or(ContractError::Overflow)?;
        Ok(())
    }

    pub fn with_anchor(mut self, anchor_ns: u64) -> Result<Self, ContractError> {
        self.anchor_ns = anchor_ns;
        self.validate()?;
        Ok(self)
    }

    pub fn release_at(&self, now_ns: u64) -> Result<Release, ContractError> {
        self.validate()?;
        release_slot(self.anchor_ns, self.period_ns, self.deadline_ns, now_ns)
    }

    /// Return the next nominal phase strictly after `now_ns`. Before the
    /// initial phase, return that phase without creating an earlier job.
    pub fn next_release_after(&self, now_ns: u64) -> Result<u64, ContractError> {
        self.validate()?;
        if now_ns < self.anchor_ns {
            return Ok(self.anchor_ns);
        }
        Ok(self.release_at(now_ns)?.next_release_ns)
    }
}

/// Constant-time absolute phase arithmetic. This is shared with the existing
/// DAG/strict implementation; it does not iterate over missed releases.
pub fn release_slot(
    anchor_ns: u64,
    period_ns: u64,
    deadline_ns: u64,
    now_ns: u64,
) -> Result<Release, ContractError> {
    if period_ns == 0 || deadline_ns == 0 || deadline_ns > period_ns {
        return Err(ContractError::Invalid);
    }
    let nominal = nominal_release(anchor_ns, period_ns, now_ns)?;
    let nominal_ns = nominal.nominal_ns;
    Ok(Release {
        index: nominal.index,
        nominal_ns,
        deadline_ns: nominal_ns
            .checked_add(deadline_ns)
            .ok_or(ContractError::Overflow)?,
        next_release_ns: nominal_ns
            .checked_add(period_ns)
            .ok_or(ContractError::Overflow)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_skips_missed_slots_without_reanchoring() {
        assert_eq!(
            release_slot(7, 10, 6, 40),
            Ok(Release {
                index: 3,
                nominal_ns: 37,
                deadline_ns: 43,
                next_release_ns: 47,
            })
        );
        assert_eq!(release_slot(7, 10, 6, 6), Err(ContractError::BeforeAnchor));
    }

    #[test]
    fn time_arithmetic_rejects_wrap_and_invalid_periods() {
        assert_eq!(release_slot(0, 0, 1, 0), Err(ContractError::Invalid));
        assert_eq!(release_slot(0, 10, 11, 0), Err(ContractError::Invalid));
        assert_eq!(
            release_slot(u64::MAX - 2, 3, 2, u64::MAX - 1),
            Err(ContractError::Overflow)
        );
    }
}
