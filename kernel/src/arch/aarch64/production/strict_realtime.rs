//! Cold admission for a protected, direct-supply SERIAL_V1 CPU domain.
//!
//! The platform owner borrows the actual F12 registry and holds its topology
//! gate across each call. Roots come from the sealed execution contexts in
//! priority order, independently of the submitted qualification. In particular
//! neither the normal CYXRTS01/02 soft catalog nor an isolated SMP trial has
//! direct supply and a hardware issuer. Neither can install this domain.
#![forbid(unsafe_code)]

use core::num::NonZeroU64;
use cyxia_kernel_core::v0302::{
    budget::{Account, GrantKey, GrantRegistry, Interval},
    scheduling::{
        Error, Execution, Owner,
        realtime::{
            Exit,
            strict::{
                Action, Dispatch, Epochs, Fault, Profile, Receipt, Schedule, Supply, production,
            },
        },
    },
    time::{ExecutionSample, ExecutionTime, Instant},
    topology::{CpuRef, CpuTopology},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Root {
    pub owner: Owner,
    pub grant: GrantKey,
    pub code_generation: NonZeroU64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Live<const N: usize> {
    pub target: production::Target,
    pub supply: Supply,
    pub roots: [Root; N],
}

/// All inputs are borrowed from the protected platform owner while its
/// admission gate is held. The authority and reservation in live must be
/// sampled independently of the evidence submitted by the issuer.
pub(crate) struct StrictBoot<'a, const N: usize, const C: usize> {
    pub profile: Profile<N>,
    pub topology: &'a CpuTopology<C>,
    pub registry: &'a mut GrantRegistry<N>,
    pub now: Instant,
    pub live: Option<&'a Live<N>>,
    pub qualification: Option<(&'a production::Evidence<N>, &'a production::Certificate)>,
}

/// A strict request has no secondary approval route. In particular a board
/// with no dedicated direct-supply domain cannot manufacture an empty one.
pub(crate) fn install<const N: usize, const S: usize, const C: usize>(
    input: Option<StrictBoot<'_, N, C>>,
) -> Result<Domain<N, S>, Fault> {
    let input = input.ok_or(Fault::Unqualified)?;
    Domain::open(
        input.profile,
        input.topology,
        input.registry,
        input.now,
        input.live,
        input.qualification,
    )
}

/// The CPU that returned the execution context supplies raw endpoints,
/// never an elapsed duration or an accounting frequency of its choice.
pub(crate) struct Measured {
    pub start: Instant,
    pub end: Instant,
    pub before: ExecutionSample,
    pub after: ExecutionSample,
    pub exit: Exit,
}

/// Implemented by the protected F02 context owner. enter must program the
/// exact alarm before switching to the sealed root. None means entry has
/// been handed off and there is no trusted return. confirm_stop must check
/// the saved context and the original execution identity independently of
/// the timer interrupt and the elapsed CPU measurement.
pub(crate) trait Executor {
    fn enter(&mut self, dispatch: Dispatch) -> Option<Measured>;
    fn confirm_stop(&mut self, expected: Execution) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    IdleUntil(Instant),
    Settled,
    Finished,
}

/// One bounded release/dispatch/settlement. Both the real owner and the
/// isolated hardware exercise use this code. Only admission chooses a mode.
/// The owned schedule retains the sole execution and result capacity.
pub(crate) fn drive_serial<const N: usize, const S: usize, const C: usize>(
    schedule: &mut Schedule<N, S>,
    topology: &CpuTopology<C>,
    epochs: Epochs,
    now: Instant,
    frequency_hz: NonZeroU64,
    executor: &mut impl Executor,
    seal: impl FnOnce() -> Result<(Instant, Epochs), Fault>,
) -> Result<Step, Fault> {
    let dispatch = match schedule.dispatch(topology, epochs, now)? {
        Action::IdleUntil(alarm) => return Ok(Step::IdleUntil(alarm)),
        Action::Finished => return Ok(Step::Finished),
        Action::Enter(dispatch) => dispatch,
    };
    let Some(measured) = executor.enter(dispatch) else {
        return Err(schedule.missing_stop(dispatch));
    };
    let execution = ExecutionTime::measure(measured.before, measured.after, frequency_hz)
        .ok()
        .filter(|cost| {
            cost.cpu() == dispatch.run().execution().owner().cpu
                && cost.counter_generation() == epochs.counter
                && cost.as_ns().0 != 0
        });
    let interval = Interval {
        start: measured.start,
        end: measured.end,
        execution,
    };
    schedule.settle_checked(
        topology,
        dispatch,
        interval,
        measured.exit,
        |expected| executor.confirm_stop(expected),
        seal,
    )?;
    Ok(Step::Settled)
}

/// No second task table, grant or dispatch queue. S is the number of
/// pre-reserved result slots for the entire finite commitment.
pub(crate) struct Domain<const N: usize, const S: usize> {
    admitted: Live<N>,
    schedule: Schedule<N, S>,
}

impl<const N: usize, const S: usize> Domain<N, S> {
    pub(crate) fn open<const C: usize>(
        profile: Profile<N>,
        topology: &CpuTopology<C>,
        registry: &mut GrantRegistry<N>,
        now: Instant,
        live: Option<&Live<N>>,
        qualification: Option<(&production::Evidence<N>, &production::Certificate)>,
    ) -> Result<Self, Fault> {
        let live = live.ok_or(Fault::Unqualified)?;
        let (evidence, certificate) = qualification.ok_or(Fault::Unqualified)?;
        if live.supply != Supply::Direct {
            return Err(Fault::Unsupported);
        }
        for (root, task) in live.roots.iter().zip(&profile.tasks) {
            let contract = &task.contract;
            if root.owner != contract.nodes[0].owner
                || root.grant != contract.grant
                || root.code_generation != contract.code_generation
            {
                return Err(Fault::Changed);
            }
        }
        // All local rejection paths precede the atomic registry commit.
        let schedule = production::admit(
            profile,
            topology,
            registry,
            now,
            live.target,
            evidence,
            certificate,
        )?;
        Ok(Self {
            admitted: *live,
            schedule,
        })
    }

    /// Hold the platform owner gate while reading the actual executing
    /// CpuRef and supply facts. Re-read them at seal *after* exact payment.
    /// A missing or superseded owner closes this entire finite commitment.
    pub(crate) fn step<const C: usize>(
        &mut self,
        topology: &CpuTopology<C>,
        mut observe: impl FnMut() -> Option<(Instant, CpuRef, Live<N>)>,
        executor: &mut impl Executor,
    ) -> Result<Step, Fault> {
        if let Some(first) = self.schedule.fault() {
            return Err(first);
        }
        let admitted = &self.admitted;
        let mut sample = || {
            let (now, cpu, live) = observe().ok_or(Fault::Changed)?;
            if cpu != admitted.target.cpu || live != *admitted {
                return Err(Fault::Changed);
            }
            Ok((now, live.target.epochs))
        };
        let (now, epochs) = sample().inspect_err(|_| {
            self.schedule.revoke();
        })?;
        drive_serial(
            &mut self.schedule,
            topology,
            epochs,
            now,
            admitted.target.frequency_hz,
            executor,
            sample,
        )
    }

    pub(crate) fn dispatch<const C: usize>(
        &mut self,
        topology: &CpuTopology<C>,
        live: &Live<N>,
        now: Instant,
    ) -> Result<Action, Fault> {
        if *live != self.admitted {
            self.schedule.revoke();
            return Err(Fault::Changed);
        }
        self.schedule.dispatch(topology, live.target.epochs, now)
    }

    /// Closing admission never clears a dispatched execution. A late exact
    /// stop can pay its debt but cannot make the revoked result visible.
    pub(crate) fn settle<const C: usize>(
        &mut self,
        topology: &CpuTopology<C>,
        dispatch: Dispatch,
        interval: Interval,
        exit: Exit,
        stopped: impl FnOnce(Execution) -> Result<(), Error>,
        seal: impl FnOnce() -> (Instant, Live<N>),
    ) -> Result<(), Fault> {
        self.schedule
            .settle_checked(topology, dispatch, interval, exit, stopped, || {
                let (now, current) = seal();
                if current != self.admitted {
                    return Err(Fault::Changed);
                }
                Ok((now, current.target.epochs))
            })
    }

    pub(crate) fn pending(&self) -> Option<Dispatch> {
        self.schedule.pending()
    }

    /// Read-only accounting for the owner of a retained or settled lease.
    pub(crate) fn budget(&self, task: usize) -> Option<Account> {
        self.schedule.budget(task)
    }

    pub(crate) fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.schedule.receipts()
    }
}
