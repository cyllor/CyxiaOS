//! CANDIDATE (LA-T12, gap3 L10): control-plane cold-OFF independence. Implements
//! proposal §13.3: the OFF image must still start new Linux business (fork/exec,
//! open, I/O completion, reclaim/recovery) with no optional model present, and OFF
//! does not stop already-accepted background obligations. The control plane is an
//! asynchronous *advisor* only — it never decides a syscall return value, never
//! gates admission, and no business path has a synchronous model dependency.
//!
//! The deterministic admission is delegated to the bounded `ResourceLedger`
//! (exhaustion candidate). Business methods read only the ledger, never the plane
//! state or model availability; the sole state-dependent output is the optional
//! `model_advice`, which is absent whenever the plane is not `On`. This is a
//! prototype candidate mounted `#[cfg(test)]`; the default closure is unchanged.

use super::exhaustion::{Reject, Resource, ResourceLedger};

/// Control-plane lifecycle states. `ColdOff` is a boot with no optional model;
/// `ShuttingDown`, `Reconnecting` and `ModelFault` must not interrupt business.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaneState {
    On,
    ColdOff,
    ShuttingDown,
    Reconnecting,
    ModelFault,
}

pub const ALL_STATES: [PlaneState; 5] = [
    PlaneState::On,
    PlaneState::ColdOff,
    PlaneState::ShuttingDown,
    PlaneState::Reconnecting,
    PlaneState::ModelFault,
];

/// A control plane bound to its own bounded resource ledger. The plane state is
/// metadata for the optional advisor; it is never an input to admission.
#[derive(Clone, Copy, Debug)]
pub struct ControlPlane {
    state: PlaneState,
    ledger: ResourceLedger,
}

impl ControlPlane {
    pub const fn new(state: PlaneState, ledger: ResourceLedger) -> Self {
        Self { state, ledger }
    }
    pub const fn state(&self) -> PlaneState {
        self.state
    }
    pub fn set_state(&mut self, state: PlaneState) {
        self.state = state;
    }
    pub const fn ledger(&self) -> &ResourceLedger {
        &self.ledger
    }

    /// Start a new process (fork/exec admission). Deterministic; independent of
    /// plane state and model availability. Rejection is the bounded resource
    /// errno, never a model-induced failure.
    pub fn start_process(&mut self) -> Result<(), Reject> {
        self.ledger.admit_new(Resource::Process, 1)
    }
    /// Open a new descriptor for new business.
    pub fn open_fd(&mut self) -> Result<(), Reject> {
        self.ledger.admit_new(Resource::FdProcess, 1)
    }
    /// Admit a new storage write for new business (ordinary quota only).
    pub fn store_write(&mut self) -> Result<(), Reject> {
        self.ledger.admit_new(Resource::Storage, 1)
    }
    /// Complete an already-accepted I/O obligation. May draw the reserved supply;
    /// OFF / shutdown / reconnect / model fault never drop it.
    pub fn complete_io(&mut self) -> Result<(), Reject> {
        self.ledger.admit_completion(Resource::Storage, 1)
    }
    /// Complete an already-accepted process obligation (recovery path). May draw
    /// the reserved supply; never dropped because ordinary quota is exhausted.
    pub fn complete_process(&mut self) -> Result<(), Reject> {
        self.ledger.admit_completion(Resource::Process, 1)
    }
    /// Reclaim a released unit (recovery path), always available.
    pub fn reclaim(&mut self, resource: Resource) {
        self.ledger.release(resource, 1);
    }

    /// The only state-dependent output: optional asynchronous advice. Absent in
    /// every non-`On` state. It is never consulted by any business path above.
    pub const fn model_advice(&self) -> Option<u32> {
        match self.state {
            PlaneState::On => Some(0),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> ResourceLedger {
        let mut l = ResourceLedger::new();
        l.configure(Resource::Process, 4, 1).unwrap();
        l.configure(Resource::FdProcess, 4, 1).unwrap();
        l.configure(Resource::Storage, 4, 1).unwrap();
        l
    }

    #[test]
    fn cold_off_still_starts_new_business_and_opens_descriptors() {
        let mut plane = ControlPlane::new(PlaneState::ColdOff, configured());
        assert_eq!(plane.model_advice(), None);
        plane.start_process().unwrap();
        plane.open_fd().unwrap();
        assert_eq!(plane.ledger().used(Resource::Process), 1);
        assert_eq!(plane.ledger().used(Resource::FdProcess), 1);
    }

    #[test]
    fn business_outcomes_are_identical_across_every_plane_state() {
        // Drive the same deterministic workload in each state; results must match
        // exactly, proving no synchronous model dependency gates admission.
        let mut reference: Option<[Result<(), Reject>; 6]> = None;
        for state in ALL_STATES {
            let mut plane = ControlPlane::new(state, configured());
            let outcomes = [
                plane.start_process(),
                plane.start_process(),
                plane.start_process(),
                plane.open_fd(),
                plane.complete_io(),
                plane.start_process(), // 4th ordinary process: ordinary limit is 3
            ];
            match reference {
                None => reference = Some(outcomes),
                Some(r) => assert_eq!(outcomes, r, "state {state:?} diverged"),
            }
        }
        let r = reference.unwrap();
        assert_eq!(r[0], Ok(()));
        assert_eq!(r[4], Ok(())); // accepted I/O obligation completes
        assert_eq!(r[5], Err(Reject::Again)); // bounded ordinary rejection
    }

    #[test]
    fn off_does_not_drop_an_accepted_obligation_when_ordinary_quota_is_exhausted() {
        let mut plane = ControlPlane::new(PlaneState::ColdOff, configured());
        // Exhaust ordinary storage headroom (capacity 4, reserved 1 -> 3 ordinary).
        for _ in 0..3 {
            plane.store_write().unwrap();
        }
        assert_eq!(plane.store_write(), Err(Reject::NoSpc));
        // Transition through shutdown/reconnect/fault; the obligation still completes.
        for state in [
            PlaneState::ShuttingDown,
            PlaneState::Reconnecting,
            PlaneState::ModelFault,
            PlaneState::ColdOff,
        ] {
            plane.set_state(state);
            plane.complete_io().unwrap();
            plane.reclaim(Resource::Storage);
        }
    }

    #[test]
    fn model_advice_is_present_only_when_on() {
        for state in ALL_STATES {
            let plane = ControlPlane::new(state, configured());
            assert_eq!(plane.state(), state);
            assert_eq!(plane.model_advice().is_some(), state == PlaneState::On);
        }
    }
}
