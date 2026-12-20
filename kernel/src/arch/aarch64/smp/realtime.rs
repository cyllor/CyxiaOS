//! Native real-time entry. A production image can select a protected
//! contract independently of all isolated load generators. The trial
//! backend owns the fixed EL0 contexts, UART rows and injected overrun.

#[cfg(all(feature = "v020-production", feature = "v0303-realtime"))]
pub(crate) use super::realtime_policy as policy;

#[cfg(feature = "v0303-realtime-selftest")]
#[path = "realtime/trial.rs"]
mod trial;
#[cfg(feature = "v0303-realtime-selftest")]
pub(super) use trial::{run, trap, worker};
