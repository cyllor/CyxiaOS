//! Bounded task, VM, IPC and syscall executors. Callers serialize these objects
//! with their hardware/resource gates; backend callbacks perform real effects.
pub mod agent_graph_v040;
pub mod business_capacity_v040;
pub mod compute_result_v040;
mod ipc;
mod memory;
pub mod memory_cold;
pub mod reclaim_v040;
pub mod residency_v040;
mod scheduler;
mod service;
mod spawn;

pub use business_capacity_v040::*;
pub use ipc::*;
pub use memory::*;
pub use scheduler::*;
pub use service::*;
pub use spawn::*;

use super::{Error, ObjectKey, PolicyStamp};
// Storage sizes are independent of a deployment's active admission limits.
pub const MAX_GROUPS: usize = cyxia_contracts::task_capacity::TaskCapacity::STORAGE.groups();
pub const MAX_THREADS: usize = cyxia_contracts::task_capacity::TaskCapacity::STORAGE.threads();
pub const MAX_SPAWNS: usize = cyxia_contracts::task_capacity::TaskCapacity::STORAGE.pending();
pub const MAX_ENDPOINTS: usize = 32;
pub const MAX_MESSAGES: usize = 128;
const UNSET: PolicyStamp = PolicyStamp {
    version: 0,
    snapshot_ns: 0,
    installed_until_ns: 0,
};
const EMPTY_KEY: ObjectKey = ObjectKey {
    id: 0,
    generation: 0,
};
fn valid_key(key: ObjectKey) -> Result<(), Error> {
    if key.id == 0 || key.generation == 0 {
        Err(Error::Auth)
    } else {
        Ok(())
    }
}
