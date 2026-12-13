//! Read the existing RuntimeOwner records; do not maintain observer copies.
use super::super::application_observation::{PROCESS_ROWS, ProcessSnapshot, RuntimeSnapshot};
use super::*;

fn fd_count(table: &Descriptors<'_>) -> Option<u64> {
    let mut count = 0;
    for fd in 0..cyxia_posix::OPEN_MAX as i32 {
        match table.identity(fd) {
            Ok(_) => count += 1,
            Err(PosixError::Badf) => (),
            Err(_) => return None,
        }
    }
    Some(count)
}

impl State {
    pub(in super::super) fn object_observation(&self) -> cyxia_posix::open_description::Snapshot {
        // The caller holds the original Group metadata custody. This copy
        // exposes no RefCell, handle, retain/release operation or authority.
        unsafe { &*addr_of!(OBJECTS) }.snapshot()
    }

    pub(in super::super) fn observation(&self) -> RuntimeSnapshot {
        const _: () = assert!(RUNTIME_PROCESS_SLOTS <= PROCESS_ROWS);
        let mut fd_entries = Some(0u64);
        for process in &self.processes {
            if let Some(table) = &process.descriptors {
                fd_entries = fd_entries.and_then(|total| total.checked_add(fd_count(table)?));
            }
        }
        let mut result = RuntimeSnapshot {
            processes: [None; PROCESS_ROWS],
            process_tree_known: false,
            context_slots: RUNTIME_CONTEXT_SLOTS as u64,
            pending_waits: self.contexts.iter().filter(|c| c.wait.is_some()).count() as u64,
            poll_continuations: 0,
            ipc_input_preparations: 0,
            undelivered_wakes: self
                .contexts
                .iter()
                .filter(|c| c.wake_result.is_some())
                .count() as u64,
            pipe_operations: self
                .contexts
                .iter()
                .filter(|c| c.pipe_operation.is_some())
                .count() as u64,
            retained_contexts: self.contexts.iter().filter(|c| c.retained).count() as u64,
            exiting_contexts: self.contexts.iter().filter(|c| c.exit_pending).count() as u64,
            preparation_flags: u64::from(self.admission.is_some())
                | (u64::from(self.launch.is_some()) << 1)
                | (u64::from(self.exec.is_some()) << 3),
            fd_entries,
            prepared_fd_entries: self.prepared_exec.as_ref().map_or(Some(0), fd_count),
        };
        #[cfg(any(
            feature = "v0303-native-ipc-trial",
            feature = "v0303-dynamic-channel-trial"
        ))]
        {
            result.poll_continuations =
                self.contexts.iter().filter(|c| c.poll.is_some()).count() as u64;
            result.ipc_input_preparations = self
                .contexts
                .iter()
                .filter(|c| c.ipc_input.is_some())
                .count() as u64;
        }
        #[cfg(feature = "v0303-group-arena-trial")]
        {
            result.preparation_flags |= u64::from(self.constructor.is_some()) << 2;
            if self.profile.is_some_and(|p| p.group_policy().is_some()) {
                result.process_tree_known = true;
                for (index, process) in self.processes.iter().enumerate() {
                    let Some(key) = process.record.key() else {
                        continue;
                    };
                    let phase = match process.record.phase() {
                        arena::Phase::Vacant => continue,
                        arena::Phase::Reserved => 1,
                        arena::Phase::Prepared => 2,
                        arena::Phase::Live => 3,
                        arena::Phase::Closing => 4,
                        arena::Phase::Zombie => 5,
                    };
                    result.processes[index] = Some(ProcessSnapshot {
                        slot: key.slot() as u64,
                        generation: key.generation(),
                        actor: process.record.actor(),
                        parent: process
                            .record
                            .parent()
                            .map(|p| (p.slot() as u64, p.generation())),
                        space: process
                            .record
                            .space()
                            .map(|p| (p.slot() as u64, p.generation())),
                        phase,
                        fd_entries: process.descriptors.as_ref().map_or(Some(0), fd_count),
                        contexts: self
                            .contexts
                            .iter()
                            .filter(|c| c.record.key().is_some() && c.record.process() == Some(key))
                            .count() as u64,
                    });
                }
            }
        }
        result
    }
}
