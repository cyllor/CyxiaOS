//! A static vfork process borrows the calling thread's actual root, never its
//! process identity or descriptor table. The serial Group keeps the caller's
//! stopped SVC until the child has irreversibly left that address space.
use super::*;

impl Group {
    /// The original shared root remains the input source throughout exec.
    /// Restore the new image only in the separate child root sealed at boot.
    pub(super) fn runtime_exec_destination(&self, source: Space) -> Option<Space> {
        let Some(child) = self.runtime.child.as_ref() else {
            return Some(source);
        };
        if self.runtime.current != 1 || child.mode != Mode::Vfork {
            return Some(source);
        }
        let profile = self.runtime_profile();
        if !profile.allows_linux_vfork()
            || child.role != profile.role()
            || !child.released
            || !self.runtime.contexts[0].retained
            || self.receipt.is_none_or(|r| {
                r.terminal.is_some() || r.request_id != child.request || r.digest != child.digest
            })
            || source.actor != self.owner.actor
            || source.root() != self.owner.root()
            || source.asid != self.owner.asid
            || self.child.tables.is_none()
            || self.child.actor == source.actor
            || self.child.actor.generation != source.actor.generation
            || self.child.root() == source.root()
            || self.child.asid == source.asid
            || self.child.layout.image != source.layout.image
            || self.child.layout.stack_top != source.layout.stack_top
        {
            return None;
        }
        Some(self.child)
    }

    /// A vfork exec leaves the caller's anonymous mappings in place. Check
    /// JIT custody as usual; only the fixed destination receives new pages.
    pub(super) fn runtime_exec_source_allowed(&mut self, source: Space) -> bool {
        if self.runtime.current == 1
            && self
                .runtime
                .child
                .as_ref()
                .is_some_and(|child| child.mode == Mode::Vfork)
        {
            return self.runtime_exec_destination(source).is_some()
                && self
                    .runtime_vm_call(source, |vm| Ok(vm.jit_allows_exec()))
                    .unwrap_or(false);
        }
        self.runtime_exec_allowed(source)
    }

    /// Build both private-root proofs before the first irreversible commit
    /// step. A busy commit drops only unpublished proofs and keeps the loan.
    pub(super) fn runtime_prepare_vfork_exec(
        &self,
        target: Space,
    ) -> Result<Option<(Registration, StaticSandbox)>, RuntimeError> {
        if self.runtime.current != 1
            || self
                .runtime
                .child
                .as_ref()
                .is_none_or(|child| child.mode != Mode::Vfork)
        {
            return Ok(None);
        }
        let profile = self.runtime_profile();
        let root = target.root() | u64::from(target.asid) << 48;
        let registration = Registration::new(self.linux.qualified_package(), target.actor, root)
            .map_err(|_| RuntimeError::Retained)?;
        let sandbox =
            StaticSandbox::install(profile, target.actor, root, profile.role(), false, false)?;
        Ok(Some((registration, sandbox)))
    }

    /// Called under the serial Group owner after the child's full new
    /// context, FD table, signal state and session are committed.
    pub(super) fn runtime_commit_vfork_exec(
        &mut self,
        registration: Registration,
        sandbox: StaticSandbox,
    ) {
        let child = self
            .runtime
            .child
            .as_mut()
            .unwrap_or_else(|| fatal(BUSINESS_FAULT));
        child.registration.retire();
        child.registration = registration;
        child.sandbox = sandbox;
        child.mode = Mode::Exec;
        self.runtime_return_vfork_pid();
    }

    /// Called only after exact D02 exit, physical disconnect and scheduler
    /// removal. A construction revoked before release never suspended a caller.
    pub(in super::super) fn runtime_release_vfork_exit(&mut self) {
        let Some(child) = self.runtime.child.as_ref() else {
            return;
        };
        if child.mode != Mode::Vfork || !self.runtime.contexts[0].retained {
            return;
        }
        if child.released
            || self.runtime.child_retired != Some(self.child.actor)
            || self.receipt.is_none_or(|r| {
                r.terminal.is_none() || r.request_id != child.request || r.digest != child.digest
            })
        {
            fatal(BUSINESS_FAULT);
        }
        self.runtime_return_vfork_pid();
    }

    fn runtime_return_vfork_pid(&mut self) {
        let parent = &mut self.runtime.contexts[0];
        if !parent.retained || parent.wait.is_some() || parent.wake_result.is_some() {
            fatal(BUSINESS_FAULT);
        }
        // The ordinary wake loop retries a busy D01 gate. wait4 owns the
        // terminal receipt separately; returning this PID cannot reap it.
        parent.wake_result = Some(self.child.actor.id as i64);
        parent.retained = false;
    }
}
