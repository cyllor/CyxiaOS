//! Same-role Linux derivation in a signed, static two-context group.
//! The stopped parent is the sole source of its saved registers and FD table.
//! D01 pays for each copy batch and D02 admits the child blocked. No endpoint
//! message, role change, caller-supplied PID or reply buffer is involved.
use super::*;
use cyxia_kernel_core::security::inheritance_matrix::{
    DerivationRelation, authorize_static_derivation,
};
use cyxia_posix::process_identity::{CLONE_VFORK, CLONE_VM, SIGCHLD};

impl Group {
    pub(super) fn runtime_linux_fork(
        &mut self,
        context: &user::Context,
        shared: bool,
    ) -> Result<u64, RuntimeError> {
        let profile = self.runtime_profile();
        let (relation, mode, flags, denial) = if shared {
            (
                DerivationRelation::Vfork,
                Mode::Vfork,
                CLONE_VM | CLONE_VFORK | SIGCHLD,
                -95,
            )
        } else {
            (DerivationRelation::Fork, Mode::Fork, SIGCHLD, -1)
        };
        if self.runtime.current != 0
            || !self.linux.authenticate_stop(
                self.owner,
                self.owner.root() | u64::from(self.owner.asid) << 48,
            )
        {
            return Err(RuntimeError::Rejected(-1));
        }
        authorize_static_derivation(
            &profile,
            self.owner.actor,
            self.child.actor,
            self.runtime_role(),
            relation,
        )
        .map_err(|_| RuntimeError::Rejected(denial))?;
        if cfg!(any(
            feature = "v0303-group-parallel-trial",
            feature = "v0303-dynamic-runtime-trial"
        )) || context.regs[0] != flags
        {
            return Err(RuntimeError::Rejected(-95));
        }

        // Only the original stopped SVC can continue a private construction.
        // A published child or a retired address space consumes this slot.
        let request = if let Some(child) = self.runtime.child.as_ref() {
            if child.released
                || child.mode != mode
                || child.role != profile.role()
                || self
                    .receipt
                    .is_some_and(|receipt| receipt.terminal.is_some())
            {
                return Err(RuntimeError::Rejected(-11));
            }
            Some(child.request)
        } else {
            self.runtime.launch.map(|launch| launch.request)
        };
        if !is_live_epoch(self.owner.actor.generation)
            || recovery::audit_degraded()
            || signed_control::publications_fenced()
        {
            return Err(if request.is_some() {
                RuntimeError::Retained
            } else {
                RuntimeError::Rejected(-1)
            });
        }
        let request_id = if let Some(id) = request {
            id
        } else {
            if self.child.tables.is_none()
                || self.receipt.is_some()
                || self.pending.is_some()
                || self.runtime.admission.is_some()
                || self.runtime.processes[1].descriptors.is_some()
                || self.linux.pending()
            {
                return Err(RuntimeError::Rejected(-11));
            }
            if self.child.actor.id > i32::MAX as u64
                || self.owner.root() == self.child.root()
                || self.owner.asid == self.child.asid
                || self.owner.layout.image != self.child.layout.image
                || self.owner.layout.stack_top != self.child.layout.stack_top
            {
                return Err(RuntimeError::Rejected(-1));
            }
            // Never silently omit an anonymous mapping or pending VM debt
            // from the static snapshot. A vfork child uses the real old root,
            // but suspending a JIT writer could prevent its child from entering.
            if !self.runtime_vm_call(self.owner, |view| {
                Ok(view.jit_allows_exec() && (shared || view.fixed_fork_ready()))
            })? {
                return Err(RuntimeError::Rejected(-95));
            }
            let stack = context.regs[1];
            if stack != 0 {
                if stack & 15 != 0 {
                    return Err(RuntimeError::Rejected(-22));
                }
                self.runtime_validate_write(self.owner, stack - 16, 16)?;
            }
            self.linux
                .allocate_vm_request_id()
                .map_err(|_| RuntimeError::Rejected(-12))?
        };
        let mut hash = Sha256::new();
        hash.update(b"NATIVE-LINUX-DERIVATION");
        hash.update(profile.manifest_digest());
        for word in [
            request_id,
            self.owner.actor.generation,
            self.owner.actor.id,
            self.child.actor.id,
            self.owner.root(),
            self.child.root(),
            flags,
            context.regs[1],
            context.pc,
            context.sp,
            context.tpidr_el0,
        ] {
            hash.update(word.to_le_bytes());
        }
        let digest: [u8; 32] = hash.finalize().into();
        if let Some(child) = self.runtime.child.as_ref() {
            if child.digest != digest {
                return Err(RuntimeError::Retained);
            }
        } else if let Some(launch) = self.runtime.launch {
            if !launch.fork || launch.digest != digest {
                return Err(RuntimeError::Retained);
            }
            if !launch.memory_ready {
                let result = self.runtime_launch_memory_step();
                if let Err(RuntimeError::Rejected(error)) = result {
                    self.runtime_abort_linux_copy();
                    return Err(RuntimeError::Rejected(error));
                }
                return Err(RuntimeError::Retained);
            }
            let space = if shared { self.owner } else { self.child };
            let root = space.root() | u64::from(space.asid) << 48;
            let registration =
                Registration::new(self.linux.qualified_package(), self.child.actor, root);
            let sandbox = StaticSandbox::install(
                profile,
                self.child.actor,
                root,
                profile.role(),
                false,
                false,
            );
            let (Ok(registration), Ok(sandbox)) = (registration, sandbox) else {
                self.runtime_abort_linux_copy();
                return Err(RuntimeError::Rejected(-1));
            };
            self.runtime.child = Some(Child {
                mode,
                role: profile.role(),
                registration,
                request: request_id,
                digest,
                sandbox,
                released: false,
                reaped: false,
                tid_bytes: [0; 2],
            });
            self.runtime.processes[1].actions = self.runtime.processes[0].actions.for_fork();
            self.runtime.contexts[1].signals = self.runtime.contexts[0].signals.for_fork();
            self.runtime.contexts[1].altstack = self.runtime.contexts[0].altstack;
            self.runtime.launch = None;
        } else {
            let table = self.runtime.processes[0]
                .descriptors
                .as_ref()
                .ok_or(RuntimeError::Rejected(-1))?
                .prepare_linux_fork(self.child.actor.id as u32)?;
            self.runtime.processes[1].descriptors = Some(table);
            self.child_context = clone_context(context);
            self.child_context.regs[0] = 0;
            if context.regs[1] != 0 {
                self.child_context.sp = context.regs[1];
            }
            self.runtime.launch = Some(LaunchPreparation {
                request: request_id,
                digest,
                fork: true,
                page: 0,
                memory_ready: shared,
            });
            count(3, 1);
            return Err(RuntimeError::Retained);
        }
        // runtime_admit owns rollback on a confirmed NoEffect. A retained
        // scheduler gate keeps the exact child, references and receipt.
        self.runtime_admit(request_id, digest)?;
        self.runtime_release_child(request_id)?;
        Ok(self.child.actor.id)
    }

    /// Before D02 submission only the private table and saved context exist.
    /// The sealed child root remains unpublished; a later fork recopies every
    /// writable page from the beginning.
    fn runtime_abort_linux_copy(&mut self) {
        if let Some(table) = self.runtime.processes[1].descriptors.as_mut() {
            table
                .close_all(&mut self.runtime.pipes)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        }
        self.runtime.processes[1].descriptors = None;
        self.child_context = user::Context::empty();
        self.runtime.launch = None;
    }

    /// Called once, after the exact scheduler removal and D02 exit. A child
    /// that replaced its image still has the same actor and parent.
    pub(in super::super) fn runtime_linux_child_signal(&mut self, code: i32) {
        let profile = self.runtime_profile();
        if !(profile.allows_linux_fork() || profile.allows_linux_vfork())
            || self
                .runtime
                .child
                .as_ref()
                .is_none_or(|child| child.mode == Mode::Thread || child.role != profile.role())
            || self.runtime.parent_exited
            || self.runtime.contexts[0].exit_pending
        {
            return;
        }
        let status = u32::from_le_bytes(self.runtime_wait_word(1, code));
        let (cause, value) = if status & 0x7f == 0 {
            (1, status >> 8)
        } else {
            (2, status & 0x7f)
        };
        let parent = &mut self.runtime.contexts[0];
        parent
            .signals
            .raise(
                &self.runtime.processes[0].actions,
                SIGCHLD as u32,
                signal::Info {
                    code: cause,
                    sender_pid: self.child.actor.id as u32,
                    address: u64::from(value),
                },
                false,
            )
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        // A matching wait completes with the child's real status first.
        if parent.signals.ready()
            && parent
                .wait
                .is_some_and(|wait| !matches!(wait, Wait::Child { .. }))
        {
            self.runtime_cancel_wait(0, -4);
        }
    }
}
