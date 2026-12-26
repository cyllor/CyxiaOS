//! Rebind a drained renderer bank without recycling the old actor identity.
use super::{Process, Result, State, owner, report, role_runtime, threads};

impl Process<'_> {
    // The browser is the only caller with simultaneous custody of the
    // zygote, its child roots and the broker's introduction records. Do
    // this before taking a fork ticket, while no other actor can run.
    pub(super) fn replenish_renderer(&mut self) -> Result<()> {
        let (vm, Some(zygote), _) = self.child.as_mut().ok_or(-13i64)? else {
            return Err(-13);
        };
        if self.p.owner.pid != owner::PID
            || !self
                .p
                .owner
                .direct_child(self.vm.root(), &zygote.owner, vm.root())
        {
            return Err(-13);
        }
        if zygote.owner.ready_zygote() || zygote.fork.is_some() {
            return Ok(());
        }
        let batch = self.roles.as_mut().ok_or(-13i64)?;
        for index in 4..owner::ACTORS.len() {
            let slot = &mut batch.slots[index - 2];
            let Some((data, _)) = slot.live.as_ref() else {
                continue;
            };
            let root = batch.vms[index - 2].root();
            let old = data.owner.pid;
            if old != owner::actor_at(index)
                || !zygote.owner.reaped_renderer(&data.owner, root)
                || !self.ipc.renderer_drained(index)
                || data.wl.is_some()
                || data.threads.iter().any(|t| t.state != State::Dead)
            {
                continue;
            }
            // A broker socket may outlive its sender. Its last close still
            // needs the original backend identity. Do not repurpose it.
            if self.p.wl.as_deref().is_some_and(|files| {
                (0..files.fd_limit()).any(|fd| files.backend_owner(fd as i32) == Ok(old as u32))
            }) {
                continue;
            }
            // retire_with_status finished this root before a wait could
            // consume its receipt. Replenish its entropy before publication.
            role_runtime::refresh_entropy(old)?;
            let fresh = crate::user::allocate_tid().ok_or(-11i64)?;
            zygote.owner.replace_renderer(&data.owner, root, fresh)?;
            self.p.introductions.forget_renderer(index - 4, old as u32);
            self.ipc.reopen_renderer(index);
            slot.live = None;
            // SAFETY: the sole bank reference died with the old Data above.
            unsafe { threads::release_renderer(index) };
            slot.attempted = false;
            report("V5_RENDERER_REUSE", old, fresh.into(), index as u64);
            break;
        }
        Ok(())
    }
}
