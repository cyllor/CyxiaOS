//! A single CPU publishes a child only after validating the request, installing
//! its distinct root and descriptors and committing the owner's reply.
use super::*;

pub(super) struct Slot {
    attempted: bool,
    pub(super) live: Option<(Data, user::Context)>,
}

pub(super) struct Staging<'a> {
    pub(super) vms: &'a mut [Vm],
    pub(super) slots: &'a mut [Slot],
    pub(super) fatal: &'a mut bool,
}

static mut ROLES: [Slot; owner::ACTORS.len() - 2] = [const {
    Slot {
        attempted: false,
        live: None,
    }
}; owner::ACTORS.len() - 2];

// SAFETY: single CPU0 session. No borrow crosses a callback to this launcher.
pub(super) unsafe fn acquire() -> &'static mut [Slot] {
    unsafe { &mut *ptr::addr_of_mut!(ROLES) }
}

pub(super) fn entropy(pid: u64) -> Result<(u64, usize)> {
    // Distinct AT_RANDOM, request nonce and random-device cursors. Never
    // consume a different role's preloaded entropy on exhaustion.
    let bounds = [0usize, 24576, 32768, 40960, 49152, 65536];
    let i = owner::ACTORS.iter().position(|&p| p == pid).ok_or(-13i64)?;
    Ok((bounds[i] as u64, bounds[i + 1]))
}

pub(super) fn close(data: &mut Data) -> Result<()> {
    let mut result = fork_message::cancel_pending(data);
    for i in 0..FDS {
        if let Some(f) = data.fd[i]
            && f.index == STREAM
        {
            result = result.and(wstream::close_stream(data, f.pos));
            data.fd[i] = None;
        }
    }
    result.and(wstream::finish(data))
}

#[path = "role_arguments.rs"]
mod checked;
pub(super) use checked::arguments;

impl Process<'_> {
    // This is a one-way export from the browser's own live GPU child.
    // IPC possession alone cannot establish a writable canvas mapping.
    pub(super) fn gpu_canvas_mapped(&self, handle: u64, size: u64) -> bool {
        if self.p.owner.pid != owner::PID {
            return false;
        }
        let Some(roles) = self.roles.as_ref() else {
            return false;
        };
        let Some(i) = owner::ACTORS[2..]
            .iter()
            .position(|&pid| pid == owner::GRAPHICS)
        else {
            return false;
        };
        let Some((child, _)) = roles.slots[i].live.as_ref() else {
            return false;
        };
        let gpu = &roles.vms[i];
        child.owner.graphics_active(gpu.root())
            && child.owner.resource_bound(gpu.root())
            && self
                .p
                .owner
                .direct_child(self.vm.root(), &child.owner, gpu.root())
            && gpu.canvas_mapping(handle, size)
    }

    #[inline(never)]
    pub(super) fn launch_wayland_role(
        &mut self,
        addr: u64,
        data: &[u8; 4096],
        ctx: &user::Context,
    ) -> Result<()> {
        let plan = self.wayland_exec_plan(data)?;
        self.writable(addr, data.len())?;
        let batch = self.roles.take().ok_or(-13i64)?;
        let i = owner::ACTORS[2..]
            .iter()
            .position(|&p| p == plan.pid)
            .ok_or(-13i64)?;
        let slot = &mut batch.slots[i];
        if slot.attempted || slot.live.is_some() {
            return Err(-16);
        }
        // Never reuse a partially populated root or provisional registration.
        slot.attempted = true;
        let vm = &mut batch.vms[i];
        let (mut child, entry) = if plan.role == 2 {
            self.fork_renderer(vm, &plan, ctx)?
        } else {
            let main = self.m.plan(0, BASE)?;
            let ld = self.m.plan(1, LOADER)?;
            prepare(
                self.m,
                vm,
                &main,
                &ld,
                plan.pid,
                Some((&plan, &self.p.owner)),
            )?
        };
        if let Err(e) = self.install_wayland_exec(&plan, &mut child) {
            *batch.fatal = e == -115;
            return Err(e);
        }
        let mut reply = *data;
        let committed = (|| {
            if plan.role == 2 {
                let mut child_reply = *data;
                child.owner.fork_reply(&plan, &mut child_reply)?;
                vm.write(self.m, addr, &child_reply)?;
            }
            self.p
                .owner
                .commit_exec(self.vm.root(), &plan, &mut child.owner, &mut reply)
        })();
        if let Err(e) = committed {
            if self.abort_wayland_exec(&mut child).is_err() {
                *batch.fatal = true;
                return Err(-115);
            }
            return Err(e);
        }
        // Keep the child reachable by teardown even if publishing the reply
        // faults. No return to EL0 is permitted after a failed publication.
        slot.live = Some((child, entry));
        if self.write(addr, &reply).is_err() {
            *batch.fatal = true;
            return Err(-115);
        }
        report("V5_ROLE_COMMIT", self.p.owner.pid, plan.pid, vm.root());
        Ok(())
    }
    #[inline(never)]
    fn fork_renderer(
        &mut self,
        vm: &mut Vm,
        plan: &owner::ExecPlan<'_>,
        ctx: &user::Context,
    ) -> Result<(Data, user::Context)> {
        if self.p.owner.pid != owner::CHILD
            || plan.pid != owner::RENDERER
            || self.p.threads.iter().enumerate().any(|(i, t)| {
                i != self.p.current && !matches!(t.state, State::Dead | State::Unused)
            })
            || self.p.watches.iter().any(Option::is_some)
            || self.p.current != 0
            || self.p.threads[0].state != State::Ready
        {
            return Err(-13);
        }
        let mut checked = [b"".as_slice(); cyxia_posix::executable::MAX_ARGUMENTS];
        arguments(plan, self.m.snapshot()?, &mut checked)?;
        let (entropy, _) = entropy(plan.pid)?;
        let nonce = unsafe { ptr::read_volatile((HIGH + ENTROPY + entropy + 16) as *const u64) };
        let owner = self.p.owner.exec_registration(plan, vm.root(), nonce)?;
        self.vm.fork_into(vm)?;
        let threads = threads::acquire(plan.pid).ok_or(-13i64)?;
        threads[0].state = State::Ready;
        threads[0].blocked = self.p.threads[0].blocked;
        threads[0].name = self.p.threads[0].name;
        let child = Data {
            broker: None,
            introductions: wstream::Introductions::new(),
            fork: None,
            excluded: core::array::from_fn(|n| self.p.fd[n].is_some() || self.ipc.exists(n as u64)),
            wl: None,
            display: [false; FDS],
            descriptions: [0; FDS],
            watches: [None; events::LIMIT],
            store: shm::Store::new(),
            started: false,
            scratch: scratch::Scratch::new(),
            fd: [None; FDS],
            threads,
            current: 0,
            brk: self.p.brk,
            random: entropy as usize + 24,
            written: 0,
            opened: 0,
            dispositions: self.p.dispositions,
            owner,
        };
        let mut next = user::Context::empty();
        next.regs = ctx.regs;
        next.regs[0] = 0;
        next.sp = ctx.sp;
        next.tpidr_el0 = ctx.tpidr_el0;
        next.pc = ctx.pc;
        next.status = ctx.status;
        next.simd = ctx.simd;
        next.fpsr = ctx.fpsr;
        next.fpcr = ctx.fpcr;
        Ok((child, next))
    }
}
