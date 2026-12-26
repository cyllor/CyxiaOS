//! Exercise the live reuse gate, registrations, exit receipts and IPC owner.
//! Host facades model closed files, thread banks and the entropy device.
use super::{RENDERER, ROOT, Result, ipc, owner, put, report, request};
use cyxia_posix::process_identity::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "../../kernel/src/arch/aarch64/smp/browser_start/renderer_reuse.rs"]
mod renderer_reuse;

static FAIL_RNG: AtomicBool = AtomicBool::new(false);
static RELEASED: AtomicUsize = AtomicUsize::new(0);
mod threads {
    pub unsafe fn release_renderer(index: usize) {
        assert_eq!(index, 6);
        super::RELEASED.fetch_add(1, super::Ordering::Relaxed);
    }
}
mod role_runtime {
    pub fn refresh_entropy(_: u64) -> super::Result<()> {
        if super::FAIL_RNG.load(super::Ordering::Relaxed) {
            Err(-11)
        } else {
            Ok(())
        }
    }
}
struct Files(u32);
impl Files {
    fn fd_limit(&self) -> usize {
        1
    }
    fn backend_owner(&self, _: i32) -> Result<u32> {
        Ok(self.0)
    }
}
struct Intro(usize);
impl Intro {
    fn forget_renderer(&mut self, slot: usize, _: u32) {
        assert_eq!(slot, 2);
        self.0 += 1;
    }
}
struct Vm(u64);
impl Vm {
    fn root(&self) -> u64 {
        self.0
    }
}
#[derive(PartialEq)]
enum State {
    Ready,
    Dead,
}
struct Thread {
    state: State,
}
struct Data {
    owner: owner::Registration,
    threads: [Thread; 1],
    fork: Option<()>,
    wl: Option<Box<Files>>,
    introductions: Intro,
}
impl Data {
    fn new(owner: owner::Registration) -> Self {
        Self {
            owner,
            threads: [Thread {
                state: State::Ready,
            }],
            fork: None,
            wl: None,
            introductions: Intro(0),
        }
    }
}
struct Slot {
    live: Option<(Data, ())>,
    attempted: bool,
}
struct Stage {
    slots: [Slot; 10],
    vms: [Vm; 10],
}
struct Process<'a> {
    p: Data,
    vm: Vm,
    child: Option<(Vm, Option<Data>, ())>,
    roles: Option<Stage>,
    ipc: &'a mut ipc::Channels,
}

fn browser() -> Data {
    let root = ROOT * 64;
    let mut b = owner::Registration::install(root, [7; 32], 99, owner::PID).unwrap();
    let mut m = [0; 4096];
    for (i, v) in [0x4359584f574e5231, 1, 1, 1].into_iter().enumerate() {
        put(&mut m, i, v);
    }
    b.handle(root, &mut m).unwrap();
    put(&mut m, 2, 2);
    put(&mut m, 3, 2);
    b.handle(root, &mut m).unwrap();
    for (i, v) in [
        (2, 3),
        (3, 3),
        (15, 114),
        (22, 2),
        (23, 2),
        (24, 1),
        (32, (4u64 << 32) | 6),
        (33, 1 << 32),
        (36, (3 << 32) | 11),
        (37, 1 << 32),
    ] {
        put(&mut m, i, v);
    }
    m[320..370].copy_from_slice(b"/app/out/CyxiaOSArm64/content_shell\0--type=zygote\0");
    b.child_request(root, &m).unwrap();
    Data::new(b)
}

fn spawn(p: &mut Process, message: &mut [u8; 4096], seq: u64) -> u64 {
    let parent = &mut p.child.as_mut().unwrap().1.as_mut().unwrap().owner;
    put(message, 3, seq);
    let plan = parent.exec_plan(ROOT, message, 0x500 + seq).unwrap();
    let index = owner::actor_slot(plan.pid).unwrap() - 2;
    let stage = p.roles.as_mut().unwrap();
    let slot = &mut stage.slots[index];
    assert!(!slot.attempted && slot.live.is_none());
    let root = stage.vms[index].root();
    let mut child = parent.exec_registration(&plan, root, seq + 77).unwrap();
    child.mark_installed(&plan).unwrap();
    child.fork_reply(&plan, &mut message.clone()).unwrap();
    parent
        .commit_exec(ROOT, &plan, &mut child, &mut message.clone())
        .unwrap();
    assert!(parent.direct_child(ROOT, &child, root));
    slot.live = Some((Data::new(child), ()));
    slot.attempted = true;
    plan.pid
}

#[test]
fn churn() {
    let (zygote, mut wire) = request(owner::CHILD, 2, RENDERER);
    let mut p = Process {
        p: browser(),
        vm: Vm(64 * ROOT),
        child: Some((Vm(ROOT), Some(Data::new(zygote)), ())),
        roles: Some(Stage {
            slots: std::array::from_fn(|_| Slot {
                live: None,
                attempted: false,
            }),
            vms: std::array::from_fn(|i| Vm((i as u64 + 2) * ROOT)),
        }),
        ipc: unsafe { ipc::Channels::acquire() },
    };
    let mut ids = std::collections::BTreeSet::new();
    for seq in 3..11 {
        assert!(ids.insert(spawn(&mut p, &mut wire, seq)));
    }
    let original = owner::actor_at(5);
    for seq in 11..43 {
        let old = owner::actor_at(6);
        p.ipc.select(6);
        p.ipc.pair(10, 11, false, false).unwrap();
        p.ipc.retire_role(old).unwrap();
        p.ipc.select(0);
        let data = &mut p.roles.as_mut().unwrap().slots[4].live.as_mut().unwrap().0;
        data.threads[0].state = State::Dead;
        data.owner
            .record_exit(6 * ROOT, ExitStatus::exited(9))
            .unwrap();
        assert!(data.owner.exit_status(false).unwrap().is_some());
        p.replenish_renderer().unwrap();
        assert_eq!(owner::actor_at(6), old);
        let data = &mut p.roles.as_mut().unwrap().slots[4].live.as_mut().unwrap().0;
        assert!(data.owner.exit_status(true).unwrap().is_some());
        p.p.wl = Some(Box::new(Files(old as u32)));
        p.replenish_renderer().unwrap();
        assert_eq!(owner::actor_at(6), old);
        p.p.wl = None;
        FAIL_RNG.store(true, Ordering::Relaxed);
        assert_eq!(p.replenish_renderer(), Err(-11));
        assert_eq!(owner::actor_at(6), old);
        FAIL_RNG.store(false, Ordering::Relaxed);
        p.replenish_renderer().unwrap();
        assert!(!owner::renderer(old));
        assert_eq!(owner::actor_at(5), original);
        let next = spawn(&mut p, &mut wire, seq);
        assert_eq!(owner::actor_slot(next), Some(6));
        assert!(ids.insert(next));
    }
    assert_eq!(p.p.introductions.0, 32);
    assert_eq!(RELEASED.load(Ordering::Relaxed), 32);
    p.ipc.finish();
}
