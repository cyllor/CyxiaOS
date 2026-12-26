#![allow(dead_code)]
type Result<T> = core::result::Result<T, i64>;
fn report(_: &str, _: u64, _: u64, _: u64) {}
mod owner {
    pub const PID: u64 = 258;
    pub const CHILD: u64 = 260;
}
mod user {
    // TIDS
    pub struct Context {
        pub regs: [u64; 31],
        pub sp: u64,
        pub tpidr_el0: u64,
        pub pc: u64,
        pub status: u64,
        pub simd: u64,
        pub fpsr: u64,
        pub fpcr: u64,
    }
    impl Context {
        pub const fn empty() -> Self {
            Self {
                regs: [0; 31],
                sp: 0,
                tpidr_el0: 0,
                pc: 0,
                status: 0,
                simd: 0,
                fpsr: 0,
                fpcr: 0,
            }
        }
    }
}
mod threads {
    // PRODUCTION
    struct Owner {
        pid: u64,
    }
    struct Data {
        threads: [Thread; TASKS],
        current: usize,
        owner: Owner,
    }
    struct Vm;
    impl Vm {
        fn page(&self, _: (), _: u64, _: u64) -> Result<()> {
            Ok(())
        }
    }
    struct Process<'a> {
        p: &'a mut Data,
        vm: Vm,
        m: (),
        fail: bool,
    }
    impl Process<'_> {
        fn write(&mut self, _: u64, _: &[u8]) -> Result<()> {
            if self.fail { Err(-14) } else { Ok(()) }
        }
    }
    #[test]
    fn replacement_renderer_cannot_take_ids_from_adjacent_processes() {
        let pid = user::allocate_tid().unwrap();
        let neighbour = user::allocate_tid().unwrap();
        let mut data = Data {
            threads: [const { Thread::empty() }; TASKS],
            current: 0,
            owner: Owner { pid: pid.into() },
        };
        data.threads[0].state = State::Ready;
        let mut p = Process { p: &mut data, vm: Vm, m: (), fail: false };
        let mut ctx = user::Context::empty();
        ctx.regs[0] = 0x3d0f00;
        ctx.regs[1] = 4096;
        ctx.regs[4] = 8;
        let worker = p.clone_thread(&ctx).unwrap();
        assert!(worker > u64::from(neighbour));
        assert!(!p.live_tid(neighbour.into()));
        assert!(p.live_tid(pid.into()) && p.live_tid(worker));
    }

    #[test]
    fn sequential_clones_do_not_consume_lifetime_slots() {
        let mut data = Data {
            threads: [const { Thread::empty() }; TASKS],
            current: 0,
            owner: Owner { pid: owner::PID },
        };
        data.threads[0].state = State::Ready;
        let mut p = Process {
            p: &mut data,
            vm: Vm,
            m: (),
            fail: false,
        };
        let mut ctx = user::Context::empty();
        ctx.regs[0] = 0x3d0f00;
        ctx.regs[1] = 4096;
        ctx.regs[4] = 8;
        let mut ids = std::collections::BTreeSet::new();
        for _ in 1..TASKS {
            assert!(ids.insert(p.clone_thread(&ctx).unwrap()));
        }
        assert_eq!(p.clone_thread(&ctx), Err(-11));
        for _ in 0..3 * TASKS {
            p.p.current = 1;
            let old = p.tid();
            p.p.threads[1].ticks += 5;
            let total = p.p.threads[1].ticks;
            p.retire();
            p.p.current = 0;
            p.fail = true;
            assert_eq!(p.clone_thread(&ctx), Err(-14));
            assert!(!p.live_tid(old));
            p.fail = false;
            let new = p.clone_thread(&ctx).unwrap();
            assert!(ids.insert(new) && new < (1 << 30));
            assert!(!p.live_tid(old) && p.live_tid(new));
            assert_eq!(p.p.threads[1].ticks, total);
            assert_eq!(p.p.threads[1].ticks_at_start, total);
            assert_eq!(p.clone_thread(&ctx), Err(-11));
        }
        p.p.current = 0;
        p.retire();
        p.p.current = 1;
        assert_eq!(
            p.clone_thread(&ctx),
            Err(-11),
            "never reassign the group leader"
        );
    }
}
