//! Host-only checks against the actual selftest components. No browser verdict.
#![allow(dead_code)]
type Result<T> = core::result::Result<T, i64>;
#[cfg(feature = "fusion-chromium-internet")]
fn report(_: &str, _: u64, _: u64, _: u64) {}
mod process {
    pub(super) const FDS: usize = 256;
}
mod clock {
    pub(super) fn seconds() -> Option<u64> {
        Some(12)
    }
}
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/ipc.rs"]
mod ipc;
#[cfg(feature = "fusion-chromium-internet")]
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/pair_retry.rs"]
mod pair_retry;
#[cfg(feature = "fusion-chromium-internet")]
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/renderer_frames.rs"]
mod renderer_frames;
#[cfg(feature = "fusion-chromium-internet")]
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/session.rs"]
mod session;
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/owner.rs"]
mod owner;
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/v8_snapshot.rs"]
mod v8_snapshot;
use v8_snapshot::Snapshot;

// The live kernel bank models a single CPU0. Serialize every host borrow.
static CHANNELS: std::sync::Mutex<()> = std::sync::Mutex::new(());
const ROOT: u64 = 4096;
const EXE: &str = "/proc/self/exe";
const GPU: &[&str] = &[EXE, "--type=gpu-process"];
const NET: &[&str] = &[
    EXE,
    "--type=utility",
    "--utility-sub-type=network.mojom.NetworkService",
    "--service-sandbox-type=network",
];
const RENDERER: &[&str] = &[EXE, "--type=renderer"];
type Message = [u8; 4096];

fn put(req: &mut Message, word: usize, value: u64) {
    req[word * 8..word * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

fn request(pid: u64, role: u64, args: &[&str]) -> (owner::Registration, Message) {
    let mut registration = owner::Registration::install(ROOT, [7; 32], 42, pid).unwrap();
    let mut m = [0; 4096];
    for (i, value) in [0x4359584f574e5231, 1, 1, 1].into_iter().enumerate() {
        put(&mut m, i, value);
    }
    registration.handle(ROOT, &mut m).unwrap();
    put(&mut m, 2, 2);
    put(&mut m, 3, 2);
    put(&mut m, 22, u64::from(pid == owner::CHILD));
    registration.handle(ROOT, &mut m).unwrap();
    let fork = role == 2;
    let mappings: &[(u64, u64, u64)] = if fork {
        &[
            (65, 2, 1),
            (103, 100, 1),
            (66, 3, 1),
            (67, 7, 1),
            (4, 1, 1),
            (64, 0, 2),
            (10, 0, 3),
            (11, 0, 4),
        ]
    } else if role == 4 {
        &[(6, 5, 0), (8, 6, 0), (9, 10, 0)]
    } else {
        &[(6, 5, 0), (10, 103, 0), (7, 104, 0), (8, 6, 0), (9, 10, 0)]
    };
    for (i, v) in [
        (2, 3),
        (3, 3),
        (22, args.len() as u64),
        (23, mappings.len() as u64),
        (24, role),
        (25, u64::from(fork)),
    ] {
        put(&mut m, i, v);
    }
    for (i, &(src, target, kind)) in mappings.iter().enumerate() {
        put(&mut m, 32 + 4 * i, src | (target << 32));
        put(&mut m, 33 + 4 * i, kind | 1 << 32);
    }
    let mut at = 256 + mappings.len() * 32;
    for arg in args {
        m[at..at + arg.len()].copy_from_slice(arg.as_bytes());
        at += arg.len() + 1;
    }
    put(&mut m, 15, (at - 256) as u64);
    (registration, m)
}

#[test]
fn valid_role_claim_still_has_no_child_or_launch_authority() {
    for (pid, role, args) in [
        (owner::PID, 3, NET),
        (owner::PID, 4, GPU),
        (owner::CHILD, 2, RENDERER),
    ] {
        let (mut registration, mut buf) = request(pid, role, args);
        let before = buf;
        let checked = registration.inspect_launch(ROOT, &buf).unwrap();
        assert_eq!(
            checked.files,
            match role {
                2 => [65, 103, 66, 67],
                4 => [6, 0, 8, 9],
                _ => [6, 7, 8, 9],
            }
        );
        assert_eq!(checked.arguments[0..EXE.len()], *EXE.as_bytes());
        assert_eq!(checked.role, role);
        assert_eq!(buf, before);
        assert_eq!(
            registration.reject_unenrolled(ROOT, &mut buf),
            Ok(Some((role, 3)))
        );
        assert_eq!(buf[104..112], 1u64.to_le_bytes());
        assert_eq!(buf[112..120], (-13i64).to_le_bytes());
        assert_eq!(buf[168..176], [0; 8]);
        assert!(registration.inspect_launch(ROOT, &before).is_err());
    }
    for pid in [owner::GRAPHICS, owner::NETWORK, owner::RENDERER] {
        assert!(owner::Registration::install(ROOT, [7; 32], 42, pid).is_none());
    }
}

#[test]
fn reject_invalid_roots_parents_roles_payloads_and_mappings() {
    for (pid, role, args) in [
        (owner::PID, 2, RENDERER),
        (owner::CHILD, 4, GPU),
        (owner::PID, 4, NET),
        (owner::PID, 3, &[EXE, "--type=utility"] as &[&str]),
        (
            owner::PID,
            3,
            &[EXE, "--type=utility", "--utility-sub-type=other"],
        ),
        (
            owner::PID,
            4,
            &[EXE, "--type=gpu-process", "--type=gpu-process"],
        ),
        (owner::PID, 4, &["/other", "--type=gpu-process"]),
        (owner::PID, 4, &[EXE, "--type=gpu-process", "--no-sandbox"]),
        (
            owner::PID,
            4,
            &[EXE, "--type=gpu-process", "--in-process-gpu"],
        ),
    ] {
        let (registration, buf) = request(pid, role, args);
        assert!(registration.inspect_launch(ROOT, &buf).is_err());
    }
    let (registration, buf) = request(owner::PID, 4, GPU);
    assert!(registration.inspect_launch(ROOT + 4096, &buf).is_err());
    for byte in [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 103, 104, 112, 120, 127, 128, 168, 176, 184, 192,
        200, 208, 255, 260, 264, 268, 272, 280, 288, 384, 4095,
    ] {
        let mut bad = buf;
        bad[byte] ^= 1;
        assert!(
            registration.inspect_launch(ROOT, &bad).is_err(),
            "byte {byte}"
        );
    }
    let (registration, buf) = request(owner::CHILD, 2, RENDERER);
    for byte in [384, 388, 396, 416, 424, 448, 456, 480, 488] {
        let mut bad = buf;
        bad[byte] ^= 1;
        assert!(
            registration.inspect_launch(ROOT, &bad).is_err(),
            "fork byte {byte}"
        );
    }
}

fn packet() -> Vec<u8> {
    packet_for(RENDERER)
}

fn packet_for(args:&[&str]) -> Vec<u8> {
    fn add(p: &mut Vec<u8>, value: u32) {
        p.extend(value.to_le_bytes())
    }
    fn field(p: &mut Vec<u8>, value: &[u8], units: usize) {
        add(p, (value.len() / units) as u32);
        p.extend(value);
        p.resize(p.len().next_multiple_of(4), 0);
    }
    let mut p = vec![0; 8];
    field(&mut p, b"renderer", 1);
    add(&mut p, args.len() as u32);
    for arg in args {
        field(&mut p, arg.as_bytes(), 1)
    }
    field(&mut p, b"U\0T\0C\0", 2);
    for v in [5, 2, 100, 3, 7] {
        add(&mut p, v)
    }
    let sz = (p.len() - 4) as u32;
    p[..4].copy_from_slice(&sz.to_le_bytes());
    p
}

#[test]
fn fork_pickle_has_exact_process_argv_and_global_keys() {
    #[cfg(feature="fusion-chromium-internet")]
    assert!(owner::roles::check_fork_packet(&packet_for(&[EXE,"--type=renderer","--extension-process"]),&mut [0;4096]).is_err());
    let p = packet();
    owner::roles::check_fork_packet(&p, &mut [0; 4096]).unwrap();
    for i in 0..p.len() {
        assert!(owner::roles::check_fork_packet(&p[..i], &mut [0; 4096]).is_err());
    }
    for byte in [
        0,
        4,
        8,
        12,
        20,
        24,
        28,
        p.len() - 20,
        p.len() - 16,
        p.len() - 4,
    ] {
        let mut bad = p.clone();
        bad[byte] ^= 1;
        assert!(
            owner::roles::check_fork_packet(&bad, &mut [0; 4096]).is_err(),
            "byte {byte}"
        );
    }
}

#[test]
fn fork_handoff_pins_generations_and_delivers_only_the_renderers_real_pid() {
    let _lock = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(0);
    ipc.pair(6, 7, true, false).unwrap();
    ipc.shut(6, Some(0)).unwrap();
    ipc.shut(7, Some(1)).unwrap();
    ipc.pair(10, 11, true, true).unwrap();
    ipc.transfer(6, 11).unwrap();
    ipc.shut(11, None).unwrap();
    ipc.pair(12, 13, true, false).unwrap();
    let cmsg: Vec<u8> = [36u32, 0, 1, 1, 13, 15, 16, 17, 18]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let p = packet();
    assert!(ipc.inspect_fork(10, &cmsg, &p).is_err());
    ipc.passcred(12, true).unwrap();
    for (offset, value) in [
        (0, 32),
        (8, 0),
        (12, 2),
        (16, 10),
        (16, 6),
        (16, 12),
        (20, 13),
        (24, 15),
        (28, 0),
    ] {
        let mut bad = cmsg.clone();
        bad[offset] = value;
        assert!(ipc.inspect_fork(10, &bad, &p).is_err());
    }
    for _ in 0..8 {
        let offer = ipc.inspect_fork(10, &cmsg, &p).unwrap();
        assert_eq!(offer.files, [15, 16, 17, 18]);
        drop(offer);
    }
    ipc.select(1);
    assert_eq!(ipc.poll(3).unwrap() & 1, 0);
    assert!(!ipc.exists(13));
    assert!(ipc.inspect_fork(3, &cmsg, &p).is_err());
    ipc.select(0);
    ipc.shut(13, None).unwrap();
    assert_ne!(ipc.poll(12).unwrap() & 16, 0);
    assert!(ipc.inspect_fork(10, &cmsg, &p).is_err());

    let old = ipc.wait_endpoint(12, 1).unwrap();
    assert_ne!(ipc.wait_endpoint(12, 4).unwrap(), old);
    assert!(ipc.wait_endpoint(12, 0).is_err());
    ipc.shut(12, None).unwrap();
    assert!(ipc.wait_endpoint(12, 1).is_err());
    ipc.pair(12, 13, true, false).unwrap();
    ipc.passcred(12, true).unwrap();
    assert_ne!(ipc.wait_endpoint(12, 1).unwrap(), old);
    ipc.write(10, b"occupied").unwrap();
    assert_eq!(
        ipc.inspect_fork(10, &cmsg, &p).unwrap().enqueue(0x501),
        Err(-11)
    );
    ipc.select(1);
    let mut occupied = [0; 4096];
    assert_eq!(ipc.read(3, &mut occupied, 4096), Ok(8));
    assert_eq!(&occupied[..8], b"occupied");
    ipc.select(0);
    let queued = ipc
        .inspect_fork(10, &cmsg, &p)
        .unwrap()
        .enqueue(0x501)
        .unwrap();
    assert_eq!(queued, p.len() as u64);
    assert!(ipc.write(13, b"forged").is_err());
    assert!(ipc.inspect_fork(10, &cmsg, &p).is_err());
    ipc.shut(13, None).unwrap();
    assert_eq!(ipc.poll(12).unwrap() & 16, 0);
    let mut packet = [0; 4096];
    ipc.select(1);
    let (mut zygote, message) = request(owner::CHILD, 2, RENDERER);
    let plan = zygote.exec_plan(ROOT, &message, 0x501).unwrap();
    assert_eq!(ipc::RECEIVED, [64, 65, 103, 66, 67]);
    for fd in ipc::RECEIVED {
        assert!(ipc.exists(fd));
        assert!(ipc.read(fd, &mut packet, 4096).is_err());
    }
    assert!(ipc.check_renderer(&plan).is_err());
    assert!(ipc.read(3, &mut packet, 4096).is_err());
    assert!(ipc.receive_fork_packet(&mut packet, p.len() - 1).is_err());
    assert_eq!(
        ipc.receive_fork_packet(&mut packet, p.len()).unwrap(),
        p.len()
    );
    assert_eq!(&packet[..p.len()], p.as_slice());
    assert!(ipc.receive_fork_packet(&mut packet, 4096).is_err());
    assert!(ipc.write(64, b"forged").is_err());
    ipc.nonblocking_pipe(10, 11, true).unwrap();
    assert!(ipc.check_renderer(&plan).is_err());
    ipc.shut(10, None).unwrap();
    ipc.shut(11, None).unwrap();
    ipc.pair(10, 11, false, false).unwrap();
    ipc.check_renderer(&plan).unwrap();
    let other = zygote.exec_plan(ROOT, &message, 0x502).unwrap();
    assert!(ipc.check_renderer(&other).is_err());
    let (_, modified) = request(owner::CHILD, 2, &[EXE, "--type=renderer", "--lang=en-US"]);
    let mut bad = zygote.exec_plan(ROOT, &modified, 0x501).unwrap();
    assert!(ipc.check_renderer(&bad).is_err());
    bad.arguments = plan.arguments;
    bad.handshake.swap(1, 2);
    assert!(ipc.check_renderer(&bad).is_err());
    bad.handshake = plan.handshake;
    bad.files[1] = 11;
    assert!(ipc.check_renderer(&bad).is_err());
    ipc.install_renderer(&plan).unwrap();
    ipc.abort_renderer(plan.pid);
    ipc.select(4);
    assert!(!(0..256).any(|fd| ipc.exists(fd)));
    ipc.select(1);
    ipc.install_renderer(&plan).unwrap();
    let mut child = zygote.exec_registration(&plan, 8192, 77).unwrap();
    let mut reply = message;
    let mut renderer_reply = message;
    assert!(child.fork_reply(&plan, &mut renderer_reply).is_err());
    child.mark_installed(&plan).unwrap();
    assert!(
        zygote
            .commit_exec(ROOT, &plan, &mut child, &mut reply)
            .is_err()
    );
    child.fork_reply(&plan, &mut renderer_reply).unwrap();
    assert!(child.fork_reply(&plan, &mut renderer_reply).is_err());
    zygote
        .commit_exec(ROOT, &plan, &mut child, &mut reply)
        .unwrap();
    assert_eq!(reply[168..176], owner::RENDERER.to_le_bytes());
    assert_eq!(renderer_reply[168..176], [0; 8]);
    assert_eq!(renderer_reply[32..40], owner::RENDERER.to_le_bytes());
    assert_ne!(renderer_reply[48..56], message[48..56]);
    assert_eq!(renderer_reply[72..104], message[72..104]);
    let mut enter = [0; 4096];
    enter[..104].copy_from_slice(&renderer_reply[..104]);
    put(&mut enter, 2, 2);
    put(&mut enter, 3, 4);
    put(&mut enter, 22, 2);
    assert!(child.handle(8192, &mut enter).is_err());
    put(&mut enter, 23, 1);
    child.handle(8192, &mut enter).unwrap();
    put(&mut enter, 3, 5);
    assert!(child.handle(8192, &mut enter).is_err());
    put(&mut enter, 23, 0);
    child.handle(8192, &mut enter).unwrap();
    put(&mut enter, 3, 6);
    put(&mut enter, 23, 2);
    assert!(child.handle(8192, &mut enter).is_err());
    assert!(!child.resource_bound(8192));

    ipc.shut(10, None).unwrap();
    ipc.shut(64, None).unwrap();
    ipc.select(4);
    assert!(!ipc.exists(11));
    assert!(ipc.write(3, b"not a control socket").is_err());
    ipc.shut(3, None).unwrap();
    ipc.write(64, b"CHILD_PING\0").unwrap();
    ipc.shut(64, None).unwrap();
    ipc.select(0);
    assert_eq!(
        ipc.sender(12).unwrap(),
        Some([owner::RENDERER as u32, 1000, 1000])
    );
    assert_eq!(ipc.read(12, &mut packet, 4096).unwrap(), 11);
    assert_eq!(&packet[..11], b"CHILD_PING\0");
    let real_pid = (owner::RENDERER as u32).to_le_bytes();
    let mut pid_reply = [0; 12];
    pid_reply[..4].copy_from_slice(&8u32.to_le_bytes());
    pid_reply[4..8].copy_from_slice(&4u32.to_le_bytes());
    pid_reply[8..].copy_from_slice(&real_pid);
    assert_eq!(ipc.write(10, &pid_reply).unwrap(), 12);
    ipc.select(1);
    assert_eq!(ipc.read(3, &mut packet, 4096).unwrap(), 12);
    assert_eq!(packet[..12], pid_reply);
    assert_eq!(ipc.write(11, &packet[8..12]).unwrap(), 4);
    ipc.select(4);
    assert_eq!(ipc.read(10, &mut packet, 4).unwrap(), 4);
    assert_eq!(packet[..4], real_pid);
    #[cfg(feature = "fusion-chromium-internet")]
    {
        // Reuse the guest descriptor numbers, with new underlying pipes.
        // The second renderer must not gain access to the first handshake.
        ipc.select(1);
        ipc.shut(11, None).unwrap();
        ipc.select(0);
        ipc.shut(12, None).unwrap();
        ipc.pair(12, 13, true, false).unwrap();
        ipc.passcred(12, true).unwrap();
        ipc.inspect_fork(10, &cmsg, &p)
            .unwrap()
            .enqueue(0x502)
            .unwrap();
        ipc.shut(13, None).unwrap();
        ipc.select(1);
        ipc.receive_fork_packet(&mut packet, 4096).unwrap();
        ipc.pair(10, 11, false, false).unwrap();
        let mut next = message;
        put(&mut next, 3, 4);
        let second = zygote.exec_plan(ROOT, &next, 0x502).unwrap();
        assert_ne!(second.pid, plan.pid);
        ipc.install_renderer(&second).unwrap();
        ipc.shut(64, None).unwrap();
        ipc.select(4);
        assert!(ipc.write(64, b"old").is_err());
        ipc.select(5);
        ipc.write(64, b"new").unwrap();
        ipc.select(0);
        assert_eq!(
            ipc.sender(12).unwrap(),
            Some([second.pid as u32, 1000, 1000])
        );
        assert_eq!(ipc.read(12, &mut packet, 4096), Ok(3));
        assert_eq!(&packet[..3], b"new");
    }
    ipc.finish();
    for i in 0..owner::ACTORS.len() {
        ipc.select(i);
        assert!(!(0..256).any(|fd| ipc.exists(fd)));
    }
}

#[test]
fn renderer_launch_slots_are_bounded_and_not_replayed() {
    let (mut parent, mut message) = request(owner::CHILD, 2, RENDERER);
    let expected = if cfg!(feature = "fusion-chromium-internet") {
        8
    } else {
        1
    };
    assert_eq!(owner::ACTORS.len(), 4 + expected);
    assert!(!owner::renderer(owner::NETWORK));
    assert!(!owner::renderer(owner::RENDERER + 1));
    for i in 0..expected {
        assert!(parent.ready_zygote());
        let seq = i as u64 + 3;
        let root = ROOT * (2 + i as u64);
        put(&mut message, 3, seq);
        let plan = parent.exec_plan(ROOT, &message, 0x500 + seq).unwrap();
        assert_eq!(plan.pid, owner::RENDERER + 64 * i as u64);
        let mut child = parent.exec_registration(&plan, root, 77 + seq).unwrap();
        child.mark_installed(&plan).unwrap();
        let mut forked = message;
        child.fork_reply(&plan, &mut forked).unwrap();
        let mut reply = message;
        parent
            .commit_exec(ROOT, &plan, &mut child, &mut reply)
            .unwrap();
        assert_eq!(reply[168..176], plan.pid.to_le_bytes());
        assert!(parent.direct_child(ROOT, &child, root));
        assert!(!parent.direct_child(ROOT, &child, root + 4096));
        assert!(parent.exec_plan(ROOT, &message, 0x600 + seq).is_err());
    }
    assert!(!parent.ready_zygote());
    put(&mut message, 3, 3 + expected as u64);
    assert!(parent.exec_plan(ROOT, &message, 0x700).is_err());
}

#[test]
fn child_cannot_enter_until_exact_root_role_and_reply_commit() {
    for (role, args, pid) in [(4, GPU, owner::GRAPHICS), (3, NET, owner::NETWORK)] {
        let (mut parent, message) = request(owner::PID, role, args);
        let plan = parent.exec_plan(ROOT, &message, 0x102).unwrap();
        assert_eq!(plan.pid, pid);
        for (root, nonce) in [(ROOT, 77), (ROOT + 1, 77), (8192, 0), (8192, 42)] {
            assert!(parent.exec_registration(&plan, root, nonce).is_err());
        }
        let mut child = parent.exec_registration(&plan, 8192, 77).unwrap();
        let mut query = [0; 4096];
        for (i, value) in [0x4359584f574e5231, 1, 1, 1].into_iter().enumerate() {
            put(&mut query, i, value);
        }
        assert!(child.handle(8192, &mut query).is_err());
        let mut reply = message;
        assert!(
            parent
                .commit_exec(ROOT, &plan, &mut child, &mut reply)
                .is_err()
        );
        child.mark_installed(&plan).unwrap();
        assert!(child.mark_installed(&plan).is_err());
        assert_eq!(child.mojo_handle(), None);
        let mut bad = message;
        bad[300] ^= 1;
        assert!(
            parent
                .commit_exec(ROOT, &plan, &mut child, &mut bad)
                .is_err()
        );
        assert!(
            parent
                .commit_exec(8192, &plan, &mut child, &mut reply)
                .is_err()
        );
        assert!(child.handle(8192, &mut query).is_err());
        parent
            .commit_exec(ROOT, &plan, &mut child, &mut reply)
            .unwrap();
        assert_eq!(reply[168..176], pid.to_le_bytes());
        assert_eq!(child.mojo_handle(), Some(0x102));
        assert!(
            parent
                .commit_exec(ROOT, &plan, &mut child, &mut reply)
                .is_err()
        );
        let mut duplicate = message;
        put(&mut duplicate, 3, 4);
        assert!(parent.exec_plan(ROOT, &duplicate, 0x104).is_err());
        child.handle(8192, &mut query).unwrap();
        assert_ne!(&query[32..104], &message[32..104]);
        assert_eq!(&query[72..104], &message[72..104]);
        put(&mut query, 2, 2);
        put(&mut query, 3, 2);
        put(&mut query, 22, if role == 3 { 4 } else { 3 });
        assert!(child.handle(8192, &mut query).is_err());
        put(&mut query, 22, role);
        assert!(child.handle(ROOT, &mut query).is_err());
        child.handle(8192, &mut query).unwrap();
    }
}

#[test]
fn resource_policy_revalidates_the_committed_exec_after_initial_entry() {
    for pid in [owner::PID, owner::CHILD] {
        let (mut actor, message) = request(pid, 4, GPU);
        let mut req = [0; 4096];
        req[..104].copy_from_slice(&message[..104]);
        put(&mut req, 2, 2);
        put(&mut req, 23, 2);
        for role in [u64::from(pid == owner::CHILD), 3, 4] {
            put(&mut req, 22, role);
            assert_eq!(actor.handle(ROOT, &mut req), Err(-13));
            assert!(!actor.resource_bound(ROOT));
        }
    }
    for (role, args) in [(4, GPU), (3, NET)] {
        let (mut parent, message) = request(owner::PID, role, args);
        let plan = parent.exec_plan(ROOT, &message, 0x102).unwrap();
        let mut child = parent.exec_registration(&plan, 8192, 77).unwrap();
        child.mark_installed(&plan).unwrap();
        let mut req = [0; 4096];
        req[..104].copy_from_slice(&message[..104]);
        put(&mut req, 2, 2);
        put(&mut req, 23, 2);
        put(&mut req, 22, role);
        assert_eq!(child.handle(8192, &mut req), Err(-13));
        assert!(!child.resource_bound(8192));
        let mut reply = message;
        parent
            .commit_exec(ROOT, &plan, &mut child, &mut reply)
            .unwrap();
        req[32..].fill(0);
        put(&mut req, 2, 1);
        put(&mut req, 3, 1);
        child.handle(8192, &mut req).unwrap();
        put(&mut req, 2, 2);
        put(&mut req, 3, 2);
        put(&mut req, 22, role);
        put(&mut req, 23, 2);
        assert_eq!(child.handle(8192, &mut req), Err(-13));
        put(&mut req, 23, 0);
        child.handle(8192, &mut req).unwrap();
        assert!(!child.resource_bound(8192));
        put(&mut req, 23, 2);
        assert_eq!(child.handle(8192, &mut req), Err(-13)); // stale sequence
        put(&mut req, 3, 3);
        assert_eq!(child.handle(ROOT, &mut req), Err(-13));
        for i in [
            0, 8, 32, 40, 48, 56, 64, 72, 103, 104, 120, 128, 168, 176, 184, 192, 4095,
        ] {
            let mut bad = req;
            bad[i] ^= 1;
            assert_eq!(child.handle(8192, &mut bad), Err(-13), "byte {i}");
            assert!(!child.resource_bound(8192));
        }
        for (sequence, kind) in [(3, 2), (4, 0), (5, 2)] {
            put(&mut req, 3, sequence);
            put(&mut req, 23, kind);
            let before = req;
            assert_eq!(child.handle(8192, &mut req), Ok((2, sequence)));
            assert_eq!(before, req);
            assert!(child.resource_bound(8192));
            assert!(!child.resource_bound(ROOT));
            assert_eq!(child.mojo_handle(), Some(0x102));
            assert_eq!(child.handle(8192, &mut req), Err(-13));
        }
        child.record_exit(8192, cyxia_posix::process_identity::ExitStatus::exited(0)).unwrap();
        assert!(!child.resource_bound(8192));
        put(&mut req, 3, 6);
        assert_eq!(child.handle(8192, &mut req), Err(-13));
        req[104..].fill(0);
        put(&mut req, 2, 4);
        assert!(child.memory(8192, &req).is_err());
    }
}

#[test]
fn exactly_one_generation_stays_live_until_the_last_real_holder_exits() {
    use cyxia_posix::unix::UnixSockets;
    let parent = owner::PID as u32;
    let child = owner::GRAPHICS as u32;
    let other = owner::NETWORK as u32;
    let mut pool = UnixSockets::new();
    let initial = pool.capacity();
    let [local, remote] = pool.socketpair(parent).unwrap();
    assert!(pool.mojo_peer(parent, parent, local).is_err());
    assert!(pool.share_pair_for_exec(parent, local, child).is_err());
    assert!(pool.share_pair_for_exec(other, remote, child).is_err());
    assert!(pool.share_pair_for_exec(parent, remote, parent).is_err());
    pool.share_pair_for_exec(parent, remote, child).unwrap();
    assert!(pool.mojo_peer(parent, parent, local).is_err());
    assert!(pool.mojo_peer(parent, child, remote).is_err());
    assert!(pool.share_pair_for_exec(parent, remote, other).is_err());
    assert!(pool.write(child, local, b"bad").is_err());
    assert!(pool.write(other, remote, b"bad").is_err());
    pool.close(parent, remote).unwrap();
    assert_eq!(pool.mojo_peer(parent, parent, local), Ok((child, remote)));
    assert_eq!(pool.mojo_peer(parent, child, remote), Ok((parent, local)));
    assert!(pool.mojo_peer(other, parent, local).is_err());
    assert!(pool.mojo_peer(parent, other, remote).is_err());
    assert!(pool.write(parent, remote, b"stale").is_err());
    pool.write(child, remote, b"child").unwrap();
    let mut buf = [0; 8];
    assert_eq!(pool.read(parent, local, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"child");
    pool.write(parent, local, b"reply").unwrap();
    assert_eq!(pool.read(child, remote, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"reply");
    pool.close_owner(child);
    assert!(pool.poll(parent, local).unwrap().hangup);
    assert!(pool.mojo_peer(parent, parent, local).is_err());
    pool.close(parent, local).unwrap();
    assert_eq!(pool.capacity(), initial);
    let [left, right] = pool.socketpair(parent).unwrap();
    assert!(pool.share_pair_for_exec(parent, remote, child).is_err());
    pool.share_pair_for_exec(parent, right, child).unwrap();
    pool.close_owner(child);
    assert!(pool.read(child, right, &mut buf).is_err());
    pool.write(parent, right, b"abort").unwrap();
    assert_eq!(pool.read(parent, left, &mut buf).unwrap(), 5);
    pool.close_owner(parent);
    assert_eq!(pool.capacity(), initial);
}

#[test]
fn broker_pair_requires_the_original_backend_and_only_the_browser_on_side_one() {
    use cyxia_posix::{credentials::PeerCredentials, unix::UnixSockets};
    let browser = owner::PID as u32;
    let child = owner::RENDERER as u32;
    let other = owner::GRAPHICS as u32;
    let mut pool = UnixSockets::new();
    let initial = pool.capacity();
    let [left, right] = pool.socketpair(child).unwrap();
    assert!(pool.broker_peer(browser, child, left).is_err());
    assert!(pool.share_broker(child, left, browser).is_err());
    assert!(pool.share_broker(child, right, child).is_err());
    assert!(pool.share_broker(child, right, 0).is_err());
    assert!(pool.share_broker(other, right, browser).is_err());
    pool.share_broker(child, right, browser).unwrap();
    assert_eq!(pool.broker_peer(browser, child, left), Ok((browser, right)));
    assert_eq!(pool.broker_peer(browser, browser, right), Ok((child, left)));
    assert!(pool.broker_peer(browser, browser, left).is_err());
    assert!(pool.broker_peer(browser, child, right).is_err());
    assert!(pool.broker_peer(other, child, left).is_err());
    assert!(pool.broker_peer(browser, other, right).is_err());
    assert!(pool.share_broker(child, right, browser).is_err());
    assert!(pool.share_pair_for_exec(child, right, other).is_err());
    assert!(
        pool.forward_pair_for_fork(child, browser, right, other)
            .is_err()
    );
    assert!(pool.mojo_peer(child, browser, right).is_err());
    let mut buf = [0; 16];
    pool.write(child, left, b"request").unwrap();
    assert_eq!(pool.read(browser, right, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"request");
    pool.write(browser, right, b"reply").unwrap();
    assert_eq!(pool.read(child, left, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"reply");
    pool.close(child, right).unwrap();
    assert!(pool.broker_peer(browser, child, left).is_err());
    assert!(pool.broker_peer(browser, browser, right).is_err());
    assert!(pool.mojo_peer(child, browser, right).is_err());
    pool.close_owner(child);
    pool.close_owner(browser);
    assert_eq!(pool.capacity(), initial);

    let [a, b] = pool.socketpair(child).unwrap();
    assert!(pool.share_broker(child, right, browser).is_err());
    pool.share_pair_for_exec(child, b, browser).unwrap();
    assert!(pool.broker_peer(browser, child, a).is_err());
    assert!(pool.broker_peer(browser, browser, b).is_err());
    pool.close(browser, b).unwrap();
    assert!(pool.share_broker(child, b, browser).is_err());
    pool.close_owner(child);

    let [a, b] = pool.socketpair(child).unwrap();
    pool.share_broker(child, b, browser).unwrap();
    pool.shutdown(child, a, 0).unwrap();
    assert!(pool.broker_peer(browser, child, a).is_err());
    assert!(pool.broker_peer(browser, browser, b).is_err());
    pool.close_owner(browser);
    assert!(pool.share_pair_for_exec(child, b, other).is_err());
    pool.close_owner(child);
    let credentials = PeerCredentials {
        pid: other,
        uid: owner::USER,
        gid: owner::USER,
    };
    let [_, b] = pool
        .socketpair_with_credentials(child, credentials)
        .unwrap();
    assert!(pool.share_broker(child, b, browser).is_err());
    pool.close_owner(child);
    assert_eq!(pool.capacity(), initial);
}

#[test]
fn a_descriptor_prefix_must_fit_the_real_peer_ring_before_any_bytes_are_sent() {
    use cyxia_posix::{
        Errno,
        unix::{BUFFER_BYTES, UnixSockets},
    };
    let mut pool = UnixSockets::new();
    let browser = owner::PID as u32;
    let [a, b] = pool.socketpair(browser).unwrap();
    let room = |pool: &UnixSockets, n: usize| pool.require_write_room(browser, a, n);
    assert_eq!(room(&pool, 0), Err(Errno::Inval));
    assert_eq!(room(&pool, BUFFER_BYTES + 1), Err(Errno::Inval));
    assert!(pool.require_write_room(browser + 1, a, 1).is_err());
    assert_eq!(room(&pool, BUFFER_BYTES), Ok(()));
    pool.write(browser, a, &[42; BUFFER_BYTES - 2]).unwrap();
    assert_eq!(room(&pool, 3), Err(Errno::Again));
    assert_eq!(room(&pool, 2), Ok(()));
    assert_eq!(pool.require_write_room(browser, b, BUFFER_BYTES), Ok(()));
    assert_eq!(pool.read(browser, b, &mut [0; 1]), Ok(1));
    assert_eq!(room(&pool, 3), Ok(()));
    assert_eq!(pool.write(browser, a, b"abc"), Ok(3));
    assert_eq!(room(&pool, 1), Err(Errno::Again));
    let mut data = [0; BUFFER_BYTES];
    assert_eq!(pool.read(browser, b, &mut data), Ok(BUFFER_BYTES));
    assert_eq!(&data[BUFFER_BYTES - 3..], b"abc");
    pool.shutdown(browser, b, 0).unwrap();
    assert_eq!(room(&pool, 1), Err(Errno::Pipe));
    pool.close(browser, b).unwrap();
    assert_eq!(room(&pool, 1), Err(Errno::Pipe));
    pool.close(browser, a).unwrap();
    assert_eq!(room(&pool, 1), Err(Errno::Badf));
}

#[test]
fn three_holders_pin_the_same_pair_through_fork_and_reap() {
    use cyxia_posix::unix::UnixSockets;
    let creator = owner::PID as u32;
    let sender = owner::CHILD as u32;
    let child = owner::RENDERER as u32;
    let mut pool = UnixSockets::new();
    let initial = pool.capacity();
    for early in [true, false] {
        let [local, remote] = pool.socketpair(creator).unwrap();
        assert!(
            pool.forward_pair_for_fork(creator, sender, remote, child)
                .is_err()
        );
        pool.share_pair_for_exec(creator, remote, sender).unwrap();
        if early {
            pool.close(creator, remote).unwrap();
        }
        pool.forward_pair_for_fork(creator, sender, remote, child)
            .unwrap();
        assert!(
            pool.forward_pair_for_fork(creator, sender, remote, child)
                .is_err()
        );
        assert!(
            pool.forward_pair_for_fork(creator, child, remote, sender)
                .is_err()
        );
        assert!(pool.mojo_peer(creator, child, remote).is_err());
        pool.close_owner(sender);
        if !early {
            pool.close(creator, remote).unwrap();
        }
        let mut buf = [0; 16];
        assert!(pool.write(sender, remote, b"stale").is_err());
        assert!(pool.write(creator, remote, b"stale").is_err());
        assert!(
            pool.forward_pair_for_fork(creator, child, remote, sender)
                .is_err()
        );
        assert_eq!(pool.mojo_peer(creator, child, remote), Ok((creator, local)));
        pool.write(child, remote, b"renderer").unwrap();
        assert_eq!(pool.read(creator, local, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"renderer");
        pool.close_owner(child);
        pool.close_owner(creator);
        assert_eq!(pool.capacity(), initial);
    }
}

// Exercise the exact switch allowlist used by prepare() and fork_renderer().
#[path = "."]
mod role_runtime {
    use super::{Result, Snapshot, owner};
    #[path = "../../kernel/src/arch/aarch64/smp/browser_start/role_arguments.rs"]
    pub(super) mod checked;
}

#[test]
fn canonical_role_arguments_bind_only_the_signed_image_and_exact_keys() {
    let handles = [
        "--field-trial-handle=3,i,11,12,262144",
        "--pseudonymization-salt-handle=7,i,21,22,4",
    ];
    for (pid, role, required) in [
        (
            owner::PID,
            4,
            &[
                "--type=gpu-process",
                "--ozone-platform=wayland",
                "--gpu-preferences=AAAA",
                "--use-gl=disabled",
                "--shared-files",
            ] as &[&str],
        ),
        (
            owner::PID,
            3,
            &[
                "--type=utility",
                "--utility-sub-type=network.mojom.NetworkService",
                "--service-sandbox-type=network",
                "--shared-files=network_parent_dirs_pipe:100,v8_snapshot_data:101",
            ],
        ),
        (
            owner::CHILD,
            2,
            &[
                "--type=renderer",
                "--renderer-client-id=7",
                "--disable-gpu-compositing",
                "--shared-files=v8_snapshot_data:100",
            ],
        ),
    ] {
        let args = [&[EXE][..], required, &handles].concat();
        let check = |args: &[&str], snapshot| -> Result<()> {
            let (sender, wire) = request(pid, role, args);
            let plan = sender.exec_plan(ROOT, &wire, 0x601)?;
            let mut checked = [b"".as_slice(); 32];
            let n = role_runtime::checked::arguments(&plan, snapshot, &mut checked)?;
            assert_eq!(checked[0], b"/app/out/CyxiaOSArm64/content_shell");
            assert_eq!(n, args.len());
            Ok(())
        };
        let validate = |args: &[&str]| check(args, Snapshot::Default);
        validate(&args).unwrap();
        // Only a Fusion renderer may carry Chromium's New Tab Page marker.
        let mut ntp = args.clone();
        ntp.push("--ntp-process");
        assert_eq!(
            validate(&ntp).is_ok(),
            role == 2 && cfg!(feature = "fusion-chromium-internet"),
            "NTP marker for role {role}"
        );
        ntp.push("--ntp-process");
        assert!(validate(&ntp).is_err());
        for invalid in ["--ntp-process=1", "--ntp-process-extra"] {
            let mut changed = args.clone();
            changed.push(invalid);
            assert!(validate(&changed).is_err());
        }
        if role == 4 {
            check(&args, Snapshot::Context).unwrap();
        } else {
            let mut context = args.clone();
            context[4] = if role == 2 {
                "--shared-files=v8_context_snapshot_data:100"
            } else {
                "--shared-files=network_parent_dirs_pipe:100,v8_context_snapshot_data:101"
            };
            check(&context, Snapshot::Context).unwrap();
            assert!(validate(&context).is_err());
            assert!(check(&args, Snapshot::Context).is_err());
            context[4] = "--shared-files=v8_context_snapshot_data:101";
            assert!(check(&context, Snapshot::Context).is_err());
        }
        #[cfg(feature = "fusion-chromium-internet")]
        {
            // Chromium forwards the fixed browser feature lists sorted by name.
            let launcher =
                include_str!("../../kernel/src/arch/aarch64/smp/browser_start/process.rs");
            for key in ["--enable-features=", "--disable-features="] {
                let prefix = format!("b\"{key}");
                let raw = launcher
                    .lines()
                    .filter_map(|line| line.trim().strip_prefix(&prefix))
                    .find(|line| line.contains("V8"))
                    .unwrap()
                    .trim_end_matches("\",");
                let mut flags = raw.split(',').collect::<Vec<_>>();
                flags.sort_unstable();
                let exact = format!("{key}{}", flags.join(","));
                let extra = format!("{exact},Unrelated");
                let mut changed = args.clone();
                changed.push(&exact);
                validate(&changed).unwrap();
                changed.pop();
                changed.push(&extra);
                assert!(validate(&changed).is_err());
            }
        }
        let mut sync = args.clone();
        sync.push("--disable-features=ConditionallySkipGpuChannelFlush");
        validate(&sync).unwrap();
        for extra in [
            "--unsupported",
            "--disable-features=ConditionallySkipGpuChannelFlush,Unrelated",
            "--use-gl=angle",
            "--disable-gpu-sandbox",
            "--lang=other",
            "--field-trial-handle=3,i,11,12,262144",
        ] {
            let mut other = args.clone();
            other.push(extra);
            assert!(validate(&other).is_err());
        }
        let mut other = args.clone();
        *other.last_mut().unwrap() = "--pseudonymization-salt-handle=4,i,21,22,4";
        assert!(validate(&other).is_err());
        other.pop();
        assert!(validate(&other).is_err());
        if role == 3 {
            let mut other = args.clone();
            other[3] = "--service-sandbox-type=none";
            assert!(validate(&other).is_err());
            other[3] = args[3];
            other[4] = "--shared-files=v8_snapshot_data:100";
            assert!(validate(&other).is_err());
        }
    }
}

#[test]
fn exactly_one_nonempty_signed_snapshot_determines_the_descriptor() {
    let blob = b"/app/out/CyxiaOSArm64/snapshot_blob.bin".as_slice();
    let context = b"/app/out/CyxiaOSArm64/v8_context_snapshot.bin".as_slice();
    let other = b"/tmp/v8_context_snapshot.bin".as_slice();
    for (name, expected) in [(blob, Snapshot::Default), (context, Snapshot::Context)] {
        let selected = Snapshot::select([(other, 3), (name, 42)]).unwrap();
        assert_eq!(selected, expected);
        assert_eq!(selected.path(), name);
        assert!(Snapshot::select([(name, 0)]).is_err());
        assert!(Snapshot::select([(name, 1), (name, 1)]).is_err());
    }
    assert!(Snapshot::select([(blob, 1), (context, 1)]).is_err());
    assert!(Snapshot::select([(other, 3)]).is_err());
}

#[test]
fn network_requires_a_closed_immutable_directory_pickle_and_read_only_pipe() {
    let _lock = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(0);
    let (parent, wire) = request(owner::PID, 3, NET);
    let plan = parent.exec_plan(ROOT, &wire, 0xa01).unwrap();
    assert_eq!(plan.network_pipe, Some(10));
    let mut unstamped = wire;
    put(&mut unstamped, 23, 4);
    assert!(parent.inspect_launch(ROOT, &unstamped).is_err());
    let (_, unsandboxed) = request(owner::PID, 3, &NET[..3]);
    assert!(parent.inspect_launch(ROOT, &unsandboxed).is_err());
    let path = b"/tmp/.config/content_shell";
    let mut directories = vec![0; 8];
    directories.extend(path);
    directories.resize(directories.len().next_multiple_of(4), 0);
    let size = (directories.len() - 4) as u32;
    directories[..4].copy_from_slice(&size.to_le_bytes());
    directories[4..8].copy_from_slice(&(path.len() as u32).to_le_bytes());
    let mut bytes = [0; 4096];
    ipc.nonblocking_pipe(10, 11, false).unwrap();
    ipc.write(11, &directories).unwrap();
    ipc.shut(11, None).unwrap();
    assert!(ipc.install_network(&plan).is_err());
    ipc.shut(10, None).unwrap();
    for invalid in [0, 4, 8, directories.len() - 1] {
        let mut changed = directories.clone();
        changed[invalid] ^= 1;
        ipc.pair(10, 11, false, false).unwrap();
        ipc.write(11, &changed).unwrap();
        ipc.shut(11, None).unwrap();
        assert!(ipc.install_network(&plan).is_err());
        ipc.shut(10, None).unwrap();
    }
    ipc.pair(10, 11, false, false).unwrap();
    ipc.write(11, &directories).unwrap();
    assert!(ipc.install_network(&plan).is_err());
    ipc.write(11, b"extra").unwrap();
    ipc.shut(11, None).unwrap();
    assert!(ipc.install_network(&plan).is_err());
    ipc.shut(10, None).unwrap();
    ipc.pair(10, 11, false, false).unwrap();
    ipc.write(11, &directories).unwrap();
    ipc.shut(11, None).unwrap();
    ipc.read(10, &mut bytes, 1).unwrap();
    assert!(ipc.install_network(&plan).is_err());
    ipc.shut(10, None).unwrap();
    ipc.pair(10, 11, false, false).unwrap();
    assert_eq!(ipc.status_flags(11), Ok(1));
    ipc.write(11, &directories).unwrap();
    ipc.shut(11, None).unwrap();
    ipc.install_network(&plan).unwrap();
    assert!(ipc.install_network(&plan).is_err());
    assert!(ipc.read(10, &mut bytes, 1).is_err());
    ipc.abort_network();
    ipc.select(3);
    assert!(!ipc.exists(103));
    ipc.select(0);
    ipc.install_network(&plan).unwrap();
    ipc.shut(10, None).unwrap();
    ipc.select(3);
    assert_eq!(ipc.status_flags(103), Ok(0));
    assert_eq!(ipc.cloexec(103), Ok(0));
    assert!(ipc.write(103, b"bad").is_err());
    assert_eq!(ipc.read(103, &mut bytes, 4096), Ok(directories.len()));
    assert_eq!(&bytes[..directories.len()], directories.as_slice());
    assert_eq!(ipc.read(103, &mut bytes, 4096), Ok(0));
    assert!(!ipc.exists(10));
    assert!(!ipc.exists(11));
    ipc.finish();
}

#[path = "chromium_wayland_role_wait.rs"]
mod lifecycle;

#[path = "../../kernel/src/arch/aarch64/smp/browser_start"]
mod vm {
    #[path = "publication.rs"]
    mod publication;
    include!("chromium_wayland_memory.rs");
}

#[path = "chromium_wayland_introductions.rs"]
mod introductions;

#[cfg(feature = "fusion-chromium-internet")]
#[path = "chromium_renderer_reuse.rs"]
mod reuse;

#[cfg(feature = "fusion-chromium-internet")]
mod user {
    pub fn allocate_tid() -> Option<u32> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0x1000_0000);
        Some(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}
