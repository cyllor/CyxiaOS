//! Host checks against the exact no_std components used by the opt-in kernel.
#![allow(dead_code)]
type Result<T> = core::result::Result<T, i64>;
mod process {
    pub(super) const FDS: usize = 256;
}
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/ipc.rs"]
mod ipc;
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/owner.rs"]
mod owner;
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/scratch.rs"]
mod scratch;

const ROOT: u64 = 0x4400_0000;
type Request = [u8; 4096];
fn put(req: &mut Request, word: usize, value: u64) {
    req[word * 8..word * 8 + 8].copy_from_slice(&value.to_le_bytes())
}
fn header(op: u64, id: u64) -> Request {
    let mut req = [0u8; 4096];
    for (index, v) in [0x4359584f574e5231, 1, op, id].iter().enumerate() {
        put(&mut req, index, *v)
    }
    req
}
fn register() -> (owner::Registration, Request) {
    let mut r = owner::Registration::install(ROOT, [1; 32], 765, owner::PID).unwrap();
    let mut q = header(1, 1);
    assert_eq!(r.handle(ROOT, &mut q), Ok((1, 1)));
    (r, q)
}

#[test]
fn reject_non_owner_wrong_role_and_replay() {
    for (root, digest, nonce, pid) in [
        (0, [1; 32], 1, 258),
        (ROOT + 1, [1; 32], 1, 258),
        (ROOT, [0; 32], 1, 258),
        (ROOT, [1; 32], 0, 258),
        (ROOT, [1; 32], 1, 262),
    ] {
        assert!(owner::Registration::install(root, digest, nonce, pid).is_none());
    }
    let (mut r, mut enter) = register();
    put(&mut enter, 2, 2);
    put(&mut enter, 3, 2);
    assert!(r.handle(ROOT + 4096, &mut enter).is_err());
    for byte in [
        0, 8, 32, 40, 48, 56, 64, 72, 103, 104, 176, 184, 255, 310, 4095,
    ] {
        let mut bad = enter;
        bad[byte] ^= 1;
        assert!(r.handle(ROOT, &mut bad).is_err(), "offset {byte}");
    }
    assert_eq!(r.handle(ROOT, &mut enter), Ok((2, 2)));
    assert!(r.handle(ROOT, &mut enter).is_err());
    let mut child = owner::Registration::install(ROOT + 4096, [1; 32], 123, 260).unwrap();
    put(&mut enter, 22, 1);
    assert!(child.handle(ROOT + 4096, &mut enter).is_err());
}

#[test]
fn only_one_exact_generic_zygote_request() {
    let (mut r, mut req) = register();
    for (idx, v) in [
        (2, 3),
        (3, 2),
        (15, 114),
        (22, 2),
        (23, 2),
        (24, 1),
        (32, (4u64 << 32) | 6),
        (33, 1 << 32),
        (36, (3 << 32) | 11),
        (37, 1 << 32),
    ] {
        put(&mut req, idx, v)
    }
    req[320..370].copy_from_slice(b"/app/out/CyxiaOSArm64/content_shell\0--type=zygote\0");
    for byte in [
        0, 8, 16, 32, 80, 120, 168, 176, 184, 192, 200, 208, 255, 260, 271, 279, 287, 292, 306,
        316, 320, 356, 368, 369, 370, 4095,
    ] {
        let mut other = req;
        other[byte] ^= 1;
        assert!(r.child_request(ROOT, &other).is_err(), "offset {byte}");
    }
    assert_eq!(r.child_request(ROOT, &req), Ok([6, 11]));
    assert!(r.child_request(ROOT, &req).is_err());
}

#[test]
fn packet_backpressure_shutdown_ownership_and_credentials() {
    // Only one test in this process acquires the static bank.
    let c = unsafe { ipc::Channels::acquire() };
    c.select(0);
    c.pair(6, 7, true, false).unwrap();
    c.shut(6, Some(0)).unwrap();
    c.shut(7, Some(1)).unwrap();
    c.pair(8, 9, false, false).unwrap();
    c.pair(10, 11, true, true).unwrap();
    c.passcred(10, true).unwrap();
    assert!(c.transfer(8, 11).is_err());
    assert!(c.transfer(6, 10).is_err());
    c.transfer(6, 11).unwrap();
    assert!(c.transfer(6, 11).is_err());
    c.shut(11, None).unwrap();
    c.write(10, b"query").unwrap();
    assert_eq!(c.write(10, b"again"), Err(-11));
    c.select(1);
    for i in 0..256 {
        assert_eq!(c.exists(i), matches!(i, 3 | 4))
    }
    assert_eq!(c.cloexec(3), Ok(0));
    assert_eq!(c.poll(3).unwrap() & 1, 1);
    let mut data = [0u8; 4096];
    assert_eq!(c.read(3, &mut data, 3), Ok(3));
    assert_eq!(&data[..3], b"que");
    assert_eq!(c.read(3, &mut data, 3), Err(-11));
    assert!(c.write(3, &[0; 4097]).is_err());
    assert_eq!(c.write(3, b"answer"), Ok(6));
    assert_eq!(c.write(4, b"sandbox"), Ok(7));
    c.select(0);
    assert_eq!(c.sender(10), Ok(Some([260, 1000, 1000])));
    assert_eq!(c.read(10, &mut data, 4096), Ok(6));
    assert_eq!(c.sender(10), Ok(None));
    assert_eq!(c.read(7, &mut data, 4096), Ok(7));
    assert_eq!(&data[..7], b"sandbox");
    assert_eq!(c.write(7, b"x"), Err(-32));
    c.finish();
    assert!(!c.exists(10));
}

#[test]
fn temp_directories_are_root_local_and_bounded() {
    let mut first = scratch::Scratch::new();
    let second = scratch::Scratch::new();
    assert!(first.mkdir(b"/app/x", 0o700).is_err());
    assert!(first.mkdir(b"/tmp/test/a", 0o700).is_err());
    first.mkdir(b"/tmp/test", 0o700).unwrap();
    assert!(second.lookup(b"/tmp/test").is_none());
    assert_eq!(first.mkdir(b"/tmp/test", 0o700), Err(-17));
    first.mkdir(b"/tmp/test/inner", 0o700).unwrap();
    let id = first.lookup(b"/tmp/test").unwrap();
    assert_eq!(first.rmdir(id), Err(-39));
    for i in 0..13 {
        first.mkdir(format!("/tmp/{i}").as_bytes(), 0o700).unwrap();
    }
    assert_eq!(first.mkdir(b"/tmp/full", 0o700), Err(-28));
}
