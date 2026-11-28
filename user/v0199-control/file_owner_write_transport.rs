//! Role12 transport for the signed FILE integration fixtures.

use super::{call, check, clock, exit, get, put, sha256, sleep_until, svc};

const RETRY: i64 = -13;

pub(super) fn receive(epoch: u64, seq: u64) -> ([u8; 552], usize) {
    let mut work = [0; 552];
    let selector = (epoch << 16) | 0xf201;
    let used = loop {
        let code = svc(0x31, [selector, work.as_mut_ptr() as u64, 552, 0, 1, seq]);
        if code != RETRY {
            break code;
        }
        sleep_until(clock() + 1_000_000);
    };
    if !(40..=552).contains(&used) {
        exit(0x1000_0000 | (seq << 16) | (used as u64 & 0xffff));
    }
    let received = get(&work, 16);
    let issued_epoch = get(&work, 24);
    if received != seq || issued_epoch != epoch {
        exit(0x2000_0000 | (seq << 16) | ((received & 0xff) << 8) | (issued_epoch & 0xff));
    }
    (work, used as usize)
}

pub(super) fn ack_ipc(epoch: u64, seq: u64) {
    check(
        svc(0x31, [(epoch << 16) | 0xf201, 0, 0, 0, 2, seq]) == 0,
        61,
    );
}

pub(super) fn admit(
    epoch: u64,
    endpoint: u64,
    work: &[u8],
    original: &[u8],
    rights: u64,
    request_seq: u64,
    version: u64,
    frozen: [u8; 32],
) -> (u64, [u8; 32]) {
    let context = get(work, 24);
    let mut admit = [0; 128];
    put(&mut admit, 0, 0x0080_0003_4359_5646);
    for (index, word) in [
        context,
        get(work, 48),
        get(work, 56),
        rights,
        request_seq,
        version,
        get(work, 64),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut admit, 8 + index * 8, word);
    }
    admit[64..96].copy_from_slice(&frozen);
    let mut material = [0; 145];
    material[..17].copy_from_slice(b"CYX/FILE-ADMIT/v3");
    put(&mut material, 17, epoch);
    put(&mut material, 25, context);
    material[33..65].copy_from_slice(&sha256(original));
    material[65..145].copy_from_slice(&admit[16..96]);
    let operation = sha256(&material);
    admit[96..].copy_from_slice(&operation);
    let mut reply = [0; 48];
    check(
        call(endpoint, 0, &admit, &mut reply) == 0 && reply[16..18] == [1, 0],
        62,
    );
    (get(&reply, 32), operation)
}

pub(super) fn complete(endpoint: u64, admission: u64, digest: [u8; 32]) -> i64 {
    let mut frame = [0; 56];
    put(&mut frame, 0, 0x0038_0001_4359_4643);
    put(&mut frame, 8, admission);
    put(&mut frame, 16, 1);
    frame[24..].copy_from_slice(&digest);
    call(endpoint, 0, &frame, &mut [0; 8])
}

fn hex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => exit(49),
    }
}

pub(super) fn receipt_key(epoch: u64, sequence: u64) -> [u8; 56] {
    let uuid = env!("CYXIA_FIXTURE_FS_UUID_HEX").as_bytes();
    let mut key = [0; 56];
    for (slot, bytes) in key[..16].iter_mut().zip(uuid.chunks_exact(2)) {
        *slot = (hex(bytes[0]) << 4) | hex(bytes[1]);
    }
    put(&mut key, 16, epoch);
    key[28..32].copy_from_slice(&1u32.to_le_bytes());
    put(&mut key, 40, 1);
    put(&mut key, 48, sequence);
    key
}
