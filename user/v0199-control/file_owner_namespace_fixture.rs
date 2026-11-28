//! Signed two-boot integration for ordinary directory changes.

use super::{
    call, check, clock, exit, file_header,
    file_owner_write_transport::{ack_ipc, admit, complete, receipt_key, receive},
    get, put, sha256, sleep_until,
};

const WRITE_BOOT: u64 = 2;
const CREATE: u16 = 1;
const OPEN: u16 = 2;
const READ_OP: u16 = 3;
const CLOSE: u16 = 6;
const MKDIR: u16 = 7;
const UNLINK: u16 = 9;
const READ: u32 = 1 << 8;
const ADD: u32 = 1 << 10;
const REMOVE: u32 = 1 << 11;
const TRAVERSE: u32 = 1 << 14;
const DIR_RIGHTS: u32 = ADD | REMOVE | TRAVERSE;
const AUTH: i64 = -1;
const BUSY: i64 = -10;
const AGAIN: i64 = -13;
const REPLY: u64 = 0x0080_0003_4359_4652;
const RECEIPT_BASE: u64 = 1 << 56;
const PROJECT: &[u8] = b"project";
const NOTES: &[u8] = b"notes.txt";
const DISCARD: &[u8] = b"discard.txt";

fn named<'a>(op: u16, id: u64, name: &[u8], rights: u32, output: &'a mut [u8; 105]) -> &'a [u8] {
    let end = 34 + name.len();
    let len = end + if op == UNLINK { 4 } else { 8 };
    file_header(&mut output[..len], op, id);
    output[32..34].copy_from_slice(&(name.len() as u16).to_le_bytes());
    output[34..end].copy_from_slice(name);
    if op != UNLINK {
        output[end..end + 4].copy_from_slice(&rights.to_le_bytes());
    }
    &output[..len]
}

fn retry(endpoint: u64, cap: u64, request: &[u8], reply: &mut [u8]) -> i64 {
    loop {
        let result = call(endpoint, cap, request, reply);
        if result != AGAIN {
            return result;
        }
        sleep_until(clock() + 1_000_000);
    }
}

fn successful(reply: &[u8], id: u64) -> bool {
    get(reply, 0) == REPLY && get(reply, 8) == id && reply[28..32] == [0; 4]
}

fn allocate(endpoint: u64, seq: u64) {
    let mut request = [0; 48];
    file_header(&mut request, 10, 0);
    put(&mut request, 40, seq);
    let mut reply = [0; 184];
    check(
        retry(endpoint, 0, &request, &mut reply) == 0
            && successful(&reply, RECEIPT_BASE | seq)
            && reply[128..] == receipt_key(WRITE_BOOT, seq),
        70,
    );
}

fn terminal(reply: &[u8], seq: u64) -> bool {
    let id = RECEIPT_BASE | seq;
    successful(reply, id)
        && reply[24..26] == [3, 0]
        && reply[32..40] == [0; 8]
        && get(reply, 40) != 0
        && get(reply, 48) != 0
        && get(reply, 56) != 0
        && reply[80..112] != [0; 32]
        && get(reply, 112) == id
        && get(reply, 120) == 0
}

fn edit(endpoint: u64, cap: u64, op: u16, seq: u64, name: &[u8], rights: u32) -> [u8; 128] {
    let mut request = [0; 105];
    let frame = named(op, RECEIPT_BASE | seq, name, rights, &mut request);
    let mut reply = [0; 128];
    check(
        retry(endpoint, cap, frame, &mut reply) == 0
            && terminal(&reply, seq)
            && (get(&reply, 64) != 0) == (op != UNLINK),
        71,
    );
    reply
}

fn open(endpoint: u64, cap: u64, id: u64, name: &[u8], rights: u32) -> u64 {
    let mut request = [0; 105];
    let frame = named(OPEN, id, name, rights, &mut request);
    let mut reply = [0; 128];
    check(
        retry(endpoint, cap, frame, &mut reply) == 0
            && successful(&reply, id)
            && reply[24..26] == [0; 2]
            && get(&reply, 64) != 0,
        72,
    );
    get(&reply, 64)
}

fn close(endpoint: u64, cap: u64, id: u64) {
    let mut request = [0; 36];
    file_header(&mut request, CLOSE, id);
    check(retry(endpoint, cap, &request, &mut [0; 128]) == 0, 73);
}

fn query(endpoint: u64, seq: u64) -> [u8; 128] {
    let mut request = [0; 88];
    file_header(&mut request, 11, RECEIPT_BASE | seq);
    request[32..].copy_from_slice(&receipt_key(WRITE_BOOT, seq));
    let mut reply = [0; 128];
    check(
        retry(endpoint, 0, &request, &mut reply) == 0
            && successful(&reply, RECEIPT_BASE | seq)
            && get(&reply, 64) == 0,
        74,
    );
    reply
}

fn refuse_edit(endpoint: u64, cap: u64, op: u16, seq: u64, name: &[u8], expected: i64) {
    let mut request = [0; 105];
    let frame = named(op, RECEIPT_BASE | seq, name, READ, &mut request);
    let mut reply = [0xa5; 128];
    let result = retry(endpoint, cap, frame, &mut reply);
    check(
        result == expected && reply == [0xa5; 128] && query(endpoint, seq)[24..26] == [1, 0],
        75,
    );
}

fn warm(endpoint: u64, root: u64) {
    allocate(endpoint, 1);
    let mkdir = edit(endpoint, root, MKDIR, 1, PROJECT, DIR_RIGHTS);
    let project = get(&mkdir, 64);
    let restricted = open(endpoint, root, 1, PROJECT, TRAVERSE);
    check(restricted != project && restricted != root, 76);

    allocate(endpoint, 2);
    refuse_edit(endpoint, restricted, CREATE, 2, NOTES, AUTH);
    let nested = edit(endpoint, project, CREATE, 2, NOTES, READ);

    allocate(endpoint, 3);
    refuse_edit(endpoint, get(&nested, 64), CREATE, 3, DISCARD, AUTH);
    let discard = edit(endpoint, root, CREATE, 3, DISCARD, READ);

    allocate(endpoint, 4);
    refuse_edit(endpoint, root, UNLINK, 4, DISCARD, BUSY);
    close(endpoint, get(&discard, 64), 2);
    let unlink = edit(endpoint, root, UNLINK, 4, DISCARD, 0);

    for (i, original) in [mkdir, nested, discard, unlink].iter().enumerate() {
        let seq = i as u64 + 1;
        let durable = query(endpoint, seq);
        check(
            terminal(&durable, seq)
                && durable[40..64] == original[40..64]
                && durable[80..112] == original[80..112],
            77,
        );
    }
    absent(endpoint, root, 3);
    // This final authorized IPC witnesses that the client reached the end
    // after checking all negative cases and original receipt copyouts.
    let _ = open(endpoint, restricted, 4, NOTES, READ);
}

fn absent(endpoint: u64, root: u64, id: u64) {
    let mut request = [0; 105];
    let frame = named(OPEN, id, DISCARD, READ, &mut request);
    let mut reply = [0xa5; 128];
    check(
        matches!(retry(endpoint, root, frame, &mut reply), AUTH | -4) && reply == [0xa5; 128],
        78,
    );
}

fn empty_read_request() -> [u8; 44] {
    let mut read = [0; 44];
    file_header(&mut read, READ_OP, 4);
    read[40..44].copy_from_slice(&1u32.to_le_bytes());
    read
}

fn read_reopened_file(epoch: u64, endpoint: u64, cap: u64) {
    let mut reply = [0xa5; 136];
    check(
        retry(endpoint, cap, &empty_read_request(), &mut reply) == 0
            && successful(&reply, 4)
            && reply[36..40] == [0; 4]
            && reply[80..112] != [0; 32]
            && reply[128..] == [0xa5; 8],
        85,
    );
    let mut ack = [0; 88];
    file_header(&mut ack, 15, 4);
    put(&mut ack, 32, epoch);
    put(&mut ack, 40, get(&reply, 16));
    put(&mut ack, 48, 4);
    ack[56..].copy_from_slice(&reply[80..112]);
    check(retry(endpoint, 0, &ack, &mut [0; 128]) == 0, 86);
}

pub(super) fn reader(epoch: u64, endpoint: u64, cap: u64) -> ! {
    if epoch == WRITE_BOOT {
        warm(endpoint, cap);
    } else {
        for seq in 1..=4 {
            check(terminal(&query(endpoint, seq), seq), 79);
        }
        let mut request = [0; 48];
        file_header(&mut request, 10, 0);
        put(&mut request, 40, 5);
        let mut reply = [0xa5; 184];
        check(
            call(endpoint, 0, &request, &mut reply) == AGAIN && reply == [0xa5; 184],
            80,
        );
        absent(endpoint, cap, 1);
        let project = open(endpoint, cap, 2, PROJECT, TRAVERSE);
        let notes = open(endpoint, project, 3, NOTES, READ);
        read_reopened_file(epoch, endpoint, notes);
    }
    super::idle();
}

struct Work {
    op: u16,
    id: u64,
    name: WorkName,
    inode: u64,
    rights: u64,
    requested: u32,
}

struct WorkName {
    bytes: [u8; 11],
    len: usize,
}

const fn work_name(name: &[u8]) -> WorkName {
    // Business images are staged without dynamic relocations. Keep names
    // directly in the fixture table, so no absolute pointer needs fixup.
    let mut bytes = [0; 11];
    let mut offset = 0;
    while offset < name.len() {
        bytes[offset] = name[offset];
        offset += 1;
    }
    WorkName {
        bytes,
        len: name.len(),
    }
}

const WARM: [Work; 6] = [
    Work {
        op: MKDIR,
        id: 1,
        name: work_name(PROJECT),
        inode: 0,
        rights: (ADD | TRAVERSE) as u64,
        requested: DIR_RIGHTS,
    },
    Work {
        op: OPEN,
        id: 1,
        name: work_name(PROJECT),
        inode: 2,
        rights: TRAVERSE as u64,
        requested: TRAVERSE,
    },
    Work {
        op: CREATE,
        id: 2,
        name: work_name(NOTES),
        inode: 2,
        rights: (ADD | TRAVERSE) as u64,
        requested: READ,
    },
    Work {
        op: CREATE,
        id: 3,
        name: work_name(DISCARD),
        inode: 0,
        rights: (ADD | TRAVERSE) as u64,
        requested: READ,
    },
    Work {
        op: UNLINK,
        id: 4,
        name: work_name(DISCARD),
        inode: 4,
        rights: (REMOVE | TRAVERSE) as u64,
        requested: 0,
    },
    Work {
        op: OPEN,
        id: 4,
        name: work_name(NOTES),
        inode: 3,
        rights: TRAVERSE as u64,
        requested: READ,
    },
];
const COLD: [Work; 2] = [
    Work {
        op: OPEN,
        id: 2,
        name: work_name(PROJECT),
        inode: 2,
        rights: TRAVERSE as u64,
        requested: TRAVERSE,
    },
    Work {
        op: OPEN,
        id: 3,
        name: work_name(NOTES),
        inode: 3,
        rights: TRAVERSE as u64,
        requested: READ,
    },
];

pub(super) fn service(epoch: u64, generation: u64, endpoint: u64) -> ! {
    let steps = if epoch == WRITE_BOOT {
        &WARM[..]
    } else {
        &COLD[..]
    };
    let mut sequence = 1;
    for (version, expected) in steps.iter().enumerate() {
        let (message, len) = receive(epoch, sequence);
        let work = &message[40..len];
        let id = if expected.op == OPEN {
            expected.id
        } else {
            RECEIPT_BASE | expected.id
        };
        let mut original = [0; 105];
        let original = named(
            expected.op,
            id,
            &expected.name.bytes[..expected.name.len],
            expected.requested,
            &mut original,
        );
        let payload = &original[32..];
        check(
            work.len() == 80 + payload.len()
                && work[..24] == original[..24]
                && get(work, 24) != 0
                && work[32..44] == [0; 12]
                && work[44..48] == (payload.len() as u32).to_le_bytes()
                && get(work, 48) == expected.inode
                && get(work, 56) == 1
                && get(work, 64) == 1
                && get(work, 72) == generation
                && work[80..] == *payload,
            81,
        );
        let (admission, operation) = admit(
            epoch,
            endpoint,
            work,
            original,
            expected.rights,
            expected.id,
            version as u64 + 1,
            [0; 32],
        );
        if expected.op == OPEN {
            const TAG: &[u8] = b"CYX/FILE-OPEN-EFFECT/v1";
            let mut proof = [0; TAG.len() + 24 + 32];
            proof[..TAG.len()].copy_from_slice(TAG);
            for (i, value) in [epoch, generation, admission].into_iter().enumerate() {
                put(&mut proof, TAG.len() + i * 8, value);
            }
            proof[TAG.len() + 24..].copy_from_slice(&operation);
            check(complete(endpoint, admission, sha256(&proof)) == 0, 82);
            ack_ipc(epoch, sequence);
            sequence += 1;
        } else {
            ack_ipc(epoch, sequence);
            sequence += 1;
            let (message, len) = receive(epoch, sequence);
            let work = &message[40..len];
            check(
                work.len() == 176
                    && &work[..8] == b"CYXFSYNC"
                    && get(work, 8) == admission
                    && terminal(&work[48..], expected.id)
                    && get(&work[48..], 64) == 0,
                83,
            );
            let proof: [u8; 32] = work[16..48].try_into().unwrap();
            check(complete(endpoint, admission, proof) == 0, 84);
            ack_ipc(epoch, sequence);
            sequence += 1;
        }
    }
    if epoch != WRITE_BOOT {
        let (message, len) = receive(epoch, sequence);
        let work = &message[40..len];
        let request = empty_read_request();
        check(
            work.len() == 80
                && work[..24] == request[..24]
                && work[32..44] == request[32..44]
                && work[44..48] == [0; 4]
                && [get(work, 48), get(work, 56), get(work, 64), get(work, 72)]
                    == [3, 1, 1, generation],
            87,
        );
        let (admission, operation) = admit(
            epoch,
            endpoint,
            work,
            &request,
            u64::from(READ),
            4,
            COLD.len() as u64 + 1,
            [0; 32],
        );
        let mut reply = [0; 128];
        put(&mut reply, 0, REPLY);
        put(&mut reply, 8, 4);
        put(&mut reply, 16, generation);
        put(&mut reply, 72, 1);
        const TAG: &[u8] = b"CYX/FILE-READ-EFFECT/v1";
        let mut proof = [0; TAG.len() + 24 + 64];
        proof[..TAG.len()].copy_from_slice(TAG);
        for (i, value) in [epoch, generation, admission].into_iter().enumerate() {
            put(&mut proof, TAG.len() + i * 8, value);
        }
        proof[TAG.len() + 24..TAG.len() + 56].copy_from_slice(&operation);
        proof[TAG.len() + 56..].copy_from_slice(&sha256(&reply));
        check(complete(endpoint, admission, sha256(&proof)) == 0, 88);
        ack_ipc(epoch, sequence);
    }
    sleep_until(clock() + 200_000_000);
    exit(0)
}
