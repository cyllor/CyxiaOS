//! Two-boot verification of the signed ordinary FILE owner.

use super::{
    call, check, clock, exit, file_header,
    file_owner_write_transport::{ack_ipc, admit, complete, receipt_key, receive},
    get, put, sha256, sleep_until,
};

const DATA: &[u8; 8] = b"G1 write";
#[cfg(not(cyxia_fixture_unified_write))]
const LOGICAL_BYTES: &[u8] = b"G1 writeckpoint bytes\n";
#[cfg(cyxia_fixture_unified_write)]
const LOGICAL_BYTES: &[u8] = b"G1 writed historical bytes\n";
const WRITE_BOOT: u64 = match option_env!("CYXIA_FIXTURE_WRITE_BOOT") {
    Some(raw) => match u64::from_str_radix(raw, 10) {
        Ok(epoch) => epoch,
        Err(_) => panic!("invalid file fixture write epoch"),
    },
    None if cfg!(cyxia_fixture_unified_write) => 2,
    None => 1,
};
const RECEIPT_ID: u64 = (1 << 56) | 1;
const RETRY: i64 = -13;
const BLOCK_BYTES: usize = 4096;
const WRITE_OFFSET: usize = if cfg!(cyxia_fixture_general_write) {
    BLOCK_BYTES - 4
} else {
    0
};
const RESULT_SIZE: usize = if cfg!(cyxia_fixture_general_write) {
    WRITE_OFFSET + DATA.len()
} else {
    LOGICAL_BYTES.len()
};
const BASE_HISTORY: &[u8] = b"preserved historical bytes\n";

fn write_request() -> [u8; 52] {
    let mut write = [0; 52];
    file_header(&mut write, 4, 1);
    put(&mut write, 32, WRITE_OFFSET as u64);
    write[40..44].copy_from_slice(&8u32.to_le_bytes());
    write[44..].copy_from_slice(DATA);
    write
}

#[cfg(cyxia_fixture_restore_reissue)]
pub(super) fn after_restore(epoch: u64, endpoint: u64, startup: *const u64, old: u64) -> u64 {
    let write = write_request();
    let mut reply = [0xa5; 128];
    if epoch != WRITE_BOOT {
        check(
            call(endpoint, old, &write, &mut reply) == RETRY && reply == [0xa5; 128],
            56,
        );
        return old;
    }
    loop {
        let result = call(endpoint, old, &write, &mut reply);
        check(
            matches!(result, -1 | -4 | RETRY) && reply == [0xa5; 128],
            53,
        );
        // The kernel can refresh this reserved startup word while the same
        // authenticated client is stopped in the FILE entry.
        let cap = unsafe { startup.add(2).read_volatile() };
        if cap != old {
            check(cap != 0 && result == -4, 54);
            check(
                call(endpoint, old, &write, &mut reply) == -1 && reply == [0xa5; 128],
                55,
            );
            return cap;
        }
        sleep_until(clock() + 1_000_000);
    }
}

fn retry(endpoint: u64, cap: u64, request: &[u8], reply: &mut [u8]) -> i64 {
    loop {
        let code = call(endpoint, cap, request, reply);
        if code != RETRY {
            return code;
        }
        sleep_until(clock() + 1_000_000);
    }
}

fn retire_volatile(epoch: u64, endpoint: u64, id: u64, reply: &[u8]) {
    let mut ack = [0; 88];
    file_header(&mut ack, 15, id);
    put(&mut ack, 32, epoch);
    put(&mut ack, 40, get(reply, 16));
    put(&mut ack, 48, id);
    ack[56..].copy_from_slice(&reply[80..112]);
    check(retry(endpoint, 0, &ack, &mut [0; 128]) == 0, 40);
}

fn first_boot(epoch: u64, endpoint: u64, cap: u64) {
    let write = write_request();
    let mut ack = [0; 128];
    check(call(endpoint, cap ^ 1, &write, &mut ack) != 0, 41);
    check(
        call(endpoint, cap ^ (1 << 16), &write, &mut ack) != 0 && ack == [0; 128],
        52,
    );
    check(retry(endpoint, cap, &write, &mut ack) == 0, 42);
    check(
        get(&ack, 8) == 1
            && get(&ack, 120) == 1
            && ack[24..26] == [0; 2]
            && ack[40..64] == [0; 24]
            && get(&ack, 112) == 0,
        43,
    );
    retire_volatile(epoch, endpoint, 1, &ack);

    let mut alloc = [0; 48];
    file_header(&mut alloc, 10, 0);
    put(&mut alloc, 40, 1);
    let mut ticket = [0; 184];
    check(retry(endpoint, 0, &alloc, &mut ticket) == 0, 44);
    check(
        get(&ticket, 8) == RECEIPT_ID && ticket[128..] == receipt_key(WRITE_BOOT, 1),
        45,
    );

    let mut fsync = [0; 40];
    file_header(&mut fsync, 5, RECEIPT_ID);
    put(&mut fsync, 32, 2);
    check(call(endpoint, cap, &fsync, &mut ack) == -4, 46);
    put(&mut fsync, 32, 1);
    check(retry(endpoint, cap, &fsync, &mut ack) == 0, 47);
    check_terminal(&ack);
    verify_query(endpoint);
}

fn check_terminal(reply: &[u8]) {
    let digest = if cfg!(cyxia_fixture_general_write) {
        const TAG: &[u8] = b"CYX/FILE-FSYNC-DIRTY/v1";
        let mut image = [0; TAG.len() + 16 + 2 * (4 + BLOCK_BYTES)];
        image[..TAG.len()].copy_from_slice(TAG);
        put(&mut image, TAG.len(), BASE_HISTORY.len() as u64);
        put(&mut image, TAG.len() + 8, RESULT_SIZE as u64);
        let first = TAG.len() + 16 + 4;
        let second = first + BLOCK_BYTES + 4;
        image[first..first + BASE_HISTORY.len()].copy_from_slice(BASE_HISTORY);
        image[first + WRITE_OFFSET..first + BLOCK_BYTES].copy_from_slice(&DATA[..4]);
        image[second - 4..second].copy_from_slice(&1u32.to_le_bytes());
        image[second..second + 4].copy_from_slice(&DATA[4..]);
        sha256(&image)
    } else {
        let mut page = [0; BLOCK_BYTES];
        page[..LOGICAL_BYTES.len()].copy_from_slice(LOGICAL_BYTES);
        sha256(&page)
    };
    check(
        get(reply, 8) == RECEIPT_ID
            && reply[24..26] == [3, 0]
            && reply[28..32] == [0; 4]
            && reply[32..36] == (RESULT_SIZE as u32).to_le_bytes()
            && get(reply, 40) > 0
            && get(reply, 48) > 0
            && get(reply, 56) > 0
            && get(reply, 112) == RECEIPT_ID
            && get(reply, 120) == 1
            && reply[80..112] == digest,
        48,
    );
}

fn verify_query(endpoint: u64) {
    let mut query = [0; 88];
    file_header(&mut query, 11, RECEIPT_ID);
    query[32..].copy_from_slice(&receipt_key(WRITE_BOOT, 1));
    let mut reply = [0; 128];
    check(retry(endpoint, 0, &query, &mut reply) == 0, 50);
    check_terminal(&reply);
}

pub(super) fn reader(epoch: u64, endpoint: u64, cap: u64) -> ! {
    if epoch < WRITE_BOOT {
        super::idle();
    }
    if epoch == WRITE_BOOT {
        if cfg!(cyxia_fixture_online_gc) {
            // Leave one trusted 60s age quantum and time for all three
            // checkpoints to finish before the first new write.
            sleep_until(clock() + 100_000_000_000);
        }
        first_boot(epoch, endpoint, cap);
    } else {
        if cfg!(cyxia_fixture_online_gc) {
            let mut reply = [0xa5; 128];
            check(
                call(endpoint, cap, &write_request(), &mut reply) == RETRY && reply == [0xa5; 128],
                57,
            );
        }
        verify_query(endpoint);
        let mut read = [0; 44];
        file_header(&mut read, 3, 1);
        put(&mut read, 32, WRITE_OFFSET as u64);
        read[40..44].copy_from_slice(&8u32.to_le_bytes());
        let mut reply = [0; 136];
        check(
            retry(endpoint, cap, &read, &mut reply) == 0 && &reply[128..] == DATA,
            51,
        );
        retire_volatile(epoch, endpoint, 1, &reply);
    }
    super::idle();
}

fn volatile(epoch: u64, generation: u64, endpoint: u64, write: bool) {
    let (message, len) = receive(epoch, 1);
    let work = &message[40..len];
    let op = if write { 4 } else { 3 };
    check(
        work[8..10] == [op, 0] && get(work, 72) == generation && work[80..88] == *DATA,
        63,
    );
    let mut original = [0; 52];
    original[..44].copy_from_slice(&work[..44]);
    original[24..32].fill(0);
    let (domain, original_len, reply_len, frozen, rights): (&[u8], _, _, _, _) = if write {
        original[44..].copy_from_slice(DATA);
        (b"CYX/FILE-WRITE-EFFECT/v1", 52, 128, sha256(DATA), 1 << 9)
    } else {
        (b"CYX/FILE-READ-EFFECT/v1", 44, 136, [0; 32], 1 << 8)
    };
    let (admission, operation) = admit(
        epoch,
        endpoint,
        work,
        &original[..original_len],
        rights,
        1,
        1,
        frozen,
    );
    let mut reply = [0; 136];
    put(&mut reply, 0, 0x0080_0003_4359_4652);
    put(&mut reply, 8, 1);
    put(&mut reply, 16, generation);
    put(&mut reply, 72, get(work, 56));
    if write {
        put(&mut reply, 120, get(work, 88));
    } else {
        reply[36..40].copy_from_slice(&8u32.to_le_bytes());
        reply[128..].copy_from_slice(DATA);
    }
    let mut material = [0; 112];
    let length = domain.len();
    material[..length].copy_from_slice(domain);
    put(&mut material, length, epoch);
    put(&mut material, length + 8, generation);
    put(&mut material, length + 16, admission);
    material[length + 24..length + 56].copy_from_slice(&operation);
    material[length + 56..length + 88].copy_from_slice(&sha256(&reply[..reply_len]));
    check(
        complete(endpoint, admission, sha256(&material[..length + 88])) == 0,
        64,
    );
    ack_ipc(epoch, 1);
}

pub(super) fn service(epoch: u64, generation: u64, endpoint: u64) -> ! {
    if epoch < WRITE_BOOT {
        super::idle();
    }
    if cfg!(cyxia_fixture_online_gc) && epoch == WRITE_BOOT {
        sleep_until(clock() + 100_000_000_000);
    }
    volatile(epoch, generation, endpoint, epoch == WRITE_BOOT);
    if epoch == WRITE_BOOT {
        let (message, len) = receive(epoch, 2);
        let work = &message[40..len];
        check(
            work[8..10] == [5, 0] && get(work, 16) == RECEIPT_ID && get(work, 32) == 1,
            65,
        );
        let mut original = [0; 40];
        original.copy_from_slice(&work[..40]);
        original[24..32].fill(0);
        let mut frozen = [0; 32];
        frozen.copy_from_slice(&work[80..112]);
        let (admission, _) = admit(epoch, endpoint, work, &original, 1 << 13, 1, 2, frozen);
        check(complete(endpoint, admission, [1; 32]) == RETRY, 66);
        ack_ipc(epoch, 2);

        let (message, len) = receive(epoch, 3);
        let work = &message[40..len];
        check(&work[..8] == b"CYXFSYNC" && get(work, 8) == admission, 67);
        check_terminal(&work[48..]);
        let mut digest = [0; 32];
        digest.copy_from_slice(&work[16..48]);
        check(complete(endpoint, admission, [1; 32]) != 0, 68);
        check(complete(endpoint, admission, digest) == 0, 69);
        ack_ipc(epoch, 3);
    }
    sleep_until(clock() + 200_000_000);
    exit(0);
}
