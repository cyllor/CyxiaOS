//! Signed role 11 workload for the joint native budget fixture.

use core::ptr::addr_of_mut;

use super::{stop, svc};

#[path = "audit_hash.rs"]
mod audit_hash;

const MAGIC: u64 = 0x4359_584a_4155_4431;
const RECORDS: u64 = 8;
const HEADER_WORDS: usize = 16;
const ROW_WORDS: usize = 20;
const WINDOW_NS: u64 = 100_000_000;
const LEASE_NS: u64 = 400_000_000;
const TIMEOUT_NS: u64 = 8_000_000_000;
const READ: u16 = 1;
const ACK: u16 = 2;
const TRANSPORT_ACK: u16 = 12;

#[used]
#[unsafe(link_section = ".role_probe")]
static mut PROBE: [u64; HEADER_WORDS + ROW_WORDS * RECORDS as usize] =
    [0; HEADER_WORDS + ROW_WORDS * RECORDS as usize];

fn word(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}

fn put(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn observe(at: usize, value: u64) {
    // SAFETY: The fixture owns its probe page and passes in-bounds indices.
    unsafe {
        addr_of_mut!(PROBE)
            .cast::<u64>()
            .add(at)
            .write_volatile(value)
    };
}

fn check(condition: bool, code: u64) {
    if !condition {
        observe(15, code);
        stop(code);
    }
}

fn clock() -> u64 {
    let now = svc(4, [0; 6]);
    check(now > 0, 41);
    now as u64
}

fn call(cap: u64, request: &[u8], reply: &mut [u8]) -> i64 {
    svc(
        0x50,
        [
            cap,
            request.as_ptr() as u64,
            request.len() as u64,
            0,
            reply.as_mut_ptr() as u64,
            reply.len() as u64,
        ],
    )
}

fn request(op: u16, generation: u64, seq: u64, after: u64) -> [u8; 96] {
    let mut raw = [0; 96];
    raw[..8].copy_from_slice(&[0x51, 0x43, 0x59, 0x43, 1, 0, 48, 0]);
    raw[8..10].copy_from_slice(&op.to_le_bytes());
    let (payload, transport_ack) = match op {
        READ => (16u32, seq - 1),
        ACK => (48, seq - 1),
        _ => (0, seq),
    };
    raw[12..16].copy_from_slice(&payload.to_le_bytes());
    put(&mut raw, 16, seq);
    put(&mut raw, 24, transport_ack);
    put(&mut raw, 32, generation);
    put(&mut raw, 40, clock().saturating_add(LEASE_NS));
    put(&mut raw, 48, generation);
    put(&mut raw, 56, after);
    raw
}

fn done(reply: &[u8], op: u16, generation: u64, seq: u64) -> bool {
    reply[..8] == [0x52, 0x43, 0x59, 0x43, 1, 0, 48, 0]
        && reply[8..10] == op.to_le_bytes()
        && reply[10..16] == [1, 0, 0, 0, 0, 0]
        && word(reply, 16) == seq
        && word(reply, 24) == generation
        && word(reply, 32) == generation
        && word(reply, 40) == (reply.len() - 48) as u64
}

pub(super) struct Consumer {
    cap: u64,
    generation: u64,
    end: u64,
    first_read: u64,
    first_digest: [u8; 32],
}

impl Consumer {
    fn transact(&self, request: &mut [u8], output: &mut [u8]) -> u64 {
        let mut deferred = 0;
        loop {
            let result = call(self.cap, request, output);
            if result == 0 {
                return deferred;
            }
            match result {
                -13 => {
                    deferred += 1;
                    check(deferred <= TIMEOUT_NS / WINDOW_NS, 42);
                }
                -6 => {
                    // Only unadmitted requests can expire. Keep admitted ACK bytes exact.
                    let now = clock();
                    check(now < self.end, 42);
                    put(request, 40, now.saturating_add(LEASE_NS));
                }
                _ => check(false, 42),
            }
            svc(2, [0; 6]);
        }
    }

    fn read(&self, audit_seq: u64) -> (u64, [u8; 32]) {
        let rpc_seq = audit_seq * 2 - 1;
        let mut read = request(READ, self.generation, rpc_seq, audit_seq - 1);
        let mut reply = [0xa5; 192];
        self.transact(&mut read[..64], &mut reply);
        let record: &[u8; 128] = reply[64..].try_into().unwrap();
        let digest = audit_hash::record_digest(record);
        check(
            done(&reply, READ, self.generation, rpc_seq)
                && reply[48..56] == [1, 0, 0, 0, 0, 0, 0, 0]
                && word(&reply, 56) == audit_seq
                && record[..8] == [0x55, 0x41, 0x59, 0x43, 2, 0, 128, 0]
                && word(record, 8).checked_add(1) == Some(self.cap >> 16)
                && word(record, 16) == audit_seq
                && record[96..] == digest,
            43,
        );
        let returned = clock();
        let row = HEADER_WORDS + (audit_seq as usize - 1) * ROW_WORDS;
        for (index, chunk) in record.chunks_exact(8).enumerate() {
            observe(row + 4 + index, word(chunk, 0));
        }
        observe(row, returned);
        observe(10, audit_seq);
        (returned, digest)
    }

    pub(super) fn open_requested(&self) {
        observe(7, clock());
    }

    pub(super) fn opened(&self) {
        observe(8, clock());
        observe(4, 2);
    }

    pub(super) fn finish(self) -> ! {
        // By now OPEN has settled. Keep all eight records until at least
        // one full aligned window has elapsed since the verified READ.
        let hold = (self.first_read / WINDOW_NS + 2) * WINDOW_NS;
        while clock() < hold {
            svc(2, [0; 6]);
        }
        observe(4, 3);
        for audit_seq in 1..=RECORDS {
            let digest = if audit_seq == 1 {
                self.first_digest
            } else {
                self.read(audit_seq).1
            };
            let rpc_seq = audit_seq * 2;
            let mut ack = request(ACK, self.generation, rpc_seq, audit_seq);
            ack[64..].copy_from_slice(&digest);
            let mut reply = [0xa5; 48];
            let row = HEADER_WORDS + (audit_seq as usize - 1) * ROW_WORDS;
            observe(row + 1, word(&ack, 40) - LEASE_NS);
            let deferred = self.transact(&mut ack, &mut reply);
            check(
                done(&reply, ACK, self.generation, rpc_seq) && deferred > 0,
                44,
            );
            observe(row + 2, clock());
            observe(row + 3, deferred);
            observe(11, audit_seq);
        }
        let rpc_seq = RECORDS * 2 + 1;
        let mut empty = request(READ, self.generation, rpc_seq, RECORDS);
        let mut reply = [0xa5; 192];
        self.transact(&mut empty[..64], &mut reply);
        check(
            done(&reply, READ, self.generation, rpc_seq) && reply[48..] == [0; 144],
            45,
        );
        let mut ack = request(TRANSPORT_ACK, self.generation, rpc_seq, 0);
        let mut reply = [0xa5; 48];
        self.transact(&mut ack[..48], &mut reply);
        check(done(&reply, TRANSPORT_ACK, self.generation, rpc_seq), 46);
        observe(9, clock());

        // The verifier needs a complete cohort after entry. The load
        // profile's orderly exit seals the kernel trace at the actual stop.
        let cutoff = (self.first_read / WINDOW_NS + 10) * WINDOW_NS;
        while clock() < cutoff {
            svc(2, [0; 6]);
        }
        observe(14, clock());
        observe(4, 4);
        stop(0)
    }
}

pub(super) fn begin(cap: u64, generation: u64) -> Consumer {
    check(
        cap & 0xffff == 0xc007 && cap >> 16 == 2 && generation != 0,
        47,
    );
    let start = clock();
    observe(0, MAGIC);
    observe(1, cap >> 16);
    observe(2, generation);
    observe(3, cap);
    observe(4, 1);
    observe(5, start);
    let mut consumer = Consumer {
        cap,
        generation,
        end: start.saturating_add(TIMEOUT_NS),
        first_read: 0,
        first_digest: [0; 32],
    };
    let mut out = [0xa5; 192];
    let read = request(READ, generation, 1, 0);
    let denied = call(cap ^ 1, &read[..64], &mut out);
    observe(12, denied as u64);
    check(denied == -1 && out == [0xa5; 192], 48);
    let stale = request(READ, generation.saturating_add(1), 1, 0);
    let denied = call(cap, &stale[..64], &mut out);
    observe(13, denied as u64);
    check(denied == -4 && out == [0xa5; 192], 49);
    (consumer.first_read, consumer.first_digest) = consumer.read(1);
    observe(6, consumer.first_read);
    consumer
}
