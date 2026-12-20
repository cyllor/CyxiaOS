#![no_std]
#![no_main]
//! External signed controller and publisher probes for the native D01 path.
//! The guest writes only its private evidence page. EL1 revalidates all inputs.

use core::{arch::asm, ptr::addr_of_mut};

mod audit_hash;

#[cfg(control_role = "2")]
const ROLE: u8 = 2;
#[cfg(control_role = "8")]
const ROLE: u8 = 8;
#[cfg(control_role = "2")]
const E_AUTH: i64 = -1;
const E_STALE: i64 = -4;
const E_CONFLICT: i64 = -5;
#[cfg(control_role = "8")]
const E_TIMEOUT: i64 = -6;
const E_EXPIRED: i64 = -7;
const E_BUSY: i64 = -10;
const E_AGAIN: i64 = -13;
// Scoped builds pin both signed roles to the same exact group. The kernel
// independently requires that ID in both RuleProfile and the task grant.
#[cfg(all(control_spawn_tokens, not(control_task_scope)))]
compile_error!("SpawnTokens requires an explicit task group");
#[cfg(control_task_scope)]
const TARGET: u64 = {
    let digits = env!("CYX_CONTROL_GROUP_ID").as_bytes();
    let mut id = 0u64;
    let mut i = 0;
    while i < digits.len() {
        assert!(digits[i].is_ascii_digit());
        id = id * 10 + (digits[i] - b'0') as u64;
        assert!(id <= u32::MAX as u64);
        i += 1;
    }
    assert!(id > 0x120);
    id
};
#[cfg(not(control_task_scope))]
const TARGET: u64 = 0x100;
const DOMAIN: u16 = if cfg!(control_spawn_tokens) { 2 } else { 1 };
const RECORD_BYTES: usize = 256;
const PLAN_BYTES: usize = 212;
const WINDOW_NS: u64 = 100_000_000;
#[cfg(control_role = "8")]
// The ControlRPC v1 MAX_WAIT_NS. Only the initial read-only handshake uses
// this transport allowance. Decisions still expire after their sample window.
const CONTROL_RPC_V1_MAX_WAIT_NS: u64 = 500_000_000;
const MAGIC: u64 = 0x4359_5853_434f_4e00 | ROLE as u64;
const PROBE_WORDS: usize = if cfg!(sec_ps_recovery) { 12 } else { 8 };
const VALUE: u16 = if cfg!(control_spawn_tokens) { 1 } else { 2 };
const SELECTED: u16 = VALUE - 1;
const RETRY_LIMIT: u64 = if cfg!(sec_ps_recovery) { 80 } else { 20 };

#[used]
#[unsafe(link_section = ".rodata.role")]
static NOTE: [u8; 8] = [b'C', b'Y', b'R', b'3', ROLE, 3, 0, 0];

#[used]
#[unsafe(link_section = ".role_probe")]
static mut PROBE: [u64; PROBE_WORDS] = [0; PROBE_WORDS];

fn observe(slot: usize, value: u64) {
    // SAFETY: Only this EL0 thread writes the in-bounds diagnostic slots.
    unsafe {
        addr_of_mut!(PROBE)
            .cast::<u64>()
            .add(slot)
            .write_volatile(value)
    };
}

#[inline(always)]
fn svc(no: u64, args: [u64; 6]) -> i64 {
    let [mut x0, x1, x2, x3, x4, x5] = args;
    // SAFETY: ABI3 retains x1–x30. The stack holding user buffers remains
    // stable during the call. The assembly has a memory clobber.
    unsafe {
        asm!("svc #0", inlateout("x0") x0, in("x1") x1, in("x2") x2,
             in("x3") x3, in("x4") x4, in("x5") x5, in("x8") no, options(nostack));
    }
    x0 as i64
}

fn check(value: bool, code: u64) {
    if !value {
        observe(7, code);
        svc(1, [code, 0, 0, 0, 0, 0]);
        loop {
            core::hint::spin_loop();
        }
    }
}

fn yield_now() {
    check(svc(2, [0; 6]) == 0, 3);
}

#[cfg(any(control_role = "8", sec_ps_recovery))]
fn clock() -> u64 {
    let now = svc(4, [0; 6]);
    check(now > 0, 4);
    now as u64
}

fn get64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn get16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn put<const N: usize>(bytes: &mut [u8], at: usize, value: [u8; N]) {
    bytes[at..at + N].copy_from_slice(&value);
}

fn service(cap: u64, input: &[u8], output: &mut [u8]) -> i64 {
    svc(
        0x50,
        [
            cap,
            input.as_ptr() as u64,
            input.len() as u64,
            0,
            output.as_mut_ptr() as u64,
            output.len() as u64,
        ],
    )
}

fn publish(wire: &[u8; PLAN_BYTES], record: &[u8; RECORD_BYTES]) -> i64 {
    svc(
        0x41,
        [
            wire.as_ptr() as u64,
            PLAN_BYTES as u64,
            record.as_ptr() as u64,
            1,
            0,
            0,
        ],
    )
}

fn plan_key(boot: u64, seq: u64) -> [u8; 24] {
    let mut key = [0; 24];
    for (at, v) in [(0, boot), (8, 1u64), (16, seq)] {
        put(&mut key, at, v.to_le_bytes());
    }
    key
}

fn query(key: &[u8; 24], reply: &mut [u8; 64]) -> i64 {
    svc(
        0x42,
        [key.as_ptr() as u64, 24, reply.as_mut_ptr() as u64, 64, 0, 0],
    )
}

fn plan_template(record: &[u8; RECORD_BYTES], base: u64) -> [u8; PLAN_BYTES] {
    let mut wire = [0; PLAN_BYTES];
    put(&mut wire, 0, 0x4359_4c31u32.to_le_bytes());
    put(&mut wire, 4, 2u16.to_le_bytes());
    put(&mut wire, 6, 64u16.to_le_bytes());
    put(&mut wire, 8, (PLAN_BYTES as u32).to_le_bytes());
    put(&mut wire, 12, 1u16.to_le_bytes());
    put(&mut wire, 24, base.to_le_bytes());
    put(&mut wire, 64, 0x4359_5031u32.to_le_bytes());
    put(&mut wire, 68, 2u16.to_le_bytes());
    put(&mut wire, 70, 144u16.to_le_bytes());
    put(&mut wire, 72, DOMAIN.to_le_bytes());
    put(&mut wire, 74, 1u16.to_le_bytes());
    put(&mut wire, 76, 4u32.to_le_bytes());
    // Controller epoch, target and boot generation are fixed for the round.
    wire[40..48].copy_from_slice(&record[16..24]);
    wire[80..88].copy_from_slice(&record[16..24]);
    wire[104..120].copy_from_slice(&record[48..64]);
    put(&mut wire, 208, SELECTED.to_le_bytes());
    put(&mut wire, 210, VALUE.to_le_bytes());
    wire
}

fn complete_plan(wire: &mut [u8; PLAN_BYTES], record: &[u8; RECORD_BYTES], sampled: u64) {
    wire[16..24].copy_from_slice(&record[32..40]);
    wire[48..56].copy_from_slice(&record[40..48]);
    put(wire, 56, (sampled + 10_000_000_000).to_le_bytes());
    wire[88..96].copy_from_slice(&record[24..32]);
    wire[96..104].copy_from_slice(&record[40..48]);
    wire[120..136].copy_from_slice(&record[64..80]);
    wire[136..144].copy_from_slice(&record[144..152]);
    wire[176..208].copy_from_slice(&record[224..256]);
}

#[cfg(control_role = "2")]
const fn hex(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0; 32];
    let mut i = 0;
    while i < b.len() {
        let digit = match b[i] {
            b'0'..=b'9' => b[i] - b'0',
            b'a'..=b'f' => b[i] - b'a' + 10,
            _ => panic!("expected a lowercase digest"),
        };
        out[i / 2] |= digit << if i % 2 == 0 { 4 } else { 0 };
        i += 1;
    }
    out
}

// The soft-float target requires aligned integer loads. Keep the same
// wire arrays and give their aligned scalar fields an aligned stack base.
#[cfg(any(control_role = "2", control_role = "8"))]
#[repr(align(8))]
struct Aligned<const N: usize>([u8; N]);

#[cfg(control_role = "2")]
fn candidate_preimage(base: u64) -> ([u8; 384], audit_hash::PreparedHash<384>) {
    const CONFIG: [u8; 32] = hex(env!("CYX_CONTROL_CATALOG_DIGEST_HEX"));
    let mut bytes = [0; 384];
    bytes[..31].copy_from_slice(b"CYX/REGISTERED-CANDIDATES/v0199");
    bytes[31..63].copy_from_slice(&CONFIG);
    // The scoped D02 startup rule tightens the fresh two-token limit to
    // one. A different live ordinal, usage or legal set changes the kernel
    // digest, so this template cannot authorize an intervening creation.
    let at = 328 + 4 * 9;
    bytes[at] = 1;
    bytes[at + 1] = u8::from(DOMAIN == 2 || base != 0);
    bytes[at + 9] = u8::from(DOMAIN == 2); // D02 used = Some(0)
    bytes[at + 18] = 1;
    bytes[at + 19] = 1;
    // The last block starts at byte 384 with the seven remaining zero
    // bytes of field 7, followed by the catalog at byte 391.
    let mut tail = [0; 29];
    let len = if DOMAIN == 2 {
        put(&mut tail, 7, 4u16.to_le_bytes());
        tail[9..].copy_from_slice(&[0, 0, 2, 1, 0, 1, 0, 2, 2, 0, 2, 0, 2, 4, 0, 3, 0, 2, 8, 0]);
        29
    } else if base == 0 {
        put(&mut tail, 7, 2u16.to_le_bytes());
        tail[9..19].copy_from_slice(&[0, 0, 2, 1, 0, 1, 0, 2, 2, 0]);
        19
    } else {
        // Recovery rounds occur after the one-window weight hold. Weight
        // 4 is now a legal adjacent candidate but outside this signed rule.
        put(&mut tail, 7, 3u16.to_le_bytes());
        tail[9..24].copy_from_slice(&[0, 0, 2, 1, 0, 1, 0, 2, 2, 0, 2, 0, 2, 4, 0]);
        24
    };
    // Byte 63 is the low byte of the SnapshotReply magic. The actual
    // response replaces it and the hash checks all 64 bytes before reuse.
    bytes[63] = 0x4e;
    let hash = audit_hash::PreparedHash::new(&bytes, &tail[..len]);
    (bytes, hash)
}

#[cfg(control_role = "2")]
fn candidate_digest(
    snapshot: &[u8; 264],
    bytes: &mut [u8; 384],
    hash: &audit_hash::PreparedHash<384>,
) -> [u8; 32] {
    // Replace the full row and all four dynamic domain fields on every
    // retry. Canonicalize the controller-only field in the preimage.
    bytes[63..327].copy_from_slice(snapshot);
    bytes[63 + 72 + 6 * 16 + 2..63 + 72 + 7 * 16].fill(0);
    for (field, raw) in snapshot[200..]
        .chunks_exact(16)
        .zip(bytes[328..364].chunks_exact_mut(9))
    {
        raw[0] = field[2];
        raw[1..].copy_from_slice(&field[8..]);
    }
    hash.digest(bytes)
}

#[cfg(control_role = "2")]
fn controller(cap: u64, boot: u64, base: u64) -> u64 {
    // Decode the signed build input at compile time. Prepare only
    // snapshot-independent bytes before ReadSnapshot starts the lease.
    const RULE_HASH: [u8; 32] = hex(env!("CYX_CONTROL_RULE_HASH_HEX"));
    let mut row = Aligned([0; 264]);
    let snapshot = &mut row.0;
    let mut decision = Aligned([0; RECORD_BYTES]);
    let record = &mut decision.0;
    put(record, 0, 0x4359_4431u32.to_le_bytes());
    put(record, 4, 3u16.to_le_bytes());
    put(record, 6, (RECORD_BYTES as u16).to_le_bytes());
    for (at, value) in [(8, boot), (16, 1), (48, TARGET), (56, boot), (80, 9)] {
        put(record, at, value.to_le_bytes());
    }
    put(record, 88, 1u32.to_le_bytes());
    for (at, v) in [
        (94, DOMAIN),
        (96, 1),
        (102, SELECTED),
        (104, u16::MAX),
        (156, SELECTED),
    ] {
        put(record, at, v.to_le_bytes());
    }
    put(record, 108, 3u32.to_le_bytes());
    put(record, 152, 3u32.to_le_bytes());
    put(record, 160, RULE_HASH);
    let (mut candidates, hash) = candidate_preimage(base);
    let mut wire = plan_template(record, base);
    let mut output = [0; 8];
    let mut retries = 0;
    let mut retired_seq = 0;
    'attempt: loop {
        let ret = svc(
            0x40,
            [
                cap,
                u64::from(DOMAIN),
                TARGET,
                snapshot.as_mut_ptr() as u64,
                264,
                0,
            ],
        );
        if matches!(ret, E_BUSY | E_AGAIN | E_STALE) {
            retries += 1;
            check(retries < RETRY_LIMIT, 10);
            yield_now();
            continue;
        }
        check(ret == 0, 11);
        let sampled = get64(snapshot, 56);
        check(
            get64(snapshot, 16) == boot
                && get64(snapshot, 40) == TARGET
                && get64(snapshot, 48) == boot
                && get16(snapshot, 64) == DOMAIN,
            12,
        );
        let seq = sampled / WINDOW_NS;
        if seq <= retired_seq {
            retries += 1;
            check(retries < RETRY_LIMIT, 13);
            yield_now();
            continue;
        }
        // Rebuild both sequence keys, evidence, deadline and hashes from
        // this accepted read. Nothing extends the previous sample's lease.
        for (at, value) in [
            (24, seq),
            (32, seq),
            (40, get64(snapshot, 8)),
            (64, get64(snapshot, 24)),
            (72, get64(snapshot, 32)),
            (144, sampled + WINDOW_NS),
        ] {
            put(record, at, value.to_le_bytes());
        }
        put(
            record,
            224,
            candidate_digest(snapshot, &mut candidates, &hash),
        );
        complete_plan(&mut wire, record, sampled);
        put(record, 192, audit_hash::sha256(&wire));
        let result = service(cap, record, &mut output);
        observe(5, result as u64);
        if matches!(result, E_BUSY | E_AGAIN | E_STALE | E_EXPIRED) {
            retries += 1;
            check(retries < RETRY_LIMIT, 13);
            // After an explicit freshness refusal on the first plan, the
            // next ReadSnapshot traps and stops the role in its own right.
            // Avoid an extra Yield trap before that independently paid read.
            // Keep backpressure and post-registration pacing unchanged.
            let first_refusal =
                base == 0 && retired_seq == 0 && matches!(result, E_STALE | E_EXPIRED);
            if !first_refusal {
                yield_now();
            }
            continue;
        }
        check(result == 0 && output == seq.to_le_bytes(), 14);
        observe(1, 3);
        observe(3, get64(snapshot, 8));
        observe(6, seq);
        // Make the remaining Decision credit available to the Publisher.
        yield_now();
        let key = plan_key(boot, seq);
        let mut reply = [0; 64];
        loop {
            let status = query(&key, &mut reply);
            if status == E_STALE {
                retired_seq = seq;
                retries += 1;
                check(retries < RETRY_LIMIT, 19);
                continue 'attempt;
            }
            check(status == 0, 20);
            let state = get16(&reply, 32);
            if state == 4 || (!cfg!(sec_ps_recovery) && matches!(state, 2..=3)) {
                break;
            }
            check(matches!(state, 1..=3), 35);
            yield_now();
        }
        break;
    }

    let mut stale = *record;
    put(&mut stale, 56, (boot + 1).to_le_bytes());
    check(service(cap, &stale, &mut output) == E_STALE, 15);
    check(publish(&wire, record) == E_AUTH, 16);
    let mut changed = *record;
    changed[192] ^= 1;
    check(service(cap, &changed, &mut output) == E_CONFLICT, 18);
    // Retry in a later window: accepting an already applied decision is a
    // read of the original immutable registration.
    yield_now();
    check(
        service(cap, record, &mut output) == 0 && output == record[24..32],
        17,
    );
    observe(1, 31);
    get64(record, 32)
}

#[cfg(control_role = "8")]
fn publisher(cap: u64, boot: u64, base: u64, seq: &mut u64) -> u64 {
    let mut retries = 0;
    let mut previous_miss = None;
    let mut current_miss = None;
    // Keep both wire buffers naturally aligned for the checked stack
    // copy and readback. Only the sequence, deadline and key vary across
    // lookups. Prepare the fixed part before taking the RPC clock.
    let mut input = Aligned([0; 72]);
    let mut output = Aligned([0; 304]);
    let request = &mut input.0;
    let response = &mut output.0;
    put(request, 0, 0x4359_4351u32.to_le_bytes());
    put(request, 4, 1u16.to_le_bytes());
    put(request, 6, 48u16.to_le_bytes());
    put(request, 8, 9u16.to_le_bytes());
    put(request, 12, 24u32.to_le_bytes());
    put(request, 32, 1u64.to_le_bytes());
    put(request, 48, boot.to_le_bytes());
    put(request, 56, 1u64.to_le_bytes());
    let (wire, record) = 'attempt: loop {
        let now = clock();
        let current = now / WINDOW_NS;
        // The previous window's lease expires first. A reply to a request
        // from an older window cannot consume either new lookup.
        let previous = current > 1 && previous_miss != Some(current);
        if !previous && current_miss == Some(current) {
            previous_miss = None;
            current_miss = None;
            yield_now();
            continue;
        }
        let decision_seq = current - u64::from(previous);
        let wait_ns = if *seq == 1 {
            CONTROL_RPC_V1_MAX_WAIT_NS
        } else {
            WINDOW_NS
        };
        for (at, value) in [
            (16, *seq),
            (24, *seq - 1),
            (40, now + wait_ns),
            (64, decision_seq),
        ] {
            put(request, at, value.to_le_bytes());
        }
        let result = service(cap, request, response);
        // A preempted Clock-to-DecisionRead may reach EL1 after the RPC
        // deadline. Timeout precedes ticket creation, so keep this RPC
        // sequence and obtain a fresh deadline and DecisionKey.
        if result == E_TIMEOUT {
            retries += 1;
            check(retries < RETRY_LIMIT, 21);
            yield_now();
            continue;
        }
        check(result == 0, 21);
        check(
            response[..4] == *b"RCYC"
                && response[4..12] == [1, 0, 48, 0, 9, 0, 1, 0]
                && get64(response, 16) == *seq
                && get64(response, 24) == 1
                && get64(response, 32) == 1
                && response[44..48] == [0; 4],
            22,
        );
        let raw_result = i32::from_le_bytes(response[12..16].try_into().unwrap()) as i64;
        let payload_len = u32::from_le_bytes(response[40..44].try_into().unwrap()) as usize;
        *seq += 1;
        if raw_result == E_STALE {
            check(payload_len == 0, 22);
            retries += 1;
            check(retries < RETRY_LIMIT, 23);
            // This retained Done reply is acknowledged by the next request.
            if previous {
                previous_miss = Some(current);
            } else {
                current_miss = Some(current);
            }
            continue;
        }
        check(raw_result == 0 && payload_len == RECORD_BYTES, 24);
        let record: [u8; RECORD_BYTES] = response[48..].try_into().unwrap();
        let expires = get64(&record, 144);
        check(
            get64(&record, 8) == boot
                && get64(&record, 16) == 1
                && get64(&record, 24) == decision_seq
                && get64(&record, 48) == TARGET
                && get64(&record, 56) == boot
                && get16(&record, 94) == DOMAIN
                && expires >= WINDOW_NS,
            24,
        );
        if expires <= now {
            retries += 1;
            check(retries < RETRY_LIMIT, 26);
            yield_now();
            continue;
        }
        let sampled = expires - WINDOW_NS;
        let mut wire = plan_template(&record, base);
        complete_plan(&mut wire, &record, sampled);
        let mut attempts = 0;
        loop {
            let result = publish(&wire, &record);
            if matches!(result, E_BUSY | E_AGAIN) && attempts < 2 {
                attempts += 1;
                continue;
            }
            observe(5, result as u64);
            if matches!(result, E_STALE | E_EXPIRED | E_BUSY | E_AGAIN) {
                retries += 1;
                check(retries < RETRY_LIMIT, 26);
                yield_now();
                continue 'attempt;
            }
            check(result == 0, 26);
            break;
        }
        break (wire, record);
    };
    observe(1, 3);
    let plan_seq = get64(&record, 32);
    observe(6, plan_seq);
    check(audit_hash::sha256(&wire) == record[192..224], 25);
    let key = plan_key(boot, plan_seq);
    let mut reply = [0; 64];
    let until = clock() + 2_000_000_000;
    loop {
        check(query(&key, &mut reply) == 0, 27);
        let state = get16(&reply, 32);
        if state == 4 {
            check(
                reply[..24] == key
                    && get64(&reply, 24) == base + 1
                    && reply[36..40] == [0; 4]
                    && get16(&reply, 40) == 1
                    && get16(&reply, 42) == 1,
                28,
            );
            observe(3, get64(&reply, 24));
            observe(4, u64::from(state));
            break;
        }
        check(matches!(state, 2 | 3) && clock() < until, 29);
        yield_now();
    }
    check(publish(&wire, &record) == 0, 30);
    let mut forged = wire;
    put(&mut forged, 210, (3 - VALUE).to_le_bytes());
    check(publish(&forged, &record) == E_CONFLICT, 31);
    let mut stale = key;
    put(
        &mut stale,
        0,
        if boot > 1 { boot - 1 } else { boot + 1 }.to_le_bytes(),
    );
    check(query(&stale, &mut reply) == E_STALE, 32);
    put(&mut stale, 0, boot.to_le_bytes());
    put(&mut stale, 8, 2u64.to_le_bytes());
    check(query(&stale, &mut reply) == E_STALE, 33);
    check(
        query(&key, &mut reply) == 0 && get64(&reply, 24) == base + 1,
        34,
    );
    observe(1, 63);
    plan_seq
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(args: u64, len: u64) -> ! {
    check(
        args != 0 && args.is_multiple_of(16) && matches!(len, 24 | 32),
        1,
    );
    // SAFETY: Exact aligned boot argument span in the role's private stack.
    let cap = unsafe { (args as *const u64).read_volatile() };
    let boot = cap >> 16;
    check(
        boot != 0 && cap & 0xffff == if ROLE == 2 { 0xc002 } else { 0xc003 },
        2,
    );
    observe(0, MAGIC);
    observe(2, boot);
    #[cfg(control_role = "8")]
    let mut rpc_seq = 1;
    #[cfg(sec_ps_recovery)]
    {
        let start = clock();
        for (round, delay) in [0, 2_200_000_000, 5_300_000_000, 10_400_000_000]
            .into_iter()
            .enumerate()
        {
            while clock() - start < delay {
                yield_now();
            }
            #[cfg(control_role = "2")]
            let plan = controller(cap, boot, round as u64);
            #[cfg(control_role = "8")]
            let plan = publisher(cap, boot, round as u64, &mut rpc_seq);
            observe(8 + round, plan);
        }
    }
    #[cfg(all(control_role = "2", not(sec_ps_recovery)))]
    controller(cap, boot, 0);
    #[cfg(all(control_role = "8", not(sec_ps_recovery)))]
    publisher(cap, boot, 0, &mut rpc_seq);
    loop {
        yield_now();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    check(false, 255);
    loop {
        core::hint::spin_loop();
    }
}
