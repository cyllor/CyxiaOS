"""Exercise the signed EL0 controller against independently encoded D01 and D02 rows.

Only the syscall boundary is simulated. These tests check the exact registered
bytes on each fresh observation and the refusal paths, not native timing.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

ROLE = Path(__file__).resolve().parents[2] / "user/v0199-control"
RULE = hashlib.sha256(b"test rule profile").digest()
CONFIG = hashlib.sha256(b"test catalog").digest()


def vector(index, base, domain=1, target=256, *, first_boot_rule=None):
    boot, seq, snapshot_seq = 7, 200 + index, 42 + index
    sampled = seq * 100_000_000 + 55_000_000
    expires = sampled + 100_000_000
    ledger, cores = 90 + index, 100 + index
    if first_boot_rule is not None:
        snapshot_seq, ledger, cores = 1, boot, boot
    selected = 0 if domain == 2 else 1
    snapshot = bytearray(struct.pack(
        "<IHH7QHHI", 0x4359534E, 3, 72, snapshot_seq, boot, ledger, cores,
        target, boot, sampled, domain, 12, 0))
    fields = [None] * 6 + [35 + index, None, index, index if index % 2 else None,
                           1234 + index, 17 + index]
    if domain == 2:
        fields[8:] = [None, index + 1, None, 0]
    for field, value in enumerate(fields, 16):
        snapshot.extend(struct.pack("<HB5xQ", field, value is not None, value or 0))
    canonical = snapshot.copy()
    canonical[170:184] = bytes(14)
    evidence = [1, 0, 1] if domain == 2 else [int(base != 0), None, 1]
    raw = b"".join(struct.pack("<BQ", v is not None, v or 0)
                   for v in fields[8:] + evidence)
    choices = (1, 2, 4) if base else (1, 2)
    if domain == 2:
        choices = (1, 2, 4, 8)
    catalog = struct.pack("<H", len(choices)) + b"".join(
        struct.pack("<HBH", i, 2, w) for i, w in enumerate(choices))
    candidates = hashlib.sha256(b"CYX/REGISTERED-CANDIDATES/v0199" + CONFIG
                                + canonical + b"\0" + raw + catalog).digest()
    wire = struct.pack("<IHHIH2x6Q", 0x43594C31, 2, 64, 212, 1, seq, base, 0, 1,
                       snapshot_seq, sampled + 10_000_000_000)
    wire += struct.pack("<IHHHHI8Q32x32sHH", 0x43595031, 2, 144, domain, 1, 4, 1, seq,
                        snapshot_seq, target, boot, ledger, cores, expires, candidates, selected, selected + 1)
    record = bytearray(256)
    struct.pack_into("<IHH10QI", record, 0, 0x43594431, 3, 256, boot, 1, seq, seq,
                     snapshot_seq, target, boot, ledger, cores, 9, 1)
    struct.pack_into("<HH4xHH2xI", record, 94, domain, 1, selected, 65535, 3)
    struct.pack_into("<QIH", record, 144, expires, 3, selected)
    digest = RULE if first_boot_rule is None else hashlib.sha256(first_boot_rule).digest()
    record[160:] = digest + hashlib.sha256(wire).digest() + candidates
    return list(snapshot), list(record), list(wire)


HOST = r"""
use std::cell::Cell;
thread_local! {
    static READS: Cell<usize> = Cell::new(0);
    static REGISTERS: Cell<usize> = Cell::new(0);
    static ALWAYS_STALE: Cell<bool> = Cell::new(false);
    static YIELDS: Cell<usize> = Cell::new(0);
    static BACKPRESSURE: Cell<bool> = Cell::new(false);
}
fn observe(_: usize, _: u64) {}
fn check(ok:bool, code:u64) { assert!(ok, "controller check {code}"); }
fn svc(no: u64, args: [u64; 6]) -> i64 {
    let i = READS.get();
    match no {
        0x40 => {
            assert_eq!((args[1], args[2], args[4]), (u64::from(DOMAIN), TARGET, 264));
            READS.set(i + 1);
            // The real controller supplies its live writable reply array.
            unsafe { (args[3] as *mut [u8; 264]).write(SNAPSHOTS[i]); }
            0
        }
        0x50 => {
            assert_eq!((args[2], args[3], args[5]), (256, 0, 8));
            REGISTERS.set(REGISTERS.get() + 1);
            // service() supplies its initialized record for this call.
            let record = unsafe { (args[1] as *const [u8; 256]).read() };
            let mut expected = RECORDS[i - 1];
            match REGISTERS.get() {
                4 if !ALWAYS_STALE.get() => expected[56] += 1,
                5 if !ALWAYS_STALE.get() => expected[192] ^= 1,
                _ => (),
            }
            assert_eq!(record, expected);
            if ALWAYS_STALE.get() { return E_STALE; }
            match REGISTERS.get() {
                1 if BACKPRESSURE.get() => E_BUSY,
                2 if BACKPRESSURE.get() => E_AGAIN,
                1 | 4 => E_STALE,
                2 => E_EXPIRED,
                3 | 6 => {
                    // service() has supplied the verified 8-byte output buffer.
                    unsafe { (args[4] as *mut [u8; 8]).write(record[24..32].try_into().unwrap()); }
                    0
                }
                5 => E_CONFLICT,
                _ => unreachable!(),
            }
        }
        0x41 => {
            assert_eq!((args[1], args[3], args[4], args[5]), (212, 1, 0, 0));
            // The denied submission still carries the final accepted pair.
            assert_eq!(unsafe { *(args[0] as *const [u8; 212]) }, WIRES[i - 1]);
            assert_eq!(unsafe { *(args[2] as *const [u8; 256]) }, RECORDS[i - 1]);
            E_AUTH
        }
        0x42 => {
            assert_eq!(args[3], 64);
            // query() supplies the initialized 64-byte reply array.
            unsafe { (args[2] as *mut [u8; 64]).as_mut().unwrap()[32] = 4; }
            0
        }
        2 => { YIELDS.set(YIELDS.get() + 1); 0 },
        _ => panic!("unexpected SVC {no}"),
    }
}

#[test]
fn reused_templates_rebuild_every_wire_byte_after_expiry() {
    for (base, range) in [(0, 0..20), (1, 20..23)] {
        let (mut prefix, hash) = candidate_preimage(base);
        let mut wire = plan_template(&RECORDS[range.start], base);
        for i in range {
            let row = &SNAPSHOTS[i];
            let digest = candidate_digest(row, &mut prefix, &hash);
            assert_eq!(digest, RECORDS[i][224..]);
            complete_plan(&mut wire, &RECORDS[i], get64(row, 56));
            assert_eq!(wire, WIRES[i]);
            assert_eq!(audit_hash::sha256(&wire), RECORDS[i][192..224]);
        }
    }
}

#[test]
fn prepared_hash_rechecks_all_first_block_bytes_and_never_mutates_state() {
    let mut data: [u8; 408] = std::array::from_fn(|i| i as u8);
    let prefix = |data: &[u8; 408]| -> [u8; 384] { data[..384].try_into().unwrap() };
    let hash = audit_hash::PreparedHash::new(&prefix(&data), &data[384..]);
    for i in 0..384 {
        data[i] ^= 1;
        assert_eq!(hash.digest(&prefix(&data)), audit_hash::sha256(&data));
        data[i] ^= 1;
    }
    assert_eq!(hash.digest(&prefix(&data)), audit_hash::sha256(&data));
}

#[test]
fn scalar_hash_matches_hashlib_at_padding_boundaries() {
    let bytes: [u8; 408] = std::array::from_fn(|i| i as u8);
    for (len, expected) in HASHES {
        assert_eq!(audit_hash::sha256(&bytes[..len]), expected, "len={len}");
    }
}

#[test]
fn cold_boot_and_recovery_rebuild_stale_rows_and_replay_the_accepted_record() {
    for (base, start) in [(0, 0), (1, 20)] {
        READS.set(start);
        REGISTERS.set(0);
        YIELDS.set(0);
        assert_eq!(controller(0x7c002, 7, base), 202);
        assert_eq!((READS.get(), REGISTERS.get()), (start + 3, 6));
        // The two mandatory yields remain after success. Recovery also
        // retains the yield on each of its two refused registrations.
        assert_eq!(YIELDS.get(), if base == 0 { 2 } else { 4 });
    }
}

#[test]
fn startup_backpressure_keeps_both_yields() {
    BACKPRESSURE.set(true);
    assert_eq!(controller(0x7c002, 7, 0), 202);
    assert_eq!((READS.get(), REGISTERS.get(), YIELDS.get()), (3, 6, 4));
}

#[test]
fn persistent_expiry_never_widens_the_retry_limit() {
    ALWAYS_STALE.set(true);
    let error = std::panic::catch_unwind(|| controller(0x7c002, 7, 0)).unwrap_err();
    assert_eq!(error.downcast_ref::<String>().unwrap(), "controller check 13");
    assert_eq!((READS.get(), REGISTERS.get(), YIELDS.get()), (20, 20, 0));
}
"""


def host_source(domain=1, target=256):
    src = (ROLE / "sec_s_control.rs").read_text()
    vectors = [vector(i, base, domain, target)
               for base, count in ((0, 20), (1, 3)) for i in range(count)]
    snapshots, records, wires = zip(*vectors)
    data = bytes(i % 256 for i in range(408))
    hashes = [(n, list(hashlib.sha256(data[:n]).digest()))
              for n in (0, 1, 55, 56, 63, 64, 65, 108, 119, 120, 127, 128, 212, 403, 408)]
    return "\n".join([
        "#![allow(dead_code)]",
        f'#[path={json.dumps(str(ROLE / "audit_hash.rs"))}] mod audit_hash;',
        f"const SNAPSHOTS:[[u8;264];{len(vectors)}]={list(snapshots)};",
        f"const RECORDS:[[u8;256];{len(vectors)}]={list(records)};",
        f"const WIRES:[[u8;212];{len(vectors)}]={list(wires)};",
        f"const HASHES:[(usize,[u8;32]);{len(hashes)}]={hashes};",
        src[src.index('#[cfg(control_role = "2")]'):src.index("#[used]")],
        src[src.index("fn yield_now()"):src.index('#[cfg(control_role = "8")]\nfn publisher(')],
        HOST,
    ])


class SignedControllerRecord(unittest.TestCase):
    def build(self, directory, rule, domain=1, target=256):
        source = directory / "controller.rs"
        source.write_text(host_source(domain, target))
        flags = ["--cfg", "control_task_scope"] if target != 256 else []
        if domain == 2:
            flags.extend(["--cfg", "control_spawn_tokens"])
        return subprocess.run(
            [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
             *flags, "--cfg", 'control_role="2"', str(source), "-o", str(directory / "test")],
            env=dict(os.environ, CYX_CONTROL_GROUP_ID=str(target), CYX_CONTROL_RULE_HASH_HEX=rule,
                     CYX_CONTROL_CATALOG_DIGEST_HEX=CONFIG.hex()),
            capture_output=True, text=True, timeout=60)

    def test_expiry_requires_a_fresh_record_and_digest(self):
        with tempfile.TemporaryDirectory(prefix="cyx-controller-") as work:
            root = Path(work)
            built = self.build(root, RULE.hex())
            self.assertEqual(built.returncode, 0, built.stderr)
            subprocess.run([str(root / "test")], check=True, timeout=20)

    def test_scoped_group_and_token_controller_use_distinct_approved_wires(self):
        with tempfile.TemporaryDirectory(prefix="cyx-scoped-controller-") as work:
            root = Path(work)
            for domain in (1, 2):
                with self.subTest(domain=domain):
                    built = self.build(root, RULE.hex(), domain, 0xd0201)
                    self.assertEqual(built.returncode, 0, built.stderr)
                    subprocess.run([str(root / "test")], check=True, timeout=20)
            for target in (0, 256, 2**32):
                with self.subTest(invalid=target):
                    built = self.build(root, RULE.hex(), 2, target)
                    self.assertNotEqual(built.returncode, 0)

    def test_invalid_rule_digest_is_rejected_before_boot(self):
        with tempfile.TemporaryDirectory(prefix="cyx-controller-") as work:
            built = self.build(Path(work), "x" * 64)
            self.assertNotEqual(built.returncode, 0)
            self.assertIn("expected a lowercase digest", built.stderr)


PUBLISHER = r"""
use std::cell::Cell;
thread_local! {
    static READS: Cell<usize> = Cell::new(0);
    static YIELDS: Cell<usize> = Cell::new(0);
}
fn observe(_:usize,_:u64) {}
fn check(ok:bool, code:u64) { assert!(ok, "publisher check {code}"); }
fn svc(number:u64, args:[u64;6]) -> i64 {
    let i = READS.get();
    match number {
        2 => { YIELDS.set(YIELDS.get()+1); 0 }
        4 => [19_999_000_000,20_060_000_000,20_061_000_000,20_062_000_000][i],
        0x50 => {
            assert_eq!((args[0],args[2],args[3],args[5]), (0x7c008,72,0,304));
            assert_eq!((args[1] | args[4]) & 7, 0);
            // Both spans belong to the actual running role's live stack.
            let wire = unsafe { &*(args[1] as *const [u8;72]) };
            let out = unsafe { &mut *(args[4] as *mut [u8;304]) };
            assert_eq!(&wire[..16], &[81,67,89,67,1,0,48,0,9,0,0,0,24,0,0,0]);
            let (id,deadline,key):(u64,u64,u64) =
                [(1,20499000000,198),(1,20560000000,199),(2,20161000000,200)][i];
            assert_eq!([16,24,32,40,48,56,64].map(|n|get64(wire,n)),
                       [id,id-1,1,deadline,7,1,key]);
            READS.set(i+1);
            if i == 0 { return E_TIMEOUT; }
            out[..48].fill(0);
            out[..12].copy_from_slice(&[82,67,89,67,1,0,48,0,9,0,1,0]);
            put(out,16,id.to_le_bytes());
            put(out,24,1u64.to_le_bytes());
            put(out,32,1u64.to_le_bytes());
            if i == 1 {
                put(out,12,(E_STALE as i32).to_le_bytes());
            } else {
                put(out,40,256u32.to_le_bytes());
                out[48..].copy_from_slice(&RECORD);
            }
            0
        }
        0x41 => {
            let wire = unsafe { &*(args[0] as *const [u8;212]) };
            assert_eq!(unsafe { *(args[2] as *const [u8;256]) }, RECORD);
            if get16(wire,210) != EXPECTED_VALUE { return E_CONFLICT; }
            assert_eq!(*wire, WIRE);
            assert_eq!(audit_hash::sha256(wire),RECORD[192..224]);
            0
        }
        0x42 => {
            let key = unsafe { &*(args[0] as *const [u8;24]) };
            if *key != plan_key(7,200) { return E_STALE; }
            let reply = unsafe { &mut *(args[2] as *mut [u8;64]) };
            reply[..24].copy_from_slice(key);
            put(reply,24,1u64.to_le_bytes());
            put(reply,32,4u16.to_le_bytes());
            put(reply,40,1u16.to_le_bytes());
            put(reply,42,1u16.to_le_bytes());
            0
        }
        _ => panic!("unexpected SVC {number}"),
    }
}
#[test]
fn timeout_preserves_sequence_and_miss_advances_it() {
    let mut seq = 1;
    assert_eq!(publisher(0x7c008, 7, 0, &mut seq), 200);
    assert_eq!((READS.get(), YIELDS.get(), seq), (3,1,3));
}
"""


class SignedPublisherRecord(unittest.TestCase):
    def test_aligned_requests_and_exact_retries(self):
        for domain, target in ((1, 256), (1, 0xd0201), (2, 0xd0201)):
            with self.subTest(domain=domain, target=target):
                self.check_publication(domain, target)

    def check_publication(self, domain, target):
        flags = ["--cfg", "control_task_scope"] if target != 256 else []
        if domain == 2:
            flags.extend(["--cfg", "control_spawn_tokens"])
        src = (ROLE / "sec_s_control.rs").read_text()
        with tempfile.TemporaryDirectory(prefix="cyx-publisher-") as work:
            root = Path(work)
            source = root / "publisher.rs"
            source.write_text("\n".join([
                "#![allow(dead_code)]",
                f'#[path={json.dumps(str(ROLE / "audit_hash.rs"))}] mod audit_hash;',
                f"const RECORD:[u8;256]={vector(0, 0, domain, target)[1]};",
                f"const WIRE:[u8;212]={vector(0, 0, domain, target)[2]};",
                f"const EXPECTED_VALUE:u16={1 if domain == 2 else 2};",
                src[src.index('#[cfg(control_role = "2")]'):src.index("#[used]")],
                src[src.index("fn yield_now()"):src.index("#[unsafe(no_mangle)]")],
                PUBLISHER,
            ]))
            result = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 *flags, "--cfg", 'control_role="8"', str(source), "-o", str(root / "test")],
                env=dict(os.environ, CYX_CONTROL_GROUP_ID=str(target)),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            subprocess.run([str(root / "test")], check=True, timeout=20)
