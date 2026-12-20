"""IF-04 candidate_validation_not_verdict. formal_status=NOT_RUN.

Exercise the kernel's FindingCustody with host identities and observations.
No signed ingress, durable audit write or cross-boot restore is simulated.
"""
from hashlib import sha256
from itertools import permutations
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import ROOT, function


END = 100_000_100  # Lifetime of the observation sampled at 100, not the report at 190.
RUST = r"""
use cyxia_kernel_core::control_plane::{
    Identity, role_manifest_v0199::Role, security_finding::*,
};
// FIXTURES
fn receipt(d: FindingDisposition) -> String {
    d.encode().unwrap().iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    let mut security = Identity { id: 7, generation: 1 };
    let mut supervisor = Identity { id: 11, generation: 1 };
    let mut q = FindingCustody::unbound();
    for (op, epoch, now, digest) in [
        // EVENTS
    ] {
        let mut obs = registered();
        obs.scope.now_ns = now;
        obs.scope.security_epoch = epoch;
        let mut b = wire();
        b[16..24].copy_from_slice(&epoch.to_le_bytes());
        let key = FindingKey { boot_epoch: 1, security_epoch: epoch, finding_seq: 3 };
        let value = match op {
            "reset" => {
                security.generation = 1;
                supervisor.generation = 1;
                q = FindingCustody::new(security, supervisor, 1, 2).unwrap();
                format!("{:?}", q.reserve(security, obs, FindingMode::Shadow))
            }
            "reserve" => format!("{:?}", q.reserve(security, obs, FindingMode::Shadow)),
            "stop" => format!("{:?}", q.suspend_role(Role::Security, security)),
            "restore" => {
                let old = security;
                security.generation += 1;
                format!("{:?}", q.restore_role(Role::Security, old, security, 1))
            }
            "stop11" => format!("{:?}", q.suspend_role(Role::Supervisor, supervisor)),
            "restore11" => {
                let old = supervisor;
                supervisor.generation += 1;
                format!("{:?}", q.restore_role(Role::Supervisor, old, supervisor, 1))
            }
            "old_query" => format!("{:?}", q.query_disposition_for_key(
                Identity { generation: 1, ..supervisor }, key).map(receipt)),
            "consume" => format!("{:?}", q.consume(supervisor, 3, obs, FindingMode::Shadow, false)
                .map(|t| (t.key.boot_epoch, t.key.security_epoch, t.key.finding_seq, t.request_review))),
            "finish" | "invalidate" => {
                let resolution = if op == "finish" { FindingResolution::Recorded }
                                 else { FindingResolution::InvalidTarget };
                format!("{:?}", q.finalize_for_key(supervisor, key, resolution, now).map(receipt))
            }
            "query" => format!("{:?}", q.query_disposition_for_key(supervisor, key).map(receipt)),
            "ack" => format!("{:?}", q.acknowledge_disposition_for_key(supervisor, key, digest, now)),
            "reap" => format!("{:?}", q.reap_expired(supervisor, now)),
            _ => {
                let mut actor = security;
                match op {
                    "send" => (),
                    "conflict" => b[67] ^= 1,
                    "earlier" => b[24] = 2,
                    "unknown" => { b[24] = 99; b[32] = 99; }
                    "old" => actor.generation = 1,
                    "boot" => b[8] = 2,
                    _ => panic!("unknown event"),
                }
                format!("{:?}", q.submit_with_status(actor, &b, now))
            }
        };
        println!("{} {value}", q.occupied());
    }
}
"""


def disposition(epoch, when, state, reason):
    # Independent wire encoding of the fixed report and expected receipt.
    report = struct.pack("<IHH7QHBBH2x32s32s32sh22x", 0x43594644, 2, 192,
                         1, epoch, 3, 4, 5, 6, 190, 1, 2, 1, 1, b"\1", b"\2", b"\3", 256)
    return struct.pack("<IHH5QHH4x32s32s8x", 0x43594650, 2, 128,
                       1, epoch, 3, 4, when, state, reason, b"\2", sha256(report).digest())


def execute(events):
    src = (ROOT / "crates/kernel-core/src/control_plane/security_finding.rs").read_text()
    fixtures = "\n".join(function(src, "fn " + name + "(")
                         for name in ("wire", "observation", "registered"))
    commands = [f'("{op}", {epoch}, {now}, {list(digest) if digest else "[0;32]"}),'
                for op, epoch, now, digest in events]
    with tempfile.TemporaryDirectory(prefix="g1-if04-") as tmp:
        project = Path(tmp)
        (project / "main.rs").write_text(RUST.replace("// FIXTURES", fixtures)
                                         .replace("// EVENTS", "\n".join(commands)))
        manifest = project / "Cargo.toml"
        manifest.write_text(f"""
[package]
name="g1-if04-host"
edition="2024"
version="0.0.0"
[[bin]]
name="g1-if04-host"
path="main.rs"
[dependencies]
cyxia-kernel-core={{path="{ROOT / 'crates/kernel-core'}"}}
[workspace]
""")
        args = ["--offline", "--manifest-path", str(manifest)]
        cargo = os.environ.get("CARGO", "cargo")
        subprocess.run([cargo, "generate-lockfile", *args], check=True, cwd=ROOT, timeout=90)
        return subprocess.run([cargo, "run", "--locked", *args], check=True, cwd=ROOT,
                              stdout=subprocess.PIPE, text=True, timeout=300).stdout.splitlines()


OK = "Ok(())"
STALE = "Err(Rejected(Stale))"
DENIED = "Err(Rejected(Denied))"


def result(receipt):
    return f'Ok("{receipt.hex()}")' if receipt else "Err(NotReady)"


class FindingReplay(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.expected = []

    def step(self, op, value, now=150, epoch=2, slots=1, digest=None):
        self.events.append((op, epoch, now, digest))
        self.expected.append(f"{slots} {value}")

    def verify(self):
        observed = execute(self.events)
        self.assertEqual(len(observed), len(self.events))
        for i, actual in enumerate(observed):
            with self.subTest(index=i, event=self.events[i][:3]):
                self.assertEqual(actual, self.expected[i])

    def test_permutations_of_consumption_terminal_and_ack(self):
        for order in permutations(("consume", "finish", "ack")):
            self.step("reset", OK)
            self.step("send", "Ok(Recorded)")
            self.step("send", "Ok(Pending)")
            self.step("conflict", "Err(Conflict)")
            consumed = False
            terminal = None
            for now, op in enumerate((*order, "consume", "finish", "ack"), 151):
                digest = None
                if op == "consume":
                    value = "Err(Stale)" if consumed else "Ok((1, 2, 3, false))"
                    consumed = True
                elif op == "finish":
                    if consumed and not terminal:
                        terminal = disposition(2, now, 1, 0)
                    value = result(terminal) if consumed else "Err(Denied)"
                else:
                    digest = sha256(terminal).digest() if terminal else None
                    value = OK if terminal else "Err(NotReady)"
                self.step(op, value, now, digest=digest)
                status = "Finalized" if terminal else "Consumed" if consumed else "Pending"
                self.step("send", f"Ok({status})", now)
                self.step("conflict", "Err(Conflict)", now)
                self.step("query", result(terminal), now)
            self.step("reap", "Ok(0)", END - 1)
            self.step("send", "Ok(Finalized)", END - 1)
            self.step("reap", "Ok(1)", END, slots=0)
            self.step("query", "Err(Stale)", END, slots=0)
            self.step("send", STALE, END, slots=0)
            self.step("conflict", STALE, END, slots=0)
        self.verify()

    def test_unconsumed_terminal_and_late_audit(self):
        for op, now, state, reason in (("invalidate", 151, 4, 6), ("reap", 190, 3, 3)):
            terminal = disposition(2, now, state, reason)
            self.step("reset", OK)
            self.step("send", "Ok(Recorded)")
            self.step("send", "Ok(Pending)", now)
            self.step(op, result(terminal) if op == "invalidate" else "Ok(0)", now)
            self.step("consume", "Err(Stale)", now)
            self.step("ack", "Err(Denied)", now)
            self.step("reap", "Ok(0)", END)
            self.step("send", "Ok(Finalized)", END)
            self.step("conflict", "Err(Conflict)", END)
            self.step("query", result(terminal), END)
            self.step("ack", OK, END, digest=sha256(terminal).digest())
            self.step("reap", "Ok(1)", END, slots=0)
            self.step("send", STALE, END, slots=0)
        self.verify()

    def test_supervisor_restart_and_delayed_expiration(self):
        terminal = disposition(2, 210, 3, 3)
        self.step("reset", OK)
        self.step("send", "Ok(Recorded)")
        self.step("consume", "Ok((1, 2, 3, false))")
        self.step("send", "Ok(Consumed)", 190)
        self.step("send", "Err(Rejected(Clock))", 189)
        self.step("finish", "Err(Denied)", 191)
        self.step("stop11", OK, 191)
        self.step("reap", "Err(Denied)", 200)
        self.step("send", "Ok(Consumed)", 201)
        self.step("restore11", OK, 202)
        self.step("reap", "Ok(0)", 210)
        self.step("old_query", "Err(Denied)", 210)
        self.step("query", result(terminal), 210)
        self.step("ack", OK, 210, digest=sha256(terminal).digest())
        self.step("send", "Ok(Finalized)", 211)
        self.step("reap", "Ok(1)", END, slots=0)
        self.step("send", STALE, END, slots=0)
        self.verify()

    def test_role_restart_retains_old_key_and_restarts_sequence(self):
        self.step("reset", OK)
        self.step("unknown", STALE)
        self.step("boot", STALE)
        self.step("send", "Ok(Recorded)")
        self.step("earlier", STALE)
        self.step("stop", OK)
        self.step("send", DENIED)
        self.step("restore", OK)
        self.step("old", DENIED)
        self.step("send", "Ok(Pending)")
        self.step("unknown", STALE)
        self.step("reserve", OK, epoch=3, slots=2)
        self.step("send", "Ok(Recorded)", epoch=3, slots=2)
        self.step("consume", "Ok((1, 3, 3, false))", epoch=3, slots=2)
        self.step("send", "Ok(Pending)", slots=2)
        self.step("conflict", "Err(Conflict)", slots=2)
        self.step("send", "Ok(Consumed)", epoch=3, slots=2)
        old = disposition(2, 151, 4, 6)
        self.step("invalidate", result(old), 151, slots=2)
        self.step("query", "Err(NotReady)", 151, epoch=3, slots=2)
        self.step("finish", result(disposition(3, 152, 1, 0)), 152, epoch=3, slots=2)
        self.step("ack", "Err(Denied)", 152, epoch=3, slots=2, digest=sha256(old).digest())
        self.step("ack", OK, 152, slots=2, digest=sha256(old).digest())
        self.step("reap", "Ok(1)", END)
        self.step("send", STALE, END)
        self.step("send", "Ok(Finalized)", END, epoch=3)
        self.verify()
