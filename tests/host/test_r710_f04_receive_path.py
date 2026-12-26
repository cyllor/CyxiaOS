"""Execute the real `Objects::receive` source through the host receive path.

Unlike `test_r710_f04_waitenroll_binding.py` (source text only), this test pulls
the current repository source into a temporary Rust program and runs it:

* The signed route and the actual send, receive, timer, eligibility and
  retirement methods are extracted
  verbatim from `kernel/src/arch/aarch64/production/signed_syscalls.rs`;
* the queue side of `ipc_receive_v3.rs` (the part before its `svc` adapter)
  and the complete `ipc_wait_v040.rs` / `ipc_wait_bridge_v040.rs` sources are
  embedded, together with the real `control_rpc_v1::Error` enum;
* a small host mock supplies `SignedCaller`/`NativeRole`, `ObjectGrant`,
  `VerifiedSpan` (copyout outcome), the absolute clock and the `now` argument.
  The tests exercise the role eligibility and deadline predicates, including
  a timer wake racing a real queue send and a role exiting during a wait.

The same harness is compiled twice with `rustc --test`: once with
`--cfg feature="v040-ipc-wait-bridge-trial"` (21 tests) and once without it
(7 tests, the pre-wait `BLOCKED` retry path).  Feature on, the real
`Objects::receive` calls the real `RecvWaitBridge` / `WaitModel` on the real
`DirectionalEndpoint`; the feature-off build compiles the old receive body.

This is host/feature path evidence only: no QEMU, no EL0, no user page table
walk, no native copyout, no timer/IRQ/park/F02, no F09/F12 handshake and no
syscall ABI change.  The design stays Proposed / NOT_RUN.

Run from the worktree root:
    python3 -B -m unittest tests.host.test_r710_f04_receive_path -v
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIGNED_SYSCALLS = ROOT / "kernel/src/arch/aarch64/production/signed_syscalls.rs"
IPC_RECEIVE = ROOT / "crates/kernel-core/src/security/ipc_receive_v3.rs"
IPC_WAIT = ROOT / "crates/kernel-core/src/security/ipc_wait_v040.rs"
IPC_WAIT_BRIDGE = ROOT / "crates/kernel-core/src/security/ipc_wait_bridge_v040.rs"
CONTROL_RPC = ROOT / "crates/kernel-core/src/control_plane/control_rpc_v1.rs"
HARNESS = Path(__file__).with_name("r710_f04_receive_path_harness.rs.in")

FEATURE = "v040-ipc-wait-bridge-trial"
# `#[test]` functions in the harness source for each cfg configuration.
FEATURE_ON_TESTS = 21
FEATURE_OFF_TESTS = 7


def _brace_end(source: str, opening: int) -> int:
    """Index of the `}` matching `source[opening] == '{'`.

    Skips line/block comments and ordinary string literals.  This is only a
    small lexer for the functions extracted here, not a Rust parser.
    """
    depth = 0
    index = opening
    while index < len(source):
        if source.startswith("//", index):
            newline = source.find("\n", index)
            index = len(source) if newline == -1 else newline
            continue
        if source.startswith("/*", index):
            block_depth = 1
            index += 2
            while index < len(source) and block_depth:
                if source.startswith("/*", index):
                    block_depth += 1
                    index += 2
                elif source.startswith("*/", index):
                    block_depth -= 1
                    index += 2
                else:
                    index += 1
            continue
        char = source[index]
        if char == '"':
            index += 1
            while index < len(source):
                if source[index] == "\\":
                    index += 2
                    continue
                if source[index] == '"':
                    index += 1
                    break
                index += 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    raise AssertionError("unbalanced brace block at offset %d" % opening)


def _object_method(source: str, name: str) -> str:
    """Return one `impl Objects` method verbatim (signature through `}`)."""
    impl_at = source.index("impl Objects {")
    match = re.search(
        r"(?m)^    (?:pub\(super\) )?fn " + re.escape(name) + r"\s*\(",
        source[impl_at:],
    )
    if match is None:
        raise AssertionError("Objects::%s not found" % name)
    start = impl_at + match.start()
    opening = source.index("{", impl_at + match.end())
    return source[start : _brace_end(source, opening) + 1]


def _control_error_enum(source: str) -> str:
    declaration = source.index("pub enum Error {")
    derived = source.rfind("#[derive", 0, declaration)
    if derived == -1:
        raise AssertionError("control_rpc_v1::Error attributes not found")
    return source[derived : _brace_end(source, source.index("{", declaration)) + 1]


def _receive_queue_source(source: str) -> str:
    """The DirectionalEndpoint part of ipc_receive_v3.rs (before its svc mod)."""
    end = source.index("pub mod svc {")
    return source[:end].rstrip("\n")


class F04ReceivePathEvidence(unittest.TestCase):
    maxDiff = None

    def _harness(self) -> str:
        signed = SIGNED_SYSCALLS.read_text(encoding="utf-8")
        receive = IPC_RECEIVE.read_text(encoding="utf-8")
        wait = IPC_WAIT.read_text(encoding="utf-8")
        bridge = IPC_WAIT_BRIDGE.read_text(encoding="utf-8")
        rpc = CONTROL_RPC.read_text(encoding="utf-8")

        parts = {
            "/*__ERROR_ENUM__*/": _control_error_enum(rpc),
            "/*__RECV_TOP__*/": _receive_queue_source(receive),
            "/*__WAIT__*/": wait.rstrip("\n"),
            "/*__BRIDGE__*/": bridge.rstrip("\n"),
            "/*__NEW__*/": _object_method(signed, "new"),
            "/*__ROUTE_SLOT__*/": _object_method(signed, "route_slot"),
            "/*__CHECK_EPOCH__*/": _object_method(signed, "check_epoch"),
            "/*__ROUTE__*/": _object_method(signed, "route"),
            "/*__ROUTE_TYPE__*/": signed[
                signed.index("struct Route {"):signed.index("pub(super) struct Objects {")
            ],
            "/*__SEND__*/": _object_method(signed, "send"),
            "/*__RETIRE__*/": _object_method(signed, "retire"),
            "/*__RECEIVE_PARKED__*/": _object_method(signed, "receive_parked"),
            "/*__RECEIVE_DEADLINE__*/": _object_method(signed, "receive_deadline"),
            "/*__RECEIVE__*/": _object_method(signed, "receive"),
        }
        harness = HARNESS.read_text(encoding="utf-8")
        for marker, body in parts.items():
            self.assertEqual(harness.count(marker), 1, "%s placeholder" % marker)
            harness = harness.replace(marker, body)
        self.assertNotIn("/*__", harness)
        return harness

    def _compile_and_run(self, feature_enabled: bool, expected_passed: int) -> str:
        harness = self._harness()
        with tempfile.TemporaryDirectory(prefix="cyx-r710-f04-receive-") as temporary:
            source = Path(temporary) / "receive_path.rs"
            binary = Path(temporary) / "receive_path"
            source.write_text(harness, encoding="utf-8")
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024"]
            if feature_enabled:
                command += ["--cfg", 'feature="%s"' % FEATURE]
            command += ["--test", str(source), "-o", str(binary)]
            compiled = subprocess.run(
                command, capture_output=True, text=True, timeout=180
            )
            self.assertEqual(
                compiled.returncode,
                0,
                "rustc failed:\n%s%s" % (compiled.stdout, compiled.stderr),
            )
            ran = subprocess.run(
                [str(binary), "--test-threads=1"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(
                ran.returncode, 0, "harness failed:\n%s%s" % (ran.stdout, ran.stderr)
            )
            self.assertIn(
                "test result: ok. %d passed; 0 failed; 0 ignored; 0 measured; "
                "0 filtered out" % expected_passed,
                ran.stdout,
            )
            print(ran.stdout)
            return ran.stdout

    def test_extracted_sources_are_current_repository_text(self):
        signed = SIGNED_SYSCALLS.read_text(encoding="utf-8")
        receive = _object_method(signed, "receive")
        self.assertEqual(signed.count(receive), 1)
        self.assertIn(
            "fn receive(&mut self, caller: &SignedCaller, args: [u64; 6], now: u64)",
            receive,
        )
        compact = re.sub(r"\s+", "", receive)
        for helper in (
            "enroll_blocking_recv",
            "timeout_blocking_recv",
            "complete_recv",
            "acknowledge_and_retire",
        ):
            receiver = "staged_wait." if helper == "acknowledge_and_retire" else ".wait."
            self.assertIn(receiver + helper + "(", compact)
        self.assertIn("route.queue.finish_copy(ticket, exact)", receive)
        self.assertIn("copy_out_and_check(ticket.message().bytes())", receive)
        self.assertIn("if args[4] == 2", receive)
        self.assertIn("args[4] & !1 != 0", receive)
        self.assertGreaterEqual(receive.count('feature = "%s"' % FEATURE), 4)

        harness = self._harness()
        self.assertEqual(harness.count(receive), 1)
        self.assertIn("harness_hi", harness)
        self.assertIn("harness_retired", harness)

        # The Rust harness executes the owner predicates. Check separately
        # that the real scheduler consults them before a grant and at WFI.
        resident = SIGNED_SYSCALLS.with_name("signed_resident.rs").read_text(encoding="utf-8")
        turn = resident[resident.index("fn turn("):resident.index("fn stopped_evidence(")]
        self.assertLess(turn.index("objects.receive_parked(index, start.wall)"),
                        turn.index("budget.ledger.reserve_indexed_role_with_wall("))
        run = resident[resident.index("fn run_tasks("):resident.index("fn queue_ready(")]
        timer = run.index("objects.receive_deadline(now_ns)")
        self.assertLess(run.index("wake = wake.min(deadline)", timer),
                        run.index("budget.idle_until(wake)"))

    def test_feature_on_runs_the_actual_objects_receive_path(self):
        out = self._compile_and_run(True, FEATURE_ON_TESTS)
        self.assertIn(
            "blocking_empty_receive_enrolls_exactly_one_wait_and_reuses_it_on_retry",
            out,
        )
        self.assertIn(
            "native_ack_retires_the_completion_mapping_and_wait_then_the_bridge_serves_the_next_sequence",
            out,
        )

    def test_feature_off_keeps_the_legacy_blocking_receive_path(self):
        out = self._compile_and_run(False, FEATURE_OFF_TESTS)
        self.assertIn("feature_off_keeps_the_legacy_blocked_timeout_and_ack_behavior", out)


if __name__ == "__main__":
    unittest.main()
