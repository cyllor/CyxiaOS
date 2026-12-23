"""G1-IF-06 host-only differential candidate_validation_not_verdict.

formal_status=NOT_RUN. A PCI register fixture cannot prove physical DMA stop.
The independent ledger uses host submission order and requested device events.
"""
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def build(temp):
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(temp / "target"))
    log = subprocess.check_output(
        ["cargo", "build", "--locked", "--offline", "-j", "3", "-p", "cyxia-driver-virtio",
         "-p", "cyxia-contracts", "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=env, text=True)
    crates = {m["target"]["name"]: Path(f) for m in map(json.loads, log.splitlines())
              if m["reason"] == "compiler-artifact" for f in m["filenames"] if f.endswith(".rlib")}
    fixture = Path(__file__).with_name("g1_if06_queue_fixture.rs").resolve()
    binary = temp / "queue-fixture"
    args = ["rustc", "--edition=2024", "-C", "panic=abort", "-o", str(binary), str(fixture),
            "-L", f"dependency={crates['cyxia_driver_virtio'].parent / 'deps'}"]
    for name in ("cyxia_driver_virtio", "cyxia_contracts"):
        args.extend(["--extern", f"{name}={crates[name]}"])
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    return binary


class Shadow:
    def __init__(self):
        self.generation = [0] * 8
        self.pending = {}
        self.completed = set()
        self.fenced = False

    def step(self, action, request):
        if action == "submit":
            slot = min(set(range(8)) - set(self.pending.values()))
            self.generation[slot] += 1
            self.pending[request] = slot
            result = f"slot={slot}/{self.generation[slot]}"
        elif action == "complete":
            self.completed.add(request)
            result = f"receipt={request}"
        elif action == "ack":
            if request not in self.completed:
                result = "Response"
            elif self.fenced:
                result = "Device"
            else:
                result = "Ok"
                self.completed.remove(request)
                del self.pending[request]
        elif action == "fence":
            self.fenced = True
            result = "Fenced"
        elif action == "probe" and self.fenced:
            result = "Device"
        else:
            raise ValueError(action)
        live = len(self.pending)
        known = len(self.completed)
        verified = sum(1 << i for i in self.completed)
        custody = sum(1 << i for i in self.pending) if self.fenced else "-"
        return f"{result} {8-live} {live-known} {known} {verified} {custody} {live*2}"


def schedule(order, acknowledgements):
    for i in range(6):
        yield "submit", i % 2, i
    yield "ack", 0, 0
    for i in order:
        yield "complete", 0, 2 * i
        yield "complete", 1, 2 * (2 - i) + 1
    for q in (0, 1):
        yield "ack", q, 1 - q
        first, second, _ = (2 * i + q for i in acknowledgements)
        reused = 6 + 2 * q
        yield "ack", q, first
        yield "submit", q, reused
        yield "complete", q, reused
        yield "ack", q, first
        yield "ack", q, second
        yield "submit", q, reused + 1
        yield "fence", q, 0
        yield "ack", q, reused
        yield "ack", q, reused + 1
        yield "probe", q, 0


class QueueCustody(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.binary = build(Path(temp.name))

    def observe(self, commands):
        return subprocess.check_output([str(self.binary)], input=commands, text=True,
                                       timeout=10).splitlines()

    def test_two_queues_permuted_completions_and_independent_ack_order(self):
        permutations = list(itertools.permutations(range(3)))
        for order, acks in itertools.product(permutations, repeat=2):
            with self.subTest(order=order, acks=acks):
                ledgers = [Shadow(), Shadow()]
                events = list(schedule(order, acks))
                commands = "".join(f"{op} {q} {i}\n" for op, q, i in events)
                expected = [ledgers[q].step(op, i) for op, q, i in events]
                self.assertEqual(self.observe(commands), expected)

    def test_unknown_flush_remains_in_custody_across_both_reset_results(self):
        self.assertEqual(self.observe("reset 0 0\nreset 1 0\n"), [
            "Timeout Unknown(Timeout) Busy Busy true true",
            "Observed Unknown(Timeout) Busy Busy true true",
        ])

    def test_successor_receipt_never_retires_the_old_unknown_flush(self):
        self.assertEqual(self.observe("rebind 0 0\n"), [
            "Read(3) 512 true true true Response Unknown(Timeout) Busy"
        ])


if __name__ == "__main__":
    unittest.main()
