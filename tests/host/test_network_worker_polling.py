"""Static polling/capacity guard for the signed network worker.

This records the current fixed-CPU1, 2 ms idle policy and its open D11
dependencies. It is not a host Scheduler run and is not a QEMU timing claim;
the paired QEMU CYXIA_TIMER_IRQS/CAPACITY measurement remains NOT_RUN.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "kernel/src/arch/aarch64/production/network_worker.rs"
CONTRACTS = ROOT / "crates/contracts/src/resource.rs"


def block(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    for at in range(opening + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if depth == 0:
            return source[start:at + 1]
    raise AssertionError(f"unclosed block: {signature}")


def integer_constant(text, name):
    match = re.search(rf"const {name}: (?:u64|usize) = ([0-9_]+);", text)
    if match is None:
        raise AssertionError(f"missing constant {name}")
    return int(match.group(1).replace("_", ""))


class NetworkWorkerPollingContractTests(unittest.TestCase):
    def setUp(self):
        self.worker = WORKER.read_text()

    def test_fixed_cpu_and_budget_constants_are_explicit(self):
        self.assertEqual(integer_constant(self.worker, "CPU"), 1)
        self.assertEqual(integer_constant(self.worker, "BUDGET_NS"), 20_000_000)
        self.assertEqual(integer_constant(self.worker, "MAX_SLICE_NS"), 6_000_000)
        self.assertEqual(integer_constant(self.worker, "POLL_NS"), 2_000_000)

    def test_successful_and_empty_turns_both_enter_the_two_millisecond_idle(self):
        run = block(self.worker, "fn run(epoch: u64)")
        self.assertIn("let state = advance(grant, start);", run)
        self.assertIn("drop(permit);", run)
        self.assertEqual(run.count("idle(POLL_NS)"), 2)
        after_success = run[run.index("drop(permit);"):]
        self.assertIn("if PUBLISHED.load(Ordering::Acquire) == epoch", after_success)
        self.assertIn("idle(POLL_NS);", after_success)
        # The gate-denied branch is the other idler and stays outside the
        # success branch.
        before_success = run[:run.index("let state = advance(grant, start);")]
        self.assertIn("idle(POLL_NS);", before_success)

    def test_current_window_bound_is_a_guard_not_a_throughput_claim(self):
        window = integer_constant(CONTRACTS.read_text(), "CPU_ACCOUNTING_WINDOW_NS")
        poll = integer_constant(self.worker, "POLL_NS")
        self.assertEqual(window, 100_000_000)
        # If every turn completes without rearming early, at most one idle
        # deadline per poll interval (plus the boundary) can be armed.
        self.assertEqual(window // poll + 1, 51)

    def test_no_notify_hook_is_installed_without_signed_d11_policy(self):
        kernel_sources = list((ROOT / "kernel/src").rglob("*.rs"))
        mentions = [path for path in kernel_sources if "set_notify_hooks" in path.read_text()]
        self.assertEqual(mentions, [], "D11 notify hooks need a signed target first")
        self.assertIn("set_notify_hooks", (
            ROOT / "crates/driver-virtio/src/net/batched.rs"
        ).read_text())

    def test_network_has_its_own_live_custody_after_root_retirement(self):
        body = block(self.worker, "fn placement(epoch: u64)")
        self.assertNotIn("BUSINESS_MASK", self.worker)
        self.assertNotIn("authorize_business_core", self.worker)
        for dependency in ("staged(epoch)", "view.enabled", "view.token", "registered_slot()",
                           "cpu::affinity()", "PUBLISHED.load", "STOPPED.load", "ONLINE.load"):
            self.assertIn(dependency, body)
        self.assertIn("scheduler.stats().quarantine_mask", self.worker)
        self.assertIn("placement.business_mask & placement.healthy_mask", self.worker)

    def test_legacy_cpu0_pool_mask_remains_unchanged(self):
        pool = (ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs").read_text()
        self.assertIn("pub const BUSINESS_MASK: u64 =", pool)
        self.assertRegex(pool, r"pub const BUSINESS_MASK: u64 = 0b1110")
        self.assertIn("if cpu == 0", pool)


if __name__ == "__main__":
    unittest.main()
