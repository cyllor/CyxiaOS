from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class NativeInputPage(unittest.TestCase):
    def test_paid_preparation_encodes_directly_into_private_input_page(self):
        source = (ROOT / "kernel/src/runtime/control/prototype_runtime/native.rs").read_text()

        self.assertIn("let input = unsafe { &mut (*input_ptr(slot)).0 };", source)
        self.assertNotIn("let mut input = [0; 512];", source)
        self.assertNotIn("(*page).0.copy_from_slice(&input);", source)
        self.assertIn('core::arch::asm!("dsb ish", options(nostack));', source)

        encoder = (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text()
        self.assertIn("input.fill(0);", encoder)

    def test_failed_target_lookup_retains_attributable_context(self):
        source = (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text()
        target = source.index("let target_result = read_target_batch")
        checked = source.index("if let Err(error) = target_result", target)
        lookup = source.index("preparation_lookup(index, f, ordinal, wall_started);", checked)

        self.assertLess(target, checked)
        self.assertLess(checked, lookup)
        self.assertIn("descriptor.target_source", source)

    def test_preparation_diagnostics_use_zero_terminated_rows(self):
        source = (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text()

        self.assertIn("row.store(phase + 1, 0)", source)
        self.assertIn("row.store(phase, timer::cpu_ticks())", source)
        self.assertIn("row.store(phase, now())", source)
        self.assertIn("size_of::<PreparationEvidence>() == 128", source)
        self.assertIn("size_of::<PreparationDetail>() == 256", source)
        self.assertIn("size_of::<PreparationPrefixDetail>() == 128", source)
        self.assertIn("preparation_prefix_detail(6)", source)
        self.assertIn("struct PreparationContextRow", source)
        self.assertIn("published: AtomicU64", source)
        self.assertIn(".write_volatile(value)", source)
        self.assertIn(".published\n        .store(0, Ordering::Release)", source)

    def test_batched_completion_uses_wide_volatile_copy_with_exact_tail(self):
        page = (ROOT / "crates/driver-virtio/src/lib.rs").read_text()
        queue = (ROOT / "crates/driver-virtio/src/queue.rs").read_text()

        self.assertIn("fn copy_prefix_to(&self, out: &mut [u8], bytes: usize)", page)
        self.assertIn("read_volatile((address + i) as *const u64)", page)
        self.assertIn("core::ptr::write_unaligned", page)
        self.assertIn("self.copy_range_to(0, &mut out[..bytes]);", page)
        self.assertIn("rest[wide..].iter_mut()", page)
        self.assertIn("copy_prefix_to(out, len as usize)", queue)
        self.assertIn("pub fn poll_with_checkpoint(", queue)
        self.assertGreaterEqual(queue.count("checkpoint();"), 2)
        net = (ROOT / "crates/driver-virtio/src/net/batched.rs").read_text()
        self.assertIn(".poll_in_place_with_checkpoint(&mut self.transport", net)
        self.assertIn("self.poll_rx_with_checkpoint(p, checkpoint)?", net)


if __name__ == "__main__":
    unittest.main()
