"""Focused regressions for the linked default stack accounting."""
import unittest

from tools.check_v020_el1_stack import ROOTS, linked_frames, stack_change


class LinkedEl1Stacks(unittest.TestCase):
    def measure(self, boot_ops, require_stack_notes=False):
        code = {root: ["ret"] for root in ROOTS}
        code.update(boot_entry=boot_ops, builtin=["str x30,[sp,#-0x10]!", "ldr x30,[sp],#0x10", "ret"])
        instructions, symbols, notes = {}, [], []
        for i, (name, ops) in enumerate(code.items(), 1):
            va = i * 4096
            symbols.append({"Symbol": {
                "Name": {"Name": name}, "Value": va, "Size": 4 * len(ops), "Type": {"Name": "Function"},
            }})
            instructions.update((va + 4 * n, op) for n, op in enumerate(ops))
            if name in ROOTS:
                notes.append({"Entry": {"Functions": [name], "Size": 0}})
        return linked_frames({
            "FileSummary": {"Arch": "aarch64"}, "Symbols": symbols, "StackSizes": notes,
        }, instructions, require_stack_notes=require_stack_notes)

    def test_frame_depth_includes_machine_builtin_without_note(self):
        roots, count, no_notes = self.measure([
            "sub sp,sp,#0x1,lsl #12", "bl 0x5000", "add sp,sp,#0x1,lsl #12", "ret",
        ])
        self.assertEqual(roots["boot_entry"], {"path": ["boot_entry", "builtin"], "bytes": 4112})
        self.assertEqual(count, 5)
        self.assertEqual(no_notes, ["builtin"])

    def test_growing_back_edge_and_unclassified_indirect_call_fail(self):
        with self.assertRaisesRegex(ValueError, "conflicting SP"):
            self.measure(["sub sp,sp,#0x10", "b 0x1000"])
        with self.assertRaisesRegex(ValueError, "unmeasured control transfer"):
            self.measure(["blr x0", "ret"])

    def test_unreachable_noreturn_trap_and_live_trap_are_distinguished(self):
        roots, _, _ = self.measure(["b 0x1000", "brk #0x1"])
        self.assertEqual(roots["boot_entry"]["bytes"], 0)
        with self.assertRaisesRegex(ValueError, "reachable compiler trap"):
            self.measure(["brk #0x1"])

    def test_wsp_destination_is_not_a_relative_stack_adjustment(self):
        # A WSP write zero-extends into the 64-bit SP. Even a paired
        # immediate subtraction/addition cannot prove restoration of SP.
        for operations in [
            ["mov wsp,w0"], ["mov wsp,wsp"],
            ["sub wsp,wsp,#0x10", "add wsp,wsp,#0x10"],
            ["add wsp,w0,#0x10"], ["sub wsp,w0,#0x10"],
            ["add wsp,wsp,#0x1,lsl #12"], ["sub wsp,wsp,#0x1,lsl #12"],
            ["add wsp,wsp,w0"], ["sub wsp,wsp,w0"],
            ["add wsp,w1,w0,sxtw #1"], ["sub wsp,w1,w0,sxtw #1"],
            ["and wsp,w0,#0xfffffff0"], ["orr wsp,w0,#0x10"],
            ["eor wsp,w0,#0x10"], ["and wsp,wzr,#0xfffffff0"],
            ["orr wsp,wzr,#0x10"], ["eor wsp,wzr,#0x10"],
            ["add wsp,wsp,w0,uxtb #2"], ["sub wsp,wsp,w0,sxth #3"],
        ]:
            for notes in (False, True):
                with self.subTest(operations=operations, notes=notes), self.assertRaisesRegex(
                    ValueError, "unmeasured WSP update"
                ):
                    self.measure([*operations, "ret"], require_stack_notes=notes)

    def test_wsp_read_and_zero_register_destination_preserve_stack_accounting(self):
        operations = ["sub sp,sp,#0x10", "cmp wsp,#0x10", "cmn wsp,#0x10",
                      "mov w0,wsp", "add w0,wsp,#0x10", "mov w0,wzr",
                      "subs wzr,w0,#0x10", "add sp,sp,#0x10", "ret"]
        for notes in (False, True):
            with self.subTest(notes=notes):
                roots, _, _ = self.measure(operations, require_stack_notes=notes)
                self.assertEqual(roots["boot_entry"]["bytes"], 16)

    def test_stack_writeback_and_unmeasured_register_update(self):
        self.assertEqual(stack_change("str x0,[sp],#-0x10", "f"), 16)
        self.assertEqual(stack_change("ldp x0,x1,[sp],#0x20", "f"), -32)
        with self.assertRaisesRegex(ValueError, "unmeasured SP update"):
            stack_change("mov sp,x0", "f")


if __name__ == "__main__":
    unittest.main()
