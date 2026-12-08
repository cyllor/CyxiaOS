"""Exercise the linked vector oracle with isolated instruction mismatches."""

import unittest

from tools import check_v0199_el1_vectors as checker


class VectorChecks(unittest.TestCase):
    def layout(self, software_pan=False, irq_timing=False):
        table = 0x8000
        symbols = {
            **dict.fromkeys(checker.STACK_GATE_LABELS, 0),
            "__exception_scratch": 0x48000,
            "__exception_stacks": 0x50000,
            "__stack_base": 0x20000,
            "__stack_top": 0x60000,
            "SMP_STACK_TOPS": 0x1D000,
            "EXCEPTION_ADMISSION_CLOSED": 0x44000,
            "exception_dispatch": 0x16000,
            "exception_quiescent_stop": 0x16100,
            "high_entry": 0x17000,
            "secondary_high": 0x17100,
            "secondary_high_halt": 0x17150,
        }
        if software_pan:
            symbols.update(dict.fromkeys(checker.PAN_VECTOR_LABELS, 0))
            symbols["empty_l1"] = 0x26000
            symbols.update({"__window_bridge_l1": 0x27000,
                            "__window_bridge_l1_end": 0x28000,
                            "__window_maintenance_l1": 0x28000,
                            "__window_maintenance_l1_end": 0x29000})
        if irq_timing:
            symbols["V020_IRQ_TIMING"] = 0x64000
            symbols["CYXIA_GICC_IAR"] = 0x64600
        frames = []
        start = table + checker.TABLE_BYTES
        for kind in range(checker.VECTOR_COUNT):
            frames.append(start)
            start += 4 * len(checker.vector_route(kind, start, symbols))
        for name, ops in checker.stack_gate_sequences(symbols).items():
            symbols[name] = start
            start += 4 * len(ops)

        instructions = {symbols["exception_dispatch"]: "ret", symbols["exception_quiescent_stop"]: "wfe"}
        literals = {}

        def write(pc, ops):
            for op in ops:
                if isinstance(op, tuple):
                    reg, value = op
                    literal = 0x19000 + 8 * len(literals)
                    literals[literal] = value
                    op = f"ldr {reg},{literal:#x}"
                instructions[pc] = op
                pc += 4

        for kind, frame in enumerate(frames):
            slot = table + kind * checker.VECTOR_STRIDE
            write(slot, [f"b {frame:#x}"] + ["nop"] * 31)
            write(frame, checker.vector_route(kind, frame, symbols))
        for name, ops in checker.stack_gate_sequences(symbols).items():
            write(symbols[name], ops)
        write(symbols["high_entry"], [
            "mov x0,#0x0", ("x1", symbols["__stack_base"]), ("x2", symbols["__stack_top"]),
        ])
        write(symbols["secondary_high"], [
            ("x0", symbols["SMP_STACK_TOPS"]), "ldr x2,[x0,x19,lsl #3]",
            f"cbz x2,{symbols['secondary_high_halt']:#x}", "mov sp,x2", "mov x0,x19",
            "sub x1,x2,#0x10,lsl #12",
        ])
        register = symbols["exception_register_stack"]
        for name, offset in checker.WRITER_OFFSETS.items():
            write(symbols[name] + offset - 8, [
                f"bl {register:#x}", ("x0", table), checker.VBAR_STORE, "isb",
            ])
        return instructions, table, frames, symbols, literals.__getitem__

    def test_complete_slots_and_frame_sequences(self):
        instructions, table, _, symbols, read_literal = layout = self.layout()
        routes = checker.check_vectors(*layout)
        self.assertEqual([entry["kind"] for entry in routes], list(range(16)))
        self.assertEqual([entry["slot_va"] for entry in routes[12:]],
                         ["0x8600", "0x8680", "0x8700", "0x8780"])
        checker.check_stack_gate(instructions, symbols, read_literal)
        self.assertEqual(len(checker.check_writers(instructions, table, symbols, read_literal)), 2)

    def test_vector_alias_and_wrong_kind_are_reported(self):
        instructions, table, frames, _, _ = layout = self.layout()
        slot = table + 12 * checker.VECTOR_STRIDE
        instructions[slot] = f"b {frames[8]:#x}"
        with self.assertRaisesRegex(ValueError, "vector slot 12"):
            checker.check_vectors(*layout)
        instructions[slot] = f"b {frames[12]:#x}"
        instructions[frames[12] + 0x68] = "mov x1,#0x8"
        with self.assertRaisesRegex(ValueError, "vector route 12"):
            checker.check_vectors(*layout)

    def test_irq_timing_uses_the_physical_counter_and_registered_scratch(self):
        instructions, _, frames, symbols, read_literal = layout = self.layout(
            software_pan=True, irq_timing=True)
        checker.check_vectors(*layout)
        checker.check_stack_gate(instructions, symbols, read_literal)
        sample = frames[5] + 0x4c
        instructions[sample] = "mrs x1,cntvct_el0"
        with self.assertRaisesRegex(ValueError, "vector route 5"):
            checker.check_vectors(*layout)
        handoff = next(pc for pc, op in instructions.items() if op == "ldr x2,[x0,#0x150]")
        instructions[handoff] = "ldr x2,[x0,#0x158]"
        with self.assertRaisesRegex(ValueError, "exception_publish_stack"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_irq_acknowledges_after_stack_checks_while_scratch_custody_remains_held(self):
        instructions, _, _, symbols, read_literal = self.layout(software_pan=True, irq_timing=True)
        instructions_by_address = sorted(instructions.items())
        irq_reads = [(pc, op) for pc, op in instructions_by_address if op == "ldr w11,[x6]"]
        self.assertEqual(len(irq_reads), 1)
        read_pc, _ = irq_reads[0]
        self.assertEqual(instructions[read_pc - 4], "mrs x10,cntpct_el0")
        self.assertEqual(instructions[read_pc + 4], "dsb ld")
        self.assertEqual(instructions[read_pc + 12], "mrs x12,cntpct_el0")
        self.assertGreater(read_pc, symbols["exception_irq_stack"])
        self.assertLess(read_pc, symbols["exception_use_stack"])
        instructions[read_pc + 4] = "nop"
        with self.assertRaisesRegex(ValueError, "exception_irq_stack"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_stack_frame_requires_full_precheck(self):
        instructions, _, _, symbols, read_literal = self.layout()
        headroom_check = symbols["exception_check_sp"] + 16
        instructions[headroom_check] = "add x6,x4,#0x120"
        with self.assertRaisesRegex(ValueError, "exception_check_sp"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_restore_requires_all_integer_registers(self):
        instructions, _, _, symbols, read_literal = self.layout()
        address = next(pc for pc, op in instructions.items() if op == "ldp x28,x29,[x30,#0xe0]")
        del instructions[address]
        with self.assertRaisesRegex(ValueError, r"expected 'ldp x28,x29"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_emergency_stack_switch_and_second_entry_stop_are_required(self):
        instructions, _, _, symbols, read_literal = self.layout()
        switch = symbols["exception_emergency_with_reason"] + 52
        instructions[switch] = "nop"
        with self.assertRaisesRegex(ValueError, "expected 'mov sp,x4'"):
            checker.check_stack_gate(instructions, symbols, read_literal)
        instructions[switch] = "mov sp,x4"
        instructions[symbols["exception_busy"] + 16] = f"b {symbols['exception_entry']:#x}"
        with self.assertRaisesRegex(ValueError, "exception_busy"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_software_terminal_entry_requires_registration_and_stackless_handoff(self):
        instructions, _, _, symbols, read_literal = self.layout()
        registration_check = symbols["cyxia_terminal_stop"] + 28
        instructions[registration_check] = "nop"
        with self.assertRaisesRegex(ValueError, "cyxia_terminal_stop"):
            checker.check_stack_gate(instructions, symbols, read_literal)
        instructions[registration_check] = f"b.ne {symbols['exception_unregistered']:#x}"
        instructions[symbols["exception_software_stop"]] = f"b {symbols['exception_quiescent_stop']:#x}"
        with self.assertRaisesRegex(ValueError, "exception_software_stop"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_pan_orders_the_asid_and_root_writes_at_entry_and_return(self):
        instructions, _, _, symbols, read_literal = self.layout(software_pan=True)
        checker.check_stack_gate(instructions, symbols, read_literal)
        first_fence = next(pc for pc, op in instructions.items() if op == "msr ttbr1_el1,x2")
        instructions[first_fence] = "msr ttbr0_el1,x2"
        with self.assertRaisesRegex(ValueError, "exception_entry"):
            checker.check_stack_gate(instructions, symbols, read_literal)
        instructions[first_fence] = "msr ttbr1_el1,x2"
        restore = symbols["exception_restore_user"] + 20
        instructions[restore] = "nop"
        with self.assertRaisesRegex(ValueError, "exception_restore_user"):
            checker.check_stack_gate(instructions, symbols, read_literal)

    def test_only_boot_writes_vbar_and_cookie(self):
        instructions, table, _, symbols, read_literal = self.layout()
        instructions[symbols["high_entry"] + 24] = "nop"
        with self.assertRaisesRegex(ValueError, "expected 'isb'"):
            checker.check_writers(instructions, table, symbols, read_literal)
        instructions[symbols["high_entry"] + 24] = "isb"
        instructions[0x17200] = "msr contextidr_el1,x9"
        with self.assertRaisesRegex(ValueError, "entry CPU slot has an unexpected writer"):
            checker.check_writers(instructions, table, symbols, read_literal)
        instructions[0x17200] = "msr vbar_el1,x9"
        with self.assertRaisesRegex(ValueError, "writer set differs"):
            checker.check_writers(instructions, table, symbols, read_literal)

    def test_bridge_and_maintenance_exceptions_cannot_skip_terminal_guards(self):
        for index in (6, 12):
            with self.subTest(guard=index):
                instructions, _, _, symbols, read_literal = self.layout(software_pan=True)
                checker.check_stack_gate(instructions, symbols, read_literal)
                address = symbols["exception_translation_ready"] + index * 4
                instructions[address] = "nop"
                with self.assertRaisesRegex(ValueError, "exception_translation_ready"):
                    checker.check_stack_gate(instructions, symbols, read_literal)

    def test_terminal_root_ranges_require_page_alignment_and_fixed_capacity(self):
        for label, value in (("__window_bridge_l1", 0x27008),
                             ("__window_bridge_l1_end", 0x27000),
                             ("__window_maintenance_l1_end", 0x2A000)):
            with self.subTest(label=label, value=value):
                _, _, _, symbols, _ = self.layout(software_pan=True)
                symbols[label] = value
                with self.assertRaisesRegex(ValueError, "terminal window-root range"):
                    checker.maintenance_root_guard(symbols)


if __name__ == "__main__":
    unittest.main()
