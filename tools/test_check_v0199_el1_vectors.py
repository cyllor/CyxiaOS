"""Exercise the linked vector oracle with isolated instruction mismatches."""

import unittest
from unittest.mock import patch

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

    def kaslr_layout(self):
        instructions, table, frames, symbols, base_literal = self.layout(software_pan=True)
        symbols.update({
            "el1_kaslr_commit": 0x40200458, "el1_kaslr_fault_vectors": 0x40200800,
            "el1_kaslr_resume": 0xffffffc040464ad0, "el1_kaslr_slide": 0x4045f000,
            "boot_relocated": 0xffffffc040460370, "boot_halt": 0x40200314,
        })
        # Freeze the first CI artifact's complete spellings independently of
        # kaslr_commit_sequence; a mistaken expected loop target must fail too.
        commit = """ldp x19,x20,[x0]
ldp x21,x22,[x0,#0x10]
ldp x23,x24,[x0,#0x20]
ldp x25,x26,[x0,#0x30]
ldp x27,x28,[x0,#0x40]
ldr x29,[x0,#0x50]
ldr x12,0x402005c8
adr x0,0x40200800
msr vbar_el1,x0
isb
mov x0,x25
sub x1,x19,x12
mov x2,x23
mov x3,#0x0
str xzr,[x0],#0x8
add x1,x1,#0x1,lsl #12
subs x2,x2,#0x1,lsl #12
b.ne 0x40200490
dsb ishst
tlbi vmalle1is
dsb ish
isb
mov x0,x25
sub x1,x19,x12
mov x2,x23
ldr x3,0x402005d0
orr x4,x1,x3
str x4,[x0],#0x8
add x1,x1,#0x1,lsl #12
subs x2,x2,#0x1,lsl #12
b.ne 0x402004c0
dsb ishst
tlbi vmalle1is
dsb ish
isb
ldr x0,[x21],#0x10
ldr x1,[x21],#0x8
cmp x0,x19
b.lo 0x40200510
cmp x1,x19
b.lo 0x40200510
cmp x1,x20
b.hs 0x40200510
add x1,x1,x26
str x1,[x0]
dc cvau,x0
cmp x21,x22
b.lo 0x402004e4
dsb ish
mov x0,x25
sub x1,x19,x12
mov x2,x23
mov x3,#0x0
str xzr,[x0],#0x8
add x1,x1,#0x1,lsl #12
subs x2,x2,#0x1,lsl #12
b.ne 0x4020052c
dsb ishst
tlbi vmalle1is
dsb ish
isb
mov x0,x25
sub x1,x19,x12
mov x2,x23
ldr x3,0x402005d8
orr x4,x1,x3
str x4,[x0],#0x8
add x1,x1,#0x1,lsl #12
subs x2,x2,#0x1,lsl #12
b.ne 0x4020055c
sub x0,x20,x19
sub x0,x0,#0x1
lsr x0,x0,#21
add x0,x0,#0x1
orr x1,x29,#0x3
str x1,[x24],#0x8
add x29,x29,#0x1,lsl #12
subs x0,x0,#0x1
b.ne 0x40200580
ldr x0,0x402005e0
add x0,x0,x12
str x26,[x0]
dc cvac,x0
dsb ishst
tlbi vmalle1is
dsb ish
isb
ic iallu
dsb ish
msr vbar_el1,x28
isb
br x27""".splitlines()
        for index, operation in enumerate(commit):
            instructions[0x40200458 + 4 * index] = operation
        resume = ["ldr x0,0xffffffc040464af8", "msr ttbr0_el1,x0", "dsb ishst",
                  "tlbi vmalle1is", "dsb ish", "isb", "ldr x0,0xffffffc040464b00",
                  "mov sp,x0", "b 0xffffffc040460370"]
        for index, operation in enumerate(resume):
            instructions[0xffffffc040464ad0 + 4 * index] = operation
        instructions.update({0x40200314: "wfe", 0x40200318: "b 0x40200314"})
        for slot in range(16):
            start = 0x40200800 + slot * 128
            instructions[start] = "b 0x40200314"
            instructions.update({start + index * 4: "nop" for index in range(1, 32)})
        literals = {0x402005c8: 0xffffffc000000000, 0x402005d0: 0x0060000000000703,
                    0x402005d8: 0x0060000000000783, 0x402005e0: 0x4045f000,
                    0xffffffc040464af8: symbols["empty_l1"],
                    0xffffffc040464b00: symbols["__stack_top"]}

        def read_literal(address):
            return literals[address] if address in literals else base_literal(address)

        return instructions, table, frames, symbols, read_literal

    def test_kaslr_complete_handoff_is_the_only_extra_writer_pair(self):
        instructions, table, _, symbols, read_literal = self.kaslr_layout()
        writers = checker.check_writers(instructions, table, symbols, read_literal)
        self.assertEqual([entry["store_va"] for entry in writers[2:]], ["0x40200478", "0x402005bc"])
        self.assertEqual(len(writers), 4)
        self.assertFalse(writers[-1]["runtime_handoff_values_verified"])

    def test_kaslr_rejects_partial_symbol_group(self):
        for name in checker.KASLR_LABELS:
            with self.subTest(missing=name):
                instructions, table, _, symbols, read_literal = self.kaslr_layout()
                del symbols[name]
                with self.assertRaisesRegex(ValueError, "partial EL1 KASLR symbol group"):
                    checker.check_writers(instructions, table, symbols, read_literal)

    def test_kaslr_rejects_unknown_vbar_writer(self):
        instructions, table, _, symbols, read_literal = self.kaslr_layout()
        instructions[0x40200700] = "msr vbar_el1,x28"
        with self.assertRaisesRegex(ValueError, "writer set differs"):
            checker.check_writers(instructions, table, symbols, read_literal)

    def test_kaslr_fault_vectors_are_closed_to_the_physical_stop(self):
        for address in (0x40200800, 0x40200f80, 0x40200804):
            with self.subTest(address=address):
                instructions, table, _, symbols, read_literal = self.kaslr_layout()
                instructions[address] = "b 0xffffffc040460370"
                with self.assertRaisesRegex(ValueError, "EL1 KASLR fault vector"):
                    checker.check_writers(instructions, table, symbols, read_literal)

    def test_kaslr_rejects_polluted_vbar_and_incomplete_synchronization(self):
        for offset, operation in ((16, "ldp x27,x28,[x0,#0x30]"), (348, "mov x28,x0"),
                                  (36, "nop"), (336, "nop"), (352, "nop"), (360, "nop")):
            with self.subTest(offset=offset, operation=operation):
                instructions, table, _, symbols, read_literal = self.kaslr_layout()
                instructions[symbols["el1_kaslr_commit"] + offset] = operation
                with self.assertRaisesRegex(ValueError, "EL1 KASLR commit"):
                    checker.check_writers(instructions, table, symbols, read_literal)

    def test_kaslr_resume_and_physical_stop_cannot_bypass_the_handoff(self):
        for address, operation, reason in (
            (0xffffffc040464ad4, "nop", "EL1 KASLR resume"),
            (0xffffffc040464af0, "b 0x40200314", "EL1 KASLR resume"),
            (0x40200314, "ret", "EL1 KASLR physical stop"),
        ):
            with self.subTest(address=address, operation=operation):
                instructions, table, _, symbols, read_literal = self.kaslr_layout()
                instructions[address] = operation
                with self.assertRaisesRegex(ValueError, reason):
                    checker.check_writers(instructions, table, symbols, read_literal)

    def test_kaslr_linked_spans_are_complete_fixed_and_bounded(self):
        definitions = {
            "el1_kaslr_commit": (0x40200458, 368), "el1_kaslr_fault_vectors": (0x40200800, 0),
            "el1_kaslr_resume": (0xffffffc040464ad0, 36), "el1_kaslr_slide": (0x4045f000, 0),
            "boot_relocated": (0xffffffc040460370, 96), "boot_halt": (0x40200314, 0),
            "empty_l1": (0x40205000, 0), "__stack_top": (0xffffffc0404fa000, 0),
            "__boot_phys_file_end": (0x40201000, 0), "__boot_bss_start": (0x40201000, 0),
            "__boot_bss_end": (0x40460000, 0),
        }
        loads = [
            {"flags": 5, "va": 0x40200000, "pa": 0x40200000, "size": 4096, "mem": 4096},
            {"flags": 6, "va": 0x40201000, "pa": 0x40201000, "size": 0, "mem": 0x25f000},
            {"flags": 5, "va": 0xffffffc040460000, "pa": 0x40460000, "size": 0x40000, "mem": 0x40000},
        ]

        def check(change=None):
            rows = {name: {"va": va, "pa": va - 0xffffffc000000000 if va >> 63 else va,
                           "size": size} for name, (va, size) in definitions.items()}
            if change is not None:
                name, field, value = change
                if field is None:
                    del rows[name]
                else:
                    rows[name][field] = value

            def symbol(raw, name, segments):
                if name not in rows:
                    raise ValueError("missing symbol " + name)
                return rows[name]

            with patch.object(checker.elf64, "symbol", side_effect=symbol):
                return checker.linked_kaslr_symbols(b"", loads)

        self.assertEqual(check()["el1_kaslr_commit"], 0x40200458)
        for change, reason in (
            (("el1_kaslr_resume", None, None), "partial EL1 KASLR symbol group"),
            (("el1_kaslr_commit", "size", 364), "routine extent differs"),
            (("el1_kaslr_commit", "pa", 0x40201458), "fixed physical RX span differs"),
            (("__boot_phys_file_end", "va", 0x40201004), "spans overlap or leave boot page"),
            (("el1_kaslr_resume", "va", 0x40200600), "outside linked high RX text"),
            (("el1_kaslr_slide", "va", 0x40200800), "fixed boot reservation"),
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(ValueError, reason):
                    check(change)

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

    def test_terminal_publication_requires_ordered_event_wake(self):
        for software_pan in (False, True):
            instructions, _, _, symbols, read_literal = self.layout(software_pan=software_pan)
            begin = symbols["exception_emergency_with_reason"]
            end = symbols["exception_unregistered"]
            seal = next(pc for pc in range(begin, end, 4)
                        if instructions[pc] == "stlr x3,[x2]")
            self.assertEqual([instructions[seal + offset] for offset in (4, 8, 12)],
                             ["dsb ishst", "sev", "mov x0,x1"])
            checker.check_stack_gate(instructions, symbols, read_literal)
            mutations = {
                "missing-publication-barrier": {seal + 4: "nop"},
                "missing-wake-event": {seal + 8: "nop"},
                "event-before-publication-barrier": {seal + 4: "sev", seal + 8: "dsb ishst"},
            }
            for name, replacements in mutations.items():
                with self.subTest(software_pan=software_pan, mutation=name):
                    changed = dict(instructions)
                    changed.update(replacements)
                    with self.assertRaisesRegex(ValueError, "exception_emergency_with_reason"):
                        checker.check_stack_gate(changed, symbols, read_literal)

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
