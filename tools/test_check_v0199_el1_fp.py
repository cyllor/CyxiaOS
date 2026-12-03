"""Regression checks for the static EL1 FP instruction audit."""

import unittest

from tools import check_v0199_el1_fp as checker


class El1FpTests(unittest.TestCase):
    def test_all_executable_words_are_accounted_and_match_the_elf(self):
        raw = bytes.fromhex("1f2003d578563412")
        loads = [{"va": 0x4000, "offset": 0, "size": len(raw), "flags": 5}]
        text = "4000: d503201f  nop\n4004: 78 56 34 12  .word 0x12345678\n"
        rows = list(checker.executable_rows(raw, loads, text))
        self.assertEqual(rows, [(0x4000, "nop"), (0x4004, None)])
        with self.assertRaisesRegex(ValueError, "missing executable bytes"):
            list(checker.executable_rows(raw, loads, text.splitlines()[0]))
        with self.assertRaisesRegex(ValueError, "disassembly bytes differ"):
            list(checker.executable_rows(raw, loads, text.replace("d503201f", "d65f03c0")))
        with self.assertRaisesRegex(ValueError, "duplicate or unordered"):
            list(checker.executable_rows(raw, loads, text + text.splitlines()[0]))

    def test_context_moves_must_match_the_complete_reviewed_sequence(self):
        for name in checker.CONTEXTS:
            seq = checker.context_sequence(name)
            with self.subTest(routine=name):
                self.assertTrue(checker.context_matches(name, ["nop", *seq, "ret"]))
                self.assertFalse(checker.context_matches(name, seq[:-1]))
                self.assertFalse(checker.context_matches(name, seq + ["fadd d0,d0,d1"]))
                changed = [op.replace("[x30,#0x330]", "[x30,#0x338]") for op in seq]
                self.assertFalse(checker.context_matches(name, changed))

    def test_sha_and_fp_are_disallowed_outside_the_context(self):
        for instruction in ("sha256h q0,q1,v2.4s", "msr FPCR,x9", "fmov d0,x9",
                            "zip1 z0.b,z1.b,z2.b", "smstart"):
            with self.subTest(instruction=instruction):
                self.assertTrue(checker.uses_fp(instruction))
        self.assertFalse(checker.uses_fp("b 0x4000 <fmove>"))
        self.assertFalse(checker.uses_fp("add x0,x1,#0x20"))

    def test_direct_branch_bytes_are_not_a_text_target(self):
        cases = [(0x14000002, "b", 0x4008), (0x97ffffff, "bl", 0x3ffc),
                 (0x54000040, "b.cond", 0x4008), (0xb4ffffe1, "cbz", 0x3ffc),
                 (0x35000041, "cbnz", 0x4008), (0x36000041, "tbz", 0x4008),
                 (0x37ffffe1, "tbnz", 0x3ffc)]
        for word, kind, target in cases:
            with self.subTest(word=hex(word)):
                self.assertEqual(checker.direct_branch(word, 0x4000), (kind, target))
        self.assertIsNone(checker.direct_branch(0xd65f03c0, 0x4000))
        self.assertNotEqual(checker.direct_branch(0x14000002, 0x4000),
                            checker.text_branch("b 0x400c"))

    def test_external_direct_edge_must_not_enter_context_interior(self):
        bounds = {checker.CONTEXTS[0]: {"va": 0x4000, "size": 8}}
        operations = {0x4000: "nop", 0x4004: "nop", 0x4008: None}
        self.assertFalse(checker.direct_edge_errors([(0x3000, None, 0x4000)], operations, bounds))
        self.assertTrue(checker.direct_edge_errors([(0x3000, None, 0x4004)], operations, bounds))
        self.assertTrue(checker.direct_edge_errors([(0x3000, None, 0x4008)], operations, bounds))
        self.assertTrue(checker.direct_edge_errors([(0x3000, None, 0x4010)], operations, bounds))
        self.assertFalse(checker.direct_edge_errors([(0x4000, checker.CONTEXTS[0], 0x4004)],
                                                    operations, bounds))

    def test_reviewed_shape_rejects_skipped_moves_and_unreviewed_instructions(self):
        # The literal relocation is independent of the routine's link address.
        for name in checker.CONTEXTS:
            for pan in (False, True):
                words = checker.reviewed_words(name, pan)
                rows = [(0x4000 + 4 * i, word if word is not None else
                         0x58000009 | (((0x5000 - (0x4000 + 4 * i)) // 4) << 5))
                        for i, word in enumerate(words)]
                literals = {0x5000: 0x7000, 0x5004: 0}
                check = lambda r: checker.reviewed_context(name, r, pan, literals, 0x7000)
                with self.subTest(name=name, pan=pan):
                    self.assertTrue(check(rows))
                    # Unsupported reachable changes fail closed even when
                    # the FP register-move block text remains intact.
                    for i, (pc, word) in enumerate(rows):
                        if word != 0xd503201f:
                            changed = rows.copy()
                            changed[i] = (pc, 0xd503201f)
                            self.assertFalse(check(changed), hex(pc))
                    guard = 0xb4000341 if name == checker.CONTEXTS[0] else 0xb40002ca
                    i = words.index(guard)
                    for replacement, accepted in ((guard ^ (1 << 24), False),
                                                   (guard ^ (1 << 31), True),
                                                   (guard ^ (1 << 5), False),
                                                   (0xd65f03c0, False),
                                                   (0xd61f0000, False)):
                        changed = rows.copy()
                        changed[i] = (rows[i][0], replacement)
                        self.assertEqual(check(changed), accepted)
                    if name == checker.CONTEXTS[0]:
                        self.assertFalse(checker.reviewed_context(name, rows, pan, {}, 0x7000))
                        self.assertFalse(checker.reviewed_context(name, rows, pan, literals, 0x7008))


if __name__ == "__main__":
    unittest.main()
