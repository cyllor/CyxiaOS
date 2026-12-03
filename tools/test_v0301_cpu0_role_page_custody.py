"""Synthetic negative evidence tests; not native isolation proof."""
import struct
import unittest

from verify_v0199_cpu0_roles import MAGIC, ROLE_IDS, NativeRoles


def fixture(alias=None, duplicate_root=None, duplicate_private=None):
    words = [0] * 512
    words[:8] = [MAGIC, 1, 1, 15, 1, 14, 8, 0]
    roots = [0x100000 + 4096 * i for i in range(8)]
    private = [0x200000 + 4096 * i for i in range(8)]
    if alias is not None:
        root_index, private_index = alias
        private[private_index] = roots[root_index]
    if duplicate_root is not None:
        i, j = duplicate_root
        roots[j] = roots[i]
    if duplicate_private is not None:
        i, j = duplicate_private
        private[j] = private[i]
    lines = ["SMP_BOOT_OK a=4 b=15 c=0"]
    def add(name, *values):
        lines.append(f"{name} a={values[0]} b={values[1]} c={values[2]}")
    for i in range(1, 4):
        add("SMP_CPU_ON", i, i, 0)
    for i, role in enumerate(ROLE_IDS):
        offset = 128 + i * 8
        words[offset:offset+8] = [role, role, roots[i], private[i], 0xC000+i, 8, 0x56000004, 16]
        add("V0199_CPU0_EL0_ROLE", role, roots[i], 16)
    for case in range(7):
        esr = 0x56000004 if case == 3 else 0x56000000
        x8 = 0x51 if case == 2 else (0x50 if case in (5, 6) else 4)
        offset = 224 + 5*case
        words[offset:offset+5] = [case, 1 if case == 4 else 3, esr, x8, int(case == 0)]
        add("V0199_SVC_PREFLIGHT", case, esr, int(case == 0))
    for i in range(4):
        offset = 272 + 6*i
        value = 0x1234 if i == 0 else 0
        words[offset:offset+6] = [7+i, 0x56000000, int(i == 0), private[0]+64 if i == 0 else 0, 0x300000+64 if i == 0 else 0, value]
        add("V0199_SVC_COPY", 7+i, int(i == 0), value)
    for i, role in enumerate(ROLE_IDS):
        for case, (ec, fsc, far) in enumerate([(0x24,0x0f,1<<63),(0x24,0x07,0x40000),(0x24,0x4f,0x10000),(0x20,0x0f,0x20000),(0x24,0x47,0x2f000)]):
            esr = (ec << 26) | fsc
            offset = 304 + i*15 + case*3
            words[offset:offset+3] = [8, esr, far]
            add("V0199_ROLE_FAULT", role, case, esr)
        offset = 424 + i*9
        words[offset:offset+9] = [role, 1, 2, 8192, 8, 0x56000004, 16, roots[i], 1]
        add("V0199_ROLE_RESTART", role, 2, 16)
    for i in range(1, 4):
        words[16+i*4:20+i*4] = [i, 2, 0, 1]
        add("V0199_CPU0_BUSINESS", i, 2, 0)
    lines += ["V0199_CPU0_EL0_ROLE_FIXTURE_SCOPE identical_fixture_code=true real_services=false", "V0199_CPU0_EL0_ROLE_FIXTURE_PASS cpus=4 roles=8"]
    return ("\n".join(lines)+"\n").encode("ascii"), struct.pack("<512Q", *words), 4


class PageCustody(unittest.TestCase):
    def test_disjoint_pages(self):
        result = NativeRoles.validate(*fixture())
        self.assertEqual(result["distinct_el0_role_address_spaces"], 8)
        self.assertFalse(result["real_services_tested"])

    def test_cross_category_aliases(self):
        for i in range(8):
            for j in range(8):
                with self.subTest(root=ROLE_IDS[i], private=ROLE_IDS[j]):
                    with self.assertRaisesRegex(ValueError, "TTBR0 root overlaps private data"):
                        NativeRoles.validate(*fixture(alias=(i,j)))

    def test_existing_same_category_rejections(self):
        for i in range(8):
            for j in range(i+1,8):
                with self.subTest(root=(i,j)):
                    with self.assertRaises(ValueError):
                        NativeRoles.validate(*fixture(duplicate_root=(i,j)))
                with self.subTest(private=(i,j)):
                    with self.assertRaises(ValueError):
                        NativeRoles.validate(*fixture(duplicate_private=(i,j)))


if __name__ == "__main__":
    unittest.main()
