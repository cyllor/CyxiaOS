"""Compile the original thread case's ordinary handler/sigreturn assertions.

These checks bind and reject corrupted helper instruction graphs. They are
fixture-contract evidence, not guest execution or temporary wait-mask proof.
The actual kernel signal/wait dispatcher is exercised by the sigreturn suite.
"""
import json
import os
from hashlib import sha256
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
from elf64 import symbol


class NativeThreadSignalFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-native-thread-signals-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_THREAD_SIGNAL_EVIDENCE", cls.temporary.name))
        cls.directory.mkdir(parents=True, exist_ok=True)
        cls.workload = ci.NativeWorkload("runtime-thread")
        cls.elf = cls.directory / "runtime-thread.elf"
        clang = os.environ.get("CYXIA_CC") or shutil.which("clang")
        linker = shutil.which("ld.lld")
        if not clang or not linker:
            raise AssertionError("compiled signal fixture requires clang and ld.lld")
        cls.parsed, commands, cls.contract = cls.workload.compile(clang, linker, cls.elf)
        cls.raw = cls.elf.read_bytes()
        (cls.directory / "compile-contract.json").write_text(json.dumps({
            "guest_execution": False, "commands": commands, "contract": cls.contract,
        }, indent=2) + "\n")

    def test_original_case_binds_two_real_handler_returns_and_distinct_masks(self):
        self.assertEqual(self.contract.get("ordinary_signal_deliveries"), 2)
        self.assertEqual(self.contract.get("signal_return_path"), "KERNEL_RX_VDSO_RT_SIGRETURN")
        self.assertFalse(self.contract.get("application_restorer_selected"))
        self.assertTrue(self.contract.get("sa_restart_admitted"))
        self.assertFalse(self.contract.get("interrupted_restart_guest_covered"))
        self.assertEqual(self.contract.get("signal_masks_after_return"), [1 << 13, 1 << 14])
        self.assertEqual(self.contract.get("signal_stack_modes"), ["regular", "alternate"])
        self.assertTrue(self.contract.get("signal_exact_sp_restored"))
        self.assertEqual(self.contract["signal_helpers"]["handler"]["svc_numbers"], [132, 135])
        self.assertEqual(self.contract["signal_helpers"]["restorer"]["svc_numbers"], [139])
        self.assertEqual(self.contract["signal_helpers"]["restorer"]["terminal_instruction"], "BRANCH_TO_FAILURE")
        self.assertEqual(self.contract["signal_helpers"]["handler"]["terminal_instruction"], "RET_TO_RESTORER")
        self.assertEqual(self.contract["signal_helpers"]["handler"]["graph"],
                         "EXACT_FINITE_INSTRUCTIONS_AND_RESOLVED_TARGETS")
        self.assertFalse(self.contract["signal_wait_mask_eintr_covered"])
        self.assertFalse(self.contract["signal_copy_busy_injected"])

    def test_original_profile_capacity_and_fourteen_checks_remain(self):
        self.assertEqual(len(ci.CASES), 14)
        self.assertEqual(self.workload.feature, "v0303-native-owner-trial")
        self.assertEqual(self.workload.phases, 14)
        self.assertEqual(self.workload.profile["max_processes"], 1)
        self.assertEqual(self.workload.profile["max_threads_per_process"], 2)
        self.assertEqual(self.workload.profile["max_contexts"], 2)
        self.assertEqual(ci.TASK_VM_PAGES["runtime-thread"], 4)
        self.assertEqual(self.contract["expected_clones"], 1)
        self.assertEqual(self.contract["expected_execs"], 1)
        self.assertEqual(self.contract["clear_tid_stores"], 1)
        self.assertNotIn(22, self.contract["compiled_success_svc_numbers"])
        self.assertNotIn(73, self.contract["compiled_success_svc_numbers"])

    def test_compiled_helper_svc_or_return_corruption_is_rejected(self):
        load = self.parsed["segments"][0]
        for name in ("handler", "restorer"):
            item = symbol(self.raw, name, [load])
            offset = load["offset"] + item["va"] - load["va"]
            words = struct.unpack("<" + "I" * (item["size"] // 4),
                                  self.raw[offset:offset + item["size"]])
            svc_positions = [i for i, word in enumerate(words) if word == 0xd4000001]
            self.assertTrue(svc_positions, name)
            for index in (*svc_positions, len(words) - 1):
                with self.subTest(helper=name, word=index):
                    damaged = bytearray(self.raw)
                    struct.pack_into("<I", damaged, offset + index * 4, 0xd503201f)
                    with self.assertRaises(ValueError):
                        self.workload.contract(bytes(damaged), self.parsed)

    def test_compiled_helper_assertions_reachability_clobbers_and_failure_are_bound(self):
        """Mutate actual linked instructions, including the independent review's escapes."""
        load = self.parsed["segments"][0]

        def code(name):
            item = symbol(self.raw, name, [load])
            offset = load["offset"] + item["va"] - load["va"]
            words = struct.unpack("<" + "I" * (item["size"] // 4),
                                  self.raw[offset:offset + item["size"]])
            return offset, words

        handler_offset, handler = code("handler")
        restorer_offset, _ = code("restorer")
        failure_offset, _ = code("signal_failure")
        start_offset, main = code("_start")
        mutations = []
        for index in (2, 19, 26, 30, 35, 38, 47, 53):
            mutations.append((f"handler_assertion_{index}_nop", handler_offset + index * 4,
                              0xd503201f))
        mutations.extend([
            ("handler_entry_skips_to_ret", handler_offset, 0x14000000 | (len(handler) - 1)),
            ("handler_x26_clobber_nop", handler_offset + 57 * 4, 0xd503201f),
            ("handler_v0_clobber_nop", handler_offset + 58 * 4, 0xd503201f),
            ("handler_stack_branch_skips_to_ret", handler_offset + 9 * 4,
             0x54000003 | (59 - 9) << 5),
            ("handler_internal_branch_skips_to_ret", handler_offset + 15 * 4,
             0x14000000 | (59 - 15)),
            ("handler_assertion_targets_ret", handler_offset + 2 * 4,
             0x54000001 | (59 - 2) << 5),
            ("handler_state_address_shifted", handler_offset + 4 * 4, handler[4] + (8 << 10)),
            ("restorer_failure_branch_loops", restorer_offset + 8, 0x14000000),
            ("failure_exit_reports_success", failure_offset, 0xd2800000),
            ("failure_exit_svc_nop", failure_offset + 8, 0xd503201f),
            ("failure_loop_returns", failure_offset + 12, 0xd65f03c0),
        ])
        saves = [i for i in range(len(main) - 1)
                 if main[i:i + 2] == (0x910003e9, 0xf9001b69)]
        checks = [i for i in range(len(main) - 2)
                  if main[i:i + 3] == (0x910003e9, 0xf9401b6a, 0xeb0a013f)]
        self.assertEqual((len(saves), len(checks)), (2, 2))
        for number, index in enumerate(saves):
            mutations.append((f"round_{number + 1}_sp_save_nop", start_offset + (index + 1) * 4,
                              0xd503201f))
        for number, index in enumerate(checks):
            mutations.append((f"round_{number + 1}_sp_comparison_nop", start_offset + (index + 2) * 4,
                              0xd503201f))
            mutations.append((f"round_{number + 1}_sp_failure_edge_falls_through",
                              start_offset + (index + 3) * 4, 0x54000021))
        action = [i for i in range(len(main)-3) if main[i:i+4] == (0xd2800089,0xf2a20009,0xf9000409,0xf900081f)]
        self.assertEqual(len(action),1)
        mutations.extend([
            ("restore_application_SA_RESTORER",start_offset+(action[0]+1)*4,0xf2a28009),
            ("omit_null_application_restorer",start_offset+(action[0]+3)*4,0xd503201f),
        ])
        results = []
        for name, offset, replacement in mutations:
            with self.subTest(mutation=name):
                damaged = bytearray(self.raw)
                original = struct.unpack_from("<I", damaged, offset)[0]
                self.assertNotEqual(original, replacement)
                struct.pack_into("<I", damaged, offset, replacement)
                try:
                    self.workload.contract(bytes(damaged), self.parsed)
                except ValueError as error:
                    results.append({"mutation": name, "offset": offset,
                                    "original_word": f"0x{original:08x}",
                                    "replacement_word": f"0x{replacement:08x}",
                                    "contract_accepted": False, "error": str(error)})
                else:
                    self.fail(f"compiled fixture contract accepted {name}")
        (self.directory / "compiled-contract-mutations.json").write_text(json.dumps({
            "review_kind": "OFFLINE_COMPILED_FIXTURE_CONTRACT_MUTATION",
            "guest_execution": False, "elf_sha256": sha256(self.raw).hexdigest(),
            "source_sha256": {str(path): sha256((ROOT / path).read_bytes()).hexdigest() for path in (
                Path("tools/fixtures/v0303-native-runtime-thread.S"),
                Path("tools/native_owner_native_ci.py"),
                Path("tests/host/test_native_thread_signal_fixture.py"))},
            "mutations": results,
        }, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
