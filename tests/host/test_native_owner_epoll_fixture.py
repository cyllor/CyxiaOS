"""Independent rejection controls for the native epoll guest fixture.

Synthetic records only test the oracle; they are never native execution
evidence. The actual assembly must also pass its fixed instruction contract.
"""
from pathlib import Path
import json
import os
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
import native_owner_ipc_fixture as ipc
from tests.host import test_native_owner_arena_fixture as arena
from tests.host.native_epoll_phase10 import Phase10, compile_fixture
from elf64 import symbol


class EpollFixtureTests(unittest.TestCase):
    def workload(self):
        return ci.workload_for("runtime-epoll")

    def test_independent_case_keeps_the_existing_grant_and_old_cases(self):
        work = self.workload()
        self.assertIn("runtime-epoll", ci.CASES)
        self.assertNotIn("runtime-epoll", ci.LEGACY_CASES)
        self.assertEqual(work.feature, "v0303-native-ipc-trial")
        self.assertEqual(work.task_grant(), ipc.ArenaWorkload().task_grant())
        self.assertEqual(ipc.IpcWorkload().case, "runtime-ipc")
        self.assertEqual(ipc.ArenaWorkload().case, "runtime-arena")
        self.assertNotEqual(work.source, ipc.IpcWorkload().source)
        self.assertIn(ROOT / "tools/native_owner_epoll_fixture.py", work.extra_sources)
        self.assertIn(ROOT / "tools/native_owner_ipc_fixture.py", work.extra_sources)

    def test_compiled_graph_cannot_drop_epoll_calls_or_assertion_phases(self):
        import native_owner_epoll_fixture as epoll
        work = self.workload()
        words = [0xD2800013 | phase << 5 for phase in range(1, work.phases + 1)]
        for nr in epoll.CALLS:
            words.extend((0xD2800008 | nr << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = work.instruction_contract(code)
        self.assertEqual(contract["epoll_event_bytes"], 16)
        self.assertFalse(contract["normal_chromium_capacity"])
        self.assertEqual(contract["ordinary_processes"], 3)
        self.assertEqual(contract["bounded_maxevents"], 1)
        for nr in (20, 21, 22):
            mutated = code.replace(struct.pack("<I", 0xD2800008 | nr << 5),
                                   struct.pack("<I", 0xD2800008 | 73 << 5), 1)
            with self.subTest(syscall=nr), self.assertRaises(ValueError):
                work.instruction_contract(mutated)
        for mutated in (code[4:], code[:-8], code + b"\0"):
            with self.assertRaises(ValueError):
                work.instruction_contract(mutated)
        # A legacy IPC success graph cannot stand in for this new case.
        legacy = b"".join(struct.pack("<I", 0xD2800013 | n << 5) for n in range(1, 29))
        legacy += b"".join(struct.pack("<II", 0xD2800008 | n << 5, 0xD4000001)
                           for n in ipc.CALLS)
        with self.assertRaises(ValueError):
            work.instruction_contract(legacy)

    def test_original_rights_and_physical_retirement_obligations_stay_required(self):
        work = self.workload()
        protected = work.verify_report(arena.protected())
        captures = {"arena": arena.capture(), "runtime": arena.runtime(),
                    "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED),
                    "epoll": struct.pack("<8Q", 0x43595845504f4c31, 1, 24, 0, 0, 1, 24, 1)}
        result = work.verify_extra(captures, protected)
        self.assertEqual(result["runtime"]["live_ofd_refs"], 0)
        self.assertEqual(result["arena"]["retired_processes"], 3)
        self.assertEqual(result["epoll"]["eintr"], 1)
        for change in ({"runtime": arena.runtime(live_ofd_refs=1)},
                       {"runtime": arena.runtime(pending_waits=1)},
                       {"arena": arena.capture(retired_processes=2)},
                       {"ipc": bytes(len(ipc.FIELDS) * 8)}):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                work.verify_extra({**captures, **change}, protected)
        for change in ({"exit_code": 5}, {"state": 3}, {"vm_live_pages": 1}):
            with self.assertRaises(ValueError):
                work.verify_report(arena.protected(**change))


class CompiledEpollMaskTests(unittest.TestCase):
    """Only the immediate subrange executes; the signal graph is separate."""
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-epoll-assertions-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_EPOLL_FIXTURE_EVIDENCE", cls.temporary.name))
        cls.directory.mkdir(parents=True, exist_ok=True)
        cls.workload = ci.workload_for("runtime-epoll")
        cls.raw, cls.parsed, cls.code = compile_fixture(cls.workload.source, cls.directory)
        cls.contract = cls.workload.contract(cls.raw, cls.parsed)
        cls.immediate_word = cls.contract["immediate_mask_subrange"]["begin_word"]

    def execute(self, fault=None):
        result = Phase10(self.code, fault, immediate_word=self.immediate_word).execute()
        (self.directory / ((fault or "supported-mask") + ".json")).write_text(
            json.dumps(result, indent=2) + "\n")
        return result

    def test_compiled_immediate_subrange_accepts_mask_without_claiming_signal_execution(self):
        result = self.execute()
        self.assertTrue(result["immediate_checks_completed"], result)
        self.assertEqual(result["scope"], "PHASE10_IMMEDIATE_MASK_SUBRANGE")
        self.assertFalse(result["signal_chain_executed"])
        self.assertEqual(result["initial_state"], "EMPTY_EPOLL_5_MASK_ZERO_CLEAN_SCRATCH")
        self.assertNotIn("reached_phase_11", result)
        self.assertEqual(result["mask"], 0)
        self.assertEqual(result["ppoll_timespec_after"], [0] * 16)
        mask_calls = [row for row in result["calls"] if "temporary_mask" in row]
        self.assertEqual([row["temporary_mask"] for row in mask_calls], [1 << 9])
        queries = [row for row in result["calls"] if row["nr"] == 135]
        self.assertEqual(len(queries), 2)
        self.assertEqual([row["args"][2] for row in queries], [0x100100, 0x100108])
        self.assertEqual([row["mask_before"] for row in queries], [0, 0])
        self.assertEqual(self.workload.contract(self.raw, self.parsed)["assertion_phases"],
                         list(range(1, 36)))

    def test_compiled_assertions_reject_independent_mask_event_and_oneshot_faults(self):
        for fault in ("reject-valid-mask", "leak-temporary-mask", "truncate-high-data",
                      "drop-readiness-bit", "accept-bad-mask-size", "accept-zero-maxevents",
                      "consume-on-bad-output", "drop-mod-rearm", "ignore-oneshot"):
            with self.subTest(fault=fault):
                result = self.execute(fault)
                self.assertFalse(result["immediate_checks_completed"], result)
                self.assertEqual(result["failure_phase"], 10)

    def test_decoder_rejects_unknown_inputs_instead_of_claiming_a_fixture_result(self):
        for invalid in (b"", self.code + b"\0"):
            with self.subTest(kind="code extent"), self.assertRaisesRegex(
                    AssertionError, "invalid compiled phase code extent"):
                Phase10(invalid, immediate_word=self.immediate_word)
        with self.assertRaisesRegex(AssertionError, "unknown phase fault"):
            Phase10(self.code, "reject_valid_mask", immediate_word=self.immediate_word)
        with self.assertRaises(TypeError):
            Phase10(self.code)
        for entry in (0, self.immediate_word - 1, True):
            with self.subTest(entry=entry), self.assertRaisesRegex(AssertionError, "explicit immediate-mask entry"):
                Phase10(self.code, immediate_word=entry)
        phase = Phase10(self.code, immediate_word=self.immediate_word)
        later_controls = [i for i in range(phase.begin + 1, phase.end)
                          if phase.words[i] == 0x91038283]
        self.assertTrue(later_controls)
        for entry in later_controls:
            with self.subTest(mod_entry=entry), self.assertRaisesRegex(AssertionError, "explicit immediate-mask entry"):
                Phase10(self.code, immediate_word=entry)
        malformed = bytearray(self.code)
        # The first body instruction must not be silently treated as a NOP.
        struct.pack_into("<I", malformed, (phase.begin + 1) * 4, 0xD503201F)
        with self.assertRaisesRegex(AssertionError, "unsupported phase instruction"):
            Phase10(malformed, immediate_word=self.immediate_word).execute()
        with self.assertRaisesRegex(AssertionError, "outside original scratch"):
            phase.access(0x100000 + 272, 1)
        # Only the original failure epilogue is a legitimate rejection target.
        phase.pc = phase.end + 1
        with self.assertRaisesRegex(AssertionError, "original .Lfailed epilogue"):
            phase.execute()


class EpollWaitSignalFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-epoll-wait-signal-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_EPOLL_WAIT_SIGNAL_EVIDENCE", cls.temporary.name))
        cls.directory.mkdir(parents=True, exist_ok=True)
        cls.workload = ci.workload_for("runtime-epoll")
        cls.raw, cls.parsed, cls.code = compile_fixture(cls.workload.source, cls.directory)
        cls.contract = cls.workload.contract(cls.raw, cls.parsed)
        (cls.directory / "compile-contract.json").write_text(json.dumps({
            "guest_execution": False, "contract": cls.contract,
        }, indent=2) + "\n")

    def test_compiled_fixture_binds_real_wait_signal_helpers(self):
        self.assertIn("wait_signal", self.contract,
                      "the original phase has no pending-signal/handler/sigreturn assertion chain")
        signal = self.contract["wait_signal"]
        self.assertEqual(signal["signal"], 10)
        self.assertEqual(signal["handler_deliveries"], 1)
        self.assertEqual(signal["wait_timeout_ms"], 1)
        self.assertEqual(signal["original_mask"], 8704)
        self.assertEqual(signal["temporary_mask"], 16384)
        self.assertEqual(signal["handler_mask"], 18944)
        self.assertEqual(signal["return_path"], "REAL_HANDLER_AND_RT_SIGRETURN")
        self.assertTrue(signal["exact_sp_and_integer_fpsimd_restoration"])
        self.assertFalse(signal["signal_after_parking_covered"])
        self.assertFalse(signal["copy_busy_injected"])
        graphs = signal["graphs"]
        self.assertEqual(graphs["epoll_signal_handler"]["svc_numbers"], [135])
        self.assertEqual(graphs["epoll_signal_restorer"]["svc_numbers"], [139])
        self.assertEqual(graphs["epoll_failure"]["svc_numbers"], [94])
        self.assertTrue(all(row["graph"] == "EXACT_FINITE_INSTRUCTIONS_AND_RESOLVED_TARGETS"
                            for row in graphs.values()))

    def test_renderer_retries_only_eagain_after_poll_and_still_requires_one_byte(self):
        from native_owner_epoll_fixture import branch_target
        words = struct.unpack(f"<{len(self.code) // 4}I", self.code)
        begin = words.index(0xd2800013 | 22 << 5)  # phase 22
        end = words.index(0xd2800013 | 23 << 5)
        poll, recv = [i for i in range(begin, end) if words[i] == 0xd4000001]
        self.assertEqual((words[poll - 1], words[recv - 1]), (0xd2800928, 0xd2801a88))
        limit = words.index(0x52800076, poll + 1, recv)  # mov w22, #3
        self.assertEqual(words[limit + 1:limit + 6], (
            0x92800009, 0xf9002a89, 0xf9003a9f, 0xa9087e9f, 0xf9004a89,
        ))  # reset flags, payload and rights before every attempt
        self.assertEqual(end, recv + 7)
        self.assertEqual((words[recv + 1], words[recv + 3], words[recv + 5]),
                         (0xb1002c1f, 0x710006d6, 0xf100041f))  # cmn #11, subs #1, cmp #1
        load = self.parsed["segments"][0]
        start = symbol(self.raw, "_start", [load])["va"]
        failed = symbol(self.raw, "epoll_failure", [load])["va"]
        for pc, target in ((recv + 2, start + (recv + 5) * 4),
                           (recv + 4, start + (limit + 1) * 4),
                           (recv + 6, failed)):
            self.assertEqual(words[pc] & 0xff00001f, 0x54000001)  # b.ne
            self.assertEqual(branch_target(words[pc], start + pc * 4, 19, 5), target)

    def test_existing_storage_pages_profile_and_phases_are_preserved(self):
        self.assertEqual(self.workload.feature, "v0303-native-ipc-trial")
        self.assertEqual(self.workload.task_grant(), ipc.ArenaWorkload().task_grant())
        self.assertEqual(self.workload.phases, 35)
        self.assertEqual(self.contract["assertion_phases"], list(range(1, 36)))
        self.assertEqual(self.contract["ordinary_processes"], 3)
        self.assertEqual(self.contract["independent_address_spaces"], 3)
        self.assertEqual(len(ci.CASES), 14)
        loads = self.parsed["segments"]
        self.assertEqual([row["flags"] for row in loads], [5, 6])
        self.assertEqual([(row["mem"] + 4095) // 4096 for row in loads], [2, 2])
        self.assertEqual(loads[1]["size"], 4369)
        storage = symbol(self.raw, "storage", [loads[1]])
        byte = symbol(self.raw, "byte", [loads[1]])
        self.assertEqual(byte["va"] - storage["va"], 272)
        self.assertEqual(self.contract["wait_signal"]["scratch_bytes"], 272)
        self.assertTrue(self.contract["wait_signal"]["ordinary_stack"])

    def test_ppoll_has_an_independent_signal_frame_restore_graph(self):
        self.assertIn("ppoll_wait_signal", self.contract,
                      "ppoll has no native pending-signal/handler/sigreturn assertion chain")
        signal = self.contract["ppoll_wait_signal"]
        self.assertEqual(signal["syscall"], 73)
        self.assertEqual(signal["signal"], 12)
        self.assertEqual(signal["poll_fd"], 2)
        self.assertEqual(signal["wait_timeout_ns"], 1048576)
        self.assertEqual(signal["original_mask"], 10240)
        self.assertEqual(signal["temporary_mask"], 4)
        self.assertEqual(signal["handler_mask"], 2564)
        self.assertTrue(signal["exact_sp_and_integer_fpsimd_restoration"])
        self.assertEqual(signal["ambient_mask_after_cleanup"], 0)
        self.assertEqual(signal["restored_register_assertions"],
                         ["SP", "x26", "v0.d[0]", "v0.d[1]"])
        self.assertFalse(signal["signal_after_parking_covered"])
        self.assertFalse(signal["copy_busy_injected"])
        graphs = signal["graphs"]
        self.assertEqual(graphs["ppoll_wait_signal"]["svc_numbers"],
                         [135, 134, 135, 178, 130, 136, 73, 135, 136, 134, 135])
        self.assertEqual(graphs["ppoll_signal_handler"]["svc_numbers"], [135])
        self.assertEqual(graphs["ppoll_signal_restorer"]["svc_numbers"], [139])
        oracle = self.contract["ppoll_signal_oracle"]
        self.assertEqual((oracle["calls"], oracle["eintr"], oracle["handler_deliveries"]),
                         (1, 1, 1))
        self.assertFalse(oracle["independent_protected_kernel_counter"])
        self.assertEqual(oracle["count_semantics"], "FINITE_GUEST_PATH_EXPECTATIONS")
        self.assertEqual(self.contract["epoll_retirement_oracle"]["calls"], 24)
        self.assertEqual(self.contract["epoll_retirement_oracle"]["eintr"], 1)
        self.assertEqual(ipc.EXPECTED[ipc.FIELDS.index("ppoll")], 4)

    def graph(self, name):
        load = self.parsed["segments"][0]
        item = symbol(self.raw, name, [load])
        offset = load["offset"] + item["va"] - load["va"]
        words = struct.unpack("<" + "I" * (item["size"] // 4),
                              self.raw[offset:offset + item["size"]])
        return item, offset, words

    def reject_mutations(self, name, mutations):
        records = []
        for label, offset, word in mutations:
            damaged = bytearray(self.raw)
            original = struct.unpack_from("<I", damaged, offset)[0]
            struct.pack_into("<I", damaged, offset, word)
            with self.subTest(mutation=label), self.assertRaises(ValueError) as rejected:
                self.workload.contract(bytes(damaged), self.parsed)
            records.append({"mutation": label, "offset": offset,
                            "original_word": f"{original:08x}", "mutated_word": f"{word:08x}",
                            "rejection": str(rejected.exception)})
        (self.directory / (name + ".json")).write_text(json.dumps({
            "kind": "COMPILED_GRAPH_REJECTION_ONLY", "guest_execution": False,
            "mutations": records,
        }, indent=2) + "\n")

    def test_each_signal_instruction_is_required_including_cleanup_and_clobbers(self):
        mutations = []
        for name in ("epoll_phase10_prefix", "epoll_wait_signal", "epoll_signal_handler",
                     "epoll_signal_restorer", "epoll_failure"):
            _, offset, words = self.graph(name)
            for index in range(len(words)):
                mutations.append((f"{name}_word_{index}_nop", offset + index * 4, 0xd503201f))
        self.reject_mutations("instruction-negative-controls", mutations)

    def test_each_ppoll_signal_instruction_is_required(self):
        mutations = []
        for name in ("ppoll_wait_signal", "ppoll_signal_handler", "ppoll_signal_restorer"):
            _, offset, words = self.graph(name)
            for index in range(len(words)):
                mutations.append((f"{name}_word_{index}_nop", offset + index * 4, 0xd503201f))
        self.reject_mutations("ppoll-instruction-negative-controls", mutations)

    def test_ppoll_success_skips_and_incorrect_signal_arguments_are_rejected(self):
        load = self.parsed["segments"][0]
        immediate = symbol(self.raw, "epoll_immediate_mask", [load])["va"]
        signal, offset, words = self.graph("ppoll_wait_signal")
        handler, handler_offset, handler_words = self.graph("ppoll_signal_handler")
        restorer, restorer_offset, _ = self.graph("ppoll_signal_restorer")
        old_signal, old_offset, old_words = self.graph("epoll_wait_signal")

        def jump(pc, target):
            return 0x14000000 | (((target - pc) // 4) & 0x3ffffff)

        mutations = [
            ("ppoll_entry_skips_chain", offset, jump(signal["va"], immediate)),
            ("epoll_cleanup_skips_ppoll", old_offset + (len(old_words) - 1) * 4,
             jump(old_signal["va"] + old_signal["size"] - 4, immediate)),
            ("ppoll_handler_skips_checks", handler_offset,
             jump(handler["va"], handler["va"] + handler["size"] - 4)),
            ("ppoll_restorer_skips_nr139", restorer_offset, jump(restorer["va"], immediate)),
            ("ppoll_uses_epoll_sigusr1", offset + 21 * 4, 0xd2800140),
            ("ppoll_zero_temporary_mask", offset + 59 * 4, 0xaa1f03e9),
            ("ppoll_targets_already_readable_socket", offset + 62 * 4, 0x52800069),
            ("ppoll_zero_timeout_wins_before_signal", offset + 71 * 4, 0xf900045f),
            ("ppoll_uses_nr22", offset + 74 * 4, 0xd28002c8),
            ("ppoll_accepts_eagain_as_eintr", offset + 76 * 4, 0xb1002c1f),
            ("ppoll_handler_returns_to_wrong_register",
             handler_offset + (len(handler_words) - 1) * 4, 0xd65f0120),
        ]
        for name, item, location, graph in (
                ("ppoll", signal, offset, words),
                ("ppoll_handler", handler, handler_offset, handler_words)):
            for index, word in enumerate(graph):
                if word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
                    changed = (word & ~(0x7ffff << 5)) | (
                        ((immediate - item["va"] - index * 4) // 4 & 0x7ffff) << 5)
                    mutations.append((f"{name}_assertion_{index}_targets_success",
                                      location + index * 4, changed))
        for name, location, graph, index in (
                ("ppoll_handler_address", offset, words, 11),
                ("ppoll_restorer_address", offset, words, 17),
                ("ppoll_storage_address", handler_offset, handler_words, 3)):
            mutations.append((name + "_plus_four", location + index * 4,
                              graph[index] + (4 << 10)))
        self.reject_mutations("ppoll-control-flow-negative-controls", mutations)

    def test_ppoll_signal_does_not_relax_the_original_protected_counters(self):
        protected = self.workload.verify_report(arena.protected())
        captures = {"arena": arena.capture(), "runtime": arena.runtime(),
                    "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED),
                    "epoll": struct.pack("<8Q", 0x43595845504f4c31, 1, 24, 0, 0, 1, 24, 1)}
        verified = self.workload.verify_extra(captures, protected)
        self.assertEqual(verified["ipc"]["ppoll"], 4)
        self.assertEqual(verified["ipc"]["expired_polls"], 1)
        self.assertEqual(verified["epoll"]["eintr"], 1)
        for field in ("ppoll", "expired_polls"):
            changed = list(ipc.EXPECTED)
            changed[ipc.FIELDS.index(field)] += 1
            with self.subTest(counter=field), self.assertRaises(ValueError):
                self.workload.verify_extra({**captures,
                    "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *changed)}, protected)

    def test_success_skips_wrong_addresses_and_retargeted_assertions_are_rejected(self):
        load = self.parsed["segments"][0]
        immediate = symbol(self.raw, "epoll_immediate_mask", [load])["va"]
        prefix, prefix_offset, _ = self.graph("epoll_phase10_prefix")
        signal, signal_offset, signal_words = self.graph("epoll_wait_signal")
        handler, handler_offset, handler_words = self.graph("epoll_signal_handler")
        restorer, restorer_offset, _ = self.graph("epoll_signal_restorer")
        failure, failure_offset, _ = self.graph("epoll_failure")

        def jump(pc, target):
            return 0x14000000 | (((target - pc) // 4) & 0x3ffffff)

        mutations = [
            ("prefix_skips_signal", prefix_offset + 4, jump(prefix["va"] + 4, immediate)),
            ("signal_entry_skips_chain", signal_offset, jump(signal["va"], immediate)),
            ("previous_phase_skips_signal", prefix_offset - 4, jump(prefix["va"] - 4, immediate)),
            ("handler_skips_to_ret", handler_offset, jump(handler["va"], handler["va"] + handler["size"] - 4)),
            ("restorer_skips_nr139", restorer_offset, jump(restorer["va"], failure["va"])),
            ("failure_exits_successfully", failure_offset + 4, 0xaa1f03e0),
            ("zero_timeout_commits_before_signal", signal_offset + 64 * 4, 0xd2800003),
            ("handler_returns_to_wrong_register", handler_offset + (len(handler_words) - 1) * 4, 0xd65f0120),
        ]
        for name, item, offset, words in (
                ("signal", signal, signal_offset, signal_words),
                ("handler", handler, handler_offset, handler_words)):
            for index, word in enumerate(words):
                if word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
                    changed = (word & ~(0x7ffff << 5)) | (
                        ((immediate - item["va"] - index * 4) // 4 & 0x7ffff) << 5)
                    mutations.append((f"{name}_assertion_{index}_targets_success", offset + index * 4, changed))
        for name, offset, words, index in (
                ("handler_address", signal_offset, signal_words, 11),
                ("restorer_address", signal_offset, signal_words, 17),
                ("storage_address", handler_offset, handler_words, 3)):
            mutations.append((name + "_plus_four", offset + index * 4, words[index] + (4 << 10)))
        self.reject_mutations("control-flow-negative-controls", mutations)

    def test_actual_epoll_report_requires_one_eintr_and_complete_retirement(self):
        protected = self.workload.verify_report(arena.protected())
        captures = {"arena": arena.capture(), "runtime": arena.runtime(),
                    "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED)}
        values = (0x43595845504f4c31, 1, 24, 0, 0, 1, 24, 1)
        raw = struct.pack("<8Q", *values)
        self.assertIn("epoll", self.workload.extra_reports)
        self.assertNotIn("epoll", self.workload.optional_observation_reports)
        result = self.workload.verify_extra({**captures, "epoll": raw}, protected)
        self.assertEqual(result["epoll"]["eintr"], 1)
        self.assertEqual(result["epoll"]["calls"], result["epoll"]["terminals"])
        malformed = [b"", raw[:-1], raw + b"\0", bytes(64)]
        for index in range(8):
            changed = list(values)
            changed[index] += 1
            malformed.append(struct.pack("<8Q", *changed))
        malformed.append(struct.pack("<8Q", *values[:-1], 0))
        for index, damaged in enumerate(malformed):
            with self.subTest(report=index), self.assertRaises(ValueError):
                self.workload.verify_extra({**captures, "epoll": damaged}, protected)
        with self.assertRaises(ValueError):
            self.workload.verify_extra(captures, protected)
        with self.assertRaises(ValueError):
            self.workload.verify_extra({**captures, "epoll": raw}, {**protected, "state": 3})


if __name__ == "__main__":
    unittest.main()
