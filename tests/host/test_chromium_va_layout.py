"""VA admission must distinguish geometry, current backend capacity and runtime."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from tools import chromium_va_layout as layout
from tools import chromium_port as port


GIB = 1 << 30


def dimensions(small=True):
    size = (128 if small else 1024) * GIB
    extra = 0 if small else 224 * GIB
    return {
        "sandbox_size_bytes": size,
        "guard_each_bytes": 64 * GIB,
        "additional_trailing_guard_bytes": extra,
        "alignment_bytes": 4 * GIB,
        "pointer_compression_cage_bytes": 4 * GIB,
        "pointer_shift": 27 if small else 24,
        "access_masks": small,
        "full_reservation_bytes": size + 128 * GIB + extra,
    }


def reference():
    return {
        "id": "REF-A53-QEMU-4-current-signed-task",
        "user_va_bits": 39,
        "page_bytes": 4096,
        "anonymous_placement_window": [64 * GIB, 256 * GIB],
        "excluded_windows": [
            {"owner": "image", "range": [4 * GIB, 32 * GIB]},
            {"owner": "stack", "range": [384 * GIB, 448 * GIB]},
        ],
        "current_backend": {
            "aperture_bytes": 2 * 1024 * 1024,
            "max_reserved_pages": 8,
            "max_anonymous_committed_pages": 8,
            "max_owned_page_set_pages": 8,
            "region_slots": 16,
            "receipt_slots": 64,
        },
    }


class ChromiumVALayoutTests(unittest.TestCase):
    def test_ordinary_linux_cannot_fit_even_whole_el0(self):
        result = layout.evaluate(dimensions(False), reference())
        self.assertEqual(result["geometry"]["full_reservation_bytes"], 1376 * GIB)
        self.assertIn("RESERVATION_EXCEEDS_USER_VA", result["blockers"])
        self.assertFalse(result["native_ready"])

    def test_small_profile_fits_total_va_but_not_current_window(self):
        result = layout.evaluate(dimensions(), reference())
        self.assertNotIn("RESERVATION_EXCEEDS_USER_VA", result["blockers"])
        self.assertIn("NO_ALIGNED_PLACEMENT_IN_WINDOW", result["blockers"])
        self.assertEqual(result["geometry"]["aligned_candidate_count"], 0)
        self.assertIn("RESERVATION_EXCEEDS_ACTIVE_APERTURE", result["blockers"])
        self.assertIn("RESERVATION_EXCEEDS_CURRENT_VM_QUOTA", result["blockers"])

    def test_larger_arithmetic_window_never_certifies_runtime(self):
        candidate = reference()
        candidate["anonymous_placement_window"][1] = 384 * GIB
        result = layout.evaluate(dimensions(), candidate)
        self.assertTrue(result["geometry"]["fits"])
        self.assertEqual(result["geometry"]["aligned_candidate_count"], 17)
        self.assertEqual(result["geometry"]["first_candidate_base"], 64 * GIB)
        self.assertEqual(result["status"], "BLOCKED_NATIVE_RUNTIME")
        self.assertFalse(result["native_ready"])
        self.assertEqual(result["target_runtime"], "NOT_RUN")
        self.assertIn("COMPLETE_BROWSER_LAYOUT_UNBOUND", result["blockers"])

    def test_guard_and_cage_containment_does_not_double_count_cage(self):
        candidate = reference()
        candidate["anonymous_placement_window"] = [64 * GIB, 320 * GIB]
        result = layout.evaluate(dimensions(), candidate)
        geometry = result["geometry"]
        self.assertEqual(geometry["aligned_candidate_count"], 1)
        self.assertEqual(geometry["example_regions"], {
            "reservation": [64 * GIB, 320 * GIB],
            "front_guard": [64 * GIB, 128 * GIB],
            "sandbox": [128 * GIB, 256 * GIB],
            "pointer_compression_cage": [128 * GIB, 132 * GIB],
            "trailing_guard": [256 * GIB, 320 * GIB],
        })

    def test_one_page_alignment_loss_is_a_real_rejection(self):
        candidate = reference()
        candidate["anonymous_placement_window"] = [64 * GIB + 4096, 320 * GIB + 4096]
        self.assertFalse(layout.evaluate(dimensions(), candidate)["geometry"]["fits"])

    def test_collision_inside_reservation_removes_candidate(self):
        candidate = reference()
        candidate["anonymous_placement_window"] = [64 * GIB, 320 * GIB]
        candidate["excluded_windows"].append({"owner": "code", "range": [128 * GIB, 129 * GIB]})
        result = layout.evaluate(dimensions(), candidate)
        self.assertEqual(result["geometry"]["aligned_candidate_count"], 0)

    def test_touching_half_open_regions_are_not_collisions(self):
        candidate = reference()
        candidate["anonymous_placement_window"] = [64 * GIB, 320 * GIB]
        candidate["excluded_windows"].extend([
            {"owner": "before", "range": [63 * GIB, 64 * GIB]},
            {"owner": "after", "range": [320 * GIB, 321 * GIB]},
        ])
        self.assertEqual(layout.evaluate(dimensions(), candidate)["geometry"]["aligned_candidate_count"], 1)

    def test_unbounded_or_overflowing_inputs_are_rejected(self):
        for key, value in (("full_reservation_bytes", 1 << 64), ("pointer_shift", True),
                           ("guard_each_bytes", -1), ("alignment_bytes", 3),
                           ("sandbox_size_bytes", 0), ("access_masks", 1),
                           ("pointer_compression_cage_bytes", 1)):
            with self.subTest(key=key, value=value):
                broken = dimensions()
                broken[key] = value
                with self.assertRaises(layout.LayoutError):
                    layout.evaluate(broken, reference())

    def test_size_formula_and_pointer_shift_must_match(self):
        for key in ("full_reservation_bytes", "pointer_shift"):
            broken = dimensions()
            broken[key] += 1
            with self.assertRaises(layout.LayoutError):
                layout.evaluate(broken, reference())

    def test_reference_outside_legal_user_range_rejected(self):
        for interval in ([0, 513 * GIB], [-4096, 256 * GIB], [256 * GIB, 64 * GIB]):
            candidate = reference()
            candidate["anonymous_placement_window"] = interval
            with self.assertRaises(layout.LayoutError):
                layout.evaluate(dimensions(), candidate)

    def test_physical_budget_is_not_full_virtual_size(self):
        result = layout.evaluate(dimensions(), reference())
        current = result["current_backend"]
        self.assertEqual(current["maximum_anonymous_committed_bytes"], 32768)
        self.assertEqual(current["maximum_owned_page_set_bytes"], 32768)
        self.assertNotIn("maximum_committed_bytes", current)
        self.assertEqual(current["maximum_reserved_bytes"], 32768)
        self.assertEqual(result["geometry"]["full_reservation_bytes"], 256 * GIB)
        self.assertEqual(result["physical_allocation_measured"], False)

    def test_no_input_mutation(self):
        dims, backend = dimensions(), reference()
        before = deepcopy((dims, backend))
        layout.evaluate(dims, backend)
        self.assertEqual((dims, backend), before)

    def test_candidate_build_plan_selects_public_layout_and_keeps_runtime_blocked(self):
        plan = port.build_plan(port.load_contract(), sandbox_profile="cyxiaos-arm64-small-va")
        self.assertIn("v8_cyxiaos_small_va_sandbox = true", plan["gn_args"])
        self.assertIn("v8_cyxiaos_require_secure_sandbox = true", plan["gn_args"])
        self.assertEqual(plan["layout_check"]["dimensions"], dimensions())
        self.assertFalse(plan["ready_to_build"])
        self.assertFalse(plan["layout_check"]["native_ready"])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(layout.LayoutError):
            layout.report(port.load_contract(), "unreviewed-64-gib")

    def test_changed_native_source_binding_cannot_inherit_old_capacity(self):
        original = port.load_contract()
        document = layout.load_profiles(original)
        document["reference_backend"]["source_evidence"][0]["sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = (json.dumps(document) + "\n").encode()
            (root / "profiles.json").write_bytes(raw)
            lock = deepcopy(original.lock)
            lock["sandbox_profiles"].update(path="profiles.json", sha256=hashlib.sha256(raw).hexdigest())
            contract = SimpleNamespace(path=root / "lock.json", lock=lock)
            with self.assertRaisesRegex(layout.LayoutError, "Native reference changed"):
                layout.load_profiles(contract)

    def test_source_evidence_requires_the_actual_backend_files(self):
        original = port.load_contract()
        document = layout.load_profiles(original)
        for replacement in ([{"path": "README.md", "sha256": hashlib.sha256(
                (port.ROOT / "README.md").read_bytes()).hexdigest()}], [None]):
            with self.subTest(evidence=replacement), tempfile.TemporaryDirectory() as directory:
                changed = deepcopy(document)
                changed["reference_backend"]["source_evidence"] = replacement
                root = Path(directory)
                raw = json.dumps(changed).encode()
                (root / "profiles.json").write_bytes(raw)
                lock = deepcopy(original.lock)
                lock["sandbox_profiles"].update(path="profiles.json", sha256=hashlib.sha256(raw).hexdigest())
                contract = SimpleNamespace(path=root / "lock.json", lock=lock)
                with self.assertRaises(layout.LayoutError):
                    layout.load_profiles(contract)

    def test_extracted_observation_source_cannot_inherit_parent_binding(self):
        for source in (
                "kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs",
                "crates/posix/src/native_process/runtime_file.rs",
                "crates/driver-virtio/src/block/batched.rs",
                "crates/driver-virtio/src/queue.rs",
                "kernel/src/platform/virt/virtio_platform.rs",
                "kernel/build/cdcf-policy.json",
                "kernel/src/arch/aarch64/production/signed_business/task_vm/mapping_storage.rs",
                "crates/prototype/src/domains/tasks/scheduler/observation.rs",
                "crates/prototype/src/domains/tasks/scheduler/telemetry.rs",
                "kernel/src/arch/aarch64/production/signed_business/task_services/application_observation.rs",
                "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/observation.rs"):
            self.assertIn(source, layout.REFERENCE_SOURCES)
            original = port.load_contract()
            document = layout.load_profiles(original)
            evidence = {item["path"]: item for item in document["reference_backend"]["source_evidence"]}
            self.assertIn(source, evidence)
            evidence[source]["sha256"] = "0" * 64
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                raw = (json.dumps(document) + "\n").encode()
                (root / "profiles.json").write_bytes(raw)
                lock = deepcopy(original.lock)
                lock["sandbox_profiles"].update(path="profiles.json", sha256=hashlib.sha256(raw).hexdigest())
                contract = SimpleNamespace(path=root / "lock.json", lock=lock)
                with self.assertRaises(layout.LayoutError) as error:
                    layout.load_profiles(contract)
                self.assertEqual(str(error.exception), "Native reference changed: " + source)

    def test_process_layout_candidates_partition_and_class_presence(self):
        for name in layout.PROCESS_CLASSES:
            report = layout.evaluate_process_layout(layout.process_layout_candidate(name))
            self.assertEqual(report["status"], "BOUNDED_PROCESS_LAYOUT_CANDIDATE_VALID")
            self.assertFalse(report["native_ready"])
            self.assertEqual(report["target_runtime"], "NOT_RUN")
            self.assertEqual(report["covered_user_va_bytes"], 512 * GIB)
            self.assertEqual(report["aslr"], "CANDIDATE_FAIL_CLOSED")
        host = layout.evaluate_process_layout(layout.process_layout_candidate("v8-host"))
        self.assertEqual(host["virtual_reservation_bytes"], 256 * GIB)
        self.assertEqual(host["regions"][2]["purpose"], "libc")
        self.assertEqual(host["regions"][2]["range"], [16 * GIB, 32 * GIB])
        service = layout.evaluate_process_layout(layout.process_layout_candidate("service"))
        self.assertEqual(service["virtual_reservation_bytes"], 0)
        self.assertIsNone(service["v8"])
        for index in (3, 4, 6):
            self.assertEqual(service["regions"][index]["purpose"], "reserved")

    def test_process_layout_rejects_gap_overlap_unknown_class_and_v8_drift(self):
        for change in ("gap", "overlap", "missing", "v8_drift", "service_v8", "host_no_v8"):
            with self.subTest(change=change):
                name = "service" if change == "service_v8" else "v8-host"
                candidate = layout.process_layout_candidate(name)
                if change == "gap":
                    candidate["regions"][8]["range"][0] += 4096
                elif change == "overlap":
                    candidate["regions"][8]["range"][0] -= 4096
                elif change == "missing":
                    candidate["regions"].pop(2)
                elif change == "v8_drift":
                    candidate["v8"]["sandbox"][0] -= 4096
                elif change == "service_v8":
                    candidate["v8"] = layout.browser_trial_v1()["v8"]
                else:
                    candidate["v8"] = None
                with self.assertRaises(layout.LayoutError):
                    layout.evaluate_process_layout(candidate)
        with self.assertRaises(layout.LayoutError):
            layout.process_layout_candidate("renderer")
        candidate = layout.process_layout_candidate("v8-host")
        candidate["status"] = "PRODUCTION_READY"
        with self.assertRaises(layout.LayoutError):
            layout.evaluate_process_layout(candidate)

    def test_random_candidate_window_is_class_scoped_and_alignment_checked(self):
        host = layout.process_layout_candidate("v8-host")
        ok = layout.check_random_candidate(host, "anonymous", 320 * GIB, 16 * GIB)
        self.assertEqual(ok["window"], [320 * GIB, 336 * GIB])
        self.assertFalse(ok["native_ready"])
        for purpose, base, length in (
            ("image-loader", 4 * GIB, 4096),       # fixed class, not randomizable
            ("v8-reservation", 128 * GIB, 4096),   # handled by placement, not here
            ("reserved", 0, 4096),
            ("anonymous", 336 * GIB - 4096, 2 * 4096),  # escapes window
            ("anonymous", 320 * GIB + 1, 4096),    # unaligned
        ):
            with self.subTest(purpose=purpose, base=base):
                with self.assertRaises(layout.LayoutError):
                    layout.check_random_candidate(host, purpose, base, length)
        service = layout.process_layout_candidate("service")
        with self.assertRaises(layout.LayoutError):
            layout.check_random_candidate(service, "jit-code", 32 * GIB, 4096)
        layout.check_random_candidate(service, "file", 336 * GIB, 4096)

    def test_aslr_policy_is_a_fail_closed_candidate_not_a_profile(self):
        policy = layout.aslr_policy()
        self.assertEqual(policy["status"], "CANDIDATE_FAIL_CLOSED")
        self.assertFalse(policy["fallback_to_first_fit"])
        self.assertFalse(policy["native_ready"])
        self.assertEqual(policy["target_runtime"], "NOT_RUN")
        self.assertEqual(policy["max_attempts"], 16)
        self.assertEqual(policy["min_distinct_draws"], 2)
        self.assertEqual(policy["min_placement_slots"], 2)

    def test_process_candidate_does_not_mutate_input(self):
        candidate = layout.process_layout_candidate("v8-host")
        before = deepcopy(candidate)
        layout.evaluate_process_layout(candidate)
        layout.check_random_candidate(candidate, "anonymous", 320 * GIB, 4096)
        self.assertEqual(candidate, before)


if __name__ == "__main__":
    unittest.main()
