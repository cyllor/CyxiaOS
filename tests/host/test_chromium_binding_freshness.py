"""Binding freshness regression for SG-1/WP-01: bound digests must track the tree.

A stale native-source binding is a hard rejection (exit 1), never an inherited
capacity claim; a fresh binding still reports BLOCKED_NATIVE_RUNTIME (exit 2).
Artificial drift in either binding layer must be rejected. Candidate evidence
only: no gate, sandbox or runtime admission is claimed here.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import chromium_va_layout as layout
from tools import chromium_port as port
from tools import chromium_profile_bindings as bindings


PROFILES = ("upstream-linux-arm64", "cyxiaos-arm64-small-va")
DRIFTED_INTEGRATION_SOURCE = "kernel/Cargo.toml"
NATIVE_WINDOW_RECOVERY_AND_COLD_SOURCES = (
    "crates/kernel-core/src/v0302/budget/window_ledger.rs",
    "crates/prototype/src/domains/tasks/memory_cold.rs",
    "crates/prototype/src/domains/tasks/memory_cold/ram.rs",
    "kernel/src/arch/aarch64/production/role_loader.rs",
    "kernel/src/arch/aarch64/production/role_loader/retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/scheduler_domain.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement/peer.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/cold.rs",
    "kernel/src/arch/aarch64/production/signed_business/window_certificate.rs",
    "kernel/src/arch/aarch64/production/signed_business/window_owner.rs",
)
NATIVE_GROUP_CAPACITY_SOURCES = (
    "crates/kernel-core/src/control_plane/d02_policy_origin.rs",
    "crates/prototype/src/domains/tasks/scheduler/completion_supply.rs",
    "kernel/src/arch/aarch64/production/signed_business/pool/affinity.rs",
    "kernel/src/arch/aarch64/production/signed_control/native/observation.rs",
    "kernel/src/arch/aarch64/production/signed_d02.rs",
    "crates/kernel-core/src/control_plane/pie_image_v0199/native_dynamic.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/group_custody.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/fork.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/native_owner/group_policy.rs",
    "kernel/build/business_package.rs",
    "kernel/build/startup_catalog.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/managed_roots.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/fork_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/linux_fork.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/vfork.rs",
    "crates/kernel-core/src/security/inheritance_matrix.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/arena.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/fork_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/fork_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/child_failure.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/root_provenance.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/runtime_registry.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/pool.rs",
)
PAGED_STARTUP_SOURCES = (
    "kernel/src/arch/aarch64/production/signed_business/file_owner/client_read.rs",
    "crates/posix/src/executable.rs",
    "crates/posix/src/executable/paged.rs",
    "crates/posix/src/auxv.rs",
)
NATIVE_EPOLL_SOURCES = (
    "crates/posix/src/native_process/epoll.rs",
)
NATIVE_FILE_CUSTODY_SOURCES = (
    "kernel/src/arch/aarch64/production/signed_business/file_owner/client_read.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_bridge.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_lease.rs",
)
NATIVE_SIGNAL_SOURCES = (
    "crates/posix/src/signal/vdso_image.rs",
    "crates/posix/src/signal/vdso_trampoline.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/signal_restart.rs",
)
DYNAMIC_STARTUP_SOURCES = (
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/legacy_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/legacy_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_resident/console_turn.rs",
    "kernel/src/arch/aarch64/production/resident.rs",
    "crates/kernel-core/src/control_plane/d02_owner_v0199.rs",
    "crates/contracts/src/task_capacity.rs",
    "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
    "crates/kernel-core/src/control_plane/d02_profile.rs",
    "crates/kernel-core/src/security/process.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/file_owner.rs",
    "crates/prototype/src/domains/tasks.rs",
    "crates/prototype/src/domains/tasks/scheduler/profile.rs",
    "crates/prototype/src/domains/tasks/spawn.rs",
    "kernel/src/arch/aarch64/production/authorized.rs",
    "kernel/src/arch/aarch64/production/service_placement.rs",
    "kernel/src/arch/aarch64/production/signed_business/pool.rs",
    "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs",
    "crates/contracts/src/lib.rs",
    "crates/contracts/src/realtime.rs",
    "crates/prototype/src/domains/tasks/scheduler.rs",
    "crates/prototype/src/domains/tasks/scheduler/realtime.rs",
    "crates/kernel-core/src/security/realtime.rs",
    "kernel/build/business_realtime.rs",
    "kernel/src/arch/aarch64/production/signed_business/native_turn.rs",
    "kernel/src/arch/aarch64/production/signed_business/realtime.rs",
    "kernel/src/arch/aarch64/production/startup_catalog.rs",
    "kernel/src/arch/aarch64/production/network_worker.rs",
    "kernel/src/arch/aarch64/production/signed_business/worker_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement/mailbox.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_worker_observation.rs",
    "kernel/src/arch/aarch64/production/signed_resident.rs",
    "kernel/src/arch/aarch64/production/signed_resident/fence_observation.rs",
)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def run_cli(*arguments):
    return subprocess.run(
        [sys.executable, "-B", str(port.ROOT / "tools/chromium_port.py"), *arguments],
        capture_output=True, text=True, timeout=60, cwd=port.ROOT)


class BindingFreshnessTests(unittest.TestCase):
    def test_candidate_mirror_and_inventory_match_the_port(self):
        # A port-only rebind can pass both native and B0 checks while leaving
        # the preparation workflow with an older browser evidence snapshot.
        design = port.ROOT / bindings.DESIGN_DIR
        source = port.ROOT / bindings.DEFAULT_CANDIDATES
        relative = "verification/browser/" + source.name
        expected = sha256(source.read_bytes())
        self.assertEqual(sha256((design / relative).read_bytes()), expected,
                         "sync the browser candidate mirror before refreshing the design inventory")
        manifest = json.loads((design / "manifest.json").read_bytes())
        self.assertEqual([row["sha256"] for row in manifest["files"] if row["path"] == relative],
                         [expected])
        self.assertIn(f"{expected}  {relative}", (design / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines())

    def test_all_bound_native_sources_match_the_real_tree(self):
        contract = port.load_contract()
        document = layout.load_profiles(contract)
        evidence = document["reference_backend"]["source_evidence"]
        self.assertEqual(len(evidence), len(layout.REFERENCE_SOURCES))
        self.assertEqual({item["path"] for item in evidence}, set(layout.REFERENCE_SOURCES))
        self.assertTrue(set((*NATIVE_GROUP_CAPACITY_SOURCES, *PAGED_STARTUP_SOURCES, *NATIVE_EPOLL_SOURCES,
                             *NATIVE_FILE_CUSTODY_SOURCES, *NATIVE_WINDOW_RECOVERY_AND_COLD_SOURCES,
                             *DYNAMIC_STARTUP_SOURCES, *NATIVE_SIGNAL_SOURCES)) <= layout.REFERENCE_SOURCES)
        for item in evidence:
            with self.subTest(path=item["path"]):
                self.assertLessEqual(set(item), {"path", "sha256", "drift_reason"})
                if "drift_reason" in item:
                    self.assertIsInstance(item["drift_reason"], str)
                    self.assertTrue(item["drift_reason"].strip())
                raw = (port.ROOT / item["path"]).read_bytes()
                self.assertEqual(sha256(raw), item["sha256"])

    def test_rebound_integration_source_records_its_drift_reason(self):
        document = layout.load_profiles(port.load_contract())
        entry = next(item for item in document["reference_backend"]["source_evidence"]
                     if item["path"] == DRIFTED_INTEGRATION_SOURCE)
        self.assertIn("drift_reason", entry)
        self.assertIn("42f3776b", entry["drift_reason"])

    def test_profile_document_digest_binding_is_fresh(self):
        contract = port.load_contract()
        ref = contract.lock["sandbox_profiles"]
        raw = (contract.path.parent / ref["path"]).read_bytes()
        self.assertEqual(sha256(raw), ref["sha256"])

    def test_layout_check_cli_stays_blocked_exit_2_for_both_profiles(self):
        for profile in PROFILES:
            with self.subTest(profile=profile):
                result = run_cli("layout-check", "--sandbox-profile", profile)
                self.assertEqual(result.returncode, 2, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], "BLOCKED_NATIVE_RUNTIME")
                self.assertFalse(report["native_ready"])
                self.assertFalse(report["geometry"]["fits"])
                self.assertEqual(report["target_runtime"], "NOT_RUN")
                self.assertTrue(report["native_sources_verified"])
                self.assertEqual(report["current_backend"]["maximum_reserved_bytes"], 8 * 4096)
                self.assertEqual(report["bounded_vm_capacity"]["status"], "BLOCKED_RUNTIME_BINDING")
                self.assertEqual(report["bounded_vm_capacity"]["deployment"]["revision"], 1)
                self.assertEqual(report["bounded_vm_capacity"]["deployment"]["sparse_pages"], 8)

    def test_build_plan_keeps_missing_prerequisites(self):
        contract = port.load_contract()
        for profile in PROFILES:
            with self.subTest(profile=profile):
                plan = port.build_plan(contract, sandbox_profile=profile)
                self.assertFalse(plan["ready_to_build"])
                self.assertFalse(plan["commands_executed"])
                self.assertTrue(plan["missing_prerequisites"])
                self.assertTrue(any(reason.startswith("VA/runtime: ")
                                    for reason in plan["missing_prerequisites"]))
                self.assertFalse(plan["layout_check"]["native_ready"])

    def test_artificial_bound_digest_drift_is_rejected(self):
        original = port.load_contract()
        document = layout.load_profiles(original)
        targets = (DRIFTED_INTEGRATION_SOURCE,
                   "crates/kernel-core/src/security/memory/vm_budget.rs",
                   "crates/kernel-core/src/control_plane/pie_image_v0199/native_static.rs",
                   "kernel/src/arch/aarch64/production/signed_business/task_services/stop_requests.rs",
                   "crates/posix/src/native_process.rs",
                   "crates/posix/src/limits.rs", *NATIVE_GROUP_CAPACITY_SOURCES,
                   *PAGED_STARTUP_SOURCES, *NATIVE_EPOLL_SOURCES, *NATIVE_FILE_CUSTODY_SOURCES,
                   *DYNAMIC_STARTUP_SOURCES)
        for target in targets:
            with self.subTest(path=target), tempfile.TemporaryDirectory() as directory:
                changed = deepcopy(document)
                for item in changed["reference_backend"]["source_evidence"]:
                    if item["path"] == target:
                        item["sha256"] = "0" * 64
                root = Path(directory)
                raw = (json.dumps(changed) + "\n").encode()
                (root / "profiles.json").write_bytes(raw)
                lock = deepcopy(original.lock)
                lock["sandbox_profiles"].update(path="profiles.json", sha256=sha256(raw))
                contract = SimpleNamespace(path=root / "lock.json", lock=lock)
                with self.assertRaisesRegex(layout.LayoutError,
                                            "Native reference changed: " + re.escape(target)):
                    layout.load_profiles(contract)

    def test_artificial_native_source_change_is_rejected(self):
        # The exact SG-1 failure mode: a real bound file changes while the
        # recorded digest stays stale. Materialize a private copy of all bound
        # sources and mutate each new child independently: an unchanged
        # parent module cannot hide drift in its concrete implementation.
        original = port.load_contract()
        document = layout.load_profiles(original)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for item in document["reference_backend"]["source_evidence"]:
                target = root / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((port.ROOT / item["path"]).read_bytes())
            for target in (DRIFTED_INTEGRATION_SOURCE, *NATIVE_GROUP_CAPACITY_SOURCES,
                           *PAGED_STARTUP_SOURCES, *NATIVE_EPOLL_SOURCES, *NATIVE_FILE_CUSTODY_SOURCES,
                           *DYNAMIC_STARTUP_SOURCES):
                with self.subTest(path=target):
                    changed = root / target
                    raw = changed.read_bytes()
                    changed.write_bytes(raw + b"\n# artificial drift\n")
                    with patch.object(port, "ROOT", root):
                        with self.assertRaisesRegex(layout.LayoutError,
                                                    "Native reference changed: " + re.escape(target)):
                            layout.load_profiles(original)
                    changed.write_bytes(raw)
        # The real tree must remain fresh after the contained negative case.
        layout.load_profiles(original)

    def test_stale_profile_document_binding_is_rejected(self):
        original = port.load_contract()
        lock = deepcopy(original.lock)
        lock["sandbox_profiles"]["sha256"] = "0" * 64
        contract = SimpleNamespace(path=original.path, lock=lock)
        with self.assertRaisesRegex(layout.LayoutError, "Sandbox profile digest mismatch"):
            layout.load_profiles(contract)

    def test_cli_rejects_artificial_drift_with_exit_1(self):
        original = port.load_contract()
        document = layout.load_profiles(original)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = port.ROOT / "ports/chromium"
            shutil.copyfile(config / "source_inventory.json", root / "source_inventory.json")
            # WP-03 delivered: source_inventory.json binds jit_write_inventory.json,
            # so the isolated contract copy must carry it too (fail-closed otherwise).
            shutil.copyfile(config / "jit_write_inventory.json", root / "jit_write_inventory.json")
            for patch_entry in original.lock["v8"]["patches"]:
                target = root / patch_entry["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(config / patch_entry["path"], target)
            changed = deepcopy(document)
            entry = next(item for item in changed["reference_backend"]["source_evidence"]
                         if item["path"] == DRIFTED_INTEGRATION_SOURCE)
            entry["sha256"] = "0" * 64
            raw = (json.dumps(changed) + "\n").encode()
            (root / "profiles.json").write_bytes(raw)
            lock = deepcopy(original.lock)
            lock["sandbox_profiles"].update(path="profiles.json", sha256=sha256(raw))
            (root / "upstream.lock.json").write_text(json.dumps(lock, indent=2) + "\n")
            result = run_cli("layout-check", "--lock", str(root / "upstream.lock.json"),
                             "--sandbox-profile", "cyxiaos-arm64-small-va")
            self.assertEqual(result.returncode, 1)
            self.assertIn("Native reference changed: " + DRIFTED_INTEGRATION_SOURCE, result.stderr)


if __name__ == "__main__":
    unittest.main()
