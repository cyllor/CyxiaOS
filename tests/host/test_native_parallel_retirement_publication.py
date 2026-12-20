"""Parallel retained-finalizer retirement publication ordering.

The actual WORKER_RETURNED publication sequence, the dynamic retirement
snapshot, the Linux finish gate and the native terminal publisher are extracted
unchanged from production. VM/FILE/scheduler effects are host seams. The
negative control reverses the two terminal calls and must be rejected: a
terminal store published before the dynamic responsibility is fulfilled is the
CPU2 state4 / RETIRED-clear failure class.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block
from native_runtime_file_support import library, link_args

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"


def publication_sequence(legacy, mutant=None):
    # The only adjacent pair of these two calls is the group WORKER_RETURNED
    # retained-finalizer turn. Capture the production order verbatim.
    forward = re.search(
        r"group\.finish_linux_retirement\(\);\s*group\.runtime_legacy_publish_retirement\(\);",
        legacy)
    backward = re.search(
        r"group\.runtime_legacy_publish_retirement\(\);\s*group\.finish_linux_retirement\(\);",
        legacy)
    match = forward or backward
    if match is None:
        raise AssertionError("parallel publication sequence not found")
    calls = re.findall(
        r"group\.(?:finish_linux_retirement|runtime_legacy_publish_retirement)\(\);",
        match.group(0))
    if len(calls) != 2:
        raise AssertionError("expected exactly two terminal publication calls")
    if mutant == "reversed":
        calls = calls[::-1]
    return "\n    ".join(calls)


def source(mutant=None):
    dynamic = (BUSINESS / "task_services/dynamic_runtime.rs").read_text()
    services = (BUSINESS / "task_services.rs").read_text()
    linux = (BUSINESS / "task_services/linux_process.rs").read_text()
    native_legacy = (BUSINESS / "task_services/native_runtime/legacy_retirement.rs").read_text()
    parallel_legacy = (BUSINESS / "task_services/parallel/legacy_retirement.rs").read_text()

    state_impl = block(dynamic, "impl State {")
    state = block(dynamic, "pub(super) struct State {")
    state += "\nimpl State {\n" + block(state_impl, "const fn empty(")
    state += "\n" + block(state_impl, "fn report_balances(") + "\n}"

    dynamic_methods = "\n".join(block(dynamic, item) for item in (
        "pub(super) fn dynamic_retirement_snapshot(",
        "pub(super) fn dynamic_finish_retirement(",
        "fn dynamic_report_balances(",
    ))
    replacements = {
        "// ACTUAL_PHASE": block(native_legacy, "enum Phase {", True),
        "// ACTUAL_DRAIN": block(native_legacy, "pub(super) struct Drain {"),
        "// ACTUAL_DYNAMIC_RECORDS": block(dynamic, "enum Work {", True) + "\n" + block(dynamic, "struct Pending {"),
        "// ACTUAL_DYNAMIC_STATE": state,
        "// ACTUAL_LINUX_FINISH": block(linux, "pub(super) fn finish_retirement("),
        "// ACTUAL_DYNAMIC_METHODS": dynamic_methods,
        "// ACTUAL_FINISH_LINUX": block(services, "pub(super) fn finish_linux_retirement("),
        "// ACTUAL_NATIVE_PUBLISH": block(native_legacy, "pub(in super::super) fn runtime_legacy_publish_retirement("),
        "// ACTUAL_PUBLISH_SEQUENCE": publication_sequence(parallel_legacy, mutant),
    }
    template = Path(__file__).with_name("native_parallel_retirement_publication_harness.rs.in").read_text()
    for marker, actual in replacements.items():
        if marker not in template:
            raise AssertionError(f"missing harness marker {marker}")
        template = template.replace(marker, actual)
    return template.replace("pub(super)", "pub").replace("pub(in super::super)", "pub")


def execute(mutant=None, selected=()):
    with tempfile.TemporaryDirectory(prefix="cyx-parallel-retire-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "retire.rs", directory / "retire"
        code.write_text(source(mutant))
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(code),
                   "--cfg", "cyxia_business_task_services", "--cfg", "cyxia_linux_process", "-o", str(binary), *link_args(library())]
        for feature in ("v0303-native-owner-trial", "v0303-linux-process-trial",
                        "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
                        "v0303-dynamic-channel-trial", "v0303-group-parallel-trial"):
            command += ["--cfg", f'feature="{feature}"']
        built = subprocess.run(command, text=True, capture_output=True, timeout=120)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        # macOS Gatekeeper provenance wedges dyld for freshly linked binaries on
        # the external volumes; re-sign adhoc so the harness can start. This is a
        # host-environment adaptation, not a change to production semantics.
        if sys.platform == "darwin":
            subprocess.run(["/usr/bin/xattr", "-c", str(binary)], capture_output=True)
            subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", str(binary)], capture_output=True)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                                text=True, capture_output=True, timeout=30)
        if evidence := os.environ.get("CYX_PARALLEL_RETIRE_EVIDENCE"):
            target = Path(evidence)
            target.mkdir(parents=True, exist_ok=True)
            label = mutant or "actual"
            (target / (label + ".rs")).write_text(code.read_text())
            (target / (label + ".stdout")).write_text(result.stdout)
            (target / (label + ".stderr")).write_text(result.stderr)
            (target / (label + ".json")).write_text(json.dumps({
                "source_sha256": hashlib.sha256(code.read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "binary_bytes": binary.stat().st_size,
                "command": command, "selected": list(selected),
                "compile_exit": built.returncode, "test_exit": result.returncode,
                "binary_removed_after_receipt": True,
            }, indent=2) + "\n")
        return result


class NativeParallelRetirementPublicationTests(unittest.TestCase):
    def test_actual_publication_order_gates_terminal_on_dynamic_responsibility(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_reversed_order_publishes_terminal_before_fulfillment_is_rejected(self):
        result = execute("reversed", ("--exact", "unfulfilled_dynamic_responsibility_must_not_publish_terminal"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("no terminal state may be published", result.stderr)
        print("reversed publication order RED: terminal state published before dynamic fulfillment")


if __name__ == "__main__":
    unittest.main()
