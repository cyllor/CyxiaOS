"""Run complete production endpoint acceptance and resume with identity seams.

The exact legacy/pool identity helper is tested in memory_scope. Here its
result, physical copy, policy execution and release are explicit seams, while
the full endpoint, replay frontier, saved Context and Pending bodies execute
unchanged. This is host custody evidence, not Guest execution.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration


def source(owner=None):
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services"
    owner = (directory / "native_owner.rs").read_text() if owner is None else owner
    pool = (directory.parent / "task_vm/pool.rs").read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    runtime = (directory / "native_runtime.rs").read_text()
    arena = (directory / "native_runtime/arena.rs").read_text()
    replacements = {
        "// ACTUAL_CONTEXT": block(context, "pub struct Context {", True) + "\n" + block(context, "impl Context {"),
        "// ACTUAL_ARENA_KEY": block(arena, "pub(in super::super) struct ContextKey {", True),
        "// ACTUAL_KEY": block(pool, "pub(in super::super) struct AddressSpaceKey {", True).replace("pub(in super::super)", "pub"),
        "// ACTUAL_ERROR": block(runtime, "pub(super) enum RuntimeError {", True),
        "// ACTUAL_ENDPOINT": "\n".join((
            *(declaration(owner, name) for name in ("MAGIC", "ENDPOINT", "IOCTL", "WORDS", "PAYLOAD", "BYTES")),
            "type Message=[u64;WORDS];",
            *(block(owner, marker) for marker in ("struct Pending {", "pub(super) struct State {", "impl State {", "fn bytes(", "fn bytes_mut(", "fn failure(")),
            "impl Group {", block(owner, "pub(super) fn native_owner_call("),
            *(block(owner, marker) for marker in ("fn owner_retain_input(", "fn owner_accept_message(") if marker in owner),
            block(owner, "pub(super) fn resume_native_owner("), "}",
        )),
    }
    value = Path(__file__).with_name("native_owner_endpoint_identity_harness.rs.in").read_text()
    for marker, actual in replacements.items():
        value = value.replace(marker, actual)
    return value


class NativeOwnerEndpointIdentityTests(unittest.TestCase):
    def test_actual_fresh_and_retained_endpoint_identity(self):
        actual = source()
        ignored = actual.replace("Ok(space) => space == pending.space,", "Ok(_space) => true,")
        consumed = actual.replace(
            "self.native_owner.pending = Some(pending);\n                return Some(RunState::Blocked);",
            "return Some(RunState::Blocked);", 1)
        variants = (
            ("actual", actual, None, 0),
            ("ignore-pending-space", ignored, "changed_space_kind_or_generation_cannot_resume", 101),
            ("consume-pending-on-busy", consumed, "busy_identity_validation_retains_the_original_request", 101),
        )
        for profile, cfg in (("legacy", []), ("image", ["--cfg", 'feature="v0303-browser-image-trial"']), ("arena", ["--cfg", 'feature="v0303-group-arena-trial"'])):
            for name, selected, case, expected in variants:
                with self.subTest(profile=profile,variant=name), tempfile.TemporaryDirectory(prefix="cyx-endpoint-identity-") as folder:
                    if name != "actual":
                        self.assertNotEqual(selected, actual)
                    folder = Path(folder)
                    path, binary = folder / "endpoint.rs", folder / "endpoint"
                    path.write_text(selected)
                    compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                        str(path), "-o", str(binary), *cfg], text=True, capture_output=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    command = [str(binary), "--test-threads=1", "--nocapture"]
                    if case:
                        command += ["--exact", "endpoint::tests::" + case]
                    ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                    self.assertIn("test result: ok" if expected == 0 else "1 failed", ran.stdout)
                    print(f"profile={profile}\n"+(ran.stdout if expected == 0 else f"negative-control {name}: observed expected exit {expected}"))


if __name__ == "__main__":
    unittest.main()
