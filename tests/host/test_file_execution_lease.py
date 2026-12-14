"""Run actual FILE lease methods; native I/O and signature gates are separate."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_lease.rs"
TEMPLATE = Path(__file__).with_name("file_execution_lease_harness.rs.in")
BRIDGE = MODULE.with_name("execution_bridge.rs")
PROOF = ROOT / "crates/kernel-core/src/security/dynamic_runtime.rs"


def rust_item(source, signature):
    """Take one real item verbatim; no reimplementation of its branches."""
    start = source.index(signature)
    body = source.index("{", start)
    depth = 1
    at = body + 1
    while depth:
        depth += (source[at] == "{") - (source[at] == "}")
        at += 1
    return source[start:at]


def bridge_items(source=None):
    source = BRIDGE.read_text() if source is None else source
    proof = PROOF.read_text()
    items = ["use core::mem::MaybeUninit; use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64};",
        "#[derive(Clone,Copy,Eq,PartialEq)] struct Identity { id:u64, generation:u64 }",
        "const E_CONFLICT:i64=-5; const E_FORMAT:i64=-2; const E_STALE:i64=-4; const E_AUTH:i64=-1; const EAGAIN:i64=-13; const READ_BYTES:usize=256;",
        "const BLOCK:usize=4096; enum IpcError { Capacity = -8 }",
        "#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(proof, "pub enum Role"),
        "#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(proof, "pub struct VerifiedRuntimeObject")]
    for declaration in ["struct Caller", "struct Registration", "enum Command"]:
        items.append("#[derive(Clone,Copy,Eq,PartialEq)] " + rust_item(source, declaration))
    for declaration in ["enum Reply", "struct Mail", "enum DrainAction", "fn lease_errno", "fn drain_completed"]:
        items.append(rust_item(source, declaration))
    start = source.index("pub(super) const METADATA_BYTES:")
    end = source.index(";", start) + 1
    # The first semicolon may be inside an array type; use the next const boundary.
    end = source.index("\nconst _: ()", start)
    items.append(source[start:end].replace("METADATA_BYTES", "BRIDGE_METADATA_BYTES", 1))
    return "\n".join(items)


def execute(directory, source=None, selected=(), bridge_source=None, *, browser_image=False):
    rustc = Path(os.environ.get("RUSTC") or shutil.which("rustc") or "rustc")
    cargo = Path(os.environ.get("CARGO") or shutil.which("cargo") or "cargo")
    built = subprocess.run([str(cargo), "build", "--locked", "--offline", "-p", "sha2", "--lib",
        "--config", 'profile.dev.panic="unwind"', "--message-format=json"], cwd=ROOT,
        capture_output=True, text=True, timeout=180)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    libs = []
    for line in built.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row["target"]["name"] == "sha2":
            libs.extend(Path(p) for p in row["filenames"] if p.endswith(".rlib"))
    if len(libs) != 1:
        raise AssertionError(f"expected one Cargo-emitted sha2 library, got {libs}")
    implementation = directory / "execution_lease.rs"
    implementation_source = MODULE.read_text() if source is None else source
    # Count actual one-shot digest calls without changing lease branches or
    # substituting hash results. The wrapper delegates every hash to sha2.
    digest_import = "use sha2::{Digest, Sha256};"
    if implementation_source.count(digest_import) != 1:
        raise AssertionError("expected one FILE lease digest import")
    implementation.write_text(implementation_source.replace(digest_import,
        "use crate::counted_sha2::{Digest, Sha256};", 1))
    harness, binary = directory / "harness.rs", directory / "harness"
    harness.write_text(TEMPLATE.read_text().replace("// ACTUAL_MODULE",
        "#[path = " + json.dumps(str(implementation)) + "] mod execution_lease;")
        .replace("// ACTUAL_BRIDGE_ITEMS", bridge_items(bridge_source)))
    dependencies = libs[0].parent if libs[0].parent.name == "deps" else libs[0].parent / "deps"
    compiled = subprocess.run([str(rustc), "--edition=2024", "--test", str(harness),
        *(["--cfg", 'feature="v0303-browser-runtime-trial"', "--cfg", 'feature="v0303-browser-image-trial"'] if browser_image else []),
        "--extern", "sha2=" + str(libs[0]), "-L", "dependency=" + str(dependencies),
        "-o", str(binary)], capture_output=True, text=True, timeout=60)
    if compiled.returncode:
        raise AssertionError(compiled.stdout + compiled.stderr)
    return subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
        capture_output=True, text=True, timeout=60)


class FileExecutionLeaseTests(unittest.TestCase):
    def test_actual_owner_lease_lifecycle(self):
        self.assertTrue(MODULE.is_file(), "FILE immutable execution custody is not implemented")
        with tempfile.TemporaryDirectory(prefix="cyx-file-execution-") as tmp:
            result = execute(Path(tmp))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_browser_image_advances_only_through_acknowledged_page_bounded_reads(self):
        with tempfile.TemporaryDirectory(prefix="cyx-file-execution-v4-") as temp:
            result = execute(Path(temp), selected=("browser_image_cursor",), browser_image=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed", result.stdout)

    def test_digest_negative_control(self):
        self.assertTrue(MODULE.is_file(), "FILE immutable execution custody is not implemented")
        source = MODULE.read_text()
        old = "digest == slot.object.digest"
        self.assertEqual(source.count(old), 1)
        with tempfile.TemporaryDirectory(prefix="cyx-file-execution-negative-") as tmp:
            result = execute(Path(tmp), source.replace(old, "true", 1),
                ("wrong_content_never_mints_execution_and_keeps_pin",))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("wrong digest became executable", result.stdout + result.stderr)

    def test_eager_ack_digest_cost_negative_control(self):
        source = MODULE.read_text()
        old = "let mut chunk_digest: Option<[u8; 32]> = None;"
        self.assertEqual(source.count(old), 1)
        eager = "let mut chunk_digest: Option<[u8; 32]> = Some(Sha256::digest(bytes).into());"
        with tempfile.TemporaryDirectory(prefix="cyx-file-digest-cost-negative-") as tmp:
            result = execute(Path(tmp), source.replace(old, eager, 1),
                ("executable_reads_skip_digest_but_preserve_duplicate_ack_guard",))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Executable READ calculated an unused chunk digest", result.stdout + result.stderr)

    def test_pending_retirement_negative_control(self):
        self.assertTrue(MODULE.is_file(), "FILE immutable execution custody is not implemented")
        source = MODULE.read_text()
        old = "if pending || slot.mappings != 0 {"
        self.assertEqual(source.count(old), 1)
        with tempfile.TemporaryDirectory(prefix="cyx-file-execution-negative-") as tmp:
            result = execute(Path(tmp), source.replace(old, "if false {", 1),
                ("cancel_pending_keeps_object_pinned_until_completion",))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("pending read lost its lease", result.stdout + result.stderr)

    def test_uncollected_open_negative_control(self):
        source = BRIDGE.read_text()
        old = "Ok(DrainAction::Retry(Command::AbandonOpen(token.reference())))"
        self.assertEqual(source.count(old), 1)
        with tempfile.TemporaryDirectory(prefix="cyx-file-execution-drain-negative-") as tmp:
            result = execute(Path(tmp), selected=("uncollected_open_is_transferred_to_real_cleanup",),
                bridge_source=source.replace(old, "Ok(DrainAction::Done)", 1))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("uncollected execution token was lost", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
