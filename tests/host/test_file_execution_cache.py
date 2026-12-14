"""Run actual FILE cache, durable dispatch/custody, and bridge continuations.

The unchanged native admission/COMPLETE path has its own guest evidence. These
tests execute the real CPU0 fetch dispatch and page fetch loops as well as the
CPU3 result consumer, cache methods, bridge, and lease state machine. Storage
inode/page reads and the owner's reply lifecycle remain explicit host seams.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tests.host.test_file_execution_lease import rust_item


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
OWNER = ROOT / "kernel/src/arch/aarch64/production/signed_business/file_owner"
TEMPLATE = Path(__file__).with_name("file_execution_cache_harness.rs.in")


def actual_sources():
    client = (OWNER / "client_read.rs").read_text()
    durable = (OWNER / "durable.rs").read_text()
    bridge = (OWNER / "execution_bridge.rs").read_text()
    types = []
    for name in ("FileVersion", "Fetch", "CachedPage"):
        signature = ("pub(super) enum " if name == "Fetch" else "pub(super) struct ") + name
        types.append("#[derive(Clone,Copy,Debug,Eq,PartialEq)] " + rust_item(durable, signature))
    types.append(rust_item(durable, "impl CachedPage"))
    types.append(rust_item(client, "struct ReadView"))
    types.append(rust_item(client, "struct ExecutionLookahead"))
    view = "impl ReadView {" + "\n".join(rust_item(client, name) for name in
        ("fn dirty(", "fn cached(", "fn overlay(")) + "}"
    methods = ["fn execution_binding(", "fn fetch(", "fn prepare_write(", "fn read("]
    # Before the fix the real bridge goes directly to start_volatile/read;
    # the same behavior tests then fail with sixteen separate Range fetches.
    for name in ("fn immutable_execution_view(", "fn prepare_execution_read("):
        if name in client:
            methods.append(name)
    # A baseline without the optional overlap must still be testable. Its
    # next run is submitted only when the first cold READ demands it.
    prefetch = (rust_item(client, "fn prefetch_open(") if "fn prefetch_open(" in client else
                "fn prefetch_open(&mut self, _:Binding, _:u64, _:u64) {}")
    state = "impl ReadState {" + "\n".join(rust_item(client, name) for name in methods) + prefetch + "}"
    return "\n".join(types) + view + state + rust_item(bridge, "fn drive_read(")


def durable_sources():
    durable = (OWNER / "durable.rs").read_text()
    methods = ["pub(super) fn available(", "pub(super) fn is_fenced(",
        "pub(super) fn retire_before_view_change(", "pub(super) fn send(",
        "pub(super) fn receive(", "pub(super) fn receive_fetch(",
        "pub(super) fn receive_execution_pages(", "fn with_result<T>(",
        "fn fetch_command<I:", "fn execution_page_span(", "fn fetch_execution_pages<I:", "fn fetch<I:"]
    bodies = "\n".join(rust_item(durable, name) for name in methods)
    bodies = bodies.replace("pub(super) fn send(", "fn send_actual(")
    turn = rust_item(durable, "pub(in super::super::super) fn turn(")
    start = turn.index("Command::Fetch {")
    end = turn.index("Command::Allocate {", start)
    return bodies, turn[start:end]


class FileExecutionCacheTests(unittest.TestCase):
    def test_real_cache_and_bridge_continuations(self):
        cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
        rustc = os.environ.get("RUSTC") or shutil.which("rustc") or "rustc"
        built = subprocess.run([cargo, "build", "--locked", "--offline", "-p", "sha2", "--lib",
            "--config", 'profile.dev.panic="unwind"', "--message-format=json"], cwd=ROOT,
            text=True, capture_output=True, timeout=180)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        libs = [Path(name) for line in built.stdout.splitlines()
                for row in [json.loads(line)] if row.get("reason") == "compiler-artifact"
                and row["target"]["name"] == "sha2"
                for name in row["filenames"] if name.endswith(".rlib")]
        self.assertEqual(len(libs), 1)
        with tempfile.TemporaryDirectory(prefix="cyx-file-cache-") as temporary:
            directory = Path(temporary)
            module = directory / "execution_lease.rs"
            module.write_text((OWNER / "execution_lease.rs").read_text())
            source, binary = directory / "cache.rs", directory / "cache"
            durable, dispatch = durable_sources()
            source.write_text(TEMPLATE.read_text()
                .replace("// ACTUAL_LEASE", "#[path=" + json.dumps(str(module)) + "] mod execution_lease;")
                .replace("// ACTUAL_CACHE_BRIDGE", actual_sources())
                .replace("// ACTUAL_DURABLE", durable)
                .replace("// ACTUAL_FETCH_DISPATCH", dispatch))
            deps = libs[0].parent if libs[0].parent.name == "deps" else libs[0].parent / "deps"
            compiled = subprocess.run([rustc, "--edition=2024", "--test", "-O", str(source),
                "--cfg", 'feature="v0303-dynamic-runtime-trial"',
                "--extern", "sha2=" + str(libs[0]), "-L", "dependency=" + str(deps), "-o", str(binary)],
                text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
