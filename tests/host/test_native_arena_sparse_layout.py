"""Exercise actual sparse-key behavior and the retained production row layout.

Only type declarations are extracted for size_of. The real SparsePages source
and its unit tests execute unchanged. This is neither a guest run nor proof of
FrameMeta, PTE/TLB or CPU-budget behavior; native metadata gating is separate.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core/src"
NATIVE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"


def harness(arena):
    security = (CORE / "security/mod.rs").read_text()
    virtual = (CORE / "security/memory/virtual_ranges.rs").read_text().replace(
        "#[cfg(test)]\nmod tests;",
        '#[cfg(test)]\n#[path = "' + str(CORE / "security/memory/virtual_ranges/tests.rs") + '"]\nmod tests;',
    )
    source = "\n".join((
        "#![allow(dead_code)]",
        "extern crate self as cyxia_kernel_core;",
        "mod security { #[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        block(security, "pub enum Error {"),
        "pub mod memory {",
        "pub mod virtual_ranges {", virtual, "}",
        "}}",
    ))
    if not arena:
        return source
    frame = (CORE / "frame_meta_v0199.rs").read_text()
    native = NATIVE.read_text()
    compact = block(native, "mod compact {")
    source += "\n" + "\n".join((
        "mod frame_meta_v0199 {",
        block(frame, "pub struct StoredHandle {", True), "}",
        "mod native_layout { use crate::security::memory::virtual_ranges::{PageEntry, SparsePages};",
        "mod pending {",
        block(native, "pub(super) struct PendingFrame {", True),
        "} use pending::PendingFrame;",
        "mod compact { use crate::frame_meta_v0199::StoredHandle;",
        block(compact, "pub(super) struct StoredMapping {", True),
        "} use compact::StoredMapping;",
        block(native, "struct PageState {", True),
        "#[test] fn actual_arena_row_keeps_the_original_value_and_all_slots() {",
        "let value = core::mem::size_of::<PageState>();",
        "let row = core::mem::size_of::<Option<PageEntry<PageState>>>();",
        "let rows = core::mem::size_of::<SparsePages<PageState, 2048>>();",
        'println!("actual_page_state={value} row={row} all_2048_rows={rows}");',
        "assert_eq!(value, 64, \"the original physical responsibilities must stay intact\");",
        "assert_eq!(row, 72, \"only the checked sparse keys are compacted\");",
        "assert_eq!(rows, 147456);",
        "}}",
    ))
    return source


class NativeArenaSparseLayoutTests(unittest.TestCase):
    def test_real_sparse_behavior_and_layout_in_each_feature_combination(self):
        profiles = {
            "ordinary": (),
            "arena": ("v0303-group-arena-trial", "v0303-native-fork-vm-trial"),
            "arena-browser": ("v0303-group-arena-trial", "v0303-native-fork-vm-trial",
                              "v0303-browser-runtime-trial"),
            "arena-browser-image": ("v0303-group-arena-trial", "v0303-native-fork-vm-trial",
                                    "v0303-browser-runtime-trial", "v0303-browser-image-trial"),
        }
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-arena-keys-") as temporary:
            directory = Path(os.environ.get("CYX_ARENA_KEYS_EVIDENCE_DIR", temporary))
            directory.mkdir(parents=True, exist_ok=True)
            for name, features in profiles.items():
                with self.subTest(profile=name):
                    path = directory / (name + ".rs")
                    binary = Path(temporary) / name
                    path.write_text(harness(bool(features)))
                    command = [rustc, "--edition=2024", "--test", str(path), "-o", str(binary)]
                    for feature in features:
                        command += ["--cfg", f'feature="{feature}"']
                    compiled = subprocess.run(command, capture_output=True, text=True)
                    (directory / (name + "-compile.log")).write_text(compiled.stdout + compiled.stderr)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    result = subprocess.run([str(binary), "--nocapture"], capture_output=True, text=True)
                    (directory / (name + "-run.log")).write_text(result.stdout + result.stderr)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
