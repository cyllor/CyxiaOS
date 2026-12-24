"""Exercise the guest's Wayland stream and memfd paths with host-backed RAM."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class WaylandStreams(unittest.TestCase):
    def test_native_rights_with_shared_descriptions(self):
        self.run_streams(chrome=False)

    def test_full_chrome_compositor_referral(self):
        self.run_streams(chrome=True)

    def run_streams(self, *, chrome):
        with tempfile.TemporaryDirectory(prefix="cyx-wayland-") as directory:
            folder = Path(directory)
            source = folder / "wayland.rs"
            harness = Path(__file__).with_name("chromium_wayland_streams.rs.in")
            source.write_text(harness.read_text().replace("__ROOT__", str(ROOT)))
            kernel = ROOT / "kernel/src/arch/aarch64/smp/browser_start"
            vm = (kernel / "vm.rs").read_text()
            # Keep the actual guest descriptor count and fork slots. Native
            # OFD slots have a separate limit and must never alias guest FDs.
            (folder / "fds.rs").write_text(re.search(
                r"(?m)^pub\(super\) (const FDS: usize = [^;]+;)", (kernel / "process.rs").read_text()
            ).group(1))
            ipc = (kernel / "ipc.rs").read_text()
            (folder / "ipc.rs").write_text("\n".join(re.search(
                rf"(?m)^pub\(super\) const {key}: .*? = .*?;", ipc
            ).group(0) for key in ("FORK_MOJO", "FORK_FILES")))
            (folder / "vm.rs").write_text("use super::{PAGE, Result};\n"
                + re.search(r"pub\(super\) fn up\([^}]+\}", vm).group(0))
            # Retain the native compile-time check of the board reservation.
            native = ROOT / "kernel/src/desktop/memory"
            heap = (native / "user_heap.rs").read_text()
            (folder / "user_heap.rs").write_text("\n".join([
                "use cyxia_posix::{usermem::MAX_PROCESSES, vm};",
                re.search(r"(?m)^const BYTES: u64 = [^;]+;", heap).group(0),
                re.search(r"(?m)^pub const RESERVED_BYTES: u64 = BYTES [^;]+;", heap).group(0),
            ]))
            arena = native / "exec_memory/arena.rs"
            (folder / "exec_memory.rs").write_text(
                f'#[path = "{arena}"] mod arena;\n'
                + re.search(r"(?m)^pub const RESERVED_BYTES: u64 = arena::BYTES;",
                            (native / "exec_memory.rs").read_text()).group(0))
            # Only the physical placement of RAM is supplied by the host.
            memory = native / "shared_memory.rs"
            (folder / "shared_memory.rs").write_text(memory.read_text() + """
pub fn host_ram(bytes: &'static mut [u8]) {
    assert_eq!(bytes.len(), PAGES * PAGE_SIZE);
    with(|s| { assert_eq!(s.base, 0); s.base = bytes.as_mut_ptr() as u64; Ok(()) }).unwrap();
}
""")
            packages = ("cyxia-posix", "cyxia-ai-runtime", "cyxia-ai-fs", "cyxia-contracts",
                        "cyxia-kernel-core", "cyxia-platform-virt")
            command = [os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
                       "--lib", "--config", 'profile.dev.panic="unwind"', "--message-format=json",
                       "--features", "cyxia-posix/linux-elf,cyxia-posix/browser-wayland-session,"
                                     "cyxia-ai-runtime/browser-wayland-session"]
            for package in packages:
                command.extend(["-p", package])
            build = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = source.with_suffix("")
            rustc = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(source),
                     "--cfg", 'feature="v0303-browser-wayland-selftest"', "--cfg", 'feature="ported"',
                     "-o", str(binary)]
            if chrome:
                rustc.extend(["--cfg", 'feature="v0303-browser-wayland-chrome-selftest"'])
            for row in map(json.loads, build.stdout.splitlines()):
                name = row.get("target", {}).get("name", "")
                if row.get("reason") == "compiler-artifact" and name.replace("_", "-") in packages:
                    for filename in row["filenames"]:
                        if filename.endswith(".rlib"):
                            parent = Path(filename).parent
                            deps = parent if parent.name == "deps" else parent / "deps"
                            rustc.extend(["--extern", name + "=" + filename, "-L", "dependency=" + str(deps)])
            for cmd in (rustc, [str(binary), "--test-threads=1"]):
                run = subprocess.run(cmd, capture_output=True, text=True, timeout=90,
                                     env=dict(os.environ, RUST_MIN_STACK=str(8 << 20)))
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("native_wayland_fd_exchange ... ok", run.stdout)
            self.assertIn("wayland_wire_observation ... ok", run.stdout)
