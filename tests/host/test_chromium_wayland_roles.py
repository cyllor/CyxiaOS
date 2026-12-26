"""Run the opt-in launch decoder and packet custody tests without guest authority."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class WaylandRoles(unittest.TestCase):
    def build_posix(self, fusion):
        # The small Wayland fixture has only three pipe holders. Fusion
        # links the COSMIC process table, including the extra renderer slots.
        features = "linux-elf," + ("fusion-chromium-internet" if fusion else "browser-wayland-session")
        build = subprocess.run([
            os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
            "--lib", "-p", "cyxia-posix", "--features", features,
            "--config", 'profile.dev.panic="unwind"', "--message-format=json",
        ], cwd=ROOT, capture_output=True, text=True, timeout=180)
        self.assertEqual(build.returncode, 0, build.stderr)
        library = next(Path(f) for row in map(json.loads, build.stdout.splitlines())
                       if row.get("target", {}).get("name") == "cyxia_posix"
                       for f in row.get("filenames", ()) if f.endswith(".rlib"))
        deps = library.parent if library.parent.name == "deps" else library.parent / "deps"
        return library, deps

    def test_launch_and_fork_preflight(self):
        with tempfile.TemporaryDirectory(prefix="cyx-wl-roles-") as temporary:
            binary = Path(temporary) / "roles"
            for fusion in (False, True):
                library, deps = self.build_posix(fusion)
                extra = ["--cfg", 'feature="fusion-chromium-internet"'] if fusion else []
                subprocess.run([
                    os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "tests/host/chromium_wayland_roles.rs", "-o", binary,
                    "--cfg", 'feature="v0303-browser-wayland-selftest"',
                    *extra, "--extern", f"cyxia_posix={library}", "-L", f"dependency={deps}",
                ], cwd=ROOT, check=True, timeout=90)
                # The churn case changes CPU0's boot-wide PID bindings. Give
                # it a separate process from tests of the bootstrap layout.
                if fusion:
                    subprocess.run([binary, "--exact", "reuse::churn"], cwd=ROOT, check=True, timeout=60)
                subprocess.run([binary, "--skip", "reuse::churn"], cwd=ROOT, check=True, timeout=60)
