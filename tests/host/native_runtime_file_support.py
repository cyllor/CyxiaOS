"""Build the current original POSIX owner for dynamic FILE host seams."""
from functools import lru_cache
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]


@lru_cache(maxsize=1)
def library():
    command = [os.environ.get("CARGO") or shutil.which("cargo") or "cargo", "build",
               "--locked", "--offline", "--lib", "-p", "cyxia-posix",
               "--features", "native-ipc-trial,native-runtime-files-v1",
               "--config", 'profile.dev.panic="unwind"', "--message-format=json"]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)
    for line in result.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row.get("target", {}).get("name") == "cyxia_posix":
            matches = [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
            if len(matches) == 1:
                artifact = matches[0]
                # Cargo's top-level alias is replaced by another feature build.
                # Link the exact hashed artifact returned by this compilation.
                deps = artifact.parent if artifact.parent.name == "deps" else artifact.parent / "deps"
                bound = [p for p in deps.glob("libcyxia_posix-*.rlib") if p.samefile(artifact)]
                if not bound:
                    # Cargo uplift hardlinks on Linux, but copies the top-level
                    # rlib on macOS. Bind the exact hashed sibling of the rmeta
                    # reported for this same compilation instead of trusting
                    # the shared top-level alias.
                    metadata = [Path(p) for p in row["filenames"] if p.endswith(".rmeta")]
                    bound = [deps / (meta.stem + ".rlib") for meta in metadata]
                    bound = [p for p in bound if p.is_file()]
                if len(bound) != 1:
                    raise AssertionError("unique current POSIX artifact identity missing")
                return bound[0]
    raise AssertionError("current POSIX runtime FILE library missing")


def link_args(path):
    dependencies = path.parent if path.parent.name == "deps" else path.parent / "deps"
    return ["--extern", "cyxia_posix=" + str(path), "-L", "dependency=" + str(dependencies)]
