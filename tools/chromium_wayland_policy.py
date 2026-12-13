"""Scoped Wayland-only patch over the locked full source port, under .build.lock."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import tempfile

if __package__:
    from . import chromium_runtime as runtime
    from . import chromium_port as port
else:
    import chromium_runtime as runtime
    import chromium_port as port


POLICY = Path(__file__).resolve().parents[1] / "ports/chromium/wayland"
POLICY_SHA = "394de1adf9ffbbe684727255fa05472577aa2102821bf34494813085ae3005fb"


def load_policy():
    pins, raw = port.read_json(POLICY, "resource-policy.json")
    port.require(port.sha256(raw) == POLICY_SHA, "Unexpected native policy manifest")
    patch = port.checked_file(POLICY, "resource-policy.patch")
    port.require(pins["patch"] == {"bytes": len(patch), "sha256": port.sha256(patch)}
                 and runtime.patch_paths(patch) == set(pins["pre"]) == set(pins["post"]),
                 "Unexpected native policy patch")
    return pins, patch


def receipt():
    pins, _ = load_policy()
    return {"policy_sha256": POLICY_SHA, "patch": pins["patch"], "inputs": pins["post"]}


def stage(root, dest, pins, patch):
    for name in pins["pre"]:
        raw = port.checked_file(root, name)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    runtime.apply_adapter(dest, {
        "_inputs": list(pins["pre"]), "_preimages": pins["pre"], "_postimages": pins["post"],
        "_overlays": [], "_patch": patch,
    }, dict(pins["pre"]))


def cache_inputs(source, cache, pins):
    """Reuse the last *identical* compiler input, including its real mtime.

    Cache one generation per path. Returning from B to A must invalidate B's
    objects even when a previous A was compiled in this build directory.
    """
    for name, expected in pins["post"].items():
        path, saved = source / name, cache / name
        port.require(saved.resolve() == saved and (not saved.exists() or saved.is_file()),
                     "Bad policy cache path: " + name)
        saved.parent.mkdir(exist_ok=True, parents=True)
        if saved.exists() and saved.read_bytes() == path.read_bytes():
            # Both files are regular and candidate bytes have passed verification.
            # Preserve the timestamp only; the original mode is restored below.
            shutil.copystat(saved, path)
        else:
            with tempfile.TemporaryDirectory(dir=cache) as tmp:
                staged = Path(tmp) / "input"
                shutil.copy2(path, staged)
                port.require(port.sha256(staged.read_bytes()) == expected["sha256"],
                             "Staged policy input changed: " + name)
                os.replace(staged, saved)


@contextmanager
def installed(root, cache=None):
    """Keep the shared prepared port byte-exact, including after a failed link.

    The paths are ordinary prepared files. Swap directory entries without
    touching other hard links in the release. Never overwrite concurrent edits.
    """
    pins, patch = load_policy()
    with tempfile.TemporaryDirectory(prefix="wayland-policy-", dir=root.parent) as tmp:
        dest = Path(tmp)
        stage(root, dest, pins, patch)
        if cache is not None:
            cache_inputs(dest, cache, pins)
        swapped = []
        try:
            for i, name in enumerate(pins["pre"]):
                target = root / name
                port.require(port.sha256(port.checked_file(root, name)) == pins["pre"][name]["sha256"],
                             "Modified before policy installation: " + name)
                backup = dest / ("original-" + str(i))
                os.link(target, backup)
                candidate = dest / name
                candidate.chmod(stat.S_IMODE(backup.stat().st_mode))
                os.replace(candidate, target)
                swapped.append((name, backup))
            yield receipt()
        finally:
            changed = []
            recovery = None
            for name, backup in reversed(swapped):
                path = root / name
                if (path.resolve() != path or not path.is_file() or
                        port.sha256(path.read_bytes()) != pins["post"][name]["sha256"]):
                    if recovery is None:
                        recovery = Path(tempfile.mkdtemp(prefix="policy-originals-", dir=root.parent))
                    saved = recovery / name
                    saved.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(backup, saved)
                    changed.append(str(saved))
                    continue
                os.replace(backup, path)
            port.require(not changed, "Concurrent edits preserved. Original files saved at " + str(changed))
