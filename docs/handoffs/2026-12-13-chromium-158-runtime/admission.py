"""Reproduce this build's V4 rejection and measure independent lower bounds."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import chromium_browser_image as image
import chromium_runtime_closure as closure
import chromium_segmented_runtime as runtime
from elf64 import decode, require


CLOSURE = "b76dc08a878c6633ada88613d7bd129a585732e29e67cf2daf9533eee1bc6c9a"
BINARY = "4de7c78c92bd1ee28aec6cb09af76e7ff19b0b7ca341b0becb3e4faa3e2b8eba"
BOOTSTRAP = "49e7893b13f0cffa37cd590ec97b4860947903782172e100dd0d91916d5dc4f0"


def startup(objects, entry):
    pending = [entry]
    paths = set()
    while pending:
        path = pending.pop()
        if path in paths:
            continue
        paths.add(path)
        row = objects[path]
        if row["elf"]["interpreter"]:
            pending.append(row["elf"]["interpreter"])
        pending.extend(row["resolved_needed"].values())
    return paths


def measure(package, extents, checker, bootstrap):
    require(sha256(bootstrap.read_bytes()).hexdigest() == BOOTSTRAP, "wrong bootstrap")
    report = runtime.verify(extents, package, CLOSURE, checker=checker)
    require(not report["errors"] and report["staged_objects"] == report["objects"], "page check failed")
    graph = json.loads((package / "closure.json").read_bytes())
    entry, = graph["entrypoints"]
    objects = graph["objects"]
    require(entry == "/app/out/CyxiaOSArm64/content_shell", "wrong entry")
    paths = startup(objects, entry)
    unique = {}
    for name in sorted(paths):
        row = objects[name]
        unique.setdefault(row["sha256"], row["bytes"])
    raw = (package / "rootfs" / entry.lstrip("/")).read_bytes()
    require(sha256(raw).hexdigest() == BINARY == objects[entry]["sha256"], "wrong content_shell")
    loads = [p for p in decode(raw)["segments"] if p["type"] == 1]
    low = min(p["va"] // image.PAGE * image.PAGE for p in loads)
    high = image.align(max(p["va"] + p["mem"] for p in loads))
    require(low == 0, "unexpected load bias")
    capacity = image.MAX_CONTAINER_BYTES * image.MAX_FILE_PARTS
    # Exercise the actual exporter with every resource intact. No install or signature.
    with tempfile.TemporaryDirectory(dir=extents.parent) as tmp:
        output = Path(tmp) / "image"
        try:
            runtime.export_browser_image(extents, package, CLOSURE, output, BOOTSTRAP, checker=checker)
        except closure.ClosureError as error:
            reason = str(error)
            require(reason == "V4 cannot transport non-ELF assets" and not output.exists(), reason)
        else:
            raise ValueError("V4 export changed, reassess admission")
    require(len(unique) > image.BROWSER_IMAGE_OBJECTS and len(raw) > capacity
            and high - low > image.BROWSER_IMAGE_PAGES * image.PAGE, "reassess independent bounds")
    return dict(status="BLOCKED_BEFORE_INSTALL", content_shell_executed=False,
                original_export_error=reason, bootstrap_sha256=BOOTSTRAP,
                checked_package=report, entry=entry, entry_sha256=BINARY,
                entry_bytes=len(raw), entry_load_span_bytes=high - low,
                entry_load_span_pages=(high - low) // image.PAGE,
                direct_needed=len(objects[entry]["elf"]["needed"]),
                startup_paths=sorted(paths), startup_distinct_elf=len(unique),
                startup_distinct_bytes=sum(unique.values()),
                v4=dict(total_object_limit=image.BROWSER_IMAGE_OBJECTS,
                        file_parts=image.MAX_FILE_PARTS, total_bytes=capacity,
                        total_image_pages=image.BROWSER_IMAGE_PAGES, page_bytes=image.PAGE))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "extents", "checker", "bootstrap"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(measure(**vars(args)), sort_keys=True, indent=2))
