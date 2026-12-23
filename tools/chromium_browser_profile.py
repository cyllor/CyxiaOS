"""Read the small-VA build contract from the signed-business AArch64 kernel.

The digest detects stale source bindings. Neither this nor the ELF observations
confer authority, attest a running machine or validate the Chromium workload.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys

if __package__:
    from . import chromium_va_layout as layout, elf64
else:
    import chromium_va_layout as layout
    import elf64

ROOT = Path(__file__).resolve().parents[1]
FEATURE = "v0303-browser-profile"
SMALL = "cyxiaos-arm64-small-va"
GIB = 1 << 30
ENTRY_NAMES = ("content_shell", "chrome")
require = layout.require


def source_digest():
    digest = hashlib.sha256(b"CYX/browser-profile/source/v1\0")
    for name in sorted(layout.REFERENCE_SOURCES):
        digest.update(name.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256((ROOT / name).read_bytes()).digest())
    return digest.digest()


def observations(raw):
    """Only file-backed read-only observations in an AArch64 ET_EXEC count."""
    header = elf64.decode(raw)
    require((header["kind"], header["machine"]) == (2, 183), "Expected an AArch64 kernel ELF")
    loads = [seg for seg in header["segments"] if seg["type"] == 1]

    def read(name, size):
        loc = elf64.symbol(raw, name, loads)
        va = loc["va"]
        covers = [seg for seg in loads if va < seg["va"] + seg["mem"] and seg["va"] < va + size]
        require(loc["size"] == size and len(covers) == 1, "Ambiguous or wrong-sized " + name)
        seg = covers[0]
        delta = va - seg["va"]
        require(seg["flags"] == 4 and 0 <= delta <= seg["size"] - size,
                "Expected a file-backed read-only " + name)
        offset = seg["offset"] + delta
        return raw[offset:offset + size]

    def words(name, count):
        return struct.unpack(f"<{count}Q", read(name, count * 8))

    fingerprint = read("V0303_BROWSER_SOURCE", 32)
    require(fingerprint == source_digest(), "Stale browser kernel source fingerprint")
    return (words("V0303_BROWSER_PROFILE", 22), words("V0303_BROWSER_REGIONS", 39),
            words("V0303_VM_CAPACITY_REPORT", 13), words("V0303_KERNEL_METADATA_REPORT", 4))


def bound_layout(dimensions, records):
    """Reconcile the compiled partition, implementation ceilings and task grant."""
    profile, ranges, capacity, metadata = records
    (magic, rev, va, page, start, end, first, last, guard, sandbox, cage, alignment, brk,
     virtual, ceiling, tables, private, owned, attempts, distinct, slots, used) = profile
    d = layout.validate_dimensions(dimensions)
    require((magic, rev, va, page) == (0x4359584252503031, 1, 512 * GIB, 4096)
            and (start, end, brk) == (32 * GIB, 384 * GIB, 128 * page)
            and virtual * page == end - start, "Incompatible browser aperture or quota")
    require(d["access_masks"] and d["pointer_shift"] == 27 and not d["additional_trailing_guard_bytes"]
            and (guard, sandbox, cage, alignment) == (d["guard_each_bytes"], d["sandbox_size_bytes"],
                                                     d["pointer_compression_cage_bytes"], d["alignment_bytes"])
            and last - first == d["full_reservation_bytes"], "V8 profile disagrees with kernel")
    candidate = layout.evaluate_process_layout(layout.process_layout_candidate("v8-host"))
    regions = candidate["regions"]
    purposes = ("reserved", "image-loader", "libc", "jit-code", "pointer-tables", "v8-reservation",
                "anonymous", "file", "shared-ipc", "thread-stacks", "main-stack")
    expected = tuple(word for row in regions for word in (purposes.index(row["purpose"]), *row["range"]))
    require(ranges == expected and [first, last] == candidate["v8"]["reservation"],
            "Linked process partition disagrees with the V8 host")
    require((attempts, distinct, slots) == (16, 2, 2), "Wrong randomized placement bounds")
    (tag, revision, batch, sparse, region_slots, receipts, completed,
     pool_bytes, page_states, continuation, vm_limit, paths, fork) = capacity
    require((tag, revision, batch, sparse, region_slots, receipts, completed) ==
            (0x435958564D434150, 6, 8, 3584, 64, 128, 32)
            and ceiling == sparse + 8 and 0 < private <= sparse and 0 < owned <= 8
            and private + owned <= ceiling and (tables, paths) == (123, 118),
            "Browser grant or physical/table capacity mismatch")
    ident, version, total, limit = metadata
    require((ident, version, limit) == (0x4359584D45544131, 1, 576 * 1024)
            and vm_limit == 448 * 1024 and fork == 0 and min(pool_bytes, page_states, continuation) > 0
            and used == pool_bytes + page_states + continuation <= vm_limit and used < total <= limit,
            "Invalid browser VM or aggregate metadata charge")
    backend = dict(aperture_bytes=end - start, max_reserved_pages=virtual, region_slots=region_slots,
                   receipt_slots=receipts, max_anonymous_committed_pages=private, max_owned_page_set_pages=owned)
    result = layout._evaluate_geometry(d, dict(
        id=FEATURE, user_va_bits=39, page_bytes=page, anonymous_placement_window=[first, last],
        excluded_windows=[dict(owner=r["purpose"], range=r["range"]) for r in regions
                          if r["purpose"] != "v8-reservation"], current_backend=backend))
    require(not result["blockers"] and result["geometry"]["aligned_candidate_count"] == 1
            and result["geometry"]["example_regions"]["pointer_compression_cage"] == candidate["v8"]["cage"],
            "No exclusive V8 envelope")
    result.update(
        kind="LINKED_BROWSER_PROFILE", production_authority=False, content_shell_executed=False,
        bound_layout=dict(scope="V4_SINGLE_ROOT", regions=regions, brk_headroom_bytes=brk,
                          inactive=["libc", "thread-stacks"], dynamic_libraries="signed FILE window"),
        aslr_policy=dict(status="LINKED_SINGLE_ROOT", max_attempts=attempts, min_distinct_draws=distinct,
                         min_placement_slots=slots, fallback_to_first_fit=False, randomized_v8_base=False,
                         bootstrap=["image-loader", "main-stack"], nonfixed=["anonymous", "file", "shared-ipc"],
                         fixed=["v8-reservation", "signed FILE addresses", "brk"],
                         unrestricted_chromium_aslr_verified=False),
        capacity=dict(revision=revision, virtual_pages=virtual, sparse_pages=sparse, private_limit=private,
                      owned_limit=owned, committed_limit=private + owned, table_limit=tables, table_paths=paths,
                      metadata_used=used, metadata_limit=vm_limit, kernel_bytes=total, kernel_limit=limit,
                      control_pool_observed=False, chromium_workload_verified=False))
    return result


def package_requirements(directory, expected):
    """Compute necessary V4 conditions. A passing lower bound cannot authorize an install."""
    if __package__:
        from . import chromium_browser_image as image, chromium_runtime_loader as loader
        from . import chromium_runtime_package as package
    else:
        import chromium_browser_image as image, chromium_runtime_loader as loader
        import chromium_runtime_package as package

    verified = package.verify_package(directory, expected)
    graph = package.sdk.document(directory / "closure.json")
    require(graph.pop("closure_sha256") == expected == package.elf.closure_digest(graph),
            "Runtime closure changed during check")
    objects, roots = graph["objects"], graph["entrypoints"]
    entry_name = roots[0].rsplit("/", 1)[-1] if len(roots) == 1 else ""
    require(len(roots) == 1 and roots[0] in objects and entry_name in ENTRY_NAMES,
            "Expected one content_shell or chrome entry")
    entry = roots[0]
    paths = loader.reachable(objects, roots)
    files = {objects[p]["sha256"]: objects[p]["bytes"] for p in paths}
    # Count each distinct startup ELF once. This is a lower bound even if
    # all possible path aliases share a mapping. V4 charges the *span* of
    # each image, including holes. No assumption of dense physical residency.
    spans = {}
    for path in sorted(paths):
        key = objects[path]["sha256"]
        if key in spans:
            continue
        with (directory / "rootfs" / path.lstrip("/")).open("rb") as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
                require(hashlib.sha256(raw).hexdigest() == key, "Runtime object changed")
                elf = elf64.decode(raw)
        loads = [seg for seg in elf["segments"] if seg["type"] == 1]
        require(elf["machine"] == 183 and loads, "Expected AArch64 PT_LOAD segments")
        low = min(seg["va"] for seg in loads) // image.PAGE
        high = image.align(max(seg["va"] + seg["mem"] for seg in loads)) // image.PAGE
        spans[key] = high - low
    entry_hash = objects[entry]["sha256"]
    checks = {
        "non_elf_assets": (len(graph["assets"]), 0),
        "distinct_startup_elf": (len(files), image.BROWSER_IMAGE_OBJECTS),
        "distinct_startup_bytes": (sum(files.values()), image.MAX_FILE_PARTS * image.MAX_CONTAINER_BYTES),
        "entry_load_span_pages": (spans[entry_hash], image.BROWSER_IMAGE_PAGES),
    }
    return dict(**verified, target=entry_name, entry=entry, entry_bytes=files[entry_hash], entry_sha256=entry_hash,
                startup_paths=len(paths), page_bytes=image.PAGE, rss_measured=False,
                startup_distinct_load_span_pages=sum(spans.values()),
                package_elf_paths=len(objects), package_bytes=sum(row["bytes"] for row in
                    (objects | graph["assets"]).values()),
                v4_bounds={name: dict(required=n, limit=limit, fits=n <= limit)
                           for name, (n, limit) in checks.items()},
                rejected_by=[name for name, (n, limit) in checks.items() if n > limit])


def recheck_capture(kernel, digest, fixture, capture, limits):
    # The fixture is a standalone script with its own imports. Run exactly
    # the same raw-byte oracle as the QEMU driver, with no guest execution.
    tool = ROOT / "tools/native_browser_runtime_fixture.py"
    result = subprocess.run(
        [sys.executable, "-E", "-s", "-B", tool, "verify-capture", "--segmented", "--browser-image",
         "--browser-profile", "--resident-pages", "3072", "--kernel", kernel,
         "--fixture", fixture, "--capture", capture], text=True, capture_output=True, timeout=120)
    if result.returncode:
        detail = result.stderr.strip().splitlines()
        raise layout.LayoutError("Browser capture rejected: " + (detail[-1][:320] if detail else "oracle failed"))
    checked = json.loads(result.stdout)
    root, reports = checked["report"], checked["native_reports"]
    run = json.loads((Path(capture) / "run.json").read_bytes())
    require(checked["status"] == "PASS" and checked["production_authority"] is False
            and run["kernel"]["sha256"] == digest == hashlib.sha256(Path(kernel).read_bytes()).hexdigest()
            and run["report"] == root and run["native_reports"] == reports,
            "Browser capture changed or belongs to a different kernel")
    counts = reports["browser-vm"]
    require(all(counts[field] == limits[field] for field in (
        "virtual_pages", "committed_limit", "table_limit", "metadata_limit", "metadata_used"))
        and counts["anonymous_choices"] > 0 and counts["shared_choices"] > 0,
        "Live VM measurements disagree with the browser kernel")
    jit = reports["jit"]
    sdk = reports["dynamic-sdk"]["observation"]
    return dict(kind="PUBLIC_TEST_CAPTURE_RECHECK", production_acceptance=False, live=counts,
                resident=reports["browser-resident"], faults=root["faults"],
                jit=dict(write_sessions=jit[2], publications=jit[3], registered=jit[4],
                         retirements=jit[5], references_at_exit=jit[14]),
                dynamic=dict(mapped_elf=sdk["mapped_mask"].bit_count(), exit_code=sdk["exit_code"],
                             live_fds_at_exit=sdk["live_fds"], live_leases_at_exit=sdk["live_leases"]),
                vm_live_pages_at_exit=root["vm_live_pages"], reservations_at_exit=root["reservations"])


def analyze(dimensions, kernel, fixture=None, capture=None, package=None, closure_sha256=None):
    require((fixture is None) == (capture is None), "Supply --browser-fixture and --browser-capture together")
    require((package is None) == (closure_sha256 is None), "Supply --browser-package and --closure-sha256 together")
    native = Path(kernel).read_bytes()
    result = bound_layout(dimensions, observations(native))
    result.update(kernel_sha256=hashlib.sha256(native).hexdigest(), source_sha256=source_digest().hex())
    try:
        if capture is not None:
            result["control"] = recheck_capture(kernel, result["kernel_sha256"], fixture, capture,
                                                result["capacity"])
            result["capacity"]["control_pool_observed"] = True
        if package is not None:
            result["package"] = package_requirements(Path(package), closure_sha256)
    except (KeyError, IndexError, TypeError, struct.error) as error:
        raise layout.LayoutError("Malformed browser control or runtime package") from error
    # The isolated test can establish available backing for its own grant only.
    # Real Chromium needs a larger signed image and an independent working-set proof.
    result["production_gaps"] = {
        layout.CONFIG_GAPS[2]: dict(
            package_rejected_by=result.get("package", {}).get("rejected_by"),
            missing="Chromium working set and table charges under the signed grant"),
        "NATIVE_LINUX_VM_CONTRACT_UNBOUND": dict(
            missing="Full Chromium mappings including shared descriptors, remap and seal"),
        "NATIVE_PROCESS_SANDBOX_UNBOUND": dict(
            missing="Dynamic multiprocess launch, inheritance and role isolation in this kernel"),
        "NATIVE_JIT_PUBLICATION_UNBOUND": dict(
            missing="Actual V8 and Wasm publication, cache synchronization and retirement on target"),
    }
    result["blockers"].extend(result["production_gaps"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Write the kernel build's binary browser source fingerprint")
    parser.add_argument("output", type=Path)
    parser.parse_args().output.write_bytes(source_digest())
