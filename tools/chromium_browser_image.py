"""Canonical unsigned AArch64 V2/V3/V4 ELF manifests and G1 byte layout.

Both the test catalog and the offline package exporter use this encoder. It
holds no signing key and cannot grant access to a runtime or a FILE object.
"""
from hashlib import sha256
import re
import struct

if __package__:
    from . import chromium_runtime_closure as closure
    from .elf64 import decode as decode_elf, require
else:
    import chromium_runtime_closure as closure
    from elf64 import decode as decode_elf, require

PAGE = 4096
MAX_CONTAINER_BYTES = 8 * 1024 * 1024
MAX_FILE_PARTS = 32
MAX_READ, MAX_STDOUT = 256, 256
LOADER = "/lib/ld-linux-aarch64.so.1"
LIB = "/lib/aarch64-linux-gnu/"
PAGES, FDS = 2048, 64
V3_PAGES = 2304
BROWSER_IMAGE_PAGES = 3584
BROWSER_IMAGE_FDS = 128
BROWSER_IMAGE_READ = 416
BROWSER_IMAGE_OBJECTS = 8


def part_count(blob):
    return (len(blob) + MAX_CONTAINER_BYTES - 1) // MAX_CONTAINER_BYTES


def align(value, unit=PAGE):
    return (value + unit - 1) // unit * unit


def assemble(objects, bootstrap, *, generation=1, pages=None, fds=None, segmented=False, browser_image=False):
    """Build a canonical unsigned manifest and logical read-only G1 bundle."""
    require(not browser_image or segmented, "V4 requires independently signed FILE segments")
    maximum = BROWSER_IMAGE_PAGES if browser_image else V3_PAGES if segmented else PAGES
    max_fds = BROWSER_IMAGE_FDS if browser_image else FDS
    fds = max_fds if fds is None else fds
    pages = maximum if pages is None else pages
    capacity = MAX_CONTAINER_BYTES * (MAX_FILE_PARTS if segmented else 1)
    require(3 <= len(objects) <= (BROWSER_IMAGE_OBJECTS if browser_image else 6) and 0 < generation < 1 << 64
            and 1 <= pages <= maximum and 4 <= fds <= max_fds
            and len(bootstrap) == 32 and any(bootstrap), "invalid signed envelope")
    paths = [path for path, _ in objects]
    require(len(set(paths)) == len(paths) and paths[1] == LOADER, "duplicate path or wrong interpreter")
    bundle = bytearray()
    manifest = bytearray(128 + 160 * len(paths))
    cursor, reserved = 336 << 30, 0
    rows = []
    for index, (path, raw) in enumerate(objects):
        prefix = "/app/" if index == 0 else ("/lib/" if index == 1 else LIB)
        ci_entry = browser_image and index == 0 and path == "/app/out/CyxiaOSArm64/content_shell"
        require(ci_entry or (path.startswith(prefix) and len(path) <= 64 and
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", path[len(prefix):])),
                "invalid signed path")
        # Place the real interpreter across the first boundary even when the
        # executable is tiny. The gap is signed padding, never reported as ELF.
        if segmented and index == 1 and len(bundle) < MAX_CONTAINER_BYTES - PAGE:
            bundle.extend(bytes(MAX_CONTAINER_BYTES - PAGE - len(bundle)))
        require(0 < len(raw) <= capacity - len(bundle), "G1 file capacity exceeded")
        shape = closure.inspect_elf(raw)
        decoded = decode_elf(raw)
        require(shape["kind"] == 3 and (index >= 2 or shape["entry"] > 0),
                "expected AArch64 ET_DYN object")
        if index == 0:
            require(shape["interpreter"] == LOADER, "wrong application interpreter")
        elif index == 1:
            require(shape["interpreter"] is None and not shape["needed"], "interpreter is not closed")
        else:
            require(shape["soname"] == path[len(LIB):], "DSO name mismatch")
        for needed in shape["needed"]:
            require(needed == LOADER.rsplit("/", 1)[1] or LIB + needed in paths[2:],
                    "missing DT_NEEDED object " + needed)
        loads = [item for item in decoded["segments"] if item["type"] == 1]
        low = min(item["va"] // PAGE * PAGE for item in loads)
        span = align(max(item["va"] + item["mem"] for item in loads)) - low
        alignment = max(65536, max(item["align"] for item in loads))
        require(alignment == 65536 and 0 < span and low == 0, "unsupported PT_LOAD geometry")
        reserved += span // PAGE
        base = align(cursor, alignment)
        cursor = base + span + 65536  # private ld.so alignment slack
        require(reserved <= pages and cursor <= 352 << 30, "signed image windows exhausted")
        offset = len(bundle)
        bundle.extend(raw)
        bundle.extend(bytes(align(len(bundle)) - len(bundle)))
        struct.pack_into("<BB6x5Q32s64s16x", manifest, 128 + index * 160,
                         min(index + 1, 3), len(path), offset, len(raw), base, base, span,
                         sha256(raw).digest(), path.encode("ascii"))
        rows.append(dict(path=path, offset=offset, bytes=len(raw), sha256=sha256(raw).hexdigest(),
                         base=base, span=span, entry=shape["entry"], needed=shape["needed"]))
    require(not segmented or part_count(bundle) >= 2, "segmented images need at least two G1 files")
    version = 4 if browser_image else 3 if segmented else 2
    magic = f"CYXDSDK{version}".encode("ascii")
    struct.pack_into("<8sIIQQ32s6I32s8x", manifest, 0, magic, version, len(manifest),
                     generation, len(bundle), sha256(bundle).digest(), len(rows), PAGE,
                     pages, fds, BROWSER_IMAGE_READ if browser_image else MAX_READ, MAX_STDOUT, bootstrap)
    return bytes(manifest), bytes(bundle), rows
