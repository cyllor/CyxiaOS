"""V5 isolated Chromium startup trial. Fixed package, public test authority only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import struct
import tempfile

if __package__:
    from . import chromium_segmented_runtime as segmented
    from .test_v020_signed_scratch_vector import sign_scratch_fixture
    from .verify_ed25519 import signature, require
else:
    import chromium_segmented_runtime as segmented
    from test_v020_signed_scratch_vector import sign_scratch_fixture
    from verify_ed25519 import signature, require


ENTRY = "/app/out/CyxiaOSArm64/content_shell"
LD = "/lib/ld-linux-aarch64.so.1"
CLOSURE = "b76dc08a878c6633ada88613d7bd129a585732e29e67cf2daf9533eee1bc6c9a"
SHELL = "4de7c78c92bd1ee28aec6cb09af76e7ff19b0b7ca341b0becb3e4faa3e2b8eba"
PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
PAGE, BASE = 4096, 0x4b000000
CAPACITY = 0x80000000 - BASE
HEAD = struct.Struct("<8sIIIIQQ32s32s24x")
ROW = struct.Struct("<QQII32s8x192s")
MAGIC = b"CYXSTART"
# The public fixture key never authorizes another payload. Pin the result again in EL1.
ROOT = "1cf2d60255e8ba127137400729cc3ee17247e8d01836087f56c80cbb376397ff"


@dataclass(frozen=True)
class Binding:
    """EL1 and host independently pin all dimensions and the signed header."""
    root: str
    closure: str
    shell: str
    files: int
    elfs: int
    base: int
    # Exclusive end of the test guest's media window. The original board
    # has 1 GiB of RAM and uses the default.
    end: int = 0x80000000


LEGACY = Binding(ROOT, CLOSURE, SHELL, 5334, 95, BASE)


def aligned(size):
    return (size + PAGE - 1) & -PAGE


def layout(count, size, capacity=CAPACITY):
    require(0 < count <= 6000 and 0 < size <= capacity, "invalid dimensions")
    pages = aligned(size) // PAGE
    offset = aligned(PAGE + count * ROW.size + pages * 32)
    require(offset + aligned(size) <= capacity, "guest volume too large")
    return offset, pages, offset + aligned(size)


def encode_name(path):
    name = path.encode('ascii')
    require(0 < len(name) <= 192 and path.startswith('/') and b'\0' not in name
            and all(w not in ('', '.', '..') for w in path.split('/')[1:]), "invalid name")
    return name


def pack(package, extents, checker, output):
    return _pack(package, extents, checker, output, LEGACY)


def _pack(package, extents, checker, output, binding, *, propose=False, entry=ENTRY):
    checked = segmented.verify(extents, package, binding.closure, checker=checker)
    require(not checked["errors"] and checked["staged_objects"] == binding.elfs, "loader plan failed")
    graph = json.loads((package / "closure.json").read_bytes())
    require(graph["entrypoints"] == [entry] and graph["objects"][entry]["sha256"] == binding.shell, "entry")
    names = [entry, LD] + sorted(graph["objects"].keys() - {entry, LD}) + sorted(graph["assets"])
    objects = graph["objects"] | graph["assets"]
    require(len(names) == len(objects) == binding.files, "truncated closure")
    rows = []
    cursor = 0
    for name in names:
        item = objects[name]
        is_elf = name in graph["objects"]
        if is_elf:
            cursor = aligned(cursor)
        rows.append((name, cursor, item["bytes"], is_elf, bytes.fromhex(item["sha256"])))
        cursor += item["bytes"]
    offset, pages, total = layout(len(rows), cursor, binding.end - binding.base)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        candidate = Path(tmp) / "media"
        with candidate.open("x+b") as stream:
            stream.truncate(total)
            with mmap.mmap(stream.fileno(), 0) as dst:
                def copy(row):
                    name, start, size, _, digest = row
                    source = package / "rootfs" / name[1:]
                    h = sha256()
                    with source.open("rb") as src:
                        pos = offset + start
                        while chunk := src.read(1024 * 1024):
                            require(pos + len(chunk) <= offset + start + size, "length changed")
                            h.update(chunk)
                            dst[pos:pos+len(chunk)] = chunk
                            pos += len(chunk)
                    require(pos == offset + start + size and h.digest() == digest, "stale file")
                with ThreadPoolExecutor(max_workers=10) as pool:
                    list(pool.map(copy, rows))
                for i, (name, start, size, elf, digest) in enumerate(rows):
                    raw = encode_name(name)
                    ROW.pack_into(dst, PAGE + i * ROW.size, start, size, int(elf), len(raw), digest, raw)
                hashes = PAGE + len(rows) * ROW.size
                for n in range(pages):
                    begin = offset + n * PAGE
                    dst[hashes+n*32:hashes+(n+1)*32] = sha256(dst[begin:begin+PAGE]).digest()
                body = HEAD.pack(MAGIC, 5, len(rows), len(graph["objects"]), pages, offset, cursor,
                                 bytes.fromhex(binding.closure), sha256(dst[PAGE:offset]).digest())
                dst[:192] = body + sign_scratch_fixture(Path(tmp), body)
                dst.flush()
        if propose:
            # The caller receives an unadmitted candidate. No authority file
            # in the repository or running kernel is updated from this value.
            from dataclasses import replace
            require(not binding.root and binding.base > BASE, "invalid profile proposal")
            with candidate.open("rb") as raw:
                binding = replace(binding, root=sha256(raw.read(PAGE)).hexdigest())
        result = verify(candidate, binding, entry)
        os.link(candidate, output)
        return result


def verify(path, binding=LEGACY, entry=ENTRY):
    with path.open("rb") as stream:
        require(PAGE <= path.stat().st_size <= binding.end - binding.base, "invalid size")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as img:
            magic, rev, count, elfs, pages, start, size, closure, digest = HEAD.unpack_from(img)
            require((magic, rev, count, elfs, closure.hex()) == (MAGIC, 5, binding.files, binding.elfs, binding.closure), "identity")
            require((start, pages, len(img)) == layout(count, size, binding.end - binding.base), "bounds")
            signature(PUBLIC, img[:128], img[128:192])
            root = sha256(img[:PAGE]).hexdigest()
            require(root == binding.root, "unbound test media")
            require(sha256(img[PAGE:start]).digest() == digest, "directory digest")
            hashes = PAGE + count * ROW.size
            for n in range(pages):
                off = start + n * PAGE
                require(sha256(img[off:off+PAGE]).digest() == img[hashes+n*32:hashes+(n+1)*32],
                        "invalid data page " + str(n))
            seen = set()
            pos = 0
            for i in range(count):
                a, length, kind, n, h, key = ROW.unpack_from(img, PAGE + i*ROW.size)
                name = key[:n].decode('ascii')
                require(encode_name(name).ljust(192, b'\0') == key and name not in seen, "path")
                require((i >= 2 or name == (entry, LD)[i]) and kind == (i < elfs), "role")
                require((aligned(pos) if kind else pos) == a and a + length <= size, "range")
                require(sha256(memoryview(img)[start+a:start+a+length]).digest() == h, "file digest")
                if i == 0:
                    require(h.hex() == binding.shell, "entry digest")
                pos = a + length
                seen.add(name)
            require(pos == size, "trailing payload")
            return dict(format="CYXSTART_V5_TEST", root=root, closure=closure.hex(), bytes=len(img),
                        data_offset=start, pages=pages, elf=elfs, assets=count-elfs,
                        production_authority=False, guest_execution=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image", type=Path)
    cli.add_argument("--build", nargs=3, type=Path, metavar=("PACKAGE", "EXTENTS", "CHECKER"))
    args = cli.parse_args()
    print(json.dumps(pack(*args.build, args.image) if args.build else verify(args.image), indent=2))
