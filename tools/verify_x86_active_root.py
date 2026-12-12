"""Independent bounded capture replay; never a product permission/retirement verdict."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def physical_summary(leaves):
    # Sweep physical intervals, including huge leaves, without expanding to frames.
    events = collections.defaultdict(lambda: [0, 0, 0, 0])
    for pa, size, writable, executable, user in leaves:
        require(size in (4096, 1 << 21, 1 << 30) and pa % size == 0, "leaf alignment/size")
        flags = (1, int(writable), int(executable), int(user))
        for i, flag in enumerate(flags):
            events[pa][i] += flag
            events[pa + size][i] -= flag
    active = [0, 0, 0, 0]
    prev = 0
    units = aliases = wx = 0
    for pa, delta in sorted(events.items()):
        count = (pa - prev) // 4096
        units += count if active[0] else 0
        aliases += count if active[0] > 1 else 0
        wx += count if active[1] and active[2] else 0
        active = [a + d for a, d in zip(active, delta)]
        require(min(active) >= 0, "invalid interval counts")
        prev = pa
    require(active == [0, 0, 0, 0], "unclosed intervals")
    return dict(physical_4k_units=units, multiple_alias_units=aliases, physical_wx_units=wx)


def replay(directory, commit, tree):
    root = Path(directory)
    cap = root / "ap-alias-capture"
    load = lambda name: json.loads((cap / name).read_bytes())
    r = load("capture-receipt.json")
    require((r["source_commit"], r["source_tree"], r["status"]) == (commit, tree, "CAPTURED"), "capture identity/status")
    require(all(r[k] is False for k in ("formal_verdict", "physical_width_attested", "permissions_verified", "tlb_verified")), "unexpected proof claim")
    require(0 < r["max_tables"] <= 2048 and 0 < r["max_visits"] <= 8192, "capture bounds")
    manifest_bytes = (root / "cdcf/x86-off/build/build-manifest.json").read_bytes()
    require(digest(manifest_bytes) == r["build_manifest_sha256"], "build manifest digest")
    manifest = json.loads(manifest_bytes)
    for name, key in (("boot.bin", "boot_sha256"), ("kernel.elf", "elf_sha256")):
        require(digest((root / "cdcf/x86-off/build" / name).read_bytes()) == r[key] == manifest["artifacts"][name], name + " digest")
    require((root / "qemu-x86.sha256").read_text().split()[0] == r["qemu_sha256"], "QEMU digest record")
    before, after = load("before.json"), load("after.json")
    require(before == after and before["state"] == {"status": "paused", "running": False}, "unstable CPU snapshot")
    cpus = before["inventory"]
    require([x["cpu-index"] for x in cpus] == list(range(r["expected_cpus"])), "CPU inventory")
    observations = load("physical-width-observations.json")
    widths = {x["cpu_index"]: x.get("value") for x in observations}
    width = next(iter(widths.values()), None)
    known_width = (len(observations) == len(cpus) and set(widths) == set(range(len(cpus)))
                   and type(width) is int and 32 <= width <= 52
                   and all(x == width for x in widths.values()))
    pages = {}
    for addr, expected in r["page_sha256"].items():
        pa = int(addr, 16)
        require(pa not in pages and 0 < pa <= r["ram_bytes"] - 4096 and pa % 4096 == 0, "table range")
        name = f"{pa:016x}.bin"
        initial, final = (cap / ("table-" + name)).read_bytes(), (cap / ("recheck-" + name)).read_bytes()
        require(len(initial) == 4096 and initial == final and digest(initial) == expected, "table bytes/digest")
        pages[pa] = initial
    require(0 < len(pages) <= r["max_tables"], "table count")
    if not known_width:
        return dict(status="CAPTURE_REPLAY_WIDTH_UNKNOWN", source_commit=commit, source_tree=tree,
                    table_pages=len(pages), physical_width_attested=False, formal_verdict=False,
                    permissions_verified=False, tlb_verified=False)
    mask = ((1 << width) - 1) & ~4095
    address_field = ((1 << 52) - 1) & ~4095
    roots = set()
    for i, row in enumerate(before["registers"]):
        raw = row["raw"]
        reg = {}
        for key in ("CR0", "CR3", "CR4", "EFER"):
            matches = re.findall(r"\b" + key + r"\s*=\s*([0-9a-fA-F]{1,16})(?!\w)", raw)
            require(len(matches) == 1, "register text")
            reg[key] = int(matches[0], 16)
            require(reg[key] == row[key.lower()], "register summary differs from raw")
        require(row["cpu_index"] == i and reg["CR0"] & (1 << 31) and reg["CR4"] & (1 << 5) and not reg["CR4"] & (1 << 12) and reg["EFER"] & (1 << 10), "unsupported paging mode")
        require(reg["EFER"] & (1 << 11), "NX unavailable")
        require(not (reg["CR3"] & address_field & ~mask), "CR3 exceeds observed QOM width")
        roots.add(reg["CR3"] & mask)
    require(len(before["registers"]) == len(cpus) and roots, "root inventory")
    visited, leaves = set(), []
    visits = 0
    outside = 0
    def walk(pa, level, va, writable, user, nx, ancestors):
        nonlocal visits, outside
        visits += 1
        require(visits <= r["max_visits"] and pa in pages and pa not in ancestors, "table walk bound/cycle")
        visited.add(pa)
        for i, e in enumerate(struct.unpack("<512Q", pages[pa])):
            if not e & 1:
                continue
            require(not (level == 4 and e & 128), "invalid root PS")
            require(not (e & address_field & ~mask), "entry exceeds observed QOM width")
            shift = 12 + 9 * (level - 1)
            v = va | i << shift
            w, u, n = writable and bool(e & 2), user and bool(e & 4), nx or bool(e >> 63)
            if level == 1 or (level in (2, 3) and e & 128):
                size = 1 << shift
                if level > 1:
                    require(not (e & mask & (size - 1) & ~(1 << 12)), "huge leaf reserved address bits")
                p = (e & mask) & ~(size - 1)
                canonical = v | 0xffff000000000000 if v & (1 << 47) else v
                leaves.append((p, size, w, not n, u))
                if canonical == 0xffff800000000000 + p and r["ram_bytes"] <= p < 1 << 30:
                    outside += size
            else:
                walk(e & mask, level - 1, v, w, u, n, ancestors + (pa,))
    for pa in roots:
        walk(pa, 4, 0, True, True, False, ())
    require(visited == set(pages), "unreachable capture pages")
    return dict(status="CAPTURE_REPLAY_ONLY", source_commit=commit, source_tree=tree,
                table_pages=len(pages), root_count=len(roots), leaves=len(leaves),
                observed_qom_width=width, physical_width_attested=False,
                formal_verdict=False, permissions_verified=False, tlb_verified=False,
                direct_window_bytes_beyond_configured_ram=outside,
                elf_sha256=r["elf_sha256"], boot_sha256=r["boot_sha256"],
                **physical_summary(leaves))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory")
    p.add_argument("--commit", required=True)
    p.add_argument("--tree", required=True)
    args = p.parse_args()
    print(json.dumps(replay(args.directory, args.commit, args.tree), indent=2, sort_keys=True))
