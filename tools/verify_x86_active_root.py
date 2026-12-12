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


def verify_transcript(cap, before, after, observations, pages, qemu_version):
    """Replay the bounded reference capture protocol, not a hardware attestation."""
    records = json.loads((cap / "guest/qmp.json").read_bytes())
    pairs = []
    pending = None
    greeting = False
    events = []
    for row in records:
        m = row["message"]
        if row["direction"] == "send":
            require(pending is None and m.get("id") == len(pairs) + 1, "QMP request order")
            pending = m
        else:
            require(row["direction"] == "receive", "QMP direction")
            if "id" not in m:
                if "QMP" in m:
                    require(not greeting and not pairs and pending is None, "QMP greeting order")
                    version = m["QMP"]["version"]["qemu"]
                    require(tuple(version[k] for k in ("major", "minor", "micro")) == qemu_version, "QMP greeting version")
                    greeting = True
                else:
                    require(m.get("event") in ("STOP", "SHUTDOWN"), "unexpected QMP event")
                    op = pending["execute"] if pending is not None else (pairs[-1][0]["execute"] if pairs else None)
                    require(op == ("stop" if m["event"] == "STOP" else "quit"), "QMP event phase")
                    if m["event"] == "SHUTDOWN":
                        require(m.get("data") == {"guest": False, "reason": "host-qmp-quit"}, "QMP shutdown identity")
                    events.append(m["event"])
                continue
            require(pending is not None and pending["id"] == m["id"], "QMP response identity")
            require(("return" in m) != ("error" in m), "QMP response shape")
            pairs.append((pending, m))
            pending = None
    require(greeting and pending is None and events == ["STOP", "SHUTDOWN"], "incomplete QMP transcript")
    cursor = iter(pairs)

    def take(op, args=None):
        pair = next(cursor, None)
        require(pair is not None, "missing QMP operation")
        request, response = pair
        require(request["execute"] == op and request.get("arguments", {}) == (args or {}), "QMP operation/arguments")
        return response

    def ok(op, args, value):
        response = take(op, args)
        require("return" in response and response["return"] == value, "QMP return mismatch: " + op)

    def snapshot(snap):
        ok("query-status", None, snap["state"])
        response = take("query-cpus-fast")
        require("return" in response and sorted(response["return"], key=lambda x: x["cpu-index"]) == snap["inventory"], "QMP CPU inventory")
        for row in snap["registers"]:
            ok("human-monitor-command", {"command-line": "info registers", "cpu-index": row["cpu_index"]}, row["raw"])

    ok("qmp_capabilities", None, {})
    ok("stop", None, {})
    snapshot(before)
    require([x["cpu_index"] for x in observations] == [x["cpu-index"] for x in before["inventory"]], "QOM observation inventory")
    for item, observation in zip(before["inventory"], observations):
        response = take("qom-get", {"path": item["qom-path"], "property": "phys-bits"})
        if "return" in response:
            require("value" in observation and observation["value"] == response["return"], "QOM value mismatch")
        else:
            require("error" in observation and "value" not in observation, "QOM error not retained")
    for prefix in ("table", "recheck"):
        remaining = set(pages)
        for _ in pages:
            pair = next(cursor, None)
            require(pair is not None, "missing physical read")
            request, response = pair
            args = request.get("arguments", {})
            pa = args.get("val")
            require(request["execute"] == "pmemsave" and type(pa) is int and pa in remaining
                    and args.get("size") == 4096 and Path(args.get("filename", "")).name == f"{prefix}-{pa:016x}.bin"
                    and response.get("return") == {}, "physical read identity")
            remaining.remove(pa)
        require(not remaining, "incomplete physical reads")
    snapshot(after)
    ok("quit", None, {})
    require(next(cursor, None) is None, "unexpected trailing QMP operation")
    return len(pairs)


def replay(directory, commit, tree, run_id, attempt, expected_cpus, ram_bytes, design_commit, design_manifest_blob, qemu_version):
    root = Path(directory)
    cap = root / "ap-alias-capture"
    load = lambda name: json.loads((cap / name).read_bytes())
    r = load("capture-receipt.json")
    require((r["source_commit"], r["source_tree"], r["status"]) == (commit, tree, "CAPTURED"), "capture identity/status")
    require((r["run_id"], r["attempt"], r["expected_cpus"], r["ram_bytes"]) == (run_id, attempt, expected_cpus, ram_bytes), "external run/profile identity")
    require((r["design_commit"], r["design_manifest_blob"]) == (design_commit, design_manifest_blob), "external design identity")
    require(expected_cpus > 0 and ram_bytes >= 4096, "invalid reference profile")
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
    qmp_pairs = verify_transcript(cap, before, after, observations, pages, qemu_version)
    if not known_width:
        return dict(status="CAPTURE_REPLAY_WIDTH_UNKNOWN", source_commit=commit, source_tree=tree,
                    table_pages=len(pages), qmp_pairs=qmp_pairs, physical_width_attested=False, formal_verdict=False,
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
                table_pages=len(pages), qmp_pairs=qmp_pairs, root_count=len(roots), leaves=len(leaves),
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
    p.add_argument("--run-id", required=True)
    p.add_argument("--attempt", required=True)
    p.add_argument("--expected-cpus", required=True, type=int)
    p.add_argument("--ram-bytes", required=True, type=int)
    p.add_argument("--design-commit", required=True)
    p.add_argument("--design-manifest-blob", required=True)
    p.add_argument("--qemu-version", required=True, type=lambda s: tuple(map(int, s.split("."))))
    args = p.parse_args()
    print(json.dumps(replay(args.directory, args.commit, args.tree, args.run_id, args.attempt, args.expected_cpus, args.ram_bytes, args.design_commit, args.design_manifest_blob, args.qemu_version), indent=2, sort_keys=True))
