#!/usr/bin/env python3
"""Decode V020_SIGNED_CPU_BUDGET_TRACE.bin (dense v3 / v2 / v1) offline.

Row layout (8 words): end.wall, end.cpu_tick, quota, deadline, scope,
end.before, id, generation. scope = (class+1) | (slot<<8) | (domain<<16) |
(returned<<32). Classes: 1 Operations, 2 Security, 3 Decision,
4 Coordination, 5 Recovery, 6 Optional.
"""
import struct
import sys

CLASSES = {1: "Operations", 2: "Security", 3: "Decision",
           4: "Coordination", 5: "Recovery", 6: "Optional"}
WINDOW_NS = 100_000_000  # verified against kernel source below if mismatch


def decode(path, window_ns=WINDOW_NS):
    raw = open(path, "rb").read()
    words = struct.unpack(f"<{len(raw)//8}Q", raw)
    magic, version = words[0], words[1]
    sealed = magic == 0x4359583253425544
    header_words = 22 if version == 3 else 20
    count = words[2] if sealed else None
    print(f"file={path}")
    print(f"magic={magic:#x} version={version} sealed={sealed} count={count}")
    print("header[3..9] (origin.wall, origin.cpu, origin.before, epoch/opening_window, "
          "media_begin/opening_recovery, media_end):", words[3:9])
    if sealed:
        print("seal end.wall/cpu/charged/max_window/idle:", words[9:14])
        print("lifetime debits [Ops,Sec,Dec,Coord,Rec,Opt]:", words[14:20])
    if version == 3:
        print("frame_start/frame_end:", words[20], words[21])
    rows = []
    base = header_words
    i = 0
    while base + (i + 1) * 8 <= len(words):
        row = words[base + i * 8: base + (i + 1) * 8]
        if row[0] == 0 and row[1] == 0 and row[4] == 0:
            break
        rows.append(row)
        i += 1
    if sealed:
        assert len(rows) == count, (len(rows), count)
    print(f"decoded rows: {len(rows)}")
    prev_cpu = words[4]  # origin.cpu_tick
    prev_wall = words[3]
    dec_domains = {}
    out = []
    for idx, r in enumerate(rows):
        wall, cpu, quota, deadline, scope, before, rid, gen = r
        cls = CLASSES.get(scope & 0xFF, f"?{scope & 0xFF}")
        slot = (scope >> 8) & 0xFF
        domain = (scope >> 16) & 0xFFFF
        returned = (scope >> 32) & 0xFFFFFFFF
        actual = cpu - prev_cpu if cpu >= prev_cpu else None
        win = wall // window_ns
        out.append((idx, wall, win, cls, slot, domain, quota, actual, rid, gen, returned, wall - prev_wall))
        if cls == "Decision" and domain:
            key = (win, domain)
            dec_domains.setdefault(key, []).append((idx, actual, quota, rid))
        prev_cpu, prev_wall = cpu, wall
    return rows, out, dec_domains


if __name__ == "__main__":
    path = sys.argv[1]
    rows, out, dec = decode(path)
    # print Decision rows and any row whose actual exceeds quota
    print("\n--- Decision rows (idx, wall, window, slot, domain, quota, actual_cpu, role_id, gen, returned) ---")
    for idx, wall, win, cls, slot, domain, quota, actual, rid, gen, returned, dwall in out:
        if cls == "Decision":
            flag = "  <<<< OVER" if actual is not None and quota and actual > quota else ""
            print(f"[{idx}] wall={wall} win={win} slot={slot} dom={domain} quota={quota} "
                  f"actual={actual} id={rid} gen={gen} ret={returned} dwall={dwall}{flag}")
    print("\n--- rows with actual > quota (any class) ---")
    for idx, wall, win, cls, slot, domain, quota, actual, rid, gen, returned, dwall in out:
        if actual is not None and quota and actual > quota:
            print(f"[{idx}] {cls} wall={wall} win={win} slot={slot} dom={domain} quota={quota} "
                  f"actual={actual} id={rid} gen={gen} ret={returned} dwall={dwall}")
    print("\n--- last 12 rows ---")
    for idx, wall, win, cls, slot, domain, quota, actual, rid, gen, returned, dwall in out[-12:]:
        print(f"[{idx}] {cls} wall={wall} win={win} slot={slot} dom={domain} quota={quota} "
              f"actual={actual} id={rid} gen={gen} ret={returned} dwall={dwall}")
