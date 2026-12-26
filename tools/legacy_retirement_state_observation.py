"""Optional stopped native legacy retirement scalar observations only."""
from hashlib import sha256
import re
import struct
import time

from elf64 import decode, require, symbol

_NAMES = {"11GROUP_STATE": "group", "11CHILD_STATE": "child"}
_PATTERN = re.compile(rb"_ZN12cyxia_kernel3smp10production15signed_business"
                      rb"13task_services8parallel17legacy_retirement"
                      rb"(11GROUP_STATE|11CHILD_STATE)17h[0-9a-f]{16}E(?:\.0)?")
_FIELDS = ("group", "child")


def discover(elf):
    """Exact local symbol identity, never a fixed address or optional fallback."""
    h = decode(elf)
    require(h["kind"] == 2 and h["machine"] == 183, "not an AArch64 kernel executable")
    off, size, count = h["section_offset"], h["section_size"], h["section_count"]
    require(size == 64 and 0 < count <= 1024 and off >= 64
            and off + count * size <= len(elf), "bad sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf, off + i * size) for i in range(count)]
    loads = [seg for seg in h["segments"] if seg["type"] == 1]
    matches = {}
    for section in sections:
        if section[1] != 2:
            continue
        require(section[6] < count and section[9] == 24 and section[5] % 24 == 0
                and section[4] + section[5] <= len(elf), "bad symbol table")
        strings = sections[section[6]]
        require(strings[1] == 3 and strings[4] + strings[5] <= len(elf),
                "bad symbol strings")
        table = elf[strings[4]:strings[4] + strings[5]]
        for pos in range(section[4], section[4] + section[5], 24):
            name, info, _, index, va, extent = struct.unpack_from("<IBBHQQ", elf, pos)
            require(name < len(table), "invalid symbol name")
            end = table.find(b"\0", name)
            require(end >= 0, "unterminated symbol name")
            full = table[name:end]
            matched = _PATTERN.fullmatch(full)
            if matched is None:
                continue
            field = _NAMES[matched[1].decode("ascii")]
            require(field not in matches, "ambiguous legacy retirement state symbol: " + field)
            require(info & 15 == 1 and 0 < index < count and extent == 8 and va % 8 == 0,
                    "invalid legacy retirement state object: " + field)
            location = symbol(elf, full.decode("ascii"), loads)
            containing = [load for load in loads if load["va"] <= va
                          and va + extent <= load["va"] + load["mem"]]
            require(len(containing) == 1 and containing[0]["flags"] & 7 == 6
                    and location["size"] == 8 and location["pa"] % 8 == 0,
                    "legacy retirement state object is not unique writable non-executable storage")
            # A differently mapped LOAD can still alias these physical bytes.
            # Exclude even partial overlaps before allowing stopped readback.
            pa = location["pa"]
            physical = [load for load in loads if load["mem"] > 0
                        and load["pa"] < pa + extent and pa < load["pa"] + load["mem"]]
            require(len(physical) == 1 and physical[0] is containing[0],
                    "legacy retirement state object has physical overlap")
            matches[field] = {"symbol": full.decode("ascii"), "location": location}
    require(set(matches) == set(_FIELDS), "legacy retirement state symbols absent or incomplete")
    locations = [matches[field]["location"]["pa"] for field in _FIELDS]
    require(len(set(locations)) == len(_FIELDS), "legacy retirement state objects alias")
    return matches


# Exact state definitions: parallel/legacy_retirement.rs (380fc43a), lines 8–19.
_GROUP = {0: "OPEN", 2: "REQUESTED", 3: "DRAINED", 4: "SETTLED",
          6: "PUBLISHED", 7: "WORKER_RETURNED", 8: "PUBLISHING"}
_CHILD = {0: "OPEN", 1: "WRITING", 2: "REQUESTED", 3: "DRAINED",
          4: "SETTLED", 6: "PUBLISHED"}
_FENCED = 1 << 63


def applies(workload):
    return (getattr(workload, "case", None) == "runtime-parallel"
            and getattr(workload, "feature", None) == "v0303-group-parallel-trial")


def capture_legacy_retirement_states(elf, qmp, capture):
    """Only on the already-failed stopped legacy runtime-parallel fixture."""
    evidence = {"authoritative": False, "retirement_proof": False,
                "capture_status": "INCOMPLETE", "raw": {},
                "elf_sha256": sha256(elf).hexdigest(),
                "source_layout": "parallel/legacy_retirement.rs:GROUP_STATE,CHILD_STATE",
                "interpretation": "STOPPED_STABLE_SCALARS_NOT_RETIREMENT_OR_CAUSE_PROOF"}
    errors = {}
    key = "allowance"
    try:
        deadline = qmp.deadline
        require(type(deadline) in (int, float) and 0 < deadline < float("inf"),
                "legacy retirement capture requires existing finite allowance")

        def remaining():
            require(qmp.deadline == deadline and time.monotonic() < deadline,
                    "legacy retirement capture allowance exhausted")

        remaining()
        key = "symbols"
        locations = discover(elf)
        remaining()
        key = "query-status"
        status = qmp.execute("query-status")
        require(type(status) is dict and status.get("running") is False,
                "QMP did not confirm all CPUs stopped")
        samples = []
        for sample in (1, 2):
            values = {}
            for field in _FIELDS:
                key = f"{sample}-{field}"
                remaining()
                record = locations[field]
                filename = f"failure-legacy-retirement-{key}.bin"
                raw = capture(filename, record["location"])
                evidence["raw"][key] = {**record, "file": filename, "bytes": len(raw),
                                        "sha256": sha256(raw).hexdigest(),
                                        "complete": len(raw) == 8}
                require(len(raw) == 8, "partial legacy retirement state readback")
                remaining()
                values[field] = struct.unpack("<Q", raw)[0]
            samples.append(values)
        key = "states"
        if samples[0] != samples[1]:
            evidence["capture_status"] = "UNSTABLE_NOT_PROOF"
        else:
            group, child = samples[0]["group"], samples[0]["child"]
            base = group & ~_FENCED
            if base not in _GROUP or child not in _CHILD:
                evidence["capture_status"] = "UNRECOGNIZED_STABLE_STATES_NOT_PROOF"
            else:
                evidence.update(capture_status="STABLE_NON_AUTHORITATIVE_STATES",
                                group={"raw": group, "state": _GROUP[base],
                                       "fenced": bool(group & _FENCED)},
                                child={"raw": child, "state": _CHILD[child]})
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError,
            AttributeError, struct.error) as error:
        errors[key] = str(error)[:1024]
    return evidence, errors
