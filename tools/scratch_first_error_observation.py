"""Optional stopped diagnostic of the scratch owner's existing first latch.

No guest writes, new timeout, authorization, recovery or success judgement.
The three existing atomics use Relaxed stores; the nonzero SITE latch and
two matching stopped reads are not a release-published or formal tuple.
"""
from hashlib import sha256
import re
import struct
import time

from elf64 import decode, require, symbol

_NAMES = {"15LAST_ERROR_CODE": "code", "17LAST_ERROR_SECTOR": "sector",
          "15LAST_ERROR_SITE": "site"}
_PATTERN = re.compile(rb"_ZN12cyxia_kernel3smp11scratch_blk"
                      rb"(15LAST_ERROR_CODE|17LAST_ERROR_SECTOR|15LAST_ERROR_SITE)"
                      rb"17h[0-9a-f]{16}E(?:\.0)?")
_FIELDS = ("code", "sector", "site")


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
            require(field not in matches, "ambiguous scratch first-error symbol: " + field)
            require(info & 15 == 1 and 0 < index < count and extent == 8 and va % 8 == 0,
                    "invalid scratch first-error object: " + field)
            location = symbol(elf, full.decode("ascii"), loads)
            containing = [load for load in loads if load["va"] <= va
                          and va + extent <= load["va"] + load["mem"]]
            require(len(containing) == 1 and containing[0]["flags"] & 7 == 6
                    and location["size"] == 8 and location["pa"] % 8 == 0,
                    "scratch first-error object is not unique writable non-executable storage")
            # A differently mapped LOAD can still alias these physical bytes.
            # Exclude even partial overlaps before allowing stopped readback.
            pa = location["pa"]
            physical = [load for load in loads if load["mem"] > 0
                        and load["pa"] < pa + extent and pa < load["pa"] + load["mem"]]
            require(len(physical) == 1 and physical[0] is containing[0],
                    "scratch first-error object has physical overlap")
            matches[field] = {"symbol": full.decode("ascii"), "location": location}
    require(set(matches) == set(_FIELDS), "scratch first-error symbols absent or incomplete")
    locations = [matches[field]["location"]["pa"] for field in _FIELDS]
    require(len(set(locations)) == 3, "scratch first-error objects alias")
    return matches


def capture_scratch_first_error(elf, qmp, capture):
    """Called last on the already-failed stopped VM, within its shared allowance."""
    evidence = {"authoritative": False, "capture_status": "INCOMPLETE",
                "interpretation": "STOPPED_RELAXED_FIRST_LATCH_NOT_A_VERDICT",
                "publication": "CPU0_RELAXED_STORES_SITE_LAST_NO_RELEASE_CONTRACT",
                "raw": {}}
    errors = {}
    key = "allowance"
    try:
        deadline = qmp.deadline
        require(type(deadline) in (int, float) and 0 < deadline < float("inf"),
                "scratch first-error capture requires existing finite allowance")

        def remaining():
            require(qmp.deadline == deadline and time.monotonic() < deadline,
                    "scratch first-error capture allowance exhausted")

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
                filename = f"failure-scratch-first-error-{key}.bin"
                raw = capture(filename, record["location"])
                evidence["raw"][key] = {**record, "file": filename, "bytes": len(raw),
                                        "sha256": sha256(raw).hexdigest(),
                                        "complete": len(raw) == 8}
                require(len(raw) == 8, "partial scratch first-error readback")
                remaining()
                values[field] = struct.unpack("<Q", raw)[0]
            samples.append(values)
        key = "tuple"
        if samples[0] != samples[1]:
            evidence["capture_status"] = "UNSTABLE_NOT_PROOF"
        elif samples[0]["site"] == 0:
            evidence["capture_status"] = "NO_NONZERO_SITE_OBSERVED_NOT_PROOF"
        else:
            code, site = samples[0]["code"], samples[0]["site"]
            # scratch_blk records kind * 10 + phase. Code 0 is a layer
            # completion mismatch, otherwise driver Error discriminant + 1.
            # Only the retained-read completion scan reports driver errors
            # at phase 5: Busy, Device or Response (sites 15, codes 5/7/8).
            if (site // 10 not in (1, 2, 3) or site % 10 not in (1, 2, 3, 4, 5)
                    or not 0 <= code <= 9
                    or (code == 0 and site % 10 != 5)
                    or (site % 10 == 5 and code != 0
                        and (site != 15 or code not in (5, 7, 8)))):
                evidence["capture_status"] = "UNRECOGNIZED_STABLE_TUPLE_NOT_PROOF"
            else:
                evidence.update(capture_status="STABLE_NON_AUTHORITATIVE_FIRST_LATCH",
                                tuple=samples[0])
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError,
            AttributeError, struct.error) as error:
        errors[key] = str(error)[:1024]
    return evidence, errors
