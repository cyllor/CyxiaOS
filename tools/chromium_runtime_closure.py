#!/usr/bin/env python3
"""Inspect a target ELF dependency closure without executing its loader.

The result proves static PT_INTERP/DT_NEEDED and version-name closure only.
Relocation, IFUNC, TLS, constructors, dlopen and native syscall behaviour still
require execution evidence from the matching CyxiaOS RuntimeBundle.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import struct


MAX_ELF_BYTES = 1024 * 1024 * 1024
MAX_FILES = 1024
MAX_DYNAMIC = 65536
DEFAULT_DIRS = ("/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib", "/usr/lib")


class ClosureError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ClosureError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def target_path(value):
    require(isinstance(value, str) and value.startswith("/") and "\0" not in value,
            "Target path must be absolute")
    require(value == posixpath.normpath(value) and not value.startswith("//"),
            "Target path is not canonical")
    return value


def rooted_file(root, virtual):
    """Resolve symlinks in a virtual root, including absolute target symlinks."""
    root = Path(root).absolute()
    require(root.is_dir() and not root.is_symlink(), "Root must be a plain directory")
    pending = list(PurePosixPath(target_path(virtual)).parts[1:])
    done = []
    links = 0
    while pending:
        part = pending.pop(0)
        if part == ".":
            continue
        if part == "..":
            require(done, "Symlink escapes its virtual root")
            done.pop()
            continue
        current = root.joinpath(*done, part)
        if current.is_symlink():
            links += 1
            require(links <= 40, "Symlink cycle or excessive chain")
            link = str(current.readlink())
            require("\0" not in link, "Invalid symlink")
            if link.startswith("/"):
                done = []
            pending = list(PurePosixPath(link).parts[(1 if link.startswith("/") else 0):]) + pending
        else:
            done.append(part)
    path = root.joinpath(*done)
    require(path.is_file() and not path.is_symlink(), "Missing regular target file: " + virtual)
    require(path.stat().st_size <= MAX_ELF_BYTES, "Target file is too large")
    return path


def inspect_elf(raw, machine=183):
    require(64 <= len(raw) <= MAX_ELF_BYTES, "ELF size is outside the bound")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    ident, kind, actual, version, entry, phoff, _, flags, ehsize, phsize, phnum, _, _, _ = h
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind in (2, 3) and version == 1,
            "Expected ELF64 little-endian ET_EXEC/ET_DYN")
    require(actual == machine, "ELF machine mismatch")
    require(ehsize == 64 and phsize == 56 and 0 < phnum <= 1024 and phoff >= 64
            and phoff + phsize * phnum <= len(raw), "Invalid program headers")
    segments = []
    interp = None
    dynamic = None
    tls = []
    for i in range(phnum):
        typ, perm, off, va, _, size, mem, align = struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phsize)
        require(off + size <= len(raw) and va + mem < 1 << 64 and size <= mem,
                "Program segment exceeds file or address space")
        if typ == 1:
            require(not (perm & 3 == 3), "Writable executable load segment")
            require(align in (0, 1) or (align & (align - 1) == 0 and (off - va) % align == 0),
                    "Invalid load alignment")
            segments.append((off, va, size, mem, perm))
        elif typ == 3:
            require(interp is None and 2 <= size <= 4096, "Invalid duplicate interpreter")
            value = raw[off:off + size]
            require(value.endswith(b"\0") and b"\0" not in value[:-1], "Invalid interpreter string")
            interp = target_path(value[:-1].decode("utf-8", errors="strict"))
        elif typ == 2:
            require(dynamic is None and size % 16 == 0 and size // 16 <= MAX_DYNAMIC,
                    "Invalid duplicate dynamic segment")
            dynamic = (off, size, va)
        elif typ == 7:
            require(not tls and (align in (0, 1) or align & (align - 1) == 0), "Invalid TLS segment")
            tls.append({"file_bytes": size, "memory_bytes": mem, "alignment": align,
                        "file_offset": off, "virtual_address": va})
        elif typ == 0x6474E551:
            require(perm & 1 == 0, "Executable stack is not allowed")
    require(segments, "ELF has no load segments")
    require(entry == 0 or any(perm & 1 and va <= entry < va + fs for _, va, fs, _, perm in segments),
            "ELF entry is not file-backed executable code (link-time stub is not a runtime)")
    for i, one in enumerate(segments):
        for other in segments[:i]:
            require(one[1] + one[3] <= other[1] or other[1] + other[3] <= one[1],
                    "Overlapping load segments")

    def at(address, size):
        require(size >= 0 and address + size < 1 << 64, "ELF virtual range overflow")
        matches = [(off + address - va) for off, va, fs, _, perm in segments
                   if perm & 4 and va <= address and address + size <= va + fs]
        require(len(matches) == 1, "Dynamic data is not backed by one readable load segment")
        return matches[0]

    tags = {}
    if dynamic:
        require(at(dynamic[2], dynamic[1]) == dynamic[0],
                "Dynamic segment file bytes differ from the mapped table")
        terminated = False
        for off in range(dynamic[0], dynamic[0] + dynamic[1], 16):
            tag, value = struct.unpack_from("<qQ", raw, off)
            if tag == 0:
                terminated = True
                break
            tags.setdefault(tag, []).append(value)
        require(terminated, "Unterminated dynamic table")
    for row in tls:
        va, size, mem = row["virtual_address"], row["file_bytes"], row["memory_bytes"]
        require(not size or at(va, size) == row["file_offset"], "TLS initialization bytes differ from mapped bytes")
        require(not mem or any(perm & 4 and start <= va and va + mem <= start + length
                               for _, start, _, length, perm in segments), "TLS exceeds readable load memory")
    for tag, values in tags.items():
        require(tag == 1 or len(values) == 1, "Repeated singleton dynamic tag")
    require(22 not in tags and not (tags.get(30, [0])[0] & 4), "Text relocations are not allowed")
    # DT_AUDIT/DT_DEPAUDIT/DT_FILTER/DT_AUXILIARY load additional code through
    # semantics not represented by the fixed DT_NEEDED graph.
    require(not {0x6FFFFEFC, 0x6FFFFEFB, 0x7FFFFFFF, 0x7FFFFFFD}.intersection(tags),
            "Dynamic audit/filter/auxiliary loader extension is unsupported")
    strings = b""
    if tags:
        require(5 in tags and 10 in tags and 0 < tags[10][0] <= 64 * 1024 * 1024,
                "Missing or oversized dynamic strings")
        start = at(tags[5][0], tags[10][0])
        strings = raw[start:start + tags[10][0]]

    def string(offset):
        require(offset < len(strings), "Dynamic string exceeds table")
        end = strings.find(b"\0", offset)
        require(end >= 0 and end - offset <= 4096, "Invalid dynamic string")
        return strings[offset:end].decode("utf-8", errors="strict")

    needed = [string(x) for x in tags.get(1, [])]
    require(len(needed) == len(set(needed)) and all(x and "/" not in x for x in needed),
            "DT_NEEDED must contain distinct plain sonames")
    require(15 not in tags, "Legacy DT_RPATH inheritance is unsupported; use a fixed RUNPATH")
    runpath = string(tags[29][0]).split(":") if 29 in tags else []
    required_versions = {}
    defined_versions = []
    if 0x6FFFFFFE in tags:
        count = tags.get(0x6FFFFFFF, [0])[0]
        require(0 < count <= MAX_FILES, "Invalid VERNEED count")
        address = tags[0x6FFFFFFE][0]
        for i in range(count):
            off = at(address, 16)
            ver, cnt, file_index, aux, nxt = struct.unpack_from("<HHIII", raw, off)
            name = string(file_index)
            require(ver == 1 and 0 < cnt <= 4096 and name in needed and name not in required_versions,
                    "Invalid version dependency")
            versions = []
            aux_address = address + aux
            require(aux >= 16, "Invalid version dependency auxiliary offset")
            for j in range(cnt):
                aoff = at(aux_address, 16)
                _, _, _, index, anext = struct.unpack_from("<IHHII", raw, aoff)
                versions.append(string(index))
                require((j == cnt - 1 and anext == 0) or (j < cnt - 1 and anext >= 16),
                        "Invalid version dependency chain")
                aux_address += anext
            required_versions[name] = versions
            require((i == count - 1 and nxt == 0) or (i < count - 1 and nxt >= 16),
                    "Invalid VERNEED chain")
            address += nxt
    if 0x6FFFFFFC in tags:
        count = tags.get(0x6FFFFFFD, [0])[0]
        require(0 < count <= 4096, "Invalid VERDEF count")
        address = tags[0x6FFFFFFC][0]
        for i in range(count):
            off = at(address, 20)
            ver, _, _, cnt, _, aux, nxt = struct.unpack_from("<HHHHIII", raw, off)
            require(ver == 1 and 0 < cnt <= 4096 and aux >= 20, "Invalid VERDEF")
            aoff = at(address + aux, 8)
            index, _ = struct.unpack_from("<II", raw, aoff)
            defined_versions.append(string(index))
            require((i == count - 1 and nxt == 0) or (i < count - 1 and nxt >= 20),
                    "Invalid VERDEF chain")
            address += nxt
    return {"machine": actual, "kind": kind, "entry": entry, "flags": flags,
            "interpreter": interp, "needed": needed,
            "soname": string(tags[14][0]) if 14 in tags else None,
            "runpath": runpath, "required_versions": required_versions,
            "defined_versions": defined_versions, "tls": tls,
            "initializers": any(t in tags for t in (12, 25, 32)),
            "relocations": any(t in tags for t in (7, 17, 23, 36)),
            "relocation_and_symbol_resolution": "NOT_RUN"}


def closure(sysroot, application, entrypoints, *, extra_libraries=(), assets=(), machine=183):
    """Build a deterministic virtual /app + sysroot graph from real ELF bytes."""
    require(0 < len(entrypoints) <= MAX_FILES, "Missing or excessive entrypoints")
    require(len(extra_libraries) + len(assets) <= MAX_FILES, "Too many explicit runtime inputs")

    def locate(virtual):
        target_path(virtual)
        if virtual.startswith("/app/"):
            return rooted_file(application, virtual[4:])
        return rooted_file(sysroot, virtual)

    def available(virtual):
        try:
            return locate(virtual)
        except (ClosureError, OSError):
            return None

    def library(name, requester, parsed):
        paths = []
        for part in parsed["runpath"]:
            require(part and not part.startswith("//"), "Empty/relative RUNPATH entry")
            part = part.replace("${ORIGIN}", "$ORIGIN")
            if part.startswith("$ORIGIN"):
                require(part == "$ORIGIN" or part.startswith("$ORIGIN/"), "Invalid ORIGIN token")
                part = posixpath.dirname(requester) + part[len("$ORIGIN"):]
            require("$" not in part and part.startswith("/"), "Unsupported RUNPATH expansion")
            normalized = posixpath.normpath(part)
            require(normalized == "/app" or normalized.startswith("/app/") or normalized in DEFAULT_DIRS,
                    "RUNPATH is outside immutable runtime directories")
            paths.append(normalized)
        paths.extend(DEFAULT_DIRS)
        for directory in paths:
            candidate = directory + "/" + name
            if available(candidate):
                return candidate
        raise ClosureError("Missing DT_NEEDED " + name + " required by " + requester)

    queue = list(dict.fromkeys([target_path(x) for x in (*entrypoints, *extra_libraries)]))
    objects = {}
    while queue:
        virtual = queue.pop(0)
        if virtual in objects:
            continue
        require(len(objects) < MAX_FILES, "ELF closure exceeds file bound")
        path = locate(virtual)
        raw = path.read_bytes()
        parsed = inspect_elf(raw, machine)
        chosen = {name: library(name, virtual, parsed) for name in parsed["needed"]}
        edges = list(chosen.values())
        if parsed["interpreter"]:
            edges.append(parsed["interpreter"])
        objects[virtual] = {**identity(raw), "elf": parsed, "resolved_needed": chosen}
        queue.extend(edges)
    for virtual, row in objects.items():
        for name, required in row["elf"]["required_versions"].items():
            provider = objects[row["resolved_needed"][name]]["elf"]
            require(set(required) <= set(provider["defined_versions"]),
                    "Missing symbol version in " + name + " required by " + virtual)
    data = {}
    for virtual in assets:
        virtual = target_path(virtual)
        require(virtual not in objects and virtual not in data, "Repeated runtime asset")
        data[virtual] = identity(locate(virtual).read_bytes())
    result = {"schema_version": 1, "kind": "chromium.static_runtime_closure",
              "status": "STATIC_CLOSURE_VERIFIED_NOT_RUN", "source_classification": "SOURCE_PORT",
              "machine": machine, "entrypoints": list(entrypoints),
              "explicit_dynamic_libraries": list(extra_libraries), "assets": data,
              "objects": objects, "runtime_execution": "NOT_RUN",
              "native_runtime_authorized": False,
              "remaining_runtime_prerequisites": {
                  "protected_runtime_bundle_installation": "NOT_RUN",
                  "loader_relocations_ifunc_and_symbol_resolution": "NOT_RUN",
                  "tls_and_main_thread_initialization": "NOT_RUN",
                  "constructors_and_destructors": "NOT_RUN",
                  "syscall_trace_and_required_backend_coverage": "NOT_RUN",
                  "set_tid_address_robust_list_rseq_thread_lifecycle": "NOT_RUN",
                  "dlopen_nss_locale_icu_font_and_plugin_workflows": "NOT_RUN",
                  "native_jit_sandbox_and_multiprocess_execution": "NOT_RUN"},
              "dynamic_loading_scope": "Only explicitly supplied extra libraries/assets are inventoried; runtime discovery is not proven",
              "relocation_validation": "Version-name availability only; undefined symbols, IFUNC and relocation execution still require the actual loader"}
    payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    return {**result, "closure_sha256": hashlib.sha256(payload).hexdigest()}
