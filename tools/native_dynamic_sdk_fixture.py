#!/usr/bin/env python3
"""Prepare a bounded, PUBLIC-signed SDK C/ld.so/libc fixture.

The immutable FILE container contains three fixed ELF byte ranges. The separate
manifest is bound to the already signed offline policy and Linux bootstrap;
neither a container's own digest nor a build receipt grants execution rights.
Only the RFC 8032 public test signing key is accepted here. Preparation and
report rechecks do not execute a guest; ``run`` uses the native QEMU driver.
No command authorizes production or changes the existing static owner format.
"""
from __future__ import annotations

CPU_CAPACITY = 8
CPU_MASK = (1 << CPU_CAPACITY) - 1

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

if __package__:
    from . import chromium_runtime_closure as closure
    from .elf64 import decode as decode_elf, require
    from .test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture
    from .verify_ed25519 import signature as verify_signature
    from . import native_owner_runtime_fixture as native_owner
    from . import package_v020_file_owner as file_owner
    from . import v020_g1_genesis as genesis
    from . import v0303_linux_process_fixture as process_fixture
    from . import file_worker_observation
    from . import native_application_observation
else:
    import chromium_runtime_closure as closure
    from elf64 import decode as decode_elf, require
    from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture
    from verify_ed25519 import signature as verify_signature
    import native_owner_runtime_fixture as native_owner
    import package_v020_file_owner as file_owner
    import v020_g1_genesis as genesis
    import v0303_linux_process_fixture as process_fixture
    import file_worker_observation
    import native_application_observation


FEATURE = "v0303-dynamic-runtime-trial"
MAGIC = b"CYXDSDK1"
SIGNATURE_LABEL = b"CYXIA-DYNAMIC-SDK-BUNDLE-V1\0"
LINUX_LABEL = b"CYX/STARTUP-LINUX-PROCESS-TRIAL/v1"
PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
HEADER_BYTES = 128
RECORD_BYTES = 160
MANIFEST_BYTES = HEADER_BYTES + 3 * RECORD_BYTES
PAGE_BYTES = 4096
MAX_CONTAINER_BYTES = 8 * 1024 * 1024
MAX_FILE_PARTS = 32
CONTAINER_BYTES = 1933312
VM_PAGE_BUDGET = 1024
FD_BUDGET = 16
MAX_READ = 256
MAX_STDOUT = 256
RETIRED_PHASE = 4
EXPECTED_STDOUT = b"cyxiaos-sdk:7\n"
OUTPUT_NAMES = ("dynamic-sdk-manifest.bin", "dynamic-sdk-manifest.sig", "sdk-runtime.bundle")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/fixtures/v0303-linux-process.S"
OWNER_SOURCE = ROOT / "tools/fixtures/native_dynamic_file_owner.rs"
# Owner-approved pacing candidate B (F02-L14, 2026-12-19): the former 12 ms
# file-owner grant saturated at 17-21 reads/window on the slow CI runner.  A
# 30 ms owner grant leaves 60 ms of the 90 ms business window for the peer and
# is within file_owner::qualify's [MAX_SLICE_NS, CPU_BUDGET_NS-MAX_SLICE_NS]
# bound.  This changes fixture pacing only; workload, read size, deadlines and
# acceptance assertions are unchanged.
OWNER_BUDGET_NS = 30_000_000
FILE_PRINCIPAL_SLOT = 1
FILE_INODE = 1
FILE_GENERATION = 1
FILE_FIRST_BLOCK = genesis.ROOT + 1
FILE_BLOCKS = CONTAINER_BYTES // PAGE_BYTES
OWNER_OUTPUT_NAMES = ("file-owner.elf", "file-owner.bin", "file-owner.sig",
                      "file-client.bin", "file-client.sig")
DYNAMIC_FILE_MAGIC = b"CYXFCL04"
DYNAMIC_FILE_LABEL = b"CYX/DYNAMIC-SDK-FILE-CLIENT/v1"
CLIENT_CPU = 2
CLIENT_MACHINE = 183
OWNER_PROFILE = {"generation": 1, "template_generation": 1, "role": 0,
                 "allowed_child_roles": 0, "max_processes": 1,
                 "max_threads_per_process": 1, "max_contexts": 1,
                 "max_fds": FD_BUDGET, "max_ipc": 8}
REPORT_SYMBOL = "V0303_DYNAMIC_SDK_REPORT"
REPORT_MAGIC = 0x4359584453444B31
REPORT_BYTES = 96 * 8
REPORT_FIELDS = ("magic", "version", "phase", "first_pc", "loader_entry", "app_entry",
                 "bundle_generation", "verified_mask", "file_read_mask", "mapped_mask",
                 "read_calls", "map_calls", "stdout_len", "stderr_len", "exit_code",
                 "live_fds", "live_leases", "live_vm_pages", "reservations", "pending",
                 "stdout_overflow", "failure_stage", "errno", "last_syscall")
FILE_CUSTODY_SYMBOL = "V0303_DYNAMIC_FILE_CUSTODY"
FILE_CUSTODY_MAGIC = 0x43595846494C4531
FILE_CUSTODY_BYTES = 16 * 8
FILE_CUSTODY_FIELDS = ("magic", "phase", "command", "pins", "mappings", "verified_bytes",
                       "read_id", "fetching", "job_id", "terminal_present", "work_credit",
                       "last_error", "issued", "admitted", "completed", "client_acks")
WORKER_OBSERVATION_SYMBOL = "V0303_DYNAMIC_WORKER_OBSERVATION"
WORKER_OBSERVATION_MAGIC = 0x435958574F425331
WORKER_OBSERVATION_BYTES = 16 * 8
WORKER_OBSERVATION_FIELDS = (
    "state", "magic", "version", "origin", "raw_error", "expected_epoch", "observed_epoch",
    "operation_now_ns", "retiring_thread_id", "retiring_thread_generation", "failed_dispatch_sequence",
    "scheduler_active_mask", "scheduler_last_now_ns", "scheduler_quarantine_mask",
    "scheduler_recovery_generation_floor", "layout_healthy_mask")
WORKER_OBSERVATION_ORIGINS = (
    None, "after_take_epoch", "loop_epoch", "after_permit_epoch", "dispatch_rejected",
    "settlement_failed", "unstarted_cancel_failed")
WORKER_OBSERVATION_ERRORS = (
    "Format", "Auth", "Schema", "Stale", "Capacity", "Budget", "Conflict", "Expired",
    "Unsupported", "Busy", "Again", "NotFound", "Exists", "NotDirectory", "IsDirectory",
    "NotEmpty", "Range", "Io", "Overflow", "NotReady", "ReadOnly")
WORKER_UNOBSERVED = (1 << 64) - 1
RESIDENT_FENCE_SYMBOL = "V0303_RESIDENT_FENCE_OBSERVATION"
RESIDENT_FENCE_MAGIC = 0x43595852464E4331
RESIDENT_FENCE_BYTES = 10 * 8
COORDINATION_OVERRUN_NAME = "cpu0-coordination-overrun"
COORDINATION_OVERRUN_SYMBOL = "V040_CPU0_COORDINATION_OVERRUN"
COORDINATION_OVERRUN_BYTES = 18 * 8
COORDINATION_OVERRUN_MAGIC = 0x43595852434F4F31
COORDINATION_OVERRUN_FILE = "native-" + COORDINATION_OVERRUN_NAME + ".bin"
COORDINATION_OVERRUN_UNKNOWN = (1 << 64) - 1
RESIDENT_FENCE_FIELDS = ("state", "magic", "version", "origin", "kind", "a", "b", "c", "d",
                         "last_accounted_wall_ns")
RESIDENT_FENCE_ERRORS = ("Invalid", "Busy", "Stale", "Expired", "Denied", "Exhausted", "NotReady", "Clock")
RESIDENT_FENCE_KINDS = (None, "operation", "budget", "deadline", "coordination", "role_exit", "role_fault")
RESIDENT_DEGRADED_KINDS = (
    "unspecified", "signed_media_unavailable", "signed_roles_fenced", "lifecycle_packages_unqualified",
    "network_policy_rejected", "role_services_unqualified", "snapshot_authority_unqualified",
    "business_package_unqualified", "kaslr_unavailable", "other_static_reason")
UNMAP_PREFLIGHT_SYMBOL = "V0303_LINUX_UNMAP_PREFLIGHT"
UNMAP_PREFLIGHT_MAGIC = 0x435958554D505231
UNMAP_PREFLIGHT_BYTES = 40 * 8
UNMAP_PREFLIGHT_FIELDS = (
    "state", "magic", "version", "request_id", "owner_id", "owner_generation",
    "frame_owner_slot", "frame_owner_generation", "root_pa", "asid", "asid_generation",
    "executing_cpu", "executing_cpu_generation", "context_matches_owner", "cap", "offset",
    "length", "linux_address", "linux_length", "deadline_ns", "entry_wall_ns", "start_cpu_ticks",
    "before_validate_ns", "after_validate_ns", "before_begin_ns", "after_begin_ns", "exit_ns",
    "return_wall_ns", "result_errno", "custody_before_mask", "custody_after_mask", "last_phase",
    "returned", "clock_uncertain", "observed_turns", "selected_turn", "before_begin_wall_ns",
    "after_begin_wall_ns", "uncertain_returns", "published_returns")
# This is control_rpc_v1::Error, not the separate Linux errno namespace.
UNMAP_PREFLIGHT_ERRORS = (None, "Auth", "Format", "Schema", "Stale", "Conflict", "Timeout",
                         "Expired", "Capacity", "Budget", "Busy", "Unsupported", "Fault",
                         "Again", "NoMemory", "NoSpace", "Io")
UNMAP_PREFLIGHT_PHASES = (None, "entry", "before_validate", "after_validate", "before_begin",
                         "after_begin")
# Bits 8/9 are reserved: internal execution fence keys are not VM receipt IDs.
UNMAP_PREFLIGHT_CUSTODY = {0: "pending_unmap", 1: "pending_protect", 2: "execution_frozen",
                         3: "execution_stopping", 4: "retiring", 5: "pending_vm_stop",
                         6: "same_request_unmap", 7: "same_request_protect", 10: "same_request_vm_stop"}
UNMAP_PREFLIGHT_CUSTODY_MASK = sum(1 << bit for bit in UNMAP_PREFLIGHT_CUSTODY)

# Each identity is the actual SDK C probe or authenticated runtime package ELF.
# A replacement build requires a new reviewed fixture revision; a caller cannot
# silently replace the hashes with a local receipt or a different application.
COMPONENTS = (
    {"role": 1, "name": "image", "path": "/app/sdk-probe", "offset": 0,
     "bytes": 8048, "sha256": "cdb3b6f21e317442123d17e383442db5321f40181d67cf718f4432682ed98c56",
     "load_bias": 0x2001000000, "window_base": 0x2001000000,
     "window_bytes": 200704, "entry": 67584},
    {"role": 2, "name": "loader", "path": "/lib/ld-linux-aarch64.so.1", "offset": 8192,
     "bytes": 201344, "sha256": "8839358cf3489b3399256c8ad6daff5147e61023cc3dd584966dfb3eb1928035",
     "load_bias": 0x2002000000, "window_base": 0x2002000000,
     "window_bytes": 270336, "entry": 111232},
    {"role": 3, "name": "libc", "path": "/lib/aarch64-linux-gnu/libc.so.6", "offset": 212992,
     "bytes": 1716616, "sha256": "8ca3645e66bacafe8f1f0d3a1919ec2b1f3931ec99015beec432a88ec5a4704e",
     "load_bias": 0x2003000000, "window_base": 0x2003000000,
     "window_bytes": 1830912, "entry": 140416},
)


def nonzero_digest(value, name):
    require(type(value) is bytes and len(value) == 32 and value != bytes(32),
            name + " must be a nonzero SHA-256 digest")
    return value


def encode_manifest(container_digest, *, bootstrap_digest, generation):
    nonzero_digest(container_digest, "container digest")
    nonzero_digest(bootstrap_digest, "bootstrap digest")
    require(type(generation) is int and 0 < generation < 1 << 64,
            "bundle generation must be nonzero u64")
    raw = bytearray(MANIFEST_BYTES)
    raw[:8] = MAGIC
    struct.pack_into("<IIQQ", raw, 8, 1, MANIFEST_BYTES, generation, CONTAINER_BYTES)
    raw[32:64] = container_digest
    struct.pack_into("<6I", raw, 64, 3, PAGE_BYTES, VM_PAGE_BUDGET, FD_BUDGET, MAX_READ, MAX_STDOUT)
    raw[88:120] = bootstrap_digest
    for index, component in enumerate(COMPONENTS):
        at = HEADER_BYTES + index * RECORD_BYTES
        path = component["path"].encode("ascii")
        struct.pack_into("<BBHI5Q", raw, at, component["role"], len(path), 0, 0,
                         component["offset"], component["bytes"], component["load_bias"],
                         component["window_base"], component["window_bytes"])
        raw[at + 48:at + 80] = bytes.fromhex(component["sha256"])
        raw[at + 80:at + 80 + len(path)] = path
    return bytes(raw)


def decode_manifest(raw):
    require(type(raw) is bytes and len(raw) == MANIFEST_BYTES, "unexpected dynamic SDK manifest extent")
    require(raw[:8] == MAGIC and struct.unpack_from("<II", raw, 8) == (1, MANIFEST_BYTES),
            "unknown dynamic SDK manifest version")
    generation, size = struct.unpack_from("<QQ", raw, 16)
    require(generation > 0 and size == CONTAINER_BYTES <= MAX_CONTAINER_BYTES,
            "invalid bundle generation or bounded container size")
    nonzero_digest(raw[32:64], "container digest")
    nonzero_digest(raw[88:120], "bootstrap digest")
    require(not any(raw[120:128]), "nonzero dynamic SDK header reserved field")
    budgets = struct.unpack_from("<6I", raw, 64)
    require(budgets == (3, PAGE_BYTES, VM_PAGE_BUDGET, FD_BUDGET, MAX_READ, MAX_STDOUT),
            "dynamic SDK implementation budgets differ from the finite fixture")
    components = []
    for index, expected in enumerate(COMPONENTS):
        at = HEADER_BYTES + index * RECORD_BYTES
        role, path_len, flags, reserved, offset, length, bias, base, extent = struct.unpack_from("<BBHI5Q", raw, at)
        require(0 < path_len < 64 and flags == reserved == 0 and not any(raw[at + 144:at + 160]),
                "invalid component flags, reserved bytes or path extent")
        path_bytes = raw[at + 80:at + 144]
        require(not any(path_bytes[path_len:]), "nonzero component path padding")
        try:
            path = path_bytes[:path_len].decode("ascii")
        except UnicodeDecodeError as error:
            raise ValueError("non-ASCII component path") from error
        row = {"role": role, "path": path, "offset": offset, "bytes": length,
               "load_bias": bias, "window_base": base, "window_bytes": extent,
               "sha256": raw[at + 48:at + 80].hex()}
        require(all(row[key] == expected[key] for key in row),
                "component identity, path or executable range differs from the fixed SDK input")
        require(offset % PAGE_BYTES == 0 and offset + length <= size,
                "component lies outside the bounded container")
        components.append(row)
    return {"version": 1, "generation": generation, "container_bytes": size,
            "container_sha256": raw[32:64].hex(), "bootstrap_sha256": raw[88:120].hex(),
            "vm_page_budget": VM_PAGE_BUDGET, "fd_budget": FD_BUDGET,
            "max_read": MAX_READ, "max_stdout": MAX_STDOUT, "components": components}


def inspect_component(raw, component):
    require(type(raw) is bytes and len(raw) == component["bytes"]
            and sha256(raw).hexdigest() == component["sha256"],
            "fixed " + component["name"] + " ELF content differs")
    shape = closure.inspect_elf(raw)
    parsed = decode_elf(raw)
    require((parsed["kind"], parsed["machine"], parsed["entry"]) == (3, 183, component["entry"]),
            "component is not the frozen AArch64 PIE")
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    low = min(segment["va"] // PAGE_BYTES * PAGE_BYTES for segment in loads)
    high = max((segment["va"] + segment["mem"] + PAGE_BYTES - 1) // PAGE_BYTES * PAGE_BYTES
               for segment in loads)
    require(component["window_base"] == component["load_bias"] + low
            and component["window_bytes"] == high - low,
            "ELF segments exceed the signed mapping geometry")
    if component["name"] == "image":
        require(shape["interpreter"] == COMPONENTS[1]["path"] and shape["needed"] == ["libc.so.6"]
                and len(shape["tls"]) == 1, "SDK C probe lost its interpreter, libc or TLS dependency")
    elif component["name"] == "loader":
        require(shape["interpreter"] is None and not shape["needed"], "loader is not a closed interpreter")
    else:
        require(shape["needed"] == ["ld-linux-aarch64.so.1"] and len(shape["tls"]) == 1,
                "frozen libc dependency or TLS segment changed")
    return {"name": component["name"], "entry": parsed["entry"], "loads": loads,
            "interpreter": shape["interpreter"], "needed": shape["needed"], "tls": shape["tls"]}


def build_container(inputs):
    require(type(inputs) is dict and set(inputs) == {row["name"] for row in COMPONENTS},
            "the dynamic fixture requires exactly image, loader and libc")
    container = bytearray(CONTAINER_BYTES)
    shapes = []
    for component in COMPONENTS:
        path = Path(inputs[component["name"]])
        with path.open("rb") as stream:
            raw = stream.read(component["bytes"] + 1)
        shapes.append(inspect_component(raw, component))
        start = component["offset"]
        container[start:start + len(raw)] = raw
    return bytes(container), shapes


def authenticated_catalog(catalog):
    catalog = Path(catalog)
    require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == PUBLIC_KEY,
            "only the isolated PUBLIC test trust anchor is permitted")
    config = (catalog / "offline-config.bin").read_bytes()
    require(320 <= len(config) <= 64 * 1024 and config[:8] == b"FOYC\x01\x00\x00\x01"
            and struct.unpack_from("<I", config, 8)[0] == len(config), "invalid signed offline configuration")
    verify_signature(PUBLIC_KEY, LABEL + config[:-64], config[-64:])
    bootstrap = (catalog / "linux-process.elf").read_bytes()
    require(64 <= len(bootstrap) <= 128 * 1024, "invalid bounded bootstrap extent")
    bootstrap_digest = sha256(bootstrap).digest()
    verify_signature(PUBLIC_KEY, LINUX_LABEL + sha256(config).digest() + bootstrap_digest,
                     (catalog / "linux-process.sig").read_bytes())
    return config, bootstrap_digest


def signature_message(config, manifest):
    return SIGNATURE_LABEL + sha256(config).digest() + manifest


def verify_manifest_signature(catalog, manifest, signature):
    decoded = decode_manifest(manifest)
    config, bootstrap_digest = authenticated_catalog(catalog)
    require(decoded["bootstrap_sha256"] == bootstrap_digest.hex(), "manifest binds another Linux bootstrap")
    verify_signature(PUBLIC_KEY, signature_message(config, manifest), signature)
    return decoded


def sign_manifest(catalog, manifest):
    decoded = decode_manifest(manifest)
    config, bootstrap_digest = authenticated_catalog(catalog)
    require(decoded["bootstrap_sha256"] == bootstrap_digest.hex(), "manifest binds another Linux bootstrap")
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-sdk-public-sign-") as temporary:
        signature = sign_scratch_fixture(Path(temporary), signature_message(config, manifest))
    verify_manifest_signature(catalog, manifest, signature)
    return signature


def verify_bundle(catalog, manifest, signature, container):
    decoded = verify_manifest_signature(catalog, manifest, signature)
    require(type(container) is bytes and len(container) == decoded["container_bytes"]
            and sha256(container).hexdigest() == decoded["container_sha256"],
            "FILE container differs from the independently signed manifest")
    shapes = []
    for index, component in enumerate(COMPONENTS):
        start, end = component["offset"], component["offset"] + component["bytes"]
        shapes.append(inspect_component(container[start:end], component))
        next_start = COMPONENTS[index + 1]["offset"] if index + 1 < len(COMPONENTS) else len(container)
        require(not any(container[end:next_start]), "nonzero FILE container padding")
    return {"manifest": decoded, "elf_shapes": shapes, "content_and_test_signature_verified": True,
            "guest_execution": False, "production_authority": False}


def prepare(catalog, inputs, *, generation):
    """Write new inputs into an existing PUBLIC catalog without replacing files."""
    catalog = Path(catalog)
    require(not any((catalog / name).exists() or (catalog / name).is_symlink() for name in OUTPUT_NAMES),
            "dynamic SDK fixture output already exists")
    config, bootstrap_digest = authenticated_catalog(catalog)
    container, _ = build_container(inputs)
    manifest = encode_manifest(sha256(container).digest(), bootstrap_digest=bootstrap_digest, generation=generation)
    signature = sign_manifest(catalog, manifest)
    checked = verify_bundle(catalog, manifest, signature, container)
    for name, raw in zip(OUTPUT_NAMES, (manifest, signature, container), strict=True):
        with (catalog / name).open("xb") as stream:
            stream.write(raw)
    return {"schema_version": 1, "kind": "ISOLATED_DYNAMIC_SDK_BUNDLE_INPUT", "feature": FEATURE,
            "test_signing_key": "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
            "guest_execution": False, "production_authority": False,
            "policy_sha256": sha256(config).hexdigest(), "manifest": checked["manifest"],
            "elf_shapes": checked["elf_shapes"],
            "outputs": {name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                        for name, raw in zip(OUTPUT_NAMES, (manifest, signature, container), strict=True)}}


def task_grant():
    """VM grant is distinct from the one named owned-page reserve."""
    grant = bytearray(process_fixture.native_fixture.TASK_GRANT)
    struct.pack_into("<I", grant, 28, VM_PAGE_BUDGET)
    return bytes(grant)


def inspect_file_owner(raw):
    require(64 <= len(raw) <= 128 * 1024, "bounded FILE owner package required")
    parsed = decode_elf(raw)
    require((parsed["kind"], parsed["machine"]) == (3, 183)
            and all(row["type"] != 3 for row in parsed["segments"])
            and not closure.inspect_elf(raw)["needed"],
            "FILE owner must be a self-contained AArch64 PIE")
    loads = [row for row in parsed["segments"] if row["type"] == 1]
    require(loads and all(row["mem"] > 0 and row["flags"] & 4 and row["flags"] & ~7 == 0
                         and row["flags"] & 3 != 3 and row["align"] == 4096
                         and row["va"] % 4096 == row["offset"] % 4096
                         and 0x1000 <= row["va"] < row["va"] + row["mem"] <= 0x10000
                         for row in loads), "FILE owner exceeds its fixed isolated native backing")
    require(any(row["flags"] & 1 and row["va"] <= parsed["entry"]
                and parsed["entry"] + 4 <= row["va"] + row["size"] for row in loads),
            "FILE owner entry is not real executable bytes")
    return parsed


def compile_file_owner(rustc, output, *, browser_image=False):
    rustc, output = Path(rustc), Path(output)
    require(not output.exists() and not output.is_symlink(), "FILE owner output already exists")
    command = [str(rustc), str(OWNER_SOURCE), "--edition=2024", "--target", process_fixture.TARGET,
               *(["--cfg", 'feature="v0303-browser-image-trial"'] if browser_image else []),
               "--crate-name", "cyxia_dynamic_file_owner", "-C", "opt-level=2", "-C", "panic=abort",
               "-C", "relocation-model=pic", "-C", "overflow-checks=yes", "-C", "strip=debuginfo",
               "-C", "link-arg=-pie", "-C", "link-arg=--no-dynamic-linker", "-C", "link-arg=-Bsymbolic",
               "-C", "link-arg=--no-undefined", "-C", "link-arg=--build-id=none",
               "-C", "link-arg=-zmax-page-size=4096", "-C", "link-arg=-zcommon-page-size=4096",
               "-C", "link-arg=-T" + str(ROOT / "user/v0199-control/linker.ld"), "-o", str(output)]
    subprocess.run(command, check=True, capture_output=True, text=True, timeout=90)
    raw = output.read_bytes()
    inspect_file_owner(raw)
    return {"command": command, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def file_grants(config, bootstrap, owner):
    inspect_file_owner(owner)
    native_owner.check_static_elf(bootstrap)
    principal = struct.unpack_from("<QQ", config, 256 + FILE_PRINCIPAL_SLOT * 16)
    require(principal == (2, 1), "dynamic FILE principal differs from the isolated policy")
    owner_grant, owner_message = file_owner.prepare(config, owner, OWNER_BUDGET_NS)
    # A distinct wire and signature domain authorize the CPU2 Linux root.
    # The existing CYXFCL01/ABI3/CPU3 producer and verifier remain unchanged.
    client_grant = struct.pack("<8s16sIBBH4Q", DYNAMIC_FILE_MAGIC, config[16:32], FILE_INODE,
        FILE_PRINCIPAL_SLOT, CLIENT_CPU, CLIENT_MACHINE, FILE_GENERATION, FILE_GENERATION, *principal)
    client_message = (DYNAMIC_FILE_LABEL + sha256(config).digest() + sha256(bootstrap).digest()
                      + sha256(owner).digest() + client_grant)
    return owner_grant, owner_message, client_grant, client_message


def _check_file_parts(parts):
    require(type(parts) is int and 1 <= parts <= MAX_FILE_PARTS, "invalid execution file count")


def _client_authorizations(grant, message, parts):
    # Every record retains its own complete signature domain and the fixed
    # Linux bootstrap, owner and principal binding. Only the inode changes.
    prefix = message[:-64]
    for inode in range(FILE_INODE, FILE_INODE + parts):
        record = grant[:24] + struct.pack("<I", inode) + grant[28:]
        yield record, prefix + record


def prepare_file_inputs(catalog, rustc, *, parts=1, browser_image=False):
    """Compile role12 and sign each read-only grant to the real Linux root."""
    _check_file_parts(parts)
    catalog = Path(catalog)
    require(not any((catalog / name).exists() or (catalog / name).is_symlink()
                    for name in OWNER_OUTPUT_NAMES), "FILE inputs already exist")
    config, _ = authenticated_catalog(catalog)
    bootstrap = (catalog / "linux-process.elf").read_bytes()
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-file-sign-") as directory:
        temporary = Path(directory)
        compiled = compile_file_owner(rustc, temporary / "file-owner.elf", browser_image=browser_image)
        owner = (temporary / "file-owner.elf").read_bytes()
        owner_grant, owner_message, client_grant, client_message = file_grants(config, bootstrap, owner)
        owner_signature = sign_scratch_fixture(temporary, owner_message)
        verify_signature(PUBLIC_KEY, owner_message, owner_signature)
        records, signatures = [], []
        for record, message in _client_authorizations(client_grant, client_message, parts):
            signature = sign_scratch_fixture(temporary, message)
            verify_signature(PUBLIC_KEY, message, signature)
            records.append(record)
            signatures.append(signature)
    outputs = (owner, owner_grant, owner_signature, b"".join(records), b"".join(signatures))
    for name, raw in zip(OWNER_OUTPUT_NAMES, outputs, strict=True):
        with (catalog / name).open("xb") as stream:
            stream.write(raw)
    return {"compiled": compiled, **verify_file_inputs(catalog, parts=parts)}


def verify_file_inputs(catalog, *, parts=1):
    _check_file_parts(parts)
    catalog = Path(catalog)
    config, bootstrap_digest = authenticated_catalog(catalog)
    owner = (catalog / "file-owner.elf").read_bytes()
    owner_grant, owner_message, client_grant, client_message = file_grants(
        config, (catalog / "linux-process.elf").read_bytes(), owner)
    grants = (catalog / "file-client.bin").read_bytes()
    signatures = (catalog / "file-client.sig").read_bytes()
    require((catalog / "file-owner.bin").read_bytes() == owner_grant
            and len(grants) == len(signatures) == parts * 64,
            "FILE grants differ from the finite read-only trial authority")
    verify_signature(PUBLIC_KEY, owner_message, (catalog / "file-owner.sig").read_bytes())
    for index, (record, message) in enumerate(_client_authorizations(client_grant, client_message, parts)):
        start = index * 64
        require(grants[start:start + 64] == record, "FILE grants differ from the finite read-only trial authority")
        verify_signature(PUBLIC_KEY, message, signatures[start:start + 64])
    return {"kind": "ISOLATED_DYNAMIC_SDK_FILE_INPUT", "production_authority": False,
            **({"parts": parts, "inodes": list(range(1, parts + 1))} if parts > 1 else {}),
            "client_package_sha256": bootstrap_digest.hex(), "owner_sha256": sha256(owner).hexdigest(),
            "principal": {"id": 2, "generation": 1}, "inode": FILE_INODE,
            "inode_generation": FILE_GENERATION, "acl_generation": FILE_GENERATION,
            "rights": "READ_ONLY", "owner_role": 12, "owner_cpu": 3,
            "client_cpu": CLIENT_CPU, "client_elf_machine": CLIENT_MACHINE,
            "owner_budget_ns": OWNER_BUDGET_NS,
            "outputs": {name: process_fixture.identity(catalog / name) for name in OWNER_OUTPUT_NAMES}}


def _seed_pages(blocks, container, principal):
    """Serialize only; the caller must authenticate all input bytes first."""
    require(type(container) is bytes and len(container) == CONTAINER_BYTES
            and principal == (2, 1), "invalid bounded dynamic FILE seed input")
    return _single_file_pages(blocks, container, principal, b"sdk-runtime.bundle")


def _single_file_pages(blocks, container, principal, name):
    """Serialize an authenticated page-aligned G1 object in a fresh test image."""
    require(type(container) is bytes and 0 < len(container) <= MAX_CONTAINER_BYTES
            and len(container) % PAGE_BYTES == 0 and principal == (2, 1)
            and name in (b"sdk-runtime.bundle", b"browser-runtime.bundle"),
            "invalid read-only G1 execution file")
    return _execution_file_pages(blocks, container, principal, (name,))


def segmented_file_pages(blocks, container):
    """Place an authenticated multi-file execution image in fresh G1 blocks."""
    require(type(container) is bytes and MAX_CONTAINER_BYTES < len(container) <= MAX_FILE_PARTS * MAX_CONTAINER_BYTES
            and len(container) % PAGE_BYTES == 0, "invalid segmented G1 execution file")
    parts = (len(container) + MAX_CONTAINER_BYTES - 1) // MAX_CONTAINER_BYTES
    names = tuple(f"browser.{inode:02d}.bundle".encode("ascii") for inode in range(1, parts + 1))
    return _execution_file_pages(blocks, container, (2, 1), names)


def _execution_file_pages(blocks, container, principal, names):
    # Mutate only private copies. A late bitmap or inode conflict must never
    # leave a partially allocated file in the caller's genesis dictionary.
    blocks = dict(blocks)
    count = len(container) // PAGE_BYTES
    require(FILE_FIRST_BLOCK + count <= genesis.BLOCK_COUNT
            and all(block not in blocks for block in range(FILE_FIRST_BLOCK, FILE_FIRST_BLOCK + count)),
            "dynamic bundle overlaps an existing genesis object")
    root = bytearray(blocks.get(genesis.ROOT, b""))
    free_entry = genesis._seal(b"\xff" * 4, 128, 124)
    require(root == free_entry * (PAGE_BYTES // 128), "dynamic FILE root is already live")
    acl = bytearray(blocks.get(genesis.ACL, b""))
    initial = bytearray(blocks.get(genesis.INODE_START, b""))
    require(len(acl) == len(initial) == PAGE_BYTES and initial[:256] == genesis._inode(2, 128, genesis.ROOT, 1),
            "invalid dynamic FILE metadata")
    initial[:256] = genesis._inode(2, 128 * len(names), genesis.ROOT, 1)
    blocks[genesis.INODE_START] = bytes(initial)
    for index, name in enumerate(names):
        inode = FILE_INODE + index
        inode_page, offset = divmod(inode * genesis.INODE_BYTES, PAGE_BYTES)
        home = genesis.INODE_START + inode_page
        rows = bytearray(blocks.get(home, b""))
        require(len(rows) == PAGE_BYTES and rows[offset:offset + 256] == genesis._inode(),
                "dynamic FILE inode is already live")
        start = index * MAX_CONTAINER_BYTES
        length = min(len(container) - start, MAX_CONTAINER_BYTES)
        rows[offset:offset + 256] = genesis._inode(1, length, FILE_FIRST_BLOCK + start // PAGE_BYTES,
                                                  length // PAGE_BYTES)
        blocks[home] = bytes(rows)
        root[index * 128:(index + 1) * 128] = genesis._seal(
            struct.pack("<IHHQ", inode, len(name), 0, FILE_GENERATION) + name, 128, 124)
        slot = slice(inode * 64, (inode + 1) * 64)
        require(acl[slot] == genesis._acl(inode, principal), "dynamic FILE ACL is already live")
        acl[slot] = genesis._seal(struct.pack("<II3QIIQ", inode, 1, FILE_GENERATION, *principal,
                                              1 << 8, 0, FILE_GENERATION), 64, 60)
    blocks[genesis.ROOT] = bytes(root)
    blocks[genesis.ACL] = bytes(acl)

    # Genesis omits all-zero bitmap pages beyond the original metadata.
    bitmaps = {}
    for index in range(count):
        block = FILE_FIRST_BLOCK + index
        page, offset = divmod(block // 8, PAGE_BYTES)
        home = genesis.BITMAP_START + page
        if home not in bitmaps:
            raw = blocks.get(home, bytes(PAGE_BYTES) if page else b"")
            require(len(raw) == PAGE_BYTES, "invalid execution file bitmap")
            bitmaps[home] = bytearray(raw)
        bit = 1 << (block % 8)
        require(not bitmaps[home][offset] & bit, "dynamic FILE extent intersects an allocated genesis block")
        bitmaps[home][offset] |= bit
        blocks[block] = container[index * PAGE_BYTES:(index + 1) * PAGE_BYTES]
    blocks.update((home, bytes(raw)) for home, raw in bitmaps.items())
    return blocks


def seed_inputs(catalog, public_key):
    catalog, public_key = Path(catalog), Path(public_key)
    blocks, original = genesis._genesis_inputs(catalog, public_key)
    manifest = (catalog / OUTPUT_NAMES[0]).read_bytes()
    signature = (catalog / OUTPUT_NAMES[1]).read_bytes()
    container = (catalog / OUTPUT_NAMES[2]).read_bytes()
    bundle = verify_bundle(catalog, manifest, signature, container)
    file = verify_file_inputs(catalog)
    pages = _seed_pages(blocks, container, (file["principal"]["id"], file["principal"]["generation"]))
    return pages, {**original, "candidate": "g1-v1-isolated-dynamic-sdk-read-only-seed",
        "guest_execution": False, "production_authority": False,
        "bundle_manifest_sha256": sha256(manifest).hexdigest(),
        "bundle_sha256": bundle["manifest"]["container_sha256"],
        "bundle_generation": bundle["manifest"]["generation"],
        "file_inode": FILE_INODE, "file_generation": FILE_GENERATION,
        "file_first_block": FILE_FIRST_BLOCK, "file_blocks": FILE_BLOCKS,
        "file_rights": "READ_ONLY", "manifest_is_execution_authority_only_after_native_qualification": True}


def generate_seed(path, *, catalog, public_key):
    """Publish a new fully checked sparse seed; never rewrite a user volume."""
    path = Path(path)
    blocks, report = seed_inputs(catalog, public_key)
    return _publish_verified_seed(path, blocks, report)


def _publish_verified_seed(path, blocks, report):
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-seed-", dir=path.parent) as directory:
        staged = Path(directory) / "seed.raw"
        with staged.open("xb") as stream:
            stream.truncate(genesis.CAPACITY)
            for block, raw in sorted(blocks.items()):
                if block < 2:
                    continue
                stream.seek(block * PAGE_BYTES)
                stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            stream.write(blocks[0] + blocks[1])
            stream.flush()
            os.fsync(stream.fileno())
        verified = genesis._verify_image(staged, blocks, report)
        os.link(staged, path)
    return verified


def verify_seed(path, *, catalog, public_key):
    blocks, report = seed_inputs(catalog, public_key)
    return genesis._verify_image(Path(path), blocks, report)


class DynamicWorkload:
    """Explicit in-process selector for this one real dynamic SDK probe."""
    case = "dynamic-sdk"
    feature = FEATURE
    input_kind = "ISOLATED_NATIVE_DYNAMIC_SDK_TEST_INPUT"
    run_kind = "NATIVE_QEMU_DYNAMIC_SDK_EXECUTION"
    judge_file = Path(__file__).resolve()
    source = SOURCE
    extra_sources = (Path(__file__).resolve(), OWNER_SOURCE,
                     ROOT / "user/v0199-control/audit_hash.rs", ROOT / "user/v0199-control/linker.ld",
                     ROOT / "tools/native_owner_runtime_fixture.py", ROOT / "tools/package_v020_file_owner.py",
                     ROOT / "tools/v020_g1_genesis.py", ROOT / "tools/linux_process_native_ci.py",
                     ROOT / "tools/file_worker_observation.py",
                     ROOT / "tools/native_application_observation.py")
    optional_observation_reports = frozenset(("dynamic-file-custody", "dynamic-worker-observation",
                                               "resident-fence-observation", COORDINATION_OVERRUN_NAME,
                                               "unmap-preflight-observation",
                                               "application-observation", "application-cpu-observation")) | frozenset(file_worker_observation.REPORTS)
    failure_only_observation_reports = frozenset(file_worker_observation.REPORTS) | {COORDINATION_OVERRUN_NAME}
    failure_register_cpus = (3,)

    def __init__(self, inputs, *, generation=1):
        self.inputs, self.generation = dict(inputs), generation
        self.extra_reports = {"dynamic-sdk": (REPORT_SYMBOL, REPORT_BYTES),
                              "dynamic-file-custody": (FILE_CUSTODY_SYMBOL, FILE_CUSTODY_BYTES),
                              "dynamic-worker-observation": (WORKER_OBSERVATION_SYMBOL,
                                                             WORKER_OBSERVATION_BYTES),
                              "resident-fence-observation": (RESIDENT_FENCE_SYMBOL,
                                                             RESIDENT_FENCE_BYTES),
                              "unmap-preflight-observation": (UNMAP_PREFLIGHT_SYMBOL,
                                                              UNMAP_PREFLIGHT_BYTES)}
        self.extra_reports.update(file_worker_observation.REPORTS)
        self.extra_reports.update({
            "application-observation": ("V0303_NATIVE_APPLICATION_OBSERVATION",
                                        native_application_observation.APPLICATION_BYTES),
            "application-cpu-observation": ("V0303_NATIVE_APPLICATION_CPU_OBSERVATION",
                                            native_application_observation.CPU_BYTES),
        })
        self.manifest = None
        self.coordination_location = None
        self.coordination_location_error = "coordination observation not bound to exact ELF"
        self.coordination_elf_sha256 = None
        self.coordination_capture_directory = None

    def bind_coordination_observation(self, kernel):
        """Register only a uniquely mapped writable optional failure export."""
        self.extra_reports.pop(COORDINATION_OVERRUN_NAME, None)
        self.coordination_location = None
        self.coordination_elf_sha256 = sha256(kernel).hexdigest()
        try:
            parsed = decode_elf(kernel)
            loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
            location = process_fixture.symbol(kernel, COORDINATION_OVERRUN_SYMBOL, loads)
            require(type(location["size"]) is int and location["size"] == COORDINATION_OVERRUN_BYTES
                    and type(location["va"]) is int and location["va"] % 8 == 0
                    and type(location["pa"]) is int and location["pa"] % 8 == 0,
                    "unexpected coordination overrun observation extent/alignment")
            mapped = process_fixture.terminal_mapped_range(
                loads, location, COORDINATION_OVERRUN_BYTES,
                COORDINATION_OVERRUN_SYMBOL, flags=6)
            va, pa = mapped["va"], mapped["pa"]
            containing = [load for load in loads if load["va"] <= va
                          and va + COORDINATION_OVERRUN_BYTES <= load["va"] + load["mem"]]
            require(len(containing) == 1 and containing[0]["flags"] & 7 == 6,
                    "coordination observation is not unique writable non-executable storage")
            physical = [load for load in loads if load["mem"] > 0
                        and load["pa"] < pa + COORDINATION_OVERRUN_BYTES
                        and pa < load["pa"] + load["mem"]]
            require(len(physical) == 1 and physical[0] is containing[0],
                    "coordination observation has physical overlap")
            self.coordination_location = mapped
        except (ValueError, KeyError, TypeError, struct.error) as error:
            self.coordination_location_error = str(error)
            return
        self.coordination_location_error = None
        # Shared capture resolves this same immutable ELF again and appends it
        # after the existing mandatory and optional exports.
        self.extra_reports[COORDINATION_OVERRUN_NAME] = (
            COORDINATION_OVERRUN_SYMBOL, COORDINATION_OVERRUN_BYTES)

    def coordination_observation(self, captures, resident):
        """Bind raw stopped bytes to the preflight mapping, never a verdict."""
        result = {"authoritative": False, "linked_symbol": COORDINATION_OVERRUN_SYMBOL,
                  "elf_sha256": self.coordination_elf_sha256, "causal_phase_proof": False}
        if self.coordination_location is None:
            return {**result, "capture_status": "UNBOUND_EXACT_ELF",
                    "decode_error": self.coordination_location_error}
        result["location"] = self.coordination_location
        raw = captures.get(COORDINATION_OVERRUN_NAME)
        if raw is None and self.coordination_capture_directory is not None:
            # A short pmemsave remains on disk even when the common exact
            # capture rejected it. Read at most extent+1 from this new run's
            # own diagnostic file; do not consume any additional QMP time.
            try:
                with (Path(self.coordination_capture_directory) / COORDINATION_OVERRUN_FILE).open("rb") as stream:
                    raw = stream.read(COORDINATION_OVERRUN_BYTES + 1)
            except OSError:
                pass
        if type(raw) is not bytes:
            return {**result, "decode_error": "coordination overrun readback absent"}
        if len(raw) > COORDINATION_OVERRUN_BYTES:
            return {**result, "file": COORDINATION_OVERRUN_FILE,
                    "complete": False, "bytes_observed_at_least": len(raw),
                    "decode_error": "oversized coordination overrun readback"}
        result.update(file=COORDINATION_OVERRUN_FILE, bytes=len(raw),
                      sha256=sha256(raw).hexdigest(), complete=len(raw) == COORDINATION_OVERRUN_BYTES)
        try:
            observation = decode_coordination_overrun_observation(raw, resident)
        except ValueError as error:
            result["decode_error"] = str(error)
        else:
            result["observation"] = observation
        return result

    def contract(self, raw, parsed):
        bootstrap = process_fixture.workload_contract(raw, parsed)
        return {"kind": "SIGNED_BOOTSTRAP_FOR_DYNAMIC_SDK", "bootstrap": bootstrap,
                "bootstrap_is_actual_guest_entry": False,
                "first_pc": COMPONENTS[1]["load_bias"] + COMPONENTS[1]["entry"],
                "app_entry": COMPONENTS[0]["load_bias"] + COMPONENTS[0]["entry"],
                "expected_stdout_hex": EXPECTED_STDOUT.hex(), "expected_exit_code": 0,
                "runtime_objects": COMPONENTS}

    def compile(self, clang, linker, output):
        parsed, commands, _ = process_fixture.compile_linux(clang, linker, output)
        return parsed, commands, self.contract(Path(output).read_bytes(), parsed)

    def task_grant(self):
        return task_grant()

    def prepare_catalog(self, catalog):
        native = native_owner.prepare(catalog, **OWNER_PROFILE)
        bundle = prepare(catalog, self.inputs, generation=self.generation)
        file = prepare_file_inputs(catalog, os.environ["RUSTC"])
        return {"native_owner": native, "dynamic_bundle": bundle, "file": file}

    def generate_seed(self, path, *, catalog, public_key):
        return generate_seed(path, catalog=catalog, public_key=public_key)

    def verify_seed(self, path, *, catalog, public_key):
        return verify_seed(path, catalog=catalog, public_key=public_key)

    def validate_inputs(self, catalog, prepared, kernel):
        catalog = Path(catalog)
        require(prepared.get("kind") == self.input_kind and prepared.get("feature") == FEATURE
                and prepared.get("production_authority") is False and prepared.get("guest_execution") is False,
                "prepared dynamic trial has the wrong scope or authority")
        expected_sources = {str(path.relative_to(ROOT)) for path in (
            ROOT / "tools/v0303_linux_process_fixture.py", self.source,
            ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
            ROOT / "crates/kernel-core/src/security/network/tls_deadline.rs",
            ROOT / "tools/v020_task_vm_fixture.py", ROOT / "tools/fixtures/v020-task-vm.S", *self.extra_sources)}
        require(set(prepared["source_sha256"]) == expected_sources, "dynamic preparation source set changed")
        for name in expected_sources:
            require(prepared["source_sha256"][name] == process_fixture.identity(ROOT / name)["sha256"],
                    "dynamic preparation source changed: " + name)
        expected_outputs = {"catalog/" + path.name for path in catalog.iterdir()
                            if path.is_file() and path.name != "lifecycle-packages.sig"}
        require(set(prepared["outputs"]) == expected_outputs, "dynamic catalog output set changed")
        for name in expected_outputs:
            require(prepared["outputs"][name] == process_fixture.identity(catalog / name[8:]),
                    "dynamic catalog content changed: " + name)
        config, bootstrap_digest = authenticated_catalog(catalog)
        config_digest = sha256(config).digest()
        grant = (catalog / "business-task-services.bin").read_bytes()
        grant_signature = (catalog / "business-task-services.sig").read_bytes()
        require(grant == task_grant(), "dynamic VM supply differs from the finite signed grant")
        binding = config_digest + bootstrap_digest
        verify_signature(PUBLIC_KEY, process_fixture.TASK_SERVICES_LABEL + binding + grant, grant_signature)
        require(prepared.get("task_service_supply") == process_fixture.task_service_supply(
            self.case, grant, binding, grant_signature), "dynamic task supply receipt changed")
        native = (catalog / "native-owner-runtime.bin").read_bytes()
        native_signature = (catalog / "native-owner-runtime.sig").read_bytes()
        require(native == native_owner.encode_manifest(bootstrap_digest, **OWNER_PROFILE),
                "dynamic owner profile exceeds the one-context trial")
        verify_signature(PUBLIC_KEY, native_owner.SIGNATURE_LABEL + binding + sha256(native).digest(),
                         native_signature)
        manifest = (catalog / OUTPUT_NAMES[0]).read_bytes()
        signature = (catalog / OUTPUT_NAMES[1]).read_bytes()
        container = (catalog / OUTPUT_NAMES[2]).read_bytes()
        bundle = verify_bundle(catalog, manifest, signature, container)
        file = verify_file_inputs(catalog)
        recorded = prepared.get("native_inputs", {})
        bundle_receipt = recorded.get("dynamic_bundle", {})
        require(bundle_receipt.get("manifest") == bundle["manifest"]
                and bundle_receipt.get("elf_shapes") == json.loads(json.dumps(bundle["elf_shapes"]))
                and bundle_receipt.get("policy_sha256") == config_digest.hex()
                and bundle_receipt.get("guest_execution") is False
                and bundle_receipt.get("production_authority") is False,
                "dynamic bundle receipt differs from actual signed material")
        require(all(recorded.get("file", {}).get(key) == value for key, value in file.items()),
                "FILE receipt differs from its signed Linux client and role12 grants")
        native_receipt = recorded.get("native_owner", {})
        require(native_receipt.get("elf_sha256") == bootstrap_digest.hex()
                and native_receipt.get("manifest_sha256") == sha256(native).hexdigest()
                and native_receipt.get("policy_sha256") == config_digest.hex()
                and native_receipt.get("limits") == {"processes": 1, "threads_per_process": 1,
                    "fds": FD_BUDGET, "ipc_endpoints": 8, "contexts": 1}
                and native_receipt.get("initial_role") == "browser"
                and native_receipt.get("allowed_child_roles") == 0,
                "dynamic native-owner receipt differs from its finite profile")
        for name in ("business-task-services.bin", "business-task-services.sig",
                     "native-owner-runtime.bin", "native-owner-runtime.sig", *OUTPUT_NAMES[:2], *OWNER_OUTPUT_NAMES):
            require((catalog / name).read_bytes() in kernel, "kernel lacks actual dynamic input: " + name)
        self.manifest = manifest
        self.bind_coordination_observation(kernel)

    def verify_report(self, raw):
        require(type(raw) is bytes and len(raw) == process_fixture.REPORT_BYTES,
                "incomplete protected Linux root report")
        row = dict(zip(process_fixture.REPORT_FIELDS, struct.unpack("<12Q", raw), strict=True))
        require(row["magic"] == process_fixture.REPORT_MAGIC and row["version"] == 1
                and row["state"] == 4 and row["task_id"] > 0 and row["generation"] > 0,
                "dynamic root has not physically retired with a protected identity")
        require(row["exit_code"] == 0 and row["syscalls"] > 0
                and row["vm_live_pages"] == row["reservations"] == 0,
                "dynamic root exited unsuccessfully or retains VM obligations")
        return {"status": "PASS", **row}

    def verify_extra(self, captures, protected):
        require(protected.get("status") == "PASS" and protected.get("state") == 4
                and set(captures) - self.optional_observation_reports
                == set(self.extra_reports) - self.optional_observation_reports
                and self.manifest is not None,
                "dynamic report lacks authenticated inputs or a retired Linux root")
        observation = decode_report(captures["dynamic-sdk"])
        require(observation["failure_stage"] == observation["errno"] == 0,
                "dynamic runtime retained a terminal failure")
        return {"dynamic-sdk": {**verify_execution(observation, self.manifest), "observation": observation}}

    def observations(self, captures):
        result = {}
        try:
            observation = decode_report(captures.get("dynamic-sdk", b""))
        except ValueError as error:
            result["dynamic-sdk"] = {"authoritative": False, "decode_error": str(error)}
        else:
            result["dynamic-sdk"] = {"authoritative": False, "observation": observation}
        try:
            custody = decode_file_custody_report(captures.get("dynamic-file-custody", b""))
        except ValueError as error:
            custody = {"authoritative": False, "decode_error": str(error)}
        result["dynamic-file-custody"] = custody
        try:
            worker = decode_worker_observation(captures.get("dynamic-worker-observation", b""))
        except ValueError as error:
            worker = {"authoritative": False, "decode_error": str(error)}
        result["dynamic-worker-observation"] = worker
        try:
            resident = decode_resident_fence_observation(captures.get("resident-fence-observation", b""))
        except ValueError as error:
            resident = {"authoritative": False, "decode_error": str(error)}
        result["resident-fence-observation"] = resident
        result[COORDINATION_OVERRUN_NAME] = self.coordination_observation(captures, resident)
        try:
            unmap = decode_unmap_preflight_observation(captures.get("unmap-preflight-observation", b""))
        except ValueError as error:
            unmap = {"authoritative": False, "decode_error": str(error)}
        result["unmap-preflight-observation"] = unmap
        result.update(file_worker_observation.observations(captures))
        for name, decoder in (("application-observation", native_application_observation.decode_application),
                              ("application-cpu-observation", native_application_observation.decode_cpu)):
            try:
                sample = decoder(captures.get(name, b""))
            except ValueError as error:
                result[name] = {"authoritative": False, "decode_error": str(error)}
            else:
                result[name] = {"authoritative": False, "observation": sample}
        return result

    def read_extra_captures(self, directory):
        directory = Path(directory)
        captures = {}
        for name in self.extra_reports:
            try:
                captures[name] = (directory / ("native-" + name + ".bin")).read_bytes()
            except OSError:
                if name not in self.optional_observation_reports:
                    raise
        return captures


def decode_unmap_preflight_observation(raw):
    """Decode the stopped first-munmap preaccept record, never a guest verdict.

    PMU clocks are cumulative within the selected turn. Entry and phase hooks,
    including their publication cost, execute inside its existing paid grant.
    Exit is sampled before final trace publication; this observer never grants
    time or claims that its own sample equals the worker's settlement charge.
    The request ranges are observed inputs, not host-side admission evidence.
    """
    require(type(raw) is bytes and len(raw) == UNMAP_PREFLIGHT_BYTES,
            "incomplete optional unmap preflight observation")
    words = struct.unpack("<40Q", raw)
    state = words[0]
    require(state in (0, 1, 2), "invalid unmap preflight publication state")
    if state == 0:
        require(not any(words), "unclaimed unmap preflight observation contains payload")
        return {"authoritative": False, "recorded": False, "publication_complete": False,
                "turn_complete": False, "timing_usable": False, "state": 0, "state_name": "empty"}
    if state == 1:
        return {"authoritative": False, "recorded": False, "publication_complete": False,
                "turn_complete": False, "timing_usable": False, "state": 1, "state_name": "incomplete",
                "raw_words": list(words), "interpretation": "UNPUBLISHED_UNMAP_RECORD_NOT_A_RESULT"}
    row = dict(zip(UNMAP_PREFLIGHT_FIELDS, words, strict=True))
    require(row["magic"] == UNMAP_PREFLIGHT_MAGIC and row["version"] == 1,
            "unsupported unmap preflight observation header")
    require(row["returned"] <= 1 and row["clock_uncertain"] <= 1
            and row["context_matches_owner"] <= 1,
            "invalid unmap preflight flag")
    require(1 <= row["last_phase"] < len(UNMAP_PREFLIGHT_PHASES)
            and 1 <= row["selected_turn"] <= row["observed_turns"]
            and row["uncertain_returns"] <= row["published_returns"] <= row["observed_turns"],
            "invalid unmap preflight phase or turn sequence")
    require(row["executing_cpu"] in (0, 1, 2, 3, WORKER_UNOBSERVED),
            "invalid unmap preflight executing CPU")
    if (row["executing_cpu"] == WORKER_UNOBSERVED or row["executing_cpu_generation"] == 0
            or row["context_matches_owner"] == 0):
        require(row["clock_uncertain"] == 1, "unqualified unmap PMU context marked certain")
    custody = {}
    for when in ("before", "after"):
        mask = row["custody_" + when + "_mask"]
        require(not mask & ~UNMAP_PREFLIGHT_CUSTODY_MASK, "invalid or reserved unmap preflight custody bit")
        for present, matching in ((0, 6), (1, 7), (5, 10)):
            require(not mask & (1 << matching) or mask & (1 << present),
                    "matching unmap custody lacks its pending responsibility")
        custody["custody_" + when] = {
            name: bool(mask & (1 << bit)) for bit, name in UNMAP_PREFLIGHT_CUSTODY.items()}
    errno = row["result_errno"]
    errno = errno if errno < 1 << 63 else errno - (1 << 64)
    require(-len(UNMAP_PREFLIGHT_ERRORS) < errno <= 0, "invalid native unmap result errno")
    complete = bool(row["returned"])
    require(complete == (row["published_returns"] > 0),
            "unmap preflight selected return disagrees with published return count")
    if not complete:
        require(row["exit_ns"] == row["return_wall_ns"] == errno == row["custody_after_mask"] == 0,
                "unfinished unmap preflight contains a return result")
    elif row["clock_uncertain"]:
        require(row["uncertain_returns"] > 0, "uncertain returned unmap was not counted")
    clocks = ("before_validate_ns", "after_validate_ns", "before_begin_ns", "after_begin_ns")
    reached = row["last_phase"] - 1
    require(all(row[name] == 0 for name in clocks[reached:]),
            "unmap preflight contains a clock for an unreached phase")
    require((row["last_phase"] >= 4 or row["before_begin_wall_ns"] == 0)
            and (row["last_phase"] >= 5 or row["after_begin_wall_ns"] == 0),
            "unmap preflight contains a wall clock for an unreached phase")
    if not row["clock_uncertain"]:
        measured = [row[name] for name in clocks[:reached]]
        if complete:
            measured.append(row["exit_ns"])
        require(measured == sorted(measured), "unmap preflight PMU phases regressed without uncertainty")
    timing_usable = complete and not row["clock_uncertain"]
    durations = {}
    if timing_usable:
        if row["last_phase"] >= 3:
            durations["validate_ns"] = row["after_validate_ns"] - row["before_validate_ns"]
        if row["last_phase"] >= 5:
            durations["begin_batch_ns"] = row["after_begin_ns"] - row["before_begin_ns"]
    return {**row, **custody, "authoritative": False, "recorded": True,
            "publication_complete": True, "turn_complete": complete, "timing_usable": timing_usable,
            "state_name": "incomplete" if not complete else "clock-uncertain" if row["clock_uncertain"] else "returned",
            "phase_name": UNMAP_PREFLIGHT_PHASES[row["last_phase"]],
            "result_errno": errno, "result_namespace": "control_rpc_v1::Error",
            "result_name": UNMAP_PREFLIGHT_ERRORS[-errno] if complete else None,
            "phase_durations_ns": durations,
            "unfinished_or_unpublished_turns": row["observed_turns"] - row["published_returns"],
            "selection": ("first_request_incomplete_turn" if not complete else
                          "first_clock_uncertain_published_return" if row["clock_uncertain"] else
                          "slowest_valid_published_return_of_first_request"),
            "static_bytes": UNMAP_PREFLIGHT_BYTES,
            "interpretation": "OBSERVATION_ONLY_NOT_A_SETTLEMENT_OR_ACCEPTANCE_VERDICT"}


def decode_resident_fence_observation(raw):
    """Read the first CPU0 containment reason without creating a guest verdict.

    State 2 publishes the ten-word record. State 1 can contain any unfinished
    payload, so retain its raw words without interpreting them as a Fault.
    The wall value is the existing accounting cursor, not a new fault timestamp
    or evidence that the failed operation's CPU cost was settled.
    """
    require(type(raw) is bytes and len(raw) == RESIDENT_FENCE_BYTES,
            "incomplete optional resident fence observation")
    words = struct.unpack("<10Q", raw)
    state = words[0]
    require(state in (0, 1, 2), "invalid resident fence publication state")
    if state == 0:
        require(not any(raw), "unclaimed resident fence observation contains payload")
        return {"authoritative": False, "recorded": False, "publication_complete": False,
                "state": state, "state_name": "empty", "origin_name": None, "kind_name": None}
    if state == 1:
        return {"authoritative": False, "recorded": False, "publication_complete": False,
                "state": state, "state_name": "incomplete", "origin_name": None, "kind_name": None,
                "raw_words": list(words), "interpretation": "UNPUBLISHED_RESIDENT_RECORD_NOT_A_FAULT"}
    row = dict(zip(RESIDENT_FENCE_FIELDS, words, strict=True))
    require(row["magic"] == RESIDENT_FENCE_MAGIC and row["version"] == 1,
            "unsupported resident fence observation header")
    origin, kind = row["origin"], row["kind"]
    require(origin in (1, 2), "invalid resident fence observation origin")
    a, b, c, d = (row[name] for name in ("a", "b", "c", "d"))
    error_name = None
    if origin == 2:
        require(kind < len(RESIDENT_DEGRADED_KINDS) and not any((a, b, c, d)),
                "invalid resident degraded reason or reserved payload")
        kind_name = RESIDENT_DEGRADED_KINDS[kind]
        payload = {}
    else:
        require(1 <= kind < len(RESIDENT_FENCE_KINDS), "invalid resident fence Fault kind")
        kind_name = RESIDENT_FENCE_KINDS[kind]
        if kind == 1:
            require(a < len(RESIDENT_FENCE_ERRORS) and b == c == d == 0,
                    "invalid resident operation error or reserved payload")
            error_name = RESIDENT_FENCE_ERRORS[a]
            payload = {"raw_error": a, "error_name": error_name}
        elif kind == 2:
            require(d == 0, "nonzero resident budget reserved payload")
            payload = {"actor": a, "used": b, "prepaid": c}
        elif kind == 3:
            require(d == 0, "nonzero resident deadline reserved payload")
            payload = {"actor": a, "ended": b, "deadline": c}
        elif kind == 4:
            require(c <= 1 and d == 0, "invalid resident coordination flag or reserved payload")
            payload = {"used": a, "ended": b, "crossed": bool(c)}
        elif kind == 5:
            require(a > 0 and b > 0 and d == 0
                    and (c < 1 << 31 or c >= (1 << 64) - (1 << 31)),
                    "invalid resident role exit identity, signed status or reserved payload")
            payload = {"actor_id": a, "actor_generation": b,
                       "exit_status": c if c < 1 << 63 else c - (1 << 64)}
        else:
            require(a > 0 and b > 0, "invalid resident role fault identity")
            payload = {"actor_id": a, "actor_generation": b, "esr": c, "far": d}
    return {"authoritative": False, "recorded": True, "publication_complete": True,
            **row, "state_name": "frozen", "origin_name": "fence" if origin == 1 else "degraded",
            "kind_name": kind_name, "raw_error_name": error_name, "payload": payload,
            "accounted_wall_observed": row["last_accounted_wall_ns"] != (1 << 64) - 1,
            "interpretation": "FIRST_CPU0_CONTAINMENT_OBSERVATION_NOT_A_VERDICT"}


def decode_coordination_overrun_observation(raw, resident):
    """Read the accepted ledger debit observation without claiming causality."""
    require(type(raw) is bytes and len(raw) == COORDINATION_OVERRUN_BYTES,
            "incomplete optional coordination overrun observation")
    words = struct.unpack("<18Q", raw)
    state = words[0]
    info = {"authoritative": False, "causal_phase_proof": False, "raw_words": list(words),
            "state": state, "recorded": False, "publication_complete": False,
            "static_bytes": COORDINATION_OVERRUN_BYTES}
    if state == 0:
        require(not any(words), "unclaimed coordination overrun contains payload")
        return {**info, "capture_status": "UNRECORDED"}
    if state == 1:
        return {**info, "capture_status": "INCOMPLETE_PUBLICATION"}
    require(state == 2 and words[1] == COORDINATION_OVERRUN_MAGIC and words[2] == 1,
            "unsupported coordination overrun record")
    origin, actual, ended, crossed, window, flags = words[3:9]
    after, prior, limits = words[9:12], words[12:15], words[15:18]
    require(origin in (1, 2, 3) and crossed in (0, 1) and flags in (0, 1, 3),
            "invalid coordination overrun origin, crossed or validity flags")
    require(limits == (70_000_000, 8_000_000, 2_000_000),
            "unsupported coordination overrun source limits")
    after_valid, prior_valid = bool(flags & 1), bool(flags & 2)
    valid_window = window in (ended // 100_000_000, max(0, ended - 1) // 100_000_000)
    ordered_after = after[0] >= after[1] >= after[2]
    if after_valid:
        # The validity bit distinguishes observed u64::MAX from the raw
        # unknown sentinel; checked ledger sums can legitimately equal MAX.
        require(valid_window and ordered_after,
                "invalid current-window coordination counters")
    else:
        require(after[0] == COORDINATION_OVERRUN_UNKNOWN or not valid_window or not ordered_after,
                "inconsistent current-window coordination validity")
    if prior_valid:
        require(not crossed and all(value >= actual for value in after)
                and prior == tuple(value - actual for value in after),
                "invalid coordination prior counter derivation")
    else:
        require(prior == (COORDINATION_OVERRUN_UNKNOWN,) * 3,
                "unavailable coordination prior counters must be unknown")
        require(not after_valid or crossed or any(value < actual for value in after),
                "inconsistent noncrossed coordination prior validity")
    if after_valid and not crossed:
        require(any(value > limit for value, limit in zip(after, limits, strict=True)),
                "noncrossed coordination overrun counters do not exceed a limit")
    determinant = {"used": actual, "ended": ended, "crossed": bool(crossed)}
    matches_v1 = bool(isinstance(resident, dict) and resident.get("publication_complete") is True
                      and resident.get("origin_name") == "fence"
                      and resident.get("kind_name") == "coordination"
                      and resident.get("payload") == determinant)
    result = {**info, "capture_status": "PUBLISHED", "recorded": True,
              "publication_complete": True, "origin": origin,
              "origin_name": ("sample_gap", "finish_cpu0_turn", "account_idle")[origin - 1],
              "actual_delta_ns": actual, "ended_ns": ended, "crossed_window": bool(crossed),
              "after_valid": after_valid, "prior_valid": prior_valid,
              "same_fault_fields_match": matches_v1,
              "association_is_not_causal_proof": True,
              "interpretation": "OBSERVATION_ONLY_NOT_LEDGER_OR_TERMINAL_AUTHORITY"}
    fields = ("total", "coordination_class", "kernel_coordination")
    result["limits_ns"] = dict(zip(fields, limits, strict=True))
    if after_valid:
        result["accounted_window"] = window
        result["after_unavailable_credit_ns"] = dict(zip(fields, after, strict=True))
    if prior_valid:
        result["prior_unavailable_credit_ns"] = dict(zip(fields, prior, strict=True))
    return result


def decode_worker_observation(raw):
    """Decode one frozen CPU2 retirement observation, never a success verdict.

    The sole CPU2 writer claims state 0, fills the payload, then publishes
    state 2. A stopped capture of state 1 is incomplete. Raw error zero is
    domains::Error::Format; epoch observations use the explicit all-ones
    sentinel for unavailable scheduler/error fields.
    """
    require(type(raw) is bytes and len(raw) == WORKER_OBSERVATION_BYTES,
            "incomplete optional dynamic worker observation")
    row = dict(zip(WORKER_OBSERVATION_FIELDS, struct.unpack("<16Q", raw), strict=True))
    if not any(raw):
        return {"authoritative": False, "recorded": False, **row, "state_name": "empty",
                "origin_name": None, "raw_error_name": None, "scheduler_fields_observed": False}
    require(row["state"] == 2 and row["magic"] == WORKER_OBSERVATION_MAGIC
            and row["version"] == 1, "unfrozen or unsupported dynamic worker observation")
    origin = row["origin"]
    require(1 <= origin < len(WORKER_OBSERVATION_ORIGINS),
            "invalid dynamic worker observation origin")
    require(0 < row["expected_epoch"] < WORKER_UNOBSERVED
            and row["retiring_thread_id"] == 258
            and row["retiring_thread_generation"] == row["expected_epoch"],
            "dynamic worker observation has an invalid CPU2 identity")
    require(row["layout_healthy_mask"] <= CPU_MASK,
            "invalid dynamic worker layout observation")
    masks = (row["scheduler_active_mask"], row["scheduler_quarantine_mask"])
    scheduler = (*masks, row["scheduler_last_now_ns"], row["scheduler_recovery_generation_floor"])
    if origin <= 3:
        require(row["raw_error"] == WORKER_UNOBSERVED
                and row["failed_dispatch_sequence"] == 0
                and all(value == WORKER_UNOBSERVED for value in scheduler)
                and row["observed_epoch"] != row["expected_epoch"],
                "invalid dynamic worker epoch observation")
        error = None
    else:
        require(row["raw_error"] < len(WORKER_OBSERVATION_ERRORS)
                and all(mask <= CPU_MASK for mask in masks),
                "invalid dynamic worker scheduler observation")
        error = WORKER_OBSERVATION_ERRORS[row["raw_error"]]
        if origin == 4:
            require(row["failed_dispatch_sequence"] == 0 and error != "Busy",
                    "dispatch refusal observation has invalid error or sequence")
        else:
            require(row["failed_dispatch_sequence"] != 0,
                    "worker observation lacks its failed dispatch sequence")
            if origin == 6:
                require(error != "Busy", "unstarted cancellation observation cannot record a retry")
    return {"authoritative": False, "recorded": True, **row, "state_name": "frozen",
            "origin_name": WORKER_OBSERVATION_ORIGINS[origin], "raw_error_name": error,
            "scheduler_fields_observed": origin >= 4,
            "interpretation": "FIRST_CPU2_WORKER_RETIREMENT_OBSERVATION_NOT_A_VERDICT"}


def decode_file_custody_report(raw):
    """Decode the optional CPU3 progress snapshot, never a retirement proof.

    The exported atomics are written one at a time. Preserve the raw counters
    without requiring cross-field consistency or using them for a PASS verdict.
    """
    require(type(raw) is bytes and len(raw) == FILE_CUSTODY_BYTES,
            "incomplete optional dynamic FILE custody observation")
    row = dict(zip(FILE_CUSTODY_FIELDS, struct.unpack("<16Q", raw), strict=True))
    recorded = any(raw)
    require(not recorded or row["magic"] == FILE_CUSTODY_MAGIC,
            "unsupported optional dynamic FILE custody observation")
    require(row["phase"] <= 2 and row["command"] <= 7
            and all(row[name] <= 1 for name in ("fetching", "terminal_present", "work_credit")),
            "invalid optional dynamic FILE custody field")
    if row["last_error"] >= 1 << 63:
        row["last_error"] -= 1 << 64
    return {"authoritative": False, "recorded": recorded, "snapshot_may_straddle_turns": True,
            **row, "phase_name": ("empty", "queued", "ready")[row["phase"]],
            "command_name": ("unrecorded", "open", "read", "retain", "release", "close",
                             "abandon_open", "abandon_retain")[row["command"]]}


def decode_report(raw):
    require(type(raw) is bytes and len(raw) == REPORT_BYTES, "incomplete protected dynamic SDK report")
    words = struct.unpack("<96Q", raw)
    require(words[0] == REPORT_MAGIC and words[1] == 1 and words[31] == 0,
            "unsupported dynamic SDK report header or reserved word")
    row = dict(zip(REPORT_FIELDS, words[:24], strict=True))
    require(0 <= row["stdout_len"] <= MAX_STDOUT and 0 <= row["stderr_len"] <= MAX_STDOUT,
            "dynamic output length exceeds the captured bound")
    stdout, stderr = raw[256:512], raw[512:768]
    require(not any(stdout[row["stdout_len"]:]) and not any(stderr[row["stderr_len"]:]),
            "dynamic output has unaccounted trailing bytes")
    row.update(stdout_hex=stdout[:row["stdout_len"]].hex(), stderr_hex=stderr[:row["stderr_len"]].hex(),
               last_args=list(words[24:30]), last_result=words[30])
    for field in ("exit_code", "errno", "last_result"):
        if row[field] >= 1 << 63:
            row[field] -= 1 << 64
    return row


def verify_execution(observation, manifest):
    """Judge a captured protected report; the caller must verify QEMU provenance.

    A PASS here is the report oracle, not an assertion that this helper executed
    a guest. The driver must bind the raw report and current kernel/QEMU bytes.
    """
    decoded = decode_manifest(manifest)
    require(type(observation) is dict, "dynamic SDK report must be an object")
    integer_fields = ("phase", "first_pc", "loader_entry", "app_entry", "bundle_generation",
                      "verified_mask", "file_read_mask", "mapped_mask", "read_calls", "map_calls",
                      "exit_code", "live_fds", "live_leases", "live_vm_pages", "reservations",
                      "pending", "stdout_overflow")
    require(all(type(observation.get(name)) is int for name in integer_fields),
            "missing or noninteger protected dynamic SDK observation")
    loader_entry = COMPONENTS[1]["load_bias"] + COMPONENTS[1]["entry"]
    app_entry = COMPONENTS[0]["load_bias"] + COMPONENTS[0]["entry"]
    require(observation["phase"] == RETIRED_PHASE and observation["bundle_generation"] == decoded["generation"],
            "dynamic SDK process has not retired the signed bundle generation")
    require(observation["first_pc"] == observation["loader_entry"] == loader_entry
            and observation["app_entry"] == app_entry, "guest did not begin at the frozen interpreter entry")
    require(observation["verified_mask"] == observation["file_read_mask"] == observation["mapped_mask"] == 7
            and 0 < observation["read_calls"] <= 65536 and 0 < observation["map_calls"] <= 1024,
            "missing actual FILE reads or VM mappings for a runtime object")
    require(observation.get("stdout_hex") == EXPECTED_STDOUT.hex() and observation.get("stderr_hex") == ""
            and observation["stdout_overflow"] == 0, "actual SDK stdout/stderr differs or was truncated")
    require(observation["exit_code"] == 0, "dynamic SDK main or loader exited unsuccessfully")
    require(all(observation[name] == 0 for name in
                ("live_fds", "live_leases", "live_vm_pages", "reservations", "pending")),
            "dynamic SDK retains file, mapping or completion obligations")
    return {"status": "PASS", "kind": "DYNAMIC_SDK_PROTECTED_REPORT_VERDICT",
            "bundle_generation": decoded["generation"], "stdout_sha256": sha256(EXPECTED_STDOUT).hexdigest(),
            "stdout_bytes": len(EXPECTED_STDOUT), "exit_code": 0,
            "production_acceptance": False, "browser_execution": "NOT_RUN",
            "scope": "fixed AArch64 SDK C probe with its real ld.so and libc; caller binds native execution evidence"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    preparation = commands.add_parser("prepare", help="compile and sign a separate PUBLIC native SDK input")
    for name in ("output", "clang", "rustc", "image", "loader", "libc"):
        preparation.add_argument("--" + name, type=Path, required=True)
    preparation.add_argument("--generation", type=int, default=1)
    for command, default, help_text in (
        ("run", 120, "run the signed trial in the actual pinned native QEMU"),
        ("diagnose", 360, "observe the same real runtime for longer; never qualifies for standard CI"),
    ):
        execution = commands.add_parser(command, help=help_text)
        for name in ("qemu", "qemu-source", "kernel", "fixture", "output"):
            execution.add_argument("--" + name, type=Path, required=True)
        execution.add_argument("--timeout", type=float, default=default)
    recheck = commands.add_parser("verify-capture", help="recheck signed inputs and captured reports; does not run QEMU")
    for name in ("kernel", "fixture", "capture"):
        recheck.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            workload = DynamicWorkload({name: getattr(args, name) for name in ("image", "loader", "libc")},
                                       generation=args.generation)
            result = process_fixture.prepare(args.output, args.clang, args.rustc, workload=workload)
            print(json.dumps({"status": "PASS", "kind": result["kind"], "guest_execution": False,
                              "production_authority": False, "receipt": str(args.output.absolute() / "prepare.json")}, indent=2))
        elif args.command in ("run", "diagnose"):
            if __package__:
                from .linux_process_native_ci import qemu_identity
            else:
                from linux_process_native_ci import qemu_identity
            qemu = qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
            workload = DynamicWorkload({})
            workload.coordination_capture_directory = args.output
            result = process_fixture.run(args.qemu, args.kernel, args.fixture, args.output,
                                         args.timeout, workload=workload,
                                         extended_diagnostic=args.command == "diagnose")
            require(qemu_identity(args.qemu_source.resolve(), args.qemu.resolve()) == qemu,
                    "QEMU bytes or patched source changed during native execution")
            prepared = json.loads((args.fixture / "prepare.json").read_text())
            for name, expected in prepared["source_sha256"].items():
                require(process_fixture.identity(ROOT / name)["sha256"] == expected,
                        "prepared source changed during native execution: " + name)
            with (args.output / "qemu-source.json").open("x", encoding="utf-8") as stream:
                json.dump(qemu, stream, indent=2)
                stream.write("\n")
            print(json.dumps({"status": result["status"], "kind": result["kind"],
                "guest_execution": result["guest_execution"], "receipt": str(args.output.absolute() / "run.json")}, indent=2))
            if result["status"] != "PASS":
                raise SystemExit(1)
        else:
            workload = DynamicWorkload({})
            prepared = json.loads((args.fixture / "prepare.json").read_text())
            kernel = args.kernel.read_bytes()
            parsed = decode_elf(kernel)
            require((parsed["kind"], parsed["machine"]) == (2, 183), "native AArch64 kernel required")
            workload.validate_inputs(args.fixture / "catalog", prepared, kernel)
            workload.verify_seed(args.fixture / "seed.raw", catalog=args.fixture / "catalog",
                                 public_key=args.fixture / "bootstrap-public.bin")
            protected = workload.verify_report((args.capture / "report.bin").read_bytes())
            reports = workload.verify_extra(workload.read_extra_captures(args.capture), protected)
            print(json.dumps({"status": "PASS", "kind": "DYNAMIC_SDK_CAPTURE_ORACLE_ONLY",
                "native_execution_evidence": "NOT_VERIFIED_BY_THIS_RECHECK", "production_authority": False,
                "report": protected, "native_reports": reports}, indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, "dynamic SDK fixture: " + str(error) + "\n")


if __name__ == "__main__":
    main()
