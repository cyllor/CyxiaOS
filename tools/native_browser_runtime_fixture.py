#!/usr/bin/env python3
"""Isolated V2 AArch64 loader trial, using only the public test catalog.

The guest is a PIE with two independent, entryless DT_NEEDED libraries.
The same root exercises the sparse V8 window and native JIT lifecycle.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

if __package__:
    from . import native_dynamic_sdk_fixture as sdk
    from .linux_process_native_ci import qemu_identity
else:
    import native_dynamic_sdk_fixture as sdk
    from linux_process_native_ci import qemu_identity

require = sdk.require
process = sdk.process_fixture
SOURCE = sdk.ROOT / "tools/fixtures/v0303-browser-libraries.S"
VM_SOURCE = SOURCE.with_name("v0303-browser-vm.S")
LABEL = b"CYXIA-DYNAMIC-SDK-BUNDLE-V2\0"
FEATURE = "v0303-browser-runtime-trial"
PAGE = sdk.PAGE_BYTES
LIB = "/lib/aarch64-linux-gnu/"
LOADER = sdk.COMPONENTS[1]["path"]
PATHS = ("/app/library-probe", LOADER, LIB + "libfirst.so", LIB + "libsecond.so")
STDOUT = b"cyxia-libraries:42\n"
PAGES, FDS = 2048, 64


def align(value, unit=PAGE):
    return (value + unit - 1) // unit * unit


def assemble(objects, bootstrap, *, generation=1, pages=PAGES, fds=FDS):
    """Build a canonical unsigned V2 manifest and a single immutable G1 file."""
    require(3 <= len(objects) <= 6 and 0 < generation < 1 << 64
            and 1 <= pages <= PAGES and 4 <= fds <= FDS
            and len(bootstrap) == 32 and any(bootstrap), "invalid signed envelope")
    paths = [path for path, _ in objects]
    require(len(set(paths)) == len(paths) and paths[1] == LOADER, "duplicate path or wrong interpreter")
    bundle = bytearray()
    manifest = bytearray(128 + 160 * len(paths))
    cursor, reserved = 336 << 30, 0
    rows = []
    for index, (path, raw) in enumerate(objects):
        prefix = "/app/" if index == 0 else ("/lib/" if index == 1 else LIB)
        require(path.startswith(prefix) and len(path) <= 64 and
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", path[len(prefix):]),
                "invalid signed path")
        require(0 < len(raw) <= sdk.MAX_CONTAINER_BYTES - len(bundle), "G1 file capacity exceeded")
        shape = sdk.closure.inspect_elf(raw)
        decoded = sdk.decode_elf(raw)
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
    struct.pack_into("<8sIIQQ32s6I32s8x", manifest, 0, b"CYXDSDK2", 2, len(manifest),
                     generation, len(bundle), sha256(bundle).digest(), len(rows), PAGE,
                     pages, fds, sdk.MAX_READ, sdk.MAX_STDOUT, bootstrap)
    return bytes(manifest), bytes(bundle), rows


def compile_objects(clang, linker, loader):
    sdk.inspect_component(loader, sdk.COMPONENTS[1])
    with tempfile.TemporaryDirectory(prefix="cyx-multi-lib-") as scratch:
        root = Path(scratch)
        vm = root / "vm.o"
        subprocess.run([clang, "--target=aarch64-none-elf", "-c", VM_SOURCE, "-o", vm],
                       check=True, timeout=30)
        libraries = []
        for variant, name in (("FIRST", "libfirst.so"), ("SECOND", "libsecond.so"), ("MAIN", "probe")):
            obj = root / (name + ".o")
            subprocess.run([clang, "--target=aarch64-none-elf", "-c", "-D" + variant, SOURCE, "-o", obj],
                           check=True, timeout=30)
            flags = (["-pie", "--dynamic-linker", LOADER, "-e", "_start", vm, *libraries]
                     if variant == "MAIN" else ["-shared", "-soname", name])
            subprocess.run([linker, "-flavor", "gnu", "-m", "aarch64elf", "-z", "max-page-size=4096",
                            "-z", "now", "-z", "relro", obj, *flags, "-o", root / name],
                           check=True, timeout=30)
            if variant != "MAIN":
                libraries.append(root / name)
        return [(root / "probe").read_bytes(), loader, *(p.read_bytes() for p in libraries)]


def verify_catalog(catalog):
    config, bootstrap = sdk.authenticated_catalog(catalog)
    manifest, signature, blob = [(catalog / name).read_bytes() for name in sdk.OUTPUT_NAMES]
    require(len(manifest) == 128 + len(PATHS) * 160 and len(blob) <= sdk.MAX_CONTAINER_BYTES,
            "unexpected test bundle extent")
    sdk.verify_signature(sdk.PUBLIC_KEY, LABEL + sha256(config).digest() + manifest, signature)
    parts = []
    for i, path in enumerate(PATHS):
        off, size = struct.unpack_from("<QQ", manifest, 136 + i * 160)
        require(0 < size <= len(blob) and off + size <= len(blob), "object outside container")
        parts.append((path, blob[off:off + size]))
    sdk.inspect_component(parts[1][1], sdk.COMPONENTS[1])
    expected, container, rows = assemble(parts, bootstrap)
    require((manifest, blob) == (expected, container), "V2 manifest, padding or content mismatch")
    require(rows[0]["needed"] == ["libfirst.so", "libsecond.so"] and
            all(not row["needed"] and not row["entry"] for row in rows[2:]),
            "guest lost one of the two independent entryless libraries")
    return rows, blob


class BrowserWorkload(sdk.DynamicWorkload):
    case = "browser-libraries"
    feature = FEATURE
    input_kind = "ISOLATED_NATIVE_BROWSER_LIBRARIES_V2_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_LIBRARIES_V2"
    judge_file = Path(__file__).resolve()
    extra_sources = (*sdk.DynamicWorkload.extra_sources, judge_file, SOURCE, VM_SOURCE,
                     sdk.ROOT / "tools/chromium_runtime_closure.py", sdk.ROOT / "tools/elf64.py")

    def __init__(self, inputs):
        super().__init__(inputs)
        self.extra_reports["jit"] = ("V0303_NATIVE_JIT_REPORT", 128)
        self.extra_reports["jit-diagnostic"] = ("V0303_NATIVE_JIT_DIAGNOSTIC", 72)

    def contract(self, raw, parsed):
        return dict(kind="BROWSER_LIBRARIES_V2", bootstrap=process.workload_contract(raw, parsed),
                    libraries=PATHS[2:], expected_stdout_hex=STDOUT.hex(), expected_exit_code=0,
                    browser_execution=False, vm_probe="V8_RESERVE_AND_JIT_REWRITE_RETIRE")

    def compile(self, clang, linker, output):
        self.objects = compile_objects(clang, linker, self.inputs["loader"].read_bytes())
        return super().compile(clang, linker, output)

    def task_grant(self):
        raw = bytearray(sdk.task_grant())
        struct.pack_into("<I", raw, 28, PAGES)
        return bytes(raw)

    def prepare_catalog(self, catalog):
        native = sdk.native_owner.prepare(catalog, **sdk.OWNER_PROFILE)
        config, bootstrap = sdk.authenticated_catalog(catalog)
        manifest, blob, rows = assemble(list(zip(PATHS, self.objects, strict=True)), bootstrap)
        with tempfile.TemporaryDirectory(prefix="cyx-public-v2-") as temporary:
            signature = sdk.sign_scratch_fixture(Path(temporary), LABEL + sha256(config).digest() + manifest)
        for name, raw in zip(sdk.OUTPUT_NAMES, (manifest, signature, blob), strict=True):
            with (catalog / name).open("xb") as out:
                out.write(raw)
        verify_catalog(catalog)
        return dict(native_owner=native, objects=rows, file=sdk.prepare_file_inputs(catalog, os.environ["RUSTC"]))

    def seed(self, catalog, public_key):
        blocks, original = sdk.genesis._genesis_inputs(catalog, public_key)
        _, blob = verify_catalog(catalog)
        sdk.verify_file_inputs(catalog)
        pages = sdk._single_file_pages(blocks, blob, (2, 1), b"browser-runtime.bundle")
        return pages, {**original, "candidate": "isolated-browser-libraries-v2",
                       "guest_execution": False, "production_authority": False,
                       "bundle_sha256": sha256(blob).hexdigest(), "file_blocks": len(blob) // PAGE}

    def generate_seed(self, path, *, catalog, public_key):
        return sdk._publish_verified_seed(path, *self.seed(catalog, public_key))

    def verify_seed(self, path, *, catalog, public_key):
        return sdk.genesis._verify_image(path, *self.seed(catalog, public_key))

    def validate_inputs(self, catalog, prepared, kernel):
        require(prepared["kind"] == self.input_kind and prepared["feature"] == FEATURE
                and prepared["production_authority"] is False and prepared["guest_execution"] is False,
                "wrong scope")
        for path in (*self.extra_sources, self.source, Path(process.__file__).resolve()):
            require(prepared["source_sha256"][str(path.relative_to(sdk.ROOT))] == process.identity(path)["sha256"],
                    "fixture source has changed")
        config, bootstrap = sdk.authenticated_catalog(catalog)
        binding = sha256(config).digest() + bootstrap
        owner = sdk.native_owner.encode_manifest(bootstrap, **sdk.OWNER_PROFILE)
        for name, expected, message in (
                ("business-task-services", self.task_grant(), process.TASK_SERVICES_LABEL + binding + self.task_grant()),
                ("native-owner-runtime", owner, sdk.native_owner.SIGNATURE_LABEL + binding + sha256(owner).digest())):
            signature = (catalog / (name + ".sig")).read_bytes()
            require((catalog / (name + ".bin")).read_bytes() == expected, "wrong runtime grant")
            sdk.verify_signature(sdk.PUBLIC_KEY, message, signature)
            require(signature in kernel and expected in kernel, "kernel lacks signed grant")
        sdk.verify_file_inputs(catalog)
        for name in (*sdk.OUTPUT_NAMES[:2], *sdk.OWNER_OUTPUT_NAMES):
            require((catalog / name).read_bytes() in kernel, "missing V2 input " + name)
        self.rows, _ = verify_catalog(catalog)
        require(self.rows == prepared["native_inputs"]["objects"], "object receipt changed")

    def verify_extra(self, captures, protected):
        require(protected["status"] == "PASS" and protected["state"] == 4, "root not retired")
        row = sdk.decode_report(captures["dynamic-sdk"])
        app, loader = self.rows[:2]
        require(row["first_pc"] == row["loader_entry"] == loader["base"] + loader["entry"]
                and row["app_entry"] == app["base"] + app["entry"], "wrong initial PC")
        require(row["bundle_generation"] == 1 and row["phase"] == 4 and
                row["verified_mask"] == row["file_read_mask"] == row["mapped_mask"] == 15
                and 0 < row["read_calls"] <= 65536 and 0 < row["map_calls"] <= PAGES,
                "incomplete ELF read, mapping or retirement")
        require(row["stdout_hex"] == STDOUT.hex() and not row["stderr_hex"] and
                all(row[k] == 0 for k in ("exit_code", "failure_stage", "errno", "live_fds", "live_leases",
                    "live_vm_pages", "reservations", "pending", "stdout_overflow")), "unexpected output or live resource")
        jit = struct.unpack("<16Q", captures["jit"])
        # Two write/publish cycles, one registration, full-page retirement,
        # exact CPU2 stop/ACK, second generation and no outstanding tickets.
        require(jit == (0x4359584A49543131, 1, 2, 2, 1, 1, 2, 4, 4, 4, 2, 0, 10, 0, 0, 1),
                "incomplete native JIT lifecycle")
        return {"jit": list(jit), "dynamic-sdk": {"status": "PASS", "observation": row,
                                "production_acceptance": False, "browser_execution": "NOT_RUN"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command", required=True)
    prepare = cmd.add_parser("prepare")
    for name in ("loader", "clang", "rustc", "output"):
        prepare.add_argument("--" + name, type=Path, required=True)
    run = cmd.add_parser("run")
    for name in ("qemu", "qemu-source", "fixture", "kernel", "output"):
        run.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        process.prepare(args.output, args.clang, args.rustc, workload=BrowserWorkload({"loader": args.loader}))
        return
    qemu = qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
    result = process.run(args.qemu, args.kernel, args.fixture, args.output, 120, workload=BrowserWorkload({}))
    require(qemu == qemu_identity(args.qemu_source.resolve(), args.qemu.resolve()), "QEMU changed")
    with (args.output / "qemu-source.json").open("x") as stream:
        json.dump(qemu, stream, indent=2)
    print(json.dumps(dict(status=result["status"], kind=result["kind"], capture=str(args.output))))
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
