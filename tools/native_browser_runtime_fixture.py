#!/usr/bin/env python3
"""Isolated V2 and segmented V3/V4 AArch64 loader trial, using only the public test catalog.

The guest is a PIE with two or six independent, entryless DT_NEEDED libraries.
The same root exercises the sparse V8 window and native JIT lifecycle.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

if __package__:
    from . import chromium_browser_image as image
    from . import native_dynamic_sdk_fixture as sdk
    from .linux_process_native_ci import qemu_identity
else:
    import chromium_browser_image as image
    import native_dynamic_sdk_fixture as sdk
    from linux_process_native_ci import qemu_identity

require = sdk.require
process = sdk.process_fixture
SOURCE = sdk.ROOT / "tools/fixtures/v0303-browser-libraries.S"
VM_SOURCE = SOURCE.with_name("v0303-browser-vm.S")
LABEL = b"CYXIA-DYNAMIC-SDK-BUNDLE-V2\0"
FEATURE = "v0303-browser-runtime-trial"
assemble, part_count = image.assemble, image.part_count
PAGE, LIB, LOADER = image.PAGE, image.LIB, image.LOADER
PAGES, FDS, V3_PAGES = image.PAGES, image.FDS, image.V3_PAGES
BROWSER_IMAGE_PAGES = image.BROWSER_IMAGE_PAGES
require((PAGE, LOADER, image.MAX_CONTAINER_BYTES, image.MAX_FILE_PARTS, image.MAX_READ, image.MAX_STDOUT)
        == (sdk.PAGE_BYTES, sdk.COMPONENTS[1]["path"], sdk.MAX_CONTAINER_BYTES, sdk.MAX_FILE_PARTS,
            sdk.MAX_READ, sdk.MAX_STDOUT), "incompatible dynamic SDK FILE layout")
PATHS = ("/app/library-probe", LOADER, LIB + "libfirst.so", LIB + "libsecond.so")
STDOUT = b"cyxia-libraries:42\n"
V3_LABEL = b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0"
V4_LABEL = b"CYXIA-DYNAMIC-SDK-BUNDLE-V4\0"
V3_RESIDENT_PAGES = 32
RESIDENT_COUNTS = (32, 512, 2048)
IMAGE_RESIDENT_COUNTS = (*RESIDENT_COUNTS, 3072)
EXTRA_LIBRARIES = ("third", "fourth", "fifth", "sixth")
IMAGE_PATHS = (*PATHS, *(LIB + "lib" + name + ".so" for name in EXTRA_LIBRARIES))


def check_resident(raw, expected, *, browser_image=False):
    counts = IMAGE_RESIDENT_COUNTS if browser_image else RESIDENT_COUNTS
    maximum = BROWSER_IMAGE_PAGES if browser_image else V3_PAGES
    require(len(raw) == 40 and expected in counts, "invalid resident capture or workload")
    magic, version, peak, touched, before_release = struct.unpack("<5Q", raw)
    require(magic == 0x4359585245533031 and version == 1 and
            touched == before_release == expected and touched < peak <= maximum,
            "resident pages were absent or did not survive JIT retirement")
    return dict(sampled_private_pages=peak, writable_probe_pages=touched,
                probe_pages_before_munmap=before_release)


def compile_objects(clang, linker, loader, *, resident_pages=1, browser_image=False, large_elf=False,
                    threaded=False, channels=False, epoll=False, browser_profile=False):
    require(not large_elf or browser_image, "large ELF requires V4")
    require(not epoll or channels and threaded, "epoll requires the dynamic channel worker")
    sdk.inspect_component(loader, sdk.COMPONENTS[1])
    with tempfile.TemporaryDirectory(prefix="cyx-multi-lib-") as scratch:
        root = Path(scratch)
        vm = root / "vm.o"
        subprocess.run([clang, "--target=aarch64-none-elf", "-c",
                        *(["-DCYX_BROWSER_IMAGE"] if browser_image else []),
                        *(["-DCYX_BROWSER_PROFILE"] if browser_profile else []),
                        f"-DCYX_BROWSER_RESIDENT_PAGES={resident_pages}", VM_SOURCE, "-o", vm],
                       check=True, timeout=30)
        libraries = []
        variants = [("libfirst.so", ["-DFIRST"]), ("libsecond.so", ["-DSECOND"])]
        main = ["-DMAIN"]
        if threaded:
            main.append("-DCYX_DYNAMIC_THREAD")
        if channels:
            main.append("-DCYX_DYNAMIC_CHANNEL")
        if epoll:
            main.append("-DCYX_DYNAMIC_EPOLL")
        if browser_image:
            main.append("-DCYX_BROWSER_IMAGE")
            if large_elf:
                main.append("-DCYX_LARGE_ELF")
            for number, word in enumerate(EXTRA_LIBRARIES, 3):
                variants.append((f"lib{word}.so", [f"-DEXTRA_SYMBOL={word}_value", f"-DEXTRA_VALUE={number}"]))
        for name, defines in [*variants, ("probe", main)]:
            obj = root / (name + ".o")
            subprocess.run([clang, "--target=aarch64-none-elf", "-c", *defines, SOURCE, "-o", obj],
                           check=True, timeout=30)
            flags = (["-pie", "--dynamic-linker", LOADER, "-e", "_start", vm, *libraries]
                     if name == "probe" else ["-shared", "-soname", name])
            subprocess.run([linker, "-flavor", "gnu", "-m", "aarch64elf", "-z", "max-page-size=4096",
                            "-z", "now", "-z", "relro", obj, *flags, "-o", root / name],
                           check=True, timeout=30)
            if name != "probe":
                libraries.append(root / name)
        return [(root / "probe").read_bytes(), loader, *(p.read_bytes() for p in libraries)]


def runtime_binding(config, bootstrap, threaded, channels=False):
    digest = sha256(config).digest()
    if not threaded:
        return digest
    profile = ChannelWorkload.owner_profile if channels else ThreadWorkload.owner_profile
    domain = b"CYXIA-DYNAMIC-CHANNELS/v1\0" if channels else b"CYXIA-DYNAMIC-THREADS/v1\0"
    owner = sdk.native_owner.encode_manifest(bootstrap, **profile)
    return sha256(domain + digest + sha256(owner).digest()).digest()


def verify_catalog(catalog, *, segmented=False, browser_image=False, large_elf=False, threaded=False, channels=False):
    paths = IMAGE_PATHS if browser_image else PATHS
    label = V4_LABEL if browser_image else V3_LABEL if segmented else LABEL
    config, bootstrap = sdk.authenticated_catalog(catalog)
    manifest, signature, blob = [(catalog / name).read_bytes() for name in sdk.OUTPUT_NAMES]
    require(len(manifest) == 128 + len(paths) * 160 and 0 < len(blob) <= sdk.MAX_CONTAINER_BYTES * (sdk.MAX_FILE_PARTS if segmented else 1),
            "unexpected test bundle extent")
    sdk.verify_signature(sdk.PUBLIC_KEY, label + runtime_binding(config, bootstrap, threaded, channels) + manifest, signature)
    parts = []
    for i, path in enumerate(paths):
        off, size = struct.unpack_from("<QQ", manifest, 136 + i * 160)
        require(0 < size <= len(blob) and off + size <= len(blob), "object outside container")
        parts.append((path, blob[off:off + size]))
    sdk.inspect_component(parts[1][1], sdk.COMPONENTS[1])
    expected, container, rows = assemble(parts, bootstrap, segmented=segmented, browser_image=browser_image)
    require((manifest, blob) == (expected, container), "manifest, padding or content mismatch")
    boundary = sdk.MAX_CONTAINER_BYTES
    require((rows[0]["bytes"] > boundary) == large_elf, "wrong large FILE scope")
    if browser_image:
        expected_cross = b"*" * 16 if large_elf else bytes.fromhex("8101005494c22f91830640f9c30200b4")
        require(blob[boundary-8:boundary+8] == expected_cross, "cross-FILE pread bytes changed")
    require(rows[0]["needed"] == [path[len(LIB):] for path in paths[2:]] and
            all(not row["needed"] and not row["entry"] for row in rows[2:]),
            "guest lost an independent entryless library")
    return rows, blob


class BrowserWorkload(sdk.DynamicWorkload):
    case = "browser-libraries"
    feature = FEATURE
    segmented = False
    threaded = False
    channels = False
    epoll = False
    owner_profile = sdk.OWNER_PROFILE
    browser_image = False
    browser_profile = False
    large_elf = False
    paths = PATHS
    pages = PAGES
    resident_pages = 1
    input_kind = "ISOLATED_NATIVE_BROWSER_LIBRARIES_V2_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_LIBRARIES_V2"
    judge_file = Path(__file__).resolve()
    extra_sources = (*sdk.DynamicWorkload.extra_sources, judge_file, SOURCE, VM_SOURCE,
                     Path(image.__file__).resolve(), sdk.ROOT / "tools/chromium_runtime_closure.py",
                     sdk.ROOT / "tools/elf64.py")

    def __init__(self, inputs):
        super().__init__(inputs)
        self.extra_reports["jit"] = ("V0303_NATIVE_JIT_REPORT", 128)
        self.extra_reports["jit-diagnostic"] = ("V0303_NATIVE_JIT_DIAGNOSTIC", 72)

    def contract(self, raw, parsed):
        version = 4 if self.browser_image else 3 if self.segmented else 2
        return dict(kind=f"BROWSER_LIBRARIES_V{version}",
                    bootstrap=process.workload_contract(raw, parsed),
                    **({"resident_pages": self.resident_pages} if self.segmented else {}),
                    **({"large_elf": self.large_elf} if self.browser_image else {}),
                    **({"threads": 2, "shared_root": True} if self.threaded else {}),
                    **({"local_channels": True} if self.channels else {}),
                    **({"thread_epoll": True, "shared_file_ofd": True} if self.epoll else {}),
                    libraries=self.paths[2:], expected_stdout_hex=STDOUT.hex(), expected_exit_code=0,
                    browser_execution=False, vm_probe="V8_RESERVE_AND_JIT_REWRITE_RETIRE")

    def compile(self, clang, linker, output):
        self.objects = compile_objects(clang, linker, self.inputs["loader"].read_bytes(),
                                       resident_pages=self.resident_pages, browser_image=self.browser_image,
                                       large_elf=self.large_elf, threaded=self.threaded,
                                       channels=self.channels, epoll=self.epoll, browser_profile=self.browser_profile)
        return super().compile(clang, linker, output)

    def task_grant(self):
        raw = bytearray(sdk.task_grant())
        struct.pack_into("<I", raw, 28, self.pages)
        return bytes(raw)

    def verify_catalog(self, catalog):
        return verify_catalog(catalog, segmented=self.segmented, browser_image=self.browser_image,
                              large_elf=self.large_elf, threaded=self.threaded, channels=self.channels)

    def prepare_catalog(self, catalog):
        native = sdk.native_owner.prepare(catalog, **self.owner_profile)
        config, bootstrap = sdk.authenticated_catalog(catalog)
        manifest, blob, rows = assemble(list(zip(self.paths, self.objects, strict=True)), bootstrap,
                                        segmented=self.segmented, browser_image=self.browser_image)
        with tempfile.TemporaryDirectory(prefix="cyx-public-browser-") as temporary:
            label = V4_LABEL if self.browser_image else V3_LABEL if self.segmented else LABEL
            signature = sdk.sign_scratch_fixture(Path(temporary), label + runtime_binding(config, bootstrap, self.threaded, self.channels) + manifest)
        for name, raw in zip(sdk.OUTPUT_NAMES, (manifest, signature, blob), strict=True):
            with (catalog / name).open("xb") as out:
                out.write(raw)
        self.verify_catalog(catalog)
        return dict(native_owner=native, objects=rows,
                    file=sdk.prepare_file_inputs(catalog, os.environ["RUSTC"], parts=part_count(blob),
                                                 browser_image=self.browser_image))

    def seed(self, catalog, public_key):
        blocks, original = sdk.genesis._genesis_inputs(catalog, public_key)
        _, blob = self.verify_catalog(catalog)
        sdk.verify_file_inputs(catalog, parts=part_count(blob))
        pages = (sdk.segmented_file_pages(blocks, blob) if self.segmented else
                 sdk._single_file_pages(blocks, blob, (2, 1), b"browser-runtime.bundle"))
        version = 4 if self.browser_image else 3 if self.segmented else 2
        candidate = f"isolated-browser-libraries-v{version}"
        return pages, {**original, "candidate": candidate,
                       "guest_execution": False, "production_authority": False,
                       "bundle_sha256": sha256(blob).hexdigest(), "file_blocks": len(blob) // PAGE}

    def generate_seed(self, path, *, catalog, public_key):
        return sdk._publish_verified_seed(path, *self.seed(catalog, public_key))

    def verify_seed(self, path, *, catalog, public_key):
        return sdk.genesis._verify_image(path, *self.seed(catalog, public_key))

    def validate_inputs(self, catalog, prepared, kernel):
        require(prepared["kind"] == self.input_kind and prepared["feature"] == self.feature
                and prepared["production_authority"] is False and prepared["guest_execution"] is False,
                "wrong scope")
        for path in (*self.extra_sources, self.source, Path(process.__file__).resolve()):
            require(prepared["source_sha256"][str(path.relative_to(sdk.ROOT))] == process.identity(path)["sha256"],
                    "fixture source has changed")
        config, bootstrap = sdk.authenticated_catalog(catalog)
        binding = sha256(config).digest() + bootstrap
        owner = sdk.native_owner.encode_manifest(bootstrap, **self.owner_profile)
        for name, expected, message in (
                ("business-task-services", self.task_grant(), process.TASK_SERVICES_LABEL + binding + self.task_grant()),
                ("native-owner-runtime", owner, sdk.native_owner.SIGNATURE_LABEL + binding + sha256(owner).digest())):
            signature = (catalog / (name + ".sig")).read_bytes()
            require((catalog / (name + ".bin")).read_bytes() == expected, "wrong runtime grant")
            sdk.verify_signature(sdk.PUBLIC_KEY, message, signature)
            require(signature in kernel and expected in kernel, "kernel lacks signed grant")
        self.rows, blob = self.verify_catalog(catalog)
        sdk.verify_file_inputs(catalog, parts=part_count(blob))
        for name in (*sdk.OUTPUT_NAMES[:2], *sdk.OWNER_OUTPUT_NAMES):
            require((catalog / name).read_bytes() in kernel, "missing browser input " + name)
        require(self.rows == prepared["native_inputs"]["objects"], "object receipt changed")
        self.bind_coordination_observation(kernel)

    def verify_extra(self, captures, protected):
        require(protected["status"] == "PASS" and protected["state"] == 4, "root not retired")
        row = sdk.decode_report(captures["dynamic-sdk"])
        app, loader = self.rows[:2]
        require(row["first_pc"] == row["loader_entry"] == loader["base"] + loader["entry"]
                and row["app_entry"] == app["base"] + app["entry"], "wrong initial PC")
        require(row["bundle_generation"] == 1 and row["phase"] == 4 and
                row["verified_mask"] == row["file_read_mask"] == row["mapped_mask"] == (1 << len(self.paths)) - 1
                and 0 < row["read_calls"] <= 65536 and 0 < row["map_calls"] <= self.pages,
                "incomplete ELF read, mapping or retirement")
        require(row["stdout_hex"] == STDOUT.hex() and not row["stderr_hex"] and
                all(row[k] == 0 for k in ("exit_code", "failure_stage", "errno", "live_fds", "live_leases",
                    "live_vm_pages", "reservations", "pending", "stdout_overflow")), "unexpected output or live resource")
        jit = struct.unpack("<16Q", captures["jit"])
        # V4 authenticates Memory calls for the cage and shared page, publishes
        # two distinct code pages, then retires one object before whole-range GC.
        count, last = (2, 16) if self.browser_image else (1, 10)
        require(jit == (0x4359584A49543131, 1, 2, 2, count, count, 2 * count,
                        4 * count, 4, 4, 2, 0, last, 0, 0, 1),
                "incomplete native JIT lifecycle")
        return {"jit": list(jit), "dynamic-sdk": {"status": "PASS", "observation": row,
                                "production_acceptance": False, "browser_execution": "NOT_RUN"}}


class ThreadWorkload(BrowserWorkload):
    feature = "v0303-dynamic-thread-trial"
    threaded = True
    owner_profile = dict(sdk.OWNER_PROFILE, max_threads_per_process=2, max_contexts=2)
    input_kind = "ISOLATED_NATIVE_BROWSER_THREAD_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_THREAD"

    def __init__(self, inputs):
        super().__init__(inputs)
        self.extra_reports["runtime"] = ("V0303_NATIVE_RUNTIME_REPORT", 128)

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        values = struct.unpack("<16Q", captures["runtime"])
        require(values[:5] == (0x43595852554E5431, 1, 4, 0, 1)
                and values[6] >= 5 and values[11:14] == (1, 0, 0)
                and values[14] >= 1 and values[15] == 0,
                "dynamic worker did not enter, clear TID or retire")
        result["runtime"] = list(values)
        return result


class ChannelWorkload(ThreadWorkload):
    feature = "v0303-dynamic-channel-trial"
    channels = True
    owner_profile = dict(ThreadWorkload.owner_profile, template_generation=int.from_bytes(b"CYXCHAN1", "little"))
    input_kind = "ISOLATED_NATIVE_BROWSER_CHANNEL_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_CHANNEL"

    def __init__(self, inputs):
        super().__init__(inputs)
        self.extra_reports["ipc"] = ("V0303_NATIVE_IPC_REPORT", 144)

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        ipc = struct.unpack("<18Q", captures["ipc"])
        require(ipc == (0x4359584950433031, 3, 1, 2, 2, 3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1),
                "missing dynamic request, reply, SCM_RIGHTS or parked ppoll")
        result["ipc"] = list(ipc)
        return result


class EpollWorkload(ChannelWorkload):
    """Real ld.so, two DSOs and a CLONE_FILES worker using native epoll/OFDs.

    Parking is separately observed. A ready event is never relabelled as a
    blocked wait just because its syscall supplied a nonzero timeout.
    """
    case = "dynamic-epoll"
    epoll = True
    input_kind = "ISOLATED_NATIVE_DYNAMIC_EPOLL_INPUT"
    run_kind = "NATIVE_QEMU_DYNAMIC_EPOLL"

    def __init__(self, inputs):
        super().__init__(inputs)
        self.extra_reports["epoll"] = ("V0303_NATIVE_EPOLL_REPORT", 64)

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        raw = captures.get("epoll")
        require(type(raw) is bytes and len(raw) == 64, "missing protected epoll observation")
        fields = ("magic", "version", "wait_calls", "thread_parked_mask",
                  "thread_terminal_mask", "arena_parked_mask", "terminal_count", "eintr_count")
        row = dict(zip(fields, struct.unpack("<8Q", raw), strict=True))
        require(row["magic"] == 0x43595845504F4C31 and row["version"] == 1
                and row["wait_calls"] == row["terminal_count"] == 4
                and row["thread_terminal_mask"] == 2
                and row["thread_parked_mask"] in (0, 2)
                and row["arena_parked_mask"] == row["eintr_count"] == 0,
                "dynamic worker epoll did not complete four exact, bounded waits")
        result["epoll"] = {"status": "PASS", **row,
                           "worker_parked": bool(row["thread_parked_mask"] & 2),
                           "scope": "actual Thread caller, ONESHOT rearm, 64-bit data and shared FILE OFD",
                           "production_acceptance": False}
        return result


class SegmentedWorkload(BrowserWorkload):
    feature = "v0303-segmented-runtime-trial"
    segmented = True
    pages = V3_PAGES
    resident_pages = V3_RESIDENT_PAGES
    resident_counts = RESIDENT_COUNTS
    input_kind = "ISOLATED_NATIVE_BROWSER_LIBRARIES_V3_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_LIBRARIES_V3"

    def __init__(self, inputs, *, resident_pages=V3_RESIDENT_PAGES):
        super().__init__(inputs)
        require(resident_pages in self.resident_counts, "unsupported resident pressure")
        self.resident_pages = resident_pages
        self.extra_reports["browser-resident"] = ("V0303_BROWSER_RESIDENT_REPORT", 40)

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        result["browser-resident"] = check_resident(captures["browser-resident"], self.resident_pages,
                                                     browser_image=self.browser_image)
        return result


class BrowserImageWorkload(SegmentedWorkload):
    feature = "v0303-browser-image-trial"
    browser_image = True
    pages = BROWSER_IMAGE_PAGES
    paths = IMAGE_PATHS
    resident_counts = IMAGE_RESIDENT_COUNTS
    input_kind = "ISOLATED_NATIVE_BROWSER_LIBRARIES_V4_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_LIBRARIES_V4"

    def __init__(self, inputs, *, resident_pages=3072, large_elf=False):
        super().__init__(inputs, resident_pages=resident_pages)
        self.large_elf = large_elf


class BrowserProfileWorkload(BrowserImageWorkload):
    feature = "v0303-browser-profile"
    browser_profile = True
    input_kind = "ISOLATED_NATIVE_BROWSER_PROFILE_INPUT"
    run_kind = "NATIVE_QEMU_BROWSER_PROFILE"

    def __init__(self, inputs, **options):
        super().__init__(inputs, **options)
        self.extra_reports["browser-vm"] = ("V0303_BROWSER_VM_OBSERVATION", 104)

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        values = struct.unpack("<13Q", captures["browser-vm"])
        magic, pool, virtual, committed, tables, limit, used, anon, file, shared = values[:10]
        reserved, charged, table_pages = values[10:]
        require(magic == 0x43595842564D3031 and virtual == (352 << 30) // PAGE
                and committed == self.pages + struct.unpack_from("<H", self.task_grant(), 26)[0]
                and tables == 123 and committed + tables <= pool
                and 0 < used <= limit == 448 * 1024 and shared > 0
                and (256 << 30) // PAGE <= reserved <= virtual
                and self.resident_pages <= charged <= committed and 5 < table_pages <= tables,
                "browser capacity or randomized shared mapping was not observed")
        result["browser-vm"] = dict(pool_pages=pool, virtual_pages=virtual, committed_limit=committed,
                                    table_limit=tables, metadata_limit=limit, metadata_used=used,
                                    anonymous_choices=anon, file_choices=file, shared_choices=shared,
                                    sampled_virtual_pages=reserved, sampled_committed_pages=charged,
                                    sampled_table_pages=table_pages)
        return result


def verify_capture(work, fixture, native, capture):
    """Recheck the exact signed inputs and binary observations, without rerunning QEMU."""
    prepared = json.loads((fixture / "prepare.json").read_text())
    elf = sdk.decode_elf(native)
    require((elf["kind"], elf["machine"]) == (2, 183), "expected an AArch64 kernel")
    work.validate_inputs(fixture / "catalog", prepared, native)
    work.verify_seed(fixture / "seed.raw", catalog=fixture / "catalog",
                     public_key=fixture / "bootstrap-public.bin")
    root = work.verify_report((capture / "report.bin").read_bytes())
    reports = work.verify_extra(work.read_extra_captures(capture), root)
    run = json.loads((capture / "run.json").read_text())
    require(run["kind"] == work.run_kind and run["feature"] == work.feature and run["status"] == "PASS"
            and run["kernel"]["sha256"] == sha256(native).hexdigest() and run["timeout_seconds"] == 120
            and run["guest_execution"] is True and run["production_acceptance"] is False
            and run["qemu_exit"] == 0 and run["control_plane"] == "off"
            and run["report"] == root and run["native_reports"] == reports
            and run["native_inputs"] == prepared["native_inputs"] and run["seed"] == prepared["genesis"]
            and run["workload_contract"] == prepared["workload_contract"],
            "raw capture is not bound to this fixture and successful standard run")
    return root, reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command", required=True)
    prepare = cmd.add_parser("prepare")
    for name in ("loader", "clang", "rustc", "output"):
        prepare.add_argument("--" + name, type=Path, required=True)
    run = cmd.add_parser("run")
    for name in ("qemu", "qemu-source", "fixture", "kernel", "output"):
        run.add_argument("--" + name, type=Path, required=True)
    recheck = cmd.add_parser("verify-capture", help="verify signed inputs and raw reports without running a guest")
    for name in ("fixture", "kernel", "capture"):
        recheck.add_argument("--" + name, type=Path, required=True)
    for command in (prepare, run, recheck):
        command.add_argument("--segmented", action="store_true")
        command.add_argument("--browser-image", action="store_true")
        command.add_argument("--browser-profile", action="store_true")
        mode = command.add_mutually_exclusive_group()
        mode.add_argument("--threaded", action="store_true")
        mode.add_argument("--channels", action="store_true")
        mode.add_argument("--epoll", action="store_true")
        command.add_argument("--large-elf", action="store_true")
        command.add_argument("--resident-pages", type=int, choices=IMAGE_RESIDENT_COUNTS)
    args = parser.parse_args()
    if (args.threaded or args.channels or args.epoll) and args.segmented:
        parser.error("--threaded, --channels or --epoll selects the V2 two-context fixture")
    if args.large_elf and not args.browser_image:
        parser.error("--large-elf requires --browser-image")
    if args.browser_profile and not args.browser_image:
        parser.error("--browser-profile requires --browser-image")
    if args.browser_image and not args.segmented:
        parser.error("--browser-image requires --segmented")
    if not args.segmented and args.resident_pages is not None:
        parser.error("--resident-pages requires --segmented")

    def workload(inputs):
        if args.epoll:
            return EpollWorkload(inputs)
        if args.channels:
            return ChannelWorkload(inputs)
        if args.threaded:
            return ThreadWorkload(inputs)
        if args.browser_image:
            cls = BrowserProfileWorkload if args.browser_profile else BrowserImageWorkload
            return cls(inputs, resident_pages=args.resident_pages or 3072, large_elf=args.large_elf)
        if args.segmented:
            return SegmentedWorkload(inputs, resident_pages=args.resident_pages or V3_RESIDENT_PAGES)
        return BrowserWorkload(inputs)

    if args.command == "prepare":
        process.prepare(args.output, args.clang, args.rustc, workload=workload({"loader": args.loader}))
        return
    if args.command == "verify-capture":
        work = workload({})
        root, reports = verify_capture(work, args.fixture, args.kernel.read_bytes(), args.capture)
        print(json.dumps({"status": "PASS", "kind": "BROWSER_LIBRARIES_CAPTURE_ORACLE_ONLY",
                          "native_execution_evidence": "NOT_VERIFIED_BY_THIS_RECHECK",
                          "production_authority": False, "report": root, "native_reports": reports}))
        return
    qemu = qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
    work = workload({})
    work.coordination_capture_directory = args.output
    result = process.run(args.qemu, args.kernel, args.fixture, args.output, 120, workload=work)
    require(qemu == qemu_identity(args.qemu_source.resolve(), args.qemu.resolve()), "QEMU changed")
    with (args.output / "qemu-source.json").open("x") as stream:
        json.dump(qemu, stream, indent=2)
    print(json.dumps(dict(status=result["status"], kind=result["kind"], capture=str(args.output))))
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
