"""V2 loader controls and segmented package integrity at the G1 size boundary."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from tests.host.test_chromium_sdk import image
from tools import chromium_runtime_package as package
from tools import chromium_segmented_runtime as segments

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import native_browser_runtime_fixture as fixture


def objects(n):
    libs = ["lib" + str(i) + ".so" for i in range(n - 2)]
    return [("/app/host", image(interp=fixture.LOADER, needed=libs)), (fixture.LOADER, image()),
            *((fixture.LIB + name, image(soname=name, entry=0)) for name in libs)]


class BrowserBundle(unittest.TestCase):
    def test_browser_validation_binds_optional_coordination_export(self):
        # A small bounded ELF with one writable LOAD and one defined object.
        # No QEMU or guest verdict is synthesized by this wiring test.
        name = fixture.sdk.COORDINATION_OVERRUN_SYMBOL.encode()
        kernel = bytearray(1024)
        kernel[:16] = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
        struct.pack_into("<HHIQQQIHHHHHH", kernel, 16,
                         2, 183, 1, 0, 64, 128, 0, 64, 56, 1, 64, 4, 0)
        struct.pack_into("<II6Q", kernel, 64, 1, 6, 512, 0x1000, 0x2000, 144, 144, 8)
        strings = b"\0" + name + b"\0"
        struct.pack_into("<IIQQQQIIQQ", kernel, 128 + 64,
                         0, 1, 3, 0x1000, 512, 144, 0, 0, 8, 0)
        # Section 2 is the string table; section 3 the symbol table.
        struct.pack_into("<IIQQQQIIQQ", kernel, 128 + 2 * 64,
                         0, 3, 0, 0, 384, len(strings), 0, 0, 1, 0)
        struct.pack_into("<IIQQQQIIQQ", kernel, 128 + 3 * 64,
                         0, 2, 0, 0, 448, 48, 2, 1, 8, 24)
        kernel[384:384 + len(strings)] = strings
        struct.pack_into("<IBBHQQ", kernel, 472, 1, 0x11, 0, 1, 0x1000, 144)
        sdk, process = fixture.sdk, fixture.process
        for cls in (fixture.BrowserWorkload, fixture.EpollWorkload):
            with self.subTest(workload=cls.__name__), tempfile.TemporaryDirectory() as directory:
                catalog = Path(directory)
                trial = cls({})
                config, bootstrap, owner, sig = b"unit-config", bytes(32), b"unit-owner", b"unit-signature"
                rows = [{"path": "/unit"}]
                files = {"business-task-services.bin": trial.task_grant(),
                         "native-owner-runtime.bin": owner,
                         "business-task-services.sig": sig, "native-owner-runtime.sig": sig}
                files.update({name: name.encode() for name in (*sdk.OUTPUT_NAMES[:2], *sdk.OWNER_OUTPUT_NAMES)})
                for filename, value in files.items():
                    (catalog / filename).write_bytes(value)
                elf = bytes(kernel) + b"".join(files.values())
                prepared = {"kind": trial.input_kind, "feature": trial.feature,
                            "production_authority": False, "guest_execution": False,
                            "source_sha256": {str(p.relative_to(sdk.ROOT)): "unit"
                                for p in (*trial.extra_sources, trial.source, Path(process.__file__).resolve())},
                            "native_inputs": {"objects": []}}
                with mock.patch.object(process, "identity", return_value={"sha256": "unit"}), \
                     mock.patch.object(sdk, "authenticated_catalog", return_value=(config, bootstrap)), \
                     mock.patch.object(sdk.native_owner, "encode_manifest", return_value=owner), \
                     mock.patch.object(sdk, "verify_signature"), \
                     mock.patch.object(trial, "verify_catalog", return_value=(rows, bytes(fixture.PAGE))), \
                     mock.patch.object(sdk, "verify_file_inputs"):
                    with self.assertRaisesRegex(ValueError, "object receipt changed"):
                        trial.validate_inputs(catalog, prepared, elf)
                    self.assertNotIn(sdk.COORDINATION_OVERRUN_NAME, trial.extra_reports)
                    self.assertIsNone(trial.coordination_location)
                    prepared["native_inputs"]["objects"] = rows
                    trial.validate_inputs(catalog, prepared, elf)
                self.assertEqual(trial.coordination_elf_sha256, sha256(elf).hexdigest())
                self.assertEqual(trial.coordination_location, {"va": 0x1000, "pa": 0x2000, "size": 144})
                self.assertEqual(trial.extra_reports[sdk.COORDINATION_OVERRUN_NAME],
                                 (sdk.COORDINATION_OVERRUN_SYMBOL, 144))
                self.assertIn(sdk.COORDINATION_OVERRUN_NAME, trial.optional_observation_reports)
                self.assertIn(sdk.COORDINATION_OVERRUN_NAME, trial.failure_only_observation_reports)

    def test_signed_inputs_have_disjoint_ordinals_and_alias_free_geometry(self):
        for count in range(3, 7):
            manifest, data, table = fixture.assemble(objects(count), bytes([7]) * 32)
            self.assertEqual(len(manifest), 128 + count * 160)
            self.assertEqual(manifest[:8], b"CYXDSDK2")
            self.assertEqual(manifest[32:64], sha256(data).digest())
            self.assertEqual(struct.unpack_from("<4I", manifest, 64), (count, 4096, 2048, 64))
            for i, row in enumerate(table):
                self.assertEqual(manifest[128 + i * 160], min(3, i + 1))
                self.assertGreaterEqual(row["base"], 336 << 30)
                self.assertLessEqual(row["base"] + row["span"], 352 << 30)
                if i:
                    self.assertLessEqual(table[i-1]["base"] + table[i-1]["span"] + 65536, row["base"])

    def test_v3_requires_real_present_pages_before_and_after_jit(self):
        words = [0x4359585245533031, 1, 2104, 2048, 2048]
        pack = lambda values: struct.pack("<5Q", *values)
        self.assertEqual(fixture.check_resident(pack(words), 2048)["sampled_private_pages"], 2104)
        for index, value in ((0, 0), (1, 2), (2, 2048), (2, 2305), (3, 2047), (4, 0)):
            bad = words.copy()
            bad[index] = value
            with self.assertRaises(ValueError):
                fixture.check_resident(pack(bad), 2048)
        with self.assertRaises(ValueError):
            fixture.check_resident(pack(words)[:-1], 2048)
        with self.assertRaises(ValueError):
            fixture.check_resident(pack(words), 32)

    def test_v3_signs_real_cross_file_bytes_and_preserves_v2_limits(self):
        values = objects(4)
        size = fixture.sdk.MAX_CONTAINER_BYTES
        loader, raw = values[1]
        values[1] = (loader, raw + b"L" * (fixture.PAGE + 3))
        label = bytes([7]) * 32
        manifest, data, rows = fixture.assemble(values, label, segmented=True)
        self.assertEqual(manifest[:8], b"CYXDSDK3")
        self.assertEqual(struct.unpack_from("<I", manifest, 8)[0], 3)
        self.assertEqual(struct.unpack_from("<I", manifest, 72)[0], 2304)
        self.assertEqual(manifest[32:64], sha256(data).digest())
        self.assertEqual(fixture.part_count(data), 2)
        self.assertEqual(rows[1]["offset"], size - fixture.PAGE)
        self.assertGreater(rows[1]["bytes"], fixture.PAGE)
        end = rows[1]["offset"] + rows[1]["bytes"]
        self.assertEqual(data[size - fixture.PAGE:end], values[1][1])
        self.assertEqual(manifest[336:368], sha256(values[1][1]).digest())
        name, library = values[-1]
        values[-1] = name, library + bytes(size)
        self.assertGreater(len(values[-1][1]), size)
        with self.assertRaises(ValueError):
            fixture.assemble(values, label)
        with self.assertRaises(ValueError):
            fixture.assemble(values, label, segmented=True, pages=2305)
        _, data, rows = fixture.assemble(values, label, segmented=True)
        self.assertEqual(fixture.part_count(data), 3)
        start = rows[-1]["offset"]
        self.assertEqual(data[start:start + len(values[-1][1])], values[-1][1])

    def test_v4_full_descriptor_table_and_long_elf_keep_old_profiles_small(self):
        label = bytes([7]) * 32
        values = objects(8)
        path, app = values[0]
        boundary = fixture.sdk.MAX_CONTAINER_BYTES
        values[0] = path, app.ljust(boundary - 8, b"\0") + b"two-real-extents"
        manifest, blob, rows = fixture.assemble(values, label, segmented=True, browser_image=True)
        self.assertEqual(manifest[:8], b"CYXDSDK4")
        self.assertEqual(struct.unpack_from("<4I", manifest, 64), (8, 4096, 3584, 128))
        self.assertEqual(manifest[176:208], sha256(values[0][1]).digest())
        self.assertEqual(blob[boundary - 8:boundary + 8], b"two-real-extents")
        self.assertEqual(rows[0]["bytes"], boundary + 8)
        self.assertEqual(rows[7]["path"], fixture.LIB + "lib5.so")
        for invalid in ({"fds": 129}, {"pages": 3585}):
            with self.assertRaises(ValueError):
                fixture.assemble(values, label, segmented=True, browser_image=True, **invalid)
        with self.assertRaises(ValueError):
            fixture.assemble(objects(9), label, segmented=True, browser_image=True)
        with self.assertRaises(ValueError):
            fixture.assemble(values, label, segmented=True)
        with self.assertRaises(ValueError):
            fixture.assemble(objects(4), label, segmented=True, fds=65)
        with self.assertRaises(ValueError):
            fixture.assemble(objects(4), label, browser_image=True)

    def test_only_v4_accepts_the_pinned_nested_content_shell_entrypoint(self):
        label = bytes([7]) * 32
        target = "/app/out/CyxiaOSArm64/content_shell"
        values = objects(4)
        values[0] = target, values[0][1]
        _, _, rows = fixture.assemble(values, label, segmented=True, browser_image=True)
        self.assertEqual(rows[0]["path"], target)
        for bad in (target + "/child", "/app/out/../content_shell", "/app/out/unpinned/content_shell"):
            with self.assertRaises(ValueError):
                fixture.assemble([(bad, values[0][1]), *values[1:]], label, segmented=True, browser_image=True)
        with self.assertRaises(ValueError):
            fixture.assemble(values, label, segmented=True)

    def test_v4_disallows_weaker_receipts_and_stale_v3_pressure(self):
        work = fixture.BrowserImageWorkload({}, resident_pages=3072)
        self.assertEqual(work.feature, "v0303-browser-image-trial")
        self.assertEqual(struct.unpack_from("<I", work.task_grant(), 28)[0], 3584)
        work.rows = fixture.assemble(objects(8), bytes([7]) * 32, segmented=True, browser_image=True)[2]
        app, loader = (r["base"] + r["entry"] for r in work.rows[:2])
        row = bytearray(fixture.sdk.REPORT_BYTES)
        struct.pack_into("<13Q", row, 0, fixture.sdk.REPORT_MAGIC, 1, 4, loader, loader, app, 1,
                         255, 255, 255, 100, 8, len(fixture.STDOUT))
        row[256:256 + len(fixture.STDOUT)] = fixture.STDOUT
        captures = {"dynamic-sdk": bytes(row),
                    "browser-resident": struct.pack("<5Q", 0x4359585245533031, 1, 3150, 3072, 3072),
                    "jit": struct.pack("<16Q", 0x4359584A49543131, 1, 2, 2, 2, 2, 4, 8, 4, 4, 2, 0, 16, 0, 0, 1)}
        protected = {"status": "PASS", "state": 4}
        self.assertEqual(work.verify_extra(captures, protected)["dynamic-sdk"]["status"], "PASS")
        legacy = struct.pack("<16Q", 0x4359584A49543131, 1, 2, 2, 1, 1, 2, 4, 4, 4, 2, 0, 10, 0, 0, 1)
        with self.assertRaises(ValueError):
            work.verify_extra({**captures, "jit": legacy}, protected)
        for index in (7, 8, 9):
            bad = bytearray(row)
            struct.pack_into("<Q", bad, 8 * index, 15)
            with self.assertRaises(ValueError):
                work.verify_extra({**captures, "dynamic-sdk": bytes(bad)}, protected)
        with self.assertRaises(ValueError):
            fixture.SegmentedWorkload({}, resident_pages=3072)
        with self.assertRaises(ValueError):
            fixture.check_resident(captures["browser-resident"], 3072)

    def test_reject_unsupported_envelopes_missing_dependencies_and_overlaps(self):
        original = objects(4)
        for bad in [objects(2), objects(7), original[:-1], original + [original[-1]],
                    [("/app/..", original[0][1]), *original[1:]],
                    [*original[:2], (fixture.LIB + "lib0.so", image(soname="wrong")), original[3]],
                    [*original[:-1], (original[-1][0], original[-1][1] + bytes(segments.EXTENT))]]:
            with self.assertRaises(ValueError):
                fixture.assemble(bad, bytes([7]) * 32)
        for kwargs in [{"fds": 65}, {"fds": 3}, {"pages": 2049}, {"pages": 3}, {"generation": 0}]:
            with self.assertRaises(ValueError):
                fixture.assemble(original, bytes([7]) * 32, **kwargs)

    def test_manifest_and_jit_report_must_agree_with_real_output_and_cleanup(self):
        work = fixture.BrowserWorkload({})
        work.rows = fixture.assemble(objects(4), bytes([7]) * 32)[2]
        row = bytearray(fixture.sdk.REPORT_BYTES)
        app, ld = (v["base"] + v["entry"] for v in work.rows[:2])
        struct.pack_into("<13Q", row, 0, fixture.sdk.REPORT_MAGIC, 1, 4, ld, ld, app, 1,
                         15, 15, 15, 100, 8, len(fixture.STDOUT))
        row[256:256 + len(fixture.STDOUT)] = fixture.STDOUT
        jit = struct.pack("<16Q", 0x4359584A49543131, 1, 2, 2, 1, 1, 2, 4, 4, 4, 2, 0, 10, 0, 0, 1)
        captures = {"dynamic-sdk": bytes(row), "jit": jit}
        protected = {"status": "PASS", "state": 4}
        self.assertEqual(work.verify_extra(captures, protected)["dynamic-sdk"]["status"], "PASS")
        thread = fixture.ThreadWorkload({})
        thread.rows = work.rows
        self.assertEqual(thread.owner_profile["max_contexts"], 2)
        self.assertEqual(thread.owner_profile["max_processes"], 1)
        calls = [0x43595852554E5431, 1, 4, 0, 1, 0, 5, 1, 1, 0, 0, 1, 0, 0, 1, 0]
        joined = {**captures, "runtime": struct.pack("<16Q", *calls)}
        self.assertEqual(thread.verify_extra(joined, protected)["runtime"], calls)
        channels = fixture.ChannelWorkload({})
        channels.rows = work.rows
        self.assertNotEqual(thread.owner_profile, channels.owner_profile)
        ipc = [0x4359584950433031, 3, 1, 2, 2, 3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1]
        observed = {**joined, "ipc": struct.pack("<18Q", *ipc)}
        self.assertEqual(channels.verify_extra(observed, protected)["ipc"], ipc)
        epoll = fixture.EpollWorkload({})
        epoll.rows = work.rows
        words = [0x43595845504F4C31, 1, 4, 2, 2, 0, 4, 0]
        dynamic = {**observed, "epoll": struct.pack("<8Q", *words)}
        self.assertTrue(epoll.verify_extra(dynamic, protected)["epoll"]["worker_parked"])
        ready = words.copy()
        ready[3] = 0
        self.assertFalse(epoll.verify_extra({**observed, "epoll": struct.pack("<8Q", *ready)},
                                           protected)["epoll"]["worker_parked"])
        for index in range(8):
            bad = words.copy()
            bad[index] ^= 1
            with self.subTest(epoll_field=index), self.assertRaises(ValueError):
                epoll.verify_extra({**observed, "epoll": struct.pack("<8Q", *bad)}, protected)
        for raw in (None, dynamic["epoll"][:-1]):
            with self.assertRaises(ValueError):
                epoll.verify_extra({**observed, "epoll": raw}, protected)
        for index in range(len(ipc)):
            bad = bytearray(observed["ipc"])
            bad[8 * index] ^= 1
            with self.assertRaises(ValueError):
                channels.verify_extra({**joined, "ipc": bytes(bad)}, protected)
        for index in (0, 1, 2, 3, 4, 6, 11, 12, 13, 14, 15):
            bad = bytearray(joined["runtime"])
            bad[8 * index] ^= 1
            with self.assertRaises(ValueError):
                thread.verify_extra({**captures, "runtime": bytes(bad)}, protected)
        for name, offsets in (("dynamic-sdk", (2, 3, 7, 8, 9, 14, 15, 16, 17, 18, 19, 32)),
                              ("jit", range(16))):
            for index in offsets:
                bad = bytearray(captures[name])
                bad[8 * index] ^= 1
                with self.assertRaises(ValueError):
                    work.verify_extra({**captures, name: bytes(bad)}, protected)


class SegmentedPackage(unittest.TestCase):
    def test_reassembles_and_rejects_swapped_truncated_or_replaced_extents(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            app, runtime, source, staged = [base / name for name in ("app", "sys", "package", "parts")]
            app.mkdir()
            (runtime / "lib").mkdir(parents=True)
            (runtime / "lib/ld-linux-aarch64.so.1").write_bytes(image())
            main = app / "main"
            main.write_bytes(image(interp=fixture.LOADER) + bytes(segments.EXTENT))
            main.chmod(0o755)
            graph = package.package(app, runtime, source, "/app/main")
            digest = graph["closure_sha256"]
            stats = segments.stage(source, digest, staged)
            self.assertEqual(stats["max_extents"], 2)
            self.assertFalse(stats["guest_execution"])
            index = staged / "extents.json"
            data = json.loads(index.read_bytes())
            parts = data["files"]["/app/main"]["extents"]
            with self.assertRaises(ValueError):
                segments.stage(source, digest, staged)
            parts.reverse()
            index.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                segments.verify(staged, source, digest)
            parts.reverse()
            index.write_text(json.dumps(data))
            last = staged / parts[-1]
            original = last.read_bytes()
            for replacement in (original[1:], b"x" * len(original)):
                last.write_bytes(replacement)
                with self.assertRaises(ValueError):
                    segments.verify(staged, source, digest)
            last.unlink()
            last.symlink_to(main)
            with self.assertRaises(ValueError):
                segments.verify(staged, source, digest)


if __name__ == "__main__":
    unittest.main()
