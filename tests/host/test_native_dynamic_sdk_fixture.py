"""Public-signed dynamic SDK inputs and independent guest-result rejection tests."""

from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import native_dynamic_sdk_fixture as fixture
from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
from verify_ed25519 import signature as verify_signature


def catalog(directory, generation=1):
    path = Path(directory)
    config = bytearray(unsigned_bytes())
    struct.pack_into("<Q", config, 40, generation)
    config = bytes(config)
    config += sign_scratch_fixture(path, LABEL + config)
    (path / "offline-config.bin").write_bytes(config)
    (path / "offline-ed25519-pubkey.bin").write_bytes(fixture.PUBLIC_KEY)
    (path / "linux-process.elf").write_bytes(bootstrap())
    (path / "linux-process.sig").write_bytes(sign_scratch_fixture(
        path, fixture.LINUX_LABEL + sha256(config).digest() + sha256(bootstrap()).digest()))
    return path


def bootstrap():
    raw = bytearray(4100)
    raw[:16] = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 4096, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<II6Q", raw, 64, 1, 5, 4096, 4096, 4096, 4, 4, 4096)
    raw[4096:] = bytes.fromhex("c0035fd6")
    return bytes(raw)


def manifest():
    return fixture.encode_manifest(bytes.fromhex("45" * 32),
                                   bootstrap_digest=sha256(bootstrap()).digest(), generation=3)


def observation():
    return {
        "bundle_generation": 3,
        "phase": 4,
        "first_pc": fixture.COMPONENTS[1]["load_bias"] + fixture.COMPONENTS[1]["entry"],
        "loader_entry": fixture.COMPONENTS[1]["load_bias"] + fixture.COMPONENTS[1]["entry"],
        "app_entry": fixture.COMPONENTS[0]["load_bias"] + fixture.COMPONENTS[0]["entry"],
        "verified_mask": 7,
        "file_read_mask": 7,
        "mapped_mask": 7,
        "read_calls": 30,
        "map_calls": 8,
        "stdout_hex": b"cyxiaos-sdk:7\n".hex(),
        "stderr_hex": "",
        "stdout_overflow": 0,
        "exit_code": 0,
        "live_fds": 0,
        "live_leases": 0,
        "live_vm_pages": 0,
        "reservations": 0,
        "pending": 0,
    }


def raw_report():
    row = observation()
    row.update(magic=fixture.REPORT_MAGIC, version=1, stdout_len=len(fixture.EXPECTED_STDOUT),
               stderr_len=0, failure_stage=0, errno=0, last_syscall=94)
    words = [row[name] for name in fixture.REPORT_FIELDS] + [0] * 72
    raw = bytearray(struct.pack("<96Q", *words))
    raw[256:256 + len(fixture.EXPECTED_STDOUT)] = fixture.EXPECTED_STDOUT
    return bytes(raw)


def file_custody_report():
    # A diagnostic can contain an unfinished READ and sticky errno. It must
    # never replace the protected SDK or physical-retirement verdict.
    return struct.pack("<16Q", 0x43595846494C4531, 1, 2, 1, 1, 256, 7,
                       1, 7, 0, 1, (1 << 64) - 11, 9, 8, 7, 6)


class NativeDynamicSdkFixtureTests(unittest.TestCase):
    def test_owner_budget_is_the_approved_slow_runner_pacing_candidate(self):
        # F02-L14 candidate B: give the dynamic FILE owner room for ~52
        # reads/window while retaining 60 ms of the 90 ms window for its peer.
        # The native file-owner admission bound is 2 ms .. 90 ms - 2 ms.
        self.assertEqual(fixture.OWNER_BUDGET_NS, 30_000_000)
        self.assertGreater(fixture.OWNER_BUDGET_NS, 2_000_000)
        self.assertLessEqual(fixture.OWNER_BUDGET_NS, 90_000_000 - 2_000_000)
        self.assertEqual(90_000_000 - fixture.OWNER_BUDGET_NS, 60_000_000)

    def test_manifest_has_exact_offsets_paths_and_finite_geometry(self):
        raw = manifest()
        self.assertEqual(len(raw), 608)
        self.assertEqual(raw[:8], b"CYXDSDK1")
        self.assertEqual(struct.unpack_from("<IIQQ", raw, 8), (1, 608, 3, 1933312))
        self.assertEqual(struct.unpack_from("<6I", raw, 64), (3, 4096, 1024, 16, 256, 256))
        row = fixture.decode_manifest(raw)
        self.assertEqual([r["offset"] for r in row["components"]], [0, 8192, 212992])
        self.assertEqual([r["window_bytes"] for r in row["components"]], [200704, 270336, 1830912])
        self.assertEqual([r["path"] for r in row["components"]],
                         ["/app/sdk-probe", "/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/libc.so.6"])
        self.assertEqual(row["container_bytes"], 1933312)

    def test_public_signature_binds_policy_and_raw_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = catalog(temporary)
            raw = manifest()
            signature = fixture.sign_manifest(path, raw)
            config = (path / "offline-config.bin").read_bytes()
            message = b"CYXIA-DYNAMIC-SDK-BUNDLE-V1\0" + sha256(config).digest() + raw
            verify_signature(fixture.PUBLIC_KEY, message, signature)
            self.assertEqual(fixture.verify_manifest_signature(path, raw, signature)["generation"], 3)
            with self.assertRaises(ValueError):
                verify_signature(fixture.PUBLIC_KEY, fixture.SIGNATURE_LABEL + sha256(config).digest()
                                 + sha256(raw).digest(), signature)
            for index in (16, 32, 128 + 24, 128 + 48):
                changed = bytearray(raw)
                changed[index] ^= 1
                with self.subTest(index=index), self.assertRaises(ValueError):
                    fixture.verify_manifest_signature(path, bytes(changed), signature)
            changed = bytearray(signature)
            changed[0] ^= 1
            with self.assertRaises(ValueError):
                fixture.verify_manifest_signature(path, raw, bytes(changed))
            catalog(temporary, generation=2)
            with self.assertRaises(ValueError):
                fixture.verify_manifest_signature(path, raw, signature)

    def test_manifest_cannot_substitute_another_signed_bootstrap(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = catalog(temporary)
            raw = manifest()
            signature = fixture.sign_manifest(path, raw)
            changed = bytearray(bootstrap())
            changed[-1] ^= 1
            (path / "linux-process.elf").write_bytes(changed)
            with self.assertRaises(ValueError):
                fixture.verify_manifest_signature(path, raw, signature)
            config = (path / "offline-config.bin").read_bytes()
            (path / "linux-process.sig").write_bytes(sign_scratch_fixture(path,
                fixture.LINUX_LABEL + sha256(config).digest() + sha256(changed).digest()))
            with self.assertRaises(ValueError):
                fixture.sign_manifest(path, raw)

    def test_cpu2_linux_file_grant_has_its_own_wire_domain_and_exact_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = catalog(temporary)
            config = (path / "offline-config.bin").read_bytes()
            owner = bootstrap()
            grant, owner_message, client, message = fixture.file_grants(config, bootstrap(), owner)
            self.assertEqual(len(client), 64)
            self.assertEqual(client[:8], b"CYXFCL04")
            self.assertEqual(struct.unpack_from("<IBBH4Q", client, 24), (1, 1, 2, 183, 1, 1, 2, 1))
            binding = sha256(config).digest() + sha256(bootstrap()).digest() + sha256(owner).digest()
            self.assertEqual(message, b"CYX/DYNAMIC-SDK-FILE-CLIENT/v1" + binding + client)
            (path / "file-owner.elf").write_bytes(owner)
            (path / "file-owner.bin").write_bytes(grant)
            (path / "file-owner.sig").write_bytes(sign_scratch_fixture(path, owner_message))
            (path / "file-client.bin").write_bytes(client)
            signature = sign_scratch_fixture(path, message)
            (path / "file-client.sig").write_bytes(signature)
            self.assertEqual(fixture.verify_file_inputs(path)["client_cpu"], 2)
            with self.assertRaises(ValueError):
                verify_signature(fixture.PUBLIC_KEY, b"CYX/STARTUP-FILE-CLIENT/v1" + binding + client, signature)
            for name, at, fmt, value in (("old magic", 7, "<B", ord("1")), ("old cpu", 29, "<B", 3),
                    ("old ABI3", 30, "<H", 3), ("foreign inode", 24, "<I", 2), ("foreign principal", 48, "<Q", 1)):
                changed = bytearray(client)
                struct.pack_into(fmt, changed, at, value)
                (path / "file-client.bin").write_bytes(changed)
                (path / "file-client.sig").write_bytes(sign_scratch_fixture(path,
                    fixture.DYNAMIC_FILE_LABEL + binding + bytes(changed)))
                with self.subTest(name=name), self.assertRaises(ValueError):
                    fixture.verify_file_inputs(path)

    def test_manifest_rejects_unknown_path_overlap_overscope_and_unbound(self):
        mutations = [
            ("header reserved", 120, "<Q", 1),
            ("zero generation", 16, "<Q", 0),
            ("unknown version", 8, "<I", 2),
            ("unbounded pages", 72, "<I", 0xFFFFFFFF),
            ("fd excess", 76, "<I", 17),
            ("read excess", 80, "<I", 257),
            ("stdout excess", 84, "<I", 257),
            ("component alias", 288 + 8, "<Q", 0),
            ("runtime layout widening", 128 + 40, "<Q", 0x1000000),
            ("unknown role", 128, "<B", 4),
            ("nonzero flags", 128 + 2, "<H", 1),
            ("record reserved", 128 + 144, "<Q", 1),
            ("different path", 128 + 80, "<B", ord("x")),
        ]
        for name, at, fmt, value in mutations:
            changed = bytearray(manifest())
            struct.pack_into(fmt, changed, at, value)
            with self.subTest(name=name), self.assertRaises(ValueError):
                fixture.decode_manifest(bytes(changed))
        for raw in (manifest()[:-1], manifest() + b"\0"):
            with self.assertRaises(ValueError):
                fixture.decode_manifest(raw)
        with self.assertRaises(ValueError):
            fixture.encode_manifest(bytes(32), bootstrap_digest=sha256(bootstrap()).digest(), generation=1)

    def test_untrusted_materialization_cannot_create_signed_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = catalog(temporary)
            bad = path / "bad.elf"
            bad.write_bytes(b"not the fixed application")
            with self.assertRaises(ValueError):
                fixture.prepare(path, {name: bad for name in ("image", "loader", "libc")}, generation=1)
            for name in fixture.OUTPUT_NAMES:
                self.assertFalse((path / name).exists())

    def test_digest_and_signed_manifest_do_not_authorize_changed_container(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = catalog(temporary)
            raw = manifest()
            signed = fixture.sign_manifest(path, raw)
            with self.assertRaises(ValueError):
                fixture.verify_bundle(path, raw, signed, bytes(1933312))

    def test_oracle_requires_real_output_interpreter_and_full_retirement(self):
        result = fixture.verify_execution(observation(), manifest())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["stdout_sha256"], sha256(b"cyxiaos-sdk:7\n").hexdigest())
        self.assertEqual(result["browser_execution"], "NOT_RUN")
        self.assertFalse(result["production_acceptance"])
        changes = {
            "bundle_generation": 2, "phase": 3, "first_pc": observation()["app_entry"],
            "loader_entry": observation()["app_entry"], "verified_mask": 3,
            "app_entry": 0, "file_read_mask": 3, "mapped_mask": 3,
            "read_calls": 0, "map_calls": 0,
            "stdout_hex": b"cyxiaos-sdk:0\n".hex(), "stderr_hex": "6661696c",
            "stdout_overflow": 1, "exit_code": 1,
            "live_fds": 1, "live_leases": 1, "live_vm_pages": 1,
            "reservations": 1, "pending": 1,
        }
        for name, value in changes.items():
            with self.subTest(field=name), self.assertRaises(ValueError):
                fixture.verify_execution({**observation(), name: value}, manifest())
        for name in observation():
            incomplete = observation()
            del incomplete[name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                fixture.verify_execution(incomplete, manifest())
        for stdout in ("cyxiaos-sdk:7\n", b"cyxiaos-sdk:7\n", "", True):
            with self.subTest(stdout=stdout), self.assertRaises(ValueError):
                fixture.verify_execution({**observation(), "stdout_hex": stdout}, manifest())

    def test_raw_report_requires_captured_bytes_exact_extents_and_retired_root(self):
        decoded = fixture.decode_report(raw_report())
        for name, expected in observation().items():
            self.assertEqual(decoded[name], expected)
        workload = fixture.DynamicWorkload({})
        captured = {"dynamic-sdk": raw_report()}
        with self.assertRaises(ValueError):
            workload.verify_extra(captured, {"status": "PASS", "state": 4})
        workload.manifest = manifest()
        self.assertEqual(workload.verify_extra(captured, {"status": "PASS", "state": 4})
                         ["dynamic-sdk"]["stdout_bytes"], len(fixture.EXPECTED_STDOUT))
        for root in ({"status": "PASS", "state": 3}, {"status": "FAIL", "state": 4}):
            with self.assertRaises(ValueError):
                workload.verify_extra(captured, root)
        for name, at, value in (("magic", 0, 0), ("version", 8, 2),
                                ("stdout overrun", 12 * 8, 257), ("stderr overrun", 13 * 8, 257),
                                ("reserved", 31 * 8, 1)):
            changed = bytearray(raw_report())
            struct.pack_into("<Q", changed, at, value)
            with self.subTest(name=name), self.assertRaises(ValueError):
                fixture.decode_report(bytes(changed))
        for offset in (256 + len(fixture.EXPECTED_STDOUT), 512):
            changed = bytearray(raw_report())
            changed[offset] = 1
            with self.assertRaises(ValueError):
                fixture.decode_report(bytes(changed))
        for offset in (21 * 8, 22 * 8):
            changed = bytearray(raw_report())
            struct.pack_into("<Q", changed, offset, 1)
            with self.assertRaises(ValueError):
                workload.verify_extra({"dynamic-sdk": bytes(changed)}, {"status": "PASS", "state": 4})
        with self.assertRaises(ValueError):
            fixture.decode_report(raw_report()[:-1])

    def test_file_custody_capture_is_optional_and_cannot_change_the_verdict(self):
        workload = fixture.DynamicWorkload({})
        workload.manifest = manifest()
        self.assertEqual(workload.extra_reports["dynamic-file-custody"],
                         ("V0303_DYNAMIC_FILE_CUSTODY", 128))
        self.assertEqual(workload.optional_observation_reports,
                         {"dynamic-file-custody", "dynamic-worker-observation", "resident-fence-observation",
                          "unmap-preflight-observation", "file-worker-observation", "business-retired",
                          "file-owner-evidence", "file-read-custody", "file-owner-budget", "file-owner-windows",
                          "cpu1-worker-observation", "application-observation", "application-cpu-observation",
                          fixture.COORDINATION_OVERRUN_NAME})
        self.assertIn(fixture.COORDINATION_OVERRUN_NAME, workload.failure_only_observation_reports)
        self.assertNotIn(fixture.COORDINATION_OVERRUN_NAME, workload.extra_reports)
        protected = {"status": "PASS", "state": 4}
        required = {"dynamic-sdk": raw_report()}
        expected = workload.verify_extra(required, protected)
        for name, size in (("application-observation", 1280), ("application-cpu-observation", 192)):
            for diagnostic in (bytes(size), b"malformed"):
                captures = {**required, name: diagnostic}
                self.assertEqual(workload.verify_extra(captures, protected), expected)
                self.assertFalse(workload.observations(captures)[name]["authoritative"])
        for diagnostic in (file_custody_report(), b"malformed", bytes(128)):
            captures = {**required, "dynamic-file-custody": diagnostic}
            self.assertEqual(workload.verify_extra(captures, protected), expected)
            observed = workload.observations(captures)
            self.assertFalse(observed["dynamic-file-custody"]["authoritative"])
            with self.assertRaises(ValueError):
                workload.verify_extra(captures, {"status": "PASS", "state": 3})
            with self.assertRaises(ValueError):
                workload.verify_extra({**captures, "dynamic-sdk": bytes(768)}, protected)
        for captures in ({"dynamic-file-custody": file_custody_report()},
                         {**required, "unregistered": bytes(128)}):
            with self.assertRaises(ValueError):
                workload.verify_extra(captures, protected)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "native-dynamic-sdk.bin").write_bytes(raw_report())
            self.assertEqual(workload.read_extra_captures(directory), required)
            (directory / "native-dynamic-file-custody.bin").write_bytes(file_custody_report())
            self.assertEqual(set(workload.read_extra_captures(directory)),
                             {"dynamic-sdk", "dynamic-file-custody"})
            (directory / "native-dynamic-sdk.bin").unlink()
            with self.assertRaises(OSError):
                workload.read_extra_captures(directory)

    def test_file_custody_decoder_preserves_bounded_non_authoritative_progress(self):
        row = fixture.decode_file_custody_report(file_custody_report())
        self.assertFalse(row["authoritative"])
        self.assertTrue(row["recorded"])
        self.assertTrue(row["snapshot_may_straddle_turns"])
        self.assertEqual((row["phase"], row["command"], row["pins"], row["mappings"]), (1, 2, 1, 1))
        self.assertEqual((row["phase_name"], row["command_name"]), ("queued", "read"))
        self.assertEqual((row["verified_bytes"], row["read_id"], row["fetching"], row["job_id"]),
                         (256, 7, 1, 7))
        self.assertEqual((row["issued"], row["admitted"], row["completed"], row["client_acks"]),
                         (9, 8, 7, 6))
        self.assertEqual(row["last_error"], -11)
        self.assertFalse(fixture.decode_file_custody_report(bytes(128))["recorded"])
        for raw in (file_custody_report()[:-1], file_custody_report() + b"\0",
                    b"\1" + file_custody_report()[1:]):
            with self.assertRaises(ValueError):
                fixture.decode_file_custody_report(raw)
        workload = fixture.DynamicWorkload({})
        observed = workload.observations({"dynamic-file-custody": file_custody_report()})
        self.assertIn("decode_error", observed["dynamic-sdk"])
        self.assertEqual(observed["dynamic-file-custody"]["last_error"], -11)
        self.assertIn("decode_error", workload.observations({})["dynamic-file-custody"])

    def test_seed_serialization_is_finite_read_only_and_refuses_existing_objects(self):
        # Serialization alone is not authority. The public entry points first
        # verify the independent config, FILE grant and fixed ELF manifest.
        config = unsigned_bytes()
        blocks = fixture.genesis._genesis_blocks(config, root_owner=(2, 1))
        data = (b"mounted-input" * (fixture.CONTAINER_BYTES // 13 + 1))[:fixture.CONTAINER_BYTES]
        pages = fixture._seed_pages(blocks, data, (2, 1))
        inode = pages[fixture.genesis.INODE_START][256:512]
        self.assertEqual(struct.unpack_from("<H", inode, 4)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", inode, 16)[0], len(data))
        self.assertEqual(struct.unpack_from("<II", inode, 52), (4270, 472))
        acl = pages[fixture.genesis.ACL][64:128]
        self.assertEqual(struct.unpack_from("<QQIIQ", acl, 16), (2, 1, 1 << 8, 0, 1))
        actual = b"".join(pages[4270 + index] for index in range(472))
        self.assertEqual(actual, data)
        self.assertEqual(pages[fixture.genesis.ROOT][16:34], b"sdk-runtime.bundle")
        for corrupt in ({**blocks, 4270: bytes(4096)}, pages):
            with self.assertRaises(ValueError):
                fixture._seed_pages(corrupt, data, (2, 1))
        with self.assertRaises(ValueError):
            fixture._seed_pages(blocks, data[:-1], (2, 1))
        with self.assertRaises(ValueError):
            fixture._seed_pages(blocks, data, (1, 1))
        self.assertEqual(struct.unpack_from("<I", fixture.task_grant(), 28)[0], 1024)


if __name__ == "__main__":
    unittest.main()
