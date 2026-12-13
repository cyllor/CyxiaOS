import io
import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError

from tools import chromium_runtime_closure as elf
from tools import chromium_sdk as sdk
from tools import chromium_debian_runtime as debian
from tools import chromium_cxx as cxx


def image(*, machine=183, needed=(), interp=None, soname=None, runpath=None,
          versions=(), definitions=(), entry=256, permissions=5):
    raw = bytearray(4096)
    strings = bytearray(b"\0")

    def add(value):
        offset = len(strings)
        strings.extend(value.encode() + b"\0")
        return offset

    tags = [(1, add(name)) for name in needed]
    if soname:
        tags.append((14, add(soname)))
    if runpath is not None:
        tags.append((29, add(runpath)))
    if versions:
        name, requested = versions
        struct.pack_into("<HHIII", raw, 2048, 1, len(requested), add(name), 16, 0)
        for i, name in enumerate(requested):
            struct.pack_into("<IHHII", raw, 2064 + 16 * i, 0, 0, 2 + i, add(name),
                             0 if i == len(requested) - 1 else 16)
        tags.extend([(0x6FFFFFFE, 2048), (0x6FFFFFFF, 1)])
    if definitions:
        for i, name in enumerate(definitions):
            at = 3072 + i * 32
            struct.pack_into("<HHHHIII", raw, at, 1, 0, i + 1, 1, 0, 20,
                             0 if i == len(definitions) - 1 else 32)
            struct.pack_into("<II", raw, at + 20, add(name), 0)
        tags.extend([(0x6FFFFFFC, 3072), (0x6FFFFFFD, len(definitions))])
    tags.extend([(5, 512), (10, len(strings)), (0, 0)])
    raw[512:512 + len(strings)] = strings
    for i, pair in enumerate(tags):
        struct.pack_into("<qQ", raw, 1024 + 16 * i, *pair)
    headers = [(1, permissions, 0, 0, 0, len(raw), len(raw), 4096),
               (2, 4, 1024, 1024, 0, len(tags) * 16, len(tags) * 16, 8)]
    if interp is not None:
        encoded = interp.encode() + b"\0"
        raw[1536:1536 + len(encoded)] = encoded
        headers.append((3, 4, 1536, 1536, 0, len(encoded), len(encoded), 1))
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01" + bytes(9),
                     3, machine, 1, entry, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    for i, header in enumerate(headers):
        struct.pack_into("<IIQQQQQQ", raw, 64 + 56 * i, *header)
    return bytes(raw)


class ClosureTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "runtime"
        self.app = self.root / "app"
        self.runtime.mkdir()
        self.app.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def put(self, name, raw):
        root = self.app if name.startswith("/app/") else self.runtime
        name = name[5:] if name.startswith("/app/") else name[1:]
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def graph(self):
        self.put("/app/main", image(needed=("libfixture.so",), interp="/lib/ld-fixture.so",
                                    versions=("libfixture.so", ("FIXTURE_1",))))
        self.put("/lib/ld-fixture.so", image())
        self.put("/lib/aarch64-linux-gnu/libfixture.so", image(soname="libfixture.so", definitions=("FIXTURE_1",)))

    def test_real_graph_interpreter_needed_and_version_names(self):
        self.graph()
        report = elf.closure(self.runtime, self.app, ["/app/main"])
        self.assertEqual(3, len(report["objects"]))
        self.assertEqual("STATIC_CLOSURE_VERIFIED_NOT_RUN", report["status"])
        self.assertFalse(report["native_runtime_authorized"])
        self.assertEqual("NOT_RUN", report["remaining_runtime_prerequisites"]["syscall_trace_and_required_backend_coverage"])

    def test_missing_dependency_cannot_pass(self):
        self.graph()
        (self.runtime / "lib/aarch64-linux-gnu/libfixture.so").unlink()
        with self.assertRaisesRegex(elf.ClosureError, "Missing DT_NEEDED"):
            elf.closure(self.runtime, self.app, ["/app/main"])

    def test_symbol_version_mismatch_cannot_pass(self):
        self.graph()
        self.put("/lib/aarch64-linux-gnu/libfixture.so", image(definitions=("FIXTURE_2",)))
        with self.assertRaisesRegex(elf.ClosureError, "Missing symbol version"):
            elf.closure(self.runtime, self.app, ["/app/main"])

    def test_host_architecture_cannot_satisfy_target(self):
        self.graph()
        self.put("/lib/ld-fixture.so", image(machine=62))
        with self.assertRaisesRegex(elf.ClosureError, "machine mismatch"):
            elf.closure(self.runtime, self.app, ["/app/main"])

    def test_link_time_stub_cannot_become_runtime(self):
        with self.assertRaisesRegex(elf.ClosureError, "link-time stub"):
            elf.inspect_elf(image(entry=8192))

    def test_zero_length_interpreter_link_stub_rejected(self):
        raw = bytearray(image(interp="/lib/ld-fixture.so"))
        struct.pack_into("<Q", raw, 64 + 2 * 56 + 32, 0)
        with self.assertRaisesRegex(elf.ClosureError, "interpreter"):
            elf.inspect_elf(raw)

    def test_rwx_rejected(self):
        with self.assertRaisesRegex(elf.ClosureError, "Writable executable"):
            elf.inspect_elf(image(permissions=7))

    def test_truncated_table_rejected(self):
        raw = bytearray(image())
        struct.pack_into("<Q", raw, 32, len(raw) - 2)
        with self.assertRaisesRegex(elf.ClosureError, "program headers"):
            elf.inspect_elf(raw)

    def test_dynamic_file_table_must_match_loaded_virtual_table(self):
        raw = bytearray(image())
        struct.pack_into("<Q", raw, 64 + 56 + 16, 2048)
        with self.assertRaisesRegex(elf.ClosureError, "differ from the mapped table"):
            elf.inspect_elf(raw)

    def test_dependency_cycle_is_bounded_and_complete(self):
        self.put("/app/main", image(needed=("liba.so",)))
        self.put("/lib/liba.so", image(needed=("libb.so",)))
        self.put("/lib/libb.so", image(needed=("liba.so",)))
        self.assertEqual(3, len(elf.closure(self.runtime, self.app, ["/app/main"])["objects"]))

    def test_origin_runpath_and_data_assets(self):
        self.put("/app/main", image(needed=("liba.so",), runpath="$ORIGIN/lib"))
        self.put("/app/lib/liba.so", image())
        self.put("/app/icudtl.dat", b"fixture-data")
        report = elf.closure(self.runtime, self.app, ["/app/main"], assets=["/app/icudtl.dat"])
        self.assertIn("/app/lib/liba.so", report["objects"])
        self.assertEqual(12, report["assets"]["/app/icudtl.dat"]["bytes"])

    def test_runtime_path_to_mutable_directory_is_rejected(self):
        self.put("/app/main", image(needed=("liba.so",), runpath="/tmp"))
        self.put("/tmp/liba.so", image())
        with self.assertRaisesRegex(elf.ClosureError, "outside immutable"):
            elf.closure(self.runtime, self.app, ["/app/main"])

    def test_absolute_symlink_is_virtual_not_host(self):
        self.graph()
        loader = self.runtime / "lib/ld-fixture.so"
        loader.unlink()
        loader.symlink_to("/lib/aarch64-linux-gnu/libfixture.so")
        self.assertEqual(3, len(elf.closure(self.runtime, self.app, ["/app/main"])["objects"]))

    def test_symlink_escape_and_cycle_rejected(self):
        link = self.runtime / "bad"
        link.symlink_to("../../outside")
        with self.assertRaisesRegex(elf.ClosureError, "escapes"):
            elf.rooted_file(self.runtime, "/bad")
        link.unlink()
        link.symlink_to("bad")
        with self.assertRaisesRegex(elf.ClosureError, "cycle"):
            elf.rooted_file(self.runtime, "/bad")

    def test_actual_host_compiler_dynamic_elf_is_parsed_without_execution(self):
        compiler = shutil.which(os.environ.get("CC", "cc"))
        if not compiler:
            self.skipTest("Host C compiler unavailable")
        command = [compiler]
        triple = subprocess.check_output([compiler, "-dumpmachine"], text=True).strip()
        if "darwin" in triple:
            linker = shutil.which("ld.lld")
            rustc = shutil.which(os.environ.get("RUSTC", "rustc"))
            if not linker and rustc:
                libdir = subprocess.check_output([rustc, "--print", "target-libdir"], text=True).strip()
                linker = shutil.which(str(Path(libdir).parent / "bin/gcc-ld/ld.lld"))
            if not linker:
                self.skipTest("Cross-linking the ELF fixture on macOS requires an ELF linker")
            triple = "aarch64-linux-gnu"
            command += ["--target=" + triple, "-fuse-ld=" + linker]
        machine = {"aarch64": 183, "x86_64": 62}.get(triple.split("-")[0])
        if machine is None or "linux" not in triple:
            self.skipTest("ELF fixture compiler target unavailable: " + triple)
        source = self.root / "actual.c"
        source.write_text("int exported(void) { return 7; }\n")
        output = self.root / "actual.so"
        subprocess.run([*command, "-shared", "-nostdlib", "-fPIC", str(source), "-Wl,-soname,libactual.so", "-o", str(output)],
                       check=True, capture_output=True)
        result = elf.inspect_elf(output.read_bytes(), machine=machine)
        self.assertEqual("libactual.so", result["soname"])
        self.assertEqual([], result["needed"])


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def archive(self, members):
        archive = self.root / "input.tar"
        with tarfile.open(archive, "w") as out:
            for name, typ, value in members:
                item = tarfile.TarInfo(name)
                item.type = typ
                if typ == tarfile.REGTYPE:
                    item.size = len(value)
                    out.addfile(item, io.BytesIO(value))
                else:
                    item.linkname = value
                    out.addfile(item)
        return archive

    def test_extract_regular_and_rebase_absolute_target_link(self):
        archive = self.archive([("usr/lib/liba", tarfile.REGTYPE, b"library"),
                                ("liba", tarfile.SYMTYPE, "/usr/lib/liba")])
        report = sdk.unpack(archive, self.root / "out")
        self.assertEqual(b"library", (self.root / "out/liba").read_bytes())
        self.assertEqual("usr/lib/liba", report["files"]["liba"]["target"])

    def test_archive_traversal_rejected(self):
        archive = self.archive([("../outside", tarfile.REGTYPE, b"bad")])
        with self.assertRaisesRegex(sdk.SdkError, "Unsafe archive"):
            sdk.unpack(archive, self.root / "out")
        self.assertFalse((self.root / "outside").exists())

    def test_symlink_ancestor_cannot_redirect_later_file(self):
        archive = self.archive([("lib", tarfile.SYMTYPE, "../outside"),
                                ("lib/file", tarfile.REGTYPE, b"bad")])
        with self.assertRaisesRegex(sdk.SdkError, "replaces an extracted"):
            sdk.unpack(archive, self.root / "out")

    def test_archive_duplicate_and_device_rejected(self):
        for members in ([('x', tarfile.REGTYPE, b'one'), ('x', tarfile.REGTYPE, b'two')],
                        [('dev', tarfile.CHRTYPE, '')]):
            with self.subTest(members=members):
                archive = self.archive(members)
                output = self.root / ("out" + str(len(members)))
                with self.assertRaises(sdk.SdkError):
                    sdk.unpack(archive, output)

    def test_tree_identity_detects_byte_mode_and_link_changes(self):
        root = self.root / "tree"
        root.mkdir()
        file = root / "input"
        file.write_bytes(b"a")
        original = sdk.tree_identity(root)
        file.write_bytes(b"b")
        self.assertNotEqual(original, sdk.tree_identity(root))
        file.write_bytes(b"a")
        file.chmod(0o755)
        self.assertNotEqual(original, sdk.tree_identity(root))

    def test_sdk_input_selection_is_bound_without_runtime_status_promotion(self):
        inputs = sdk.lock_inputs()
        self.assertEqual("debian_bullseye_arm64-sysroot", inputs["sysroot"]["name"])
        self.assertEqual("03768130ff041b65ae5b9ec12e4f1902756ffb44", inputs["chromium_commit"])

    def test_forged_materialization_receipt_cannot_self_authorize_bytes(self):
        inputs = sdk.lock_inputs()
        trees = {name: {"sha256": "0" * 64, "file_count": 1, "bytes": 1} for name in ("clang", "sysroot")}
        with self.assertRaisesRegex(sdk.SdkError, "independently pinned"):
            sdk.verify_materialization(inputs, trees)


class SignedRuntimeTests(unittest.TestCase):
    def test_pinned_release_matches_three_official_signing_keys(self):
        if not shutil.which("gpg"):
            self.skipTest("GnuPG unavailable; workflow requires it")
        lock, result = debian.authenticated_inputs()
        self.assertEqual("VERIFIED", result["status"])
        self.assertEqual(3, len(result["primary_fingerprints"]))
        self.assertEqual("UNBOUND", lock["runtime_approval"])

    def test_tampered_release_fails_actual_signature_verification(self):
        if not shutil.which("gpg"):
            self.skipTest("GnuPG unavailable; workflow requires it")
        lock = sdk.document(debian.DEFAULT_LOCK)
        directory = debian.DEFAULT_LOCK.parent / "runtime-provenance"
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "InRelease"
            release.write_bytes((directory / "InRelease").read_bytes().replace(b"Origin: Debian", b"Origin: Forged", 1))
            with self.assertRaisesRegex(sdk.SdkError, "signature verification failed"):
                debian.signature(release, [directory / x["path"] for x in lock["keyrings"]],
                                 [x["fingerprint"] for x in lock["keyrings"]])

    def test_debian_archive_rejects_truncated_or_script_only_container(self):
        for data in (b"", b"!<arch>\n", b"!<arch>\n" + bytes(60)):
            with self.subTest(data=data):
                with self.assertRaises(sdk.SdkError):
                    debian.data_member(data)


class CxxSourceTests(unittest.TestCase):
    def test_exact_linux_runtime_source_denominator(self):
        selected = cxx.selected_sources()
        self.assertEqual(49, len(selected["libcxx"]))
        self.assertEqual(17, len(selected["libcxxabi"]))
        self.assertIn("src/charconv.cpp", selected["libcxx"])
        self.assertIn("src/cxa_exception.cpp", selected["libcxxabi"])
        self.assertNotIn("src/cxa_noexception.cpp", selected["libcxxabi"])

    def test_git_tree_binds_mode_content_and_symlink_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "source"
            path.write_bytes(b"code")
            original = cxx.git_tree(root)
            path.chmod(0o755)
            self.assertNotEqual(original, cxx.git_tree(root))
            path.chmod(0o644)
            self.assertEqual(original, cxx.git_tree(root))
            path.write_bytes(b"changed")
            self.assertNotEqual(original, cxx.git_tree(root))

    def test_header_flags_exclude_host_cpp_and_keep_hardening(self):
        flags = cxx.header_flags(Path("/target-cxx"))
        self.assertIn("-nostdinc++", flags)
        self.assertIn("-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST", flags)
        self.assertNotIn("/usr/include/c++", flags)

    def test_extra_cpp_header_cannot_override_pinned_headers_even_with_forged_receipt(self):
        lock = cxx.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp).resolve()
            for name in ("__config_site", "__assertion_handler"):
                row = next(x for x in lock["chromium_config"] if x["path"].endswith("/" + name))
                (config / name).write_bytes(cxx.config_bytes(row))
            original = sdk.tree_identity(config)
            cxx.verify_config(config, original, lock)
            (config / "vector").write_text("#error unauthorized replacement\n")
            for receipt in (original, sdk.tree_identity(config)):
                with self.assertRaisesRegex(sdk.SdkError, "undeclared header"):
                    cxx.verify_config(config, receipt, lock)

    def test_changed_config_and_forged_receipt_still_fail_fixed_source_hash(self):
        lock = cxx.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp).resolve()
            for name in ("__config_site", "__assertion_handler"):
                row = next(x for x in lock["chromium_config"] if x["path"].endswith("/" + name))
                (config / name).write_bytes(cxx.config_bytes(row))
            (config / "__config_site").write_text("#define ALTERED_CONFIGURATION 1\n")
            with self.assertRaisesRegex(sdk.SdkError, "byte identity changed"):
                cxx.verify_config(config, sdk.tree_identity(config), lock)

    def test_armored_upstream_config_retains_exact_bytes_and_rejects_tampering(self):
        lock = cxx.load_lock()
        row = next(x for x in lock["chromium_config"] if x["path"].endswith("/__assertion_handler"))
        original = cxx.config_bytes(row)
        self.assertEqual(1200, len(original))
        self.assertIn(b"!defined(DCHECK_ALWAYS_ON) \n", original)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "cxx-upstream" / (row["path"] + ".b64")
            path.parent.mkdir(parents=True)
            import base64
            for candidate in (base64.b64encode(original.replace(b" \n", b"\n")) + b"\n",
                              base64.b64encode(original) + b" \n"):
                path.write_bytes(candidate)
                with self.assertRaises(sdk.SdkError):
                    cxx.config_bytes(row, root / "lock.json")


class CxxTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        source = self.root / "original"
        source.mkdir()
        (source / "header.h").write_bytes(b"fixed upstream source\n")
        tree = sdk.tree_identity(source)
        self.row = {"name": "libcxx", "revision": "1" * 40, "url": "https://chromium.googlesource.com/fixed",
                    "git_tree": cxx.git_tree(source).hex(),
                    "materialized": {key: tree[key] for key in ("sha256", "bytes", "file_count")}}
        self.lock_path = self.root / "lock.json"
        self.lock_path.write_text("{}\n")

    def archive(self, name, *, mtime=1, content=b"fixed upstream source\n", mode=0o644, path="header.h"):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as out:
            entry = tarfile.TarInfo(path)
            entry.size, entry.mode, entry.mtime = len(content), mode, mtime
            out.addfile(entry, io.BytesIO(content))
        target = self.root / name
        target.write_bytes(gzip.compress(raw.getvalue(), mtime=0))
        return target

    def test_generated_tar_metadata_can_change_without_changing_fixed_source(self):
        first = self.archive("first.tar.gz", mtime=1)
        second = self.archive("second.tar.gz", mtime=123456789)
        self.row["first_observed_archive"] = sdk.digest(first)
        self.assertNotEqual(sdk.digest(first), sdk.digest(second))
        first_receipt = cxx.verify_source_archive(first, self.row)
        second_receipt = cxx.verify_source_archive(second, self.row)
        self.assertEqual(first_receipt["materialized"], second_receipt["materialized"])
        self.assertEqual(self.row["git_tree"], second_receipt["git_tree"])
        self.assertEqual(sdk.digest(second), second_receipt["archive"])
        self.assertEqual(cxx.SOURCE_IDENTITY, second_receipt["source_identity"])

    def test_changed_source_and_forged_transport_observation_cannot_authorize_source(self):
        bad = self.archive("changed.tar.gz", content=b"unapproved source\n")
        self.row["first_observed_archive"] = sdk.digest(bad)
        with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
            cxx.verify_source_archive(bad, self.row)

    def test_git_tree_success_does_not_replace_independent_materialized_sha256(self):
        archive = self.archive("original.tar.gz")
        for field, replacement in (("sha256", "0" * 64), ("bytes", 1), ("file_count", 2)):
            with self.subTest(field=field):
                row = {**self.row, "materialized": {**self.row["materialized"], field: replacement}}
                with self.assertRaisesRegex(sdk.SdkError, "fixed materialized identity"):
                    cxx.verify_source_archive(archive, row)

    def test_mode_change_and_unsafe_archive_paths_are_rejected(self):
        executable = self.archive("executable.tar.gz", mode=0o755)
        with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
            cxx.verify_source_archive(executable, self.row)
        traversal = self.archive("traversal.tar.gz", path="../escaped")
        with self.assertRaisesRegex(sdk.SdkError, "Unsafe archive"):
            cxx.verify_source_archive(traversal, self.row)
        self.assertFalse((self.root / "escaped").exists())

    def download(self, cache, archive, *, bound=None):
        response = io.BytesIO(archive.read_bytes())
        response.status = 200
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(cxx, "load_lock", return_value={"sources": [self.row]}), \
                mock.patch.object(cxx, "build_opener", return_value=opener), \
                mock.patch.object(cxx, "MAX_SOURCE_ARCHIVE_BYTES", bound or cxx.MAX_SOURCE_ARCHIVE_BYTES):
            return cxx.fetch(cache, self.lock_path)

    def test_download_is_published_only_after_both_fixed_source_identities_pass(self):
        archive = self.archive("transport.tar.gz", mtime=123456789)
        cache = self.root / "cache"
        receipt = self.download(cache, archive)
        self.assertEqual(archive.read_bytes(), (cache / "libcxx.tar.gz").read_bytes())
        self.assertEqual(sdk.digest(archive), receipt["archives"]["libcxx"]["archive"])
        (cache / "libcxx.tar.gz").write_bytes(self.archive("changed.tar.gz", content=b"changed").read_bytes())
        with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
            self.download(cache, archive)

    def fetch_from_opener(self, cache, opener):
        with mock.patch.object(cxx, "load_lock", return_value={"sources": [self.row]}), \
                mock.patch.object(cxx, "build_opener", return_value=opener):
            return cxx.fetch(cache, self.lock_path)

    def http_error(self, code):
        return HTTPError(self.row["url"], code, "source unavailable", {}, io.BytesIO(b"unavailable"))

    def test_transient_origin_errors_retry_same_url_then_authenticate_source(self):
        archive = self.archive("transport.tar.gz")
        response = io.BytesIO(archive.read_bytes())
        response.status = 200
        errors = [self.http_error(503), self.http_error(502)]
        opener = mock.Mock()
        opener.open.side_effect = [*errors, response]
        cache = self.root / "cache"
        with mock.patch.object(cxx, "sleep") as sleep:
            receipt = self.fetch_from_opener(cache, opener)
        self.assertEqual([mock.call(self.row["url"], timeout=60)] * 3, opener.open.call_args_list)
        self.assertEqual([mock.call(1), mock.call(2)], sleep.call_args_list)
        self.assertTrue(all(error.fp.closed for error in errors))
        self.assertEqual(3, receipt["archives"]["libcxx"]["transport_attempts"])
        self.assertEqual(archive.read_bytes(), (cache / "libcxx.tar.gz").read_bytes())
        self.assertEqual(self.row["git_tree"], receipt["archives"]["libcxx"]["git_tree"])
        self.assertEqual(self.row["materialized"], receipt["archives"]["libcxx"]["materialized"])
        cached = self.fetch_from_opener(cache, opener)
        self.assertEqual(0, cached["archives"]["libcxx"]["transport_attempts"])
        self.assertEqual(3, opener.open.call_count)

    def test_service_unavailable_allows_one_longer_retry_and_honors_retry_after(self):
        opener = mock.Mock()
        errors = [self.http_error(503) for _ in range(3)]
        errors[0].headers["Retry-After"] = "6"
        opener.open.side_effect = [*errors, "source"]
        with mock.patch.object(cxx, "build_opener", return_value=opener), mock.patch.object(cxx, "sleep") as wait:
            self.assertEqual(cxx.open_source(self.row["url"]), ("source", 4))
        self.assertEqual(wait.call_args_list, [mock.call(6), mock.call(2), mock.call(8)])
        self.assertTrue(all(error.fp.closed for error in errors))

    def test_transient_origin_retry_exhaustion_keeps_cache_empty(self):
        errors = [self.http_error(code) for code in (503, 504, 503, 502)]
        opener = mock.Mock()
        opener.open.side_effect = errors
        cache = self.root / "cache"
        with mock.patch.object(cxx, "sleep") as sleep:
            with self.assertRaises(HTTPError) as raised:
                self.fetch_from_opener(cache, opener)
        self.assertIs(errors[-1], raised.exception)
        self.assertEqual(4, opener.open.call_count)
        self.assertEqual([mock.call(1), mock.call(2), mock.call(8)], sleep.call_args_list)
        self.assertTrue(all(error.fp.closed for error in errors))
        self.assertEqual([], list(cache.iterdir()))

    def test_nontransient_http_origin_and_transport_errors_are_not_retried(self):
        errors = [self.http_error(code) for code in (403, 404, 429)]
        errors.extend((URLError("transport refused"), sdk.SdkError("origin rejected")))
        for index, error in enumerate(errors):
            with self.subTest(error=type(error).__name__, index=index):
                opener = mock.Mock()
                opener.open.side_effect = error
                cache = self.root / ("cache-" + str(index))
                with mock.patch.object(cxx, "sleep") as sleep:
                    with self.assertRaises(type(error)) as raised:
                        self.fetch_from_opener(cache, opener)
                self.assertIs(error, raised.exception)
                self.assertEqual(1, opener.open.call_count)
                sleep.assert_not_called()
                self.assertEqual([], list(cache.iterdir()))

    def test_changed_source_after_transient_retry_is_not_published_or_retried(self):
        archive = self.archive("changed.tar.gz", content=b"changed source")
        response = io.BytesIO(archive.read_bytes())
        response.status = 200
        opener = mock.Mock()
        opener.open.side_effect = [self.http_error(503), response]
        cache = self.root / "cache"
        with mock.patch.object(cxx, "sleep") as sleep:
            with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
                self.fetch_from_opener(cache, opener)
        self.assertEqual(2, opener.open.call_count)
        sleep.assert_called_once_with(1)
        self.assertEqual([], list(cache.iterdir()))

    def test_response_read_failure_is_not_retried_and_partial_bytes_are_removed(self):
        class InterruptedResponse(io.BytesIO):
            status = 200

            def read(self, size=-1):
                if self.tell():
                    raise OSError("response interrupted")
                return super().read(size)

        response = InterruptedResponse(b"partial archive")
        opener = mock.Mock()
        opener.open.return_value = response
        cache = self.root / "cache"
        with mock.patch.object(cxx, "sleep") as sleep:
            with self.assertRaisesRegex(OSError, "response interrupted"):
                self.fetch_from_opener(cache, opener)
        self.assertTrue(response.closed)
        self.assertEqual(1, opener.open.call_count)
        sleep.assert_not_called()
        self.assertEqual([], list(cache.iterdir()))

    def test_changed_source_download_cannot_be_cached_even_with_forged_observation(self):
        archive = self.archive("changed.tar.gz", content=b"changed")
        self.row["first_observed_archive"] = sdk.digest(archive)
        cache = self.root / "cache"
        with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
            self.download(cache, archive)
        self.assertEqual([], list(cache.iterdir()))

    def test_download_and_existing_archive_enforce_independent_hard_byte_limit(self):
        archive = self.archive("transport.tar.gz")
        cache = self.root / "cache"
        with self.assertRaisesRegex(sdk.SdkError, "fixed transport bound"):
            self.download(cache, archive, bound=32)
        self.assertEqual([], list(cache.iterdir()))
        with mock.patch.object(cxx, "MAX_SOURCE_ARCHIVE_BYTES", 32):
            with self.assertRaisesRegex(sdk.SdkError, "fixed transport bound"):
                cxx.verify_source_archive(archive, self.row)

    def test_prepare_rechecks_cached_source_before_publishing_receipt(self):
        cache = self.root / "cache"
        cache.mkdir()
        bad = self.archive("changed.tar.gz", content=b"changed")
        shutil.copyfile(bad, cache / "libcxx.tar.gz")
        self.row["first_observed_archive"] = sdk.digest(bad)
        output = self.root / "prepared"
        with mock.patch.object(cxx, "load_lock", return_value={"sources": [self.row]}):
            with self.assertRaisesRegex(sdk.SdkError, "Git tree"):
                cxx.prepare(cache, output, self.lock_path)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
