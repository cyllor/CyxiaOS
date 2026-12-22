"""Build the locked AArch64 content_shell or chrome with the CyxiaOS trial adapters."""

from contextlib import nullcontext
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile

if __package__:
    from . import chromium_macos_host as mac
    from . import chromium_port as port
    from . import chromium_runtime as runtime
    from . import chromium_runtime_closure as elf
    from . import chromium_sdk as sdk
    from . import chromium_wayland_policy as policy
else:
    import chromium_macos_host as mac
    import chromium_port as port
    import chromium_runtime as runtime
    import chromium_runtime_closure as elf
    import chromium_sdk as sdk
    import chromium_wayland_policy as policy


# Published by chromium-browser-official in chromium-158.0.8127.107.tar.xz.hashes.
SOURCE_RELEASE = {
    "version": "158.0.8127.107", "commit": "03768130ff041b65ae5b9ec12e4f1902756ffb44",
    "bytes": 4246942384, "sha256": "63a5dcf07e1966bc357fccd8d49ff71b84b011ad7e532614920e8fbc2e0b8efe",
}
# Bytes of 'ninja' in the official infra/3pp/tools/ninja/linux-amd64 CIPD package.
NINJA_PIN = ("infra/3pp/tools/ninja/", "version:3@1.12.1.chromium.4",
             "09f0e5a8a2cf762b24b4d3ed464ffb2529e650d2efc36bab31da36aa93791efc")


def extract_release(contract, archive, dest):
    pin = SOURCE_RELEASE
    upstream = contract.lock["chromium"]
    port.require((upstream["version"], upstream["commit"]) == (pin["version"], pin["commit"]),
                 "No official source release identity recorded for this Chromium lock")
    with Path(archive).open("rb") as stream:
        before = os.fstat(stream.fileno())
        port.require(before.st_size == pin["bytes"], "Official source archive size mismatch")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
        port.require(digest.hexdigest() == pin["sha256"], "Official source archive SHA-256 mismatch")
        stream.seek(0)
        dest.mkdir()
        subprocess.run(["tar", "-xJf", "-", "--strip-components", "1", "-C", str(dest)],
                       stdin=stream, check=True)
        after = os.fstat(stream.fileno())
        port.require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                     (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                     "Official source archive changed during extraction")
    return {"kind": "official-source-release", **pin}


def git(path, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "--no-replace-objects", "-C", str(path),
                                    *args], env=port.git_environment(), text=True).strip()


def checked_git(path, revision):
    port.require(Path(git(path, "rev-parse", "--show-toplevel")).resolve() == path.resolve()
                 and git(path, "rev-parse", "HEAD") == revision,
                 "Git checkout differs from fixed revision at " + str(path))
    git(path, "diff", "--quiet", "--ignore-submodules=all", "HEAD", "--")


def copy_checkout(contract, source, dest):
    """Read active Git revisions from gclient; keep the caller's checkout untouched."""
    source = source.resolve(strict=True)
    lock = contract.lock
    port.require(source.name == "src" and (source.parent / ".gclient").is_file(),
                 "Supply the src of a completed gclient sync, or use --source-archive")
    checked_git(source, lock["chromium"]["commit"])
    port.require(git(source, "rev-parse", "HEAD^{tree}") == lock["chromium"]["tree"],
                 "Chromium Git tree differs from lock")
    anchors = {"v8": lock["v8"]["commit"]}
    for path, key in (("third_party/libc++/src", "libcxx_revision"), ("third_party/skia", "skia_revision"),
                      ("third_party/angle", "angle_revision"), ("third_party/swiftshader", "swiftshader_revision")):
        anchors[path] = lock["dependencies"][key]
    for path, commit in anchors.items():
        checked_git(source / path, commit)
    tools = source / "third_party/depot_tools"
    pin = git(source, "ls-tree", "HEAD", "--", "third_party/depot_tools").split()
    port.require(len(pin) == 4 and pin[0] == "160000", "Missing locked depot_tools gitlink")
    checked_git(tools, pin[2])
    manifest = dest.parent / "gclient-git-deps.json"
    subprocess.run([str(tools / "gclient"), "revinfo", "--ignore-dep-type=cipd",
                    "--ignore-dep-type=gcs", "--output-json", str(manifest)],
                   cwd=source.parent, check=True, env={**port.git_environment(), "DEPOT_TOOLS_UPDATE": "0",
                                                     "GIT_OPTIONAL_LOCKS": "0"})
    deps = sdk.document(manifest)
    port.require(all("src/" + p in deps for p in anchors), "gclient configuration omits fixed source dependencies")
    for name, row in deps.items():
        if name == "src":
            continue
        path = port.relative_path(name)
        port.require(path.parts[0] == "src" and len(path.parts) > 1, "Unexpected gclient solution: " + name)
        checked_git(source.parent / path, port.digest_value(row["rev"], 40))
    dest.mkdir()
    # A real source copy preserves executable bits and DEPS-supplied inputs.
    # GNU cp uses copy-on-write when supported, and never hard-links back to the source.
    inputs = sorted(p for p in source.iterdir() if p.name != "out")
    copy = ["cp", "-a", "--reflink=auto", "--"] if platform.system() == "Linux" else ["cp", "-Rp"]
    subprocess.run([*copy, *map(str, inputs), str(dest)], check=True)
    return {"kind": "gclient-checkout", "commit": lock["chromium"]["commit"],
            "tree": lock["chromium"]["tree"], "active_git_dependencies": len(deps) - 1,
            "gclient_git_deps_sha256": sdk.digest(manifest)["sha256"],
            "non_git_dependencies": "supplied by the input gclient sync and hooks"}


def port_identity(contract, adapters, originals, verified):
    return {"v8_patches": [{"path": p["path"], "sha256": p["sha256"]} for p in contract.patches],
            "runtime_adapters": runtime.identities(adapters), "upstream_inputs": len(originals),
            "overlays": [{"path": name, "sha256": digest} for name, digest in sorted(verified.items())
                         if originals.get(name) != digest]}


def apply_port(contract, tree, scratch, *, target="content_shell"):
    adapters = [runtime.load_adapter(contract.path.parent / Path(f).name, contract)
                for f in runtime.adapters_for(target)]
    rows = runtime.source_rows(contract, adapters)
    originals = {}
    for key, row in rows.items():
        name = runtime.flat_path(row)
        raw = port.checked_file(tree, name)
        port.validate_bytes(row, raw, git_blob=True)
        path = scratch / "inputs" / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        originals[name] = row["sha256"]
    prepared = scratch / "prepared"
    receipt = runtime.prepare(contract, adapters, scratch / "inputs", prepared)
    identity = port_identity(contract, adapters, originals,
                             {row["path"]: row["sha256"] for row in receipt["outputs"]})
    for row in identity["overlays"]:
        name = row["path"]
        path = tree / name
        port.require(path.resolve() == path and (name in originals or not path.exists()),
                     "Unexpected file at overlay destination: " + name)
        raw = port.checked_file(prepared / "src", name)
        port.require(port.sha256(raw) == row["sha256"], "Prepared bytes changed: " + name)
        path.parent.mkdir(parents=True, exist_ok=True)
        # A release tarball can hard-link equal files. Replacing only this
        # directory entry leaves other upstream paths with their original bytes.
        mode = stat.S_IMODE(path.stat().st_mode) if path.is_file() else 0o644
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), mode)
        os.replace(stream.name, path)
    return identity


def build_tool(name, supplied, checkout_path, expected):
    command = checkout_path if supplied == name and checkout_path.is_file() else supplied
    found = shutil.which(str(command))
    port.require(found, "Missing executable " + name + ": " + str(command))
    path = Path(found).resolve()
    port.require(sdk.digest(path)["sha256"] == expected, "Locked " + name + " binary SHA-256 mismatch")
    return str(path)


def source_profile_args(contract, selected):
    # The runtime geometry check also binds kernel sources. Only the locked
    # source flag is consumed by GN; a kernel runtime receipt is independent.
    ref = contract.lock["sandbox_profiles"]
    profiles, raw = port.read_json(contract.path.parent, ref["path"])
    port.require(port.sha256(raw) == ref["sha256"]
                 and profiles.get("v8_commit") == contract.lock["v8"]["commit"],
                 "Source sandbox profile identity mismatch")
    port.require(selected in profiles["profiles"], "Unknown source sandbox profile: " + selected)
    args = profiles["profiles"][selected]["gn_args"]
    port.require(set(args) == {"v8_cyxiaos_small_va_sandbox"}
                 and type(args["v8_cyxiaos_small_va_sandbox"]) is bool, "Invalid sandbox source flags")
    return args


def run_logged(command, tree, log, *, env=None):
    with log.open("a") as stream:
        print("\n" + json.dumps(command), file=stream, flush=True)
        result = subprocess.run(command, cwd=tree, stdout=stream, stderr=subprocess.STDOUT, env=env)
    port.require(result.returncode == 0, f"{command[0]} exited {result.returncode}; see {log}")


def write_receipt(path, report):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(stream.name, path)


def check_version_and_deps(contract, root):
    version = dict(line.split("=", 1) for line in (root / "chrome/VERSION").read_text().splitlines() if "=" in line)
    port.require(".".join(version[k] for k in ("MAJOR", "MINOR", "BUILD", "PATCH")) ==
                 contract.lock["chromium"]["version"], "Checkout chrome/VERSION differs from lock")
    port.require(port.sha256(port.checked_file(root, "DEPS")) == contract.lock["chromium"]["deps_sha256"],
                 "Checkout DEPS differs from lock")


def resume_source(contract, root, receipt, *, prepared_lock=None, target="content_shell"):
    previous = sdk.document(receipt)
    expected = contract.lock_sha256
    if prepared_lock is not None:
        # A kernel-only evidence refresh changes the sandbox catalog digest.
        # Require the original bytes and reject every other source/tool change.
        raw = Path(prepared_lock).read_bytes()
        expected = port.sha256(raw)
        prior = json.loads(raw)
        prior["sandbox_profiles"]["sha256"] = contract.lock["sandbox_profiles"]["sha256"]
        port.require(prior == contract.lock, "Prepared lock changed more than the sandbox catalog")
    port.require(previous["source_lock_sha256"] == expected
                 and previous["full_source_materialized"] is True, "Prepared sources belong to a different lock")
    if previous["source"]["kind"] == "official-source-release":
        port.require(previous["source"] == {"kind": "official-source-release", **SOURCE_RELEASE},
                     "Prepared workspace lacks the verified official release identity")
    else:
        port.require(previous["source"]["kind"] == "gclient-checkout"
                     and git(root, "rev-parse", "HEAD^{tree}") == contract.lock["chromium"]["tree"]
                     and git(root / "v8", "rev-parse", "HEAD") == contract.lock["v8"]["commit"],
                     "Prepared gclient source identity changed")
    check_version_and_deps(contract, root)
    adapters = [runtime.load_adapter(contract.path.parent / Path(f).name, contract)
                for f in runtime.adapters_for(target)]
    inputs = runtime.source_rows(contract, adapters)
    originals = {runtime.flat_path(row): row["sha256"] for row in inputs.values()}
    rows = {runtime.flat_path(row): contract.postimages.get(key, row) for key, row in inputs.items()}
    for adapter in adapters:
        rows.update(adapter["_postimages"])
        rows.update({row["destination"]: row for row in adapter["_overlays"]})
    verified = {}
    for name, row in rows.items():
        data = port.checked_file(root, name)
        digest = port.sha256(data)
        port.require(len(data) == row["bytes"] and digest == row["sha256"],
                     "Prepared port input changed: " + name)
        verified[name] = digest
    for row in previous["port"].get("overlays", []):
        path = port.relative_path(row["path"])
        port.require(str(path) in verified or not os.path.lexists(root / path),
                     "Previously registered overlay remains outside the current manifest: " + str(path))
    identity = port_identity(contract, adapters, originals, verified)
    if previous["port"] != identity:
        write_receipt(receipt, {**previous, "port": identity})
    return {"source": previous["source"], "port": identity,
            "full_chromium_checkout": previous["source"]["kind"] == "gclient-checkout",
            "full_source_materialized": True, "reused_prepared_source": True,
            "rechecked_port_files": len(rows)}


def select_host(system, machine, mac_host):
    if mac_host is not None:
        port.require(system == "Darwin" and machine.lower() == "arm64",
                     "--mac-host requires a native Apple Silicon interpreter")
        return "mac-arm64"
    port.require(system == "Linux" and machine.lower() in ("x86_64", "amd64"),
                 "The default toolchain requires Linux x86_64. On Apple Silicon supply --mac-host.")
    return "linux-x64"


def check_gn_sysroots(gn, root, out_path, sdk_root, snapshot_label, mac_sdk=None,
                      target="content_shell"):
    sysroot_label = target_spec(target)["sysroot_label"]
    host = mac_sdk
    if host is None:
        manifest = sdk.document(root / "build/linux/sysroot_scripts/sysroots.json")
        host = root / "build/linux" / str(port.relative_path(manifest["bullseye_amd64"]["SysrootDir"]))
    checks = []
    for label, expected, triple in (
        (sysroot_label, sdk_root / "sysroot", "aarch64-linux-gnu"),
        ("//v8:mksnapshot(" + snapshot_label + ")", host, "arm64-apple-macos"),
    ):
        # Darwin puts -isysroot in cflags. Linux places --sysroot in cflags_cc.
        cmd = [gn, "desc", str(out_path), label]
        if mac_sdk is None:
            cmd.append("cflags_cc")
        cmd.append("--format=json")
        result = subprocess.run(cmd, cwd=root, capture_output=True, text=True,
                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"} if mac_sdk else None)
        with (root.parent / "gn-sysroots.log").open("a") as stream:
            print(json.dumps(cmd), result.stdout, result.stderr, sep="\n", file=stream)
        port.require(result.returncode == 0, "GN could not describe " + label + "; see gn-sysroots.log")
        desc = json.loads(result.stdout)
        port.require(len(desc) == 1, "GN returned an ambiguous description for " + label)
        row = next(iter(desc.values()))
        flags = row.get("cflags", []) + row.get("cflags_cc", [])
        if mac_sdk is not None:
            port.require({f for f in flags if f.startswith("--target=")} == {"--target=" + triple},
                         "GN selected the wrong compiler target for " + label)
        roots = []
        tokens = iter(flags)
        for flag in tokens:
            if flag in ("-isysroot", "--sysroot"):
                value = next(tokens, "")
            elif flag.startswith("--sysroot="):
                value = flag[len("--sysroot="):]
            elif flag.startswith("-isysroot"):
                value = flag[len("-isysroot"):]
            else:
                continue
            port.require(value, "Empty compiler sysroot for " + label)
            roots.append((root / out_path / value).resolve())
        port.require(set(roots) == {expected.resolve()}, "GN selected the wrong compiler sysroot for " + label)
        port.require((expected / "usr/include").is_dir(), "Missing compiler sysroot " + str(expected))
        check = {"label": label, "sysroot": str(roots[0])}
        if mac_sdk is not None:
            # USE_OZONE selects the POSIX UI pump API, unavailable on macOS.
            ozone = [d for d in row.get("defines", []) if d.split("=", 1)[0] == "USE_OZONE"]
            expected_ozone = triple == "aarch64-linux-gnu"
            port.require(ozone == (["USE_OZONE=1"] if expected_ozone else []),
                         "GN selected the wrong Ozone configuration for " + label)
            check.update(target=triple, use_ozone=expected_ozone)
        checks.append(check)
    return checks


WAYLAND_OUT = "out/CyxiaOSWaylandArm64"

# The product executable is `chrome` (output of upstream `//chrome:chrome_initial`).
# `//chrome:chrome` is the installer-facing group; GN emits <output_name>.runtime_deps
# only for the executable target, so the executable drives generation/runtime deps.
TARGETS = {
    "content_shell": {
        "gn_label": "//content/shell:content_shell",
        "sysroot_label": "//content/shell:content_shell",
        "wayland_label": "//content/shell:content_shell",
        "ninja_target": "content_shell",
        "binary": "content_shell",
        "runtime_deps": "content_shell.runtime_deps",
        "status": "CONTENT_SHELL_BUILT",
    },
    "chrome": {
        "gn_label": "//chrome:chrome_initial",
        "sysroot_label": "//chrome:chrome_initial",
        "wayland_label": "//chrome:chrome",
        "ninja_target": "chrome",
        "binary": "chrome",
        "runtime_deps": "chrome.runtime_deps",
        "status": "CHROME_BUILT",
        "product_helpers": ("chrome_crashpad_handler",),
    },
}


def target_spec(target):
    port.require(target in TARGETS, "Unknown Chromium build target: " + str(target))
    return TARGETS[target]


def configure_ozone(args, *, apple, wayland):
    if apple:
        # Global overrides also reach the Darwin mksnapshot toolchain.
        # Let ozone.gni enable the backends only for Linux targets.
        for key in ("use_ozone", "ozone_auto_platforms", "ozone_platform_x11"):
            del args[key]
        if wayland:
            del args["ozone_platform_wayland"]
        else:
            del args["ozone_platform"]
        args["use_system_xcode"] = True
    elif wayland:
        args["ozone_platform_wayland"] = True
    if wayland:
        args["ozone_platform"] = "wayland"
        # This COSMIC target uses the native Wayland backend.
        # Optional Qt shims require a separate runtime closure.
        args.update(use_qt5=False, use_qt6=False)


def check_wayland(gn, root, out_path, env, target="content_shell"):
    label = target_spec(target)["wayland_label"]
    cmd = [gn, "desc", str(out_path), label, "deps", "--all"]
    deps = subprocess.check_output(cmd, cwd=root, env=env, text=True)
    labels = {line.strip().split("(", 1)[0] for line in deps.splitlines()}
    native = "//ui/ozone/platform/wayland:wayland"
    port.require(native in labels, label + " does not depend on native Ozone Wayland")
    port.require("//ui/ozone/platform/headless:headless" not in labels, "Unexpected headless Ozone backend")
    port.require(not any(label == "//ui/qt" or label.startswith(("//ui/qt:", "//ui/qt/"))
                         for label in labels), "Unexpected Qt UI dependency in the COSMIC Wayland target")
    return {"target": native, "deps_sha256": port.sha256(deps.encode()), "qt_ui_disabled": True}


def compile_target(contract, report, root, output, out_path, sdk_root, gn, ninja, profile_args, jobs,
                   mac_host=None, generate_only=False, wayland=False, target="content_shell"):
    spec = target_spec(target)
    report["stage"] = "toolchain"
    sdk_root = Path(sdk_root).resolve(strict=True)
    sdk_receipt = sdk.verify_sdk(sdk_root, contract.path)
    report["target_sdk_inputs_sha256"] = sdk_receipt["inputs_sha256"]
    apple_sdk = None
    if mac_host is not None:
        host = sdk.plain(mac_host)
        pins = mac.verify(host, contract.lock)
        port.require(sdk_receipt["inputs_sha256"] == pins["target_sdk_inputs_sha256"],
                     "Mac host tools require matching target SDK")
        gn_hash, ninja_hash = pins["gn"]["sha256"], pins["ninja"]["sha256"]
        gn = build_tool("gn", gn, host / "gn", gn_hash)
        ninja = build_tool("ninja", ninja, host / "ninja", ninja_hash)
        report["mac_host"] = mac.configure(root, host)
        apple_sdk = Path(report["mac_host"]["sdk"])
        snapshot = mac.SNAPSHOT
        clang_root = host / "clang"
    else:
        tools = contract.lock["tools"]
        pin = tools["ninja"]
        port.require((pin["cipd_package"], pin["cipd_version"]) == NINJA_PIN[:2],
                     "No Linux x64 Ninja binary identity recorded for this lock")
        gn_hash, ninja_hash = tools["gn"]["binary_sha256"], NINJA_PIN[2]
        gn = build_tool("gn", gn, root / "buildtools/linux64/gn", gn_hash)
        ninja = build_tool("ninja", ninja, root / "third_party/ninja/ninja", ninja_hash)
        snapshot = contract.lock["build_host"]["snapshot_toolchain"]
        clang_root = sdk_root / "clang"
    args = port.target_gn_args(sdk_root / "sysroot", profile_args)
    args.update(clang_base_path=str(clang_root), use_remoteexec=False, use_siso=False,
                symbol_level=0, cyxia_native_runtime=True, cyxia_native_owner_trial=True)
    configure_ozone(args, apple=mac_host is not None, wayland=wayland)
    build_dir = root / out_path
    port.require(build_dir.resolve() == build_dir, "Build output path cannot traverse symlinks")
    build_dir.mkdir(parents=True, exist_ok=mac_host is not None or report.get("reused_prepared_source", False))
    args_file = build_dir / "args.gn"
    contents = port.format_gn_args(args)
    if not args_file.is_file() or args_file.read_text() != contents:
        args_file.write_text(contents)
    ninja_jobs = ["-j", str(jobs)] if jobs is not None else []
    targets = output / "runtime-deps-targets.txt"
    targets.write_text(spec["gn_label"] + "\n")
    gen = [gn, "gen", str(out_path), "--fail-on-unused-args", "--runtime-deps-list-file=" + str(targets)]
    link = [ninja, "-C", str(out_path), *ninja_jobs, spec["ninja_target"]]
    report.update(gn_args=args, gn_sha256=gn_hash, ninja_sha256=ninja_hash,
                  commands=[gen] if generate_only else [gen, link], stage="gn")
    # Keep the verified host Python tree immutable across incremental builds.
    env = None
    if mac_host is not None:
        # Dawn's source generator uses the bundled Go compiler offline. Keep
        # both compiler and module caches inside the private build workspace.
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GOTOOLCHAIN": "local",
               "GOENV": "off", "GOWORK": "off", "GOPROXY": "off", "GOROOT": str(host / "go"),
               "GOCACHE": str(output / "go-cache"), "GOPATH": str(output / "go-path"),
               "GOMODCACHE": str(output / "go-path/pkg/mod")}
    write_receipt(output / "build-receipt.json", report)
    run_logged(gen, root, output / "gn.log", env=env)
    runtime_deps = build_dir / spec["runtime_deps"]
    port.require(runtime_deps.is_file() and not runtime_deps.is_symlink() and runtime_deps.stat().st_size,
                 "GN did not produce the " + spec["runtime_deps"] + " runtime dependency manifest")
    report["runtime_deps"] = {"path": str(runtime_deps), **sdk.digest(runtime_deps)}
    report["stage"] = "gn-sysroots"
    report["gn_compiler_sysroots"] = check_gn_sysroots(gn, root, out_path, sdk_root,
                                                        snapshot, apple_sdk, target)
    if wayland:
        report["ozone_wayland"] = check_wayland(gn, root, out_path, env, target)
    if generate_only:
        report.update(status="GN_GRAPH_VERIFIED_NOT_BUILT", stage="gn-sysroots")
        return
    report["stage"] = "ninja"
    write_receipt(output / "build-receipt.json", report)
    run_logged(link, root, output / "ninja.log", env=env)
    report["stage"] = "elf"
    binary = build_dir / spec["binary"]
    port.require(binary.is_file() and not binary.is_symlink(),
                 "Ninja produced no regular " + spec["binary"] + " executable")
    with binary.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        executable = elf.inspect_elf(raw, allow_rpath=True)
        port.require(executable["entry"] and executable["interpreter"] == "/lib/ld-linux-aarch64.so.1",
                     "Expected a dynamically linked AArch64 " + spec["binary"] + " executable")
        report["binary"] = {"path": str(binary), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                            "machine": executable["machine"], "interpreter": executable["interpreter"]}
    helpers = {}
    for name in spec.get("product_helpers", ()):
        helper = build_dir / name
        if helper.is_file() and not helper.is_symlink():
            helpers[name] = {"path": str(helper), **sdk.digest(helper)}
    if helpers:
        report["product_helpers"] = helpers
    report.update(status=spec["status"], stage="complete", target_built=True)


def build(contract, *, source, archive, target_sdk, output, gn, ninja, out_dir, sandbox_profile,
          prepare_only=False, resume=False, jobs=None, host_inputs=None, shell_inputs=None,
          mac_host=None, generate_only=False, wayland=False, prepared_lock=None,
          target="content_shell"):
    target_spec(target)
    port.require((resume and source is None and archive is None) or
                 (not resume and ((source is None) != (archive is None))),
                 "Specify one of --chromium-src, --source-archive, or --resume")
    port.require(output is not None, "--output is required for the private build directory")
    port.require(jobs is None or (type(jobs) is int and jobs > 0), "--jobs must be a positive integer")
    port.require(not (prepare_only and generate_only), "Choose one preparation or generation mode")
    port.require(not (prepare_only and mac_host), "Supply --mac-host during GN generation or compilation")
    port.require(not wayland or (not prepare_only and str(out_dir) == WAYLAND_OUT),
                 "Wayland builds require the dedicated " + WAYLAND_OUT)
    port.require(prepared_lock is None or (resume and wayland),
                 "--prepared-lock requires --resume --wayland")
    host_kind = None
    if not prepare_only:
        port.require(target_sdk is not None, "--target-sdk is required for compilation")
        host_kind = select_host(platform.system(), platform.machine(), mac_host)
        if mac_host is not None:
            dedicated = WAYLAND_OUT if wayland else mac.OUT
            port.require(str(out_dir) == dedicated, "Use a dedicated --out-dir " + dedicated)
            port.require(host_inputs is None, "Linux --host-inputs cannot be installed on a Mac host")
    output = Path(output).resolve()
    if source is not None:
        source = Path(source).resolve(strict=True)
        port.require(not output.is_relative_to(source), "--output must be outside the input Chromium checkout")
    out_path = port.relative_path(out_dir)
    port.require(out_path.parts[0] == "out" and len(out_path.parts) > 1, "--out-dir must be under out/")
    selected = sandbox_profile or contract.lock["sandbox_profiles"]["default_build_plan_profile"]
    profile_args = source_profile_args(contract, selected)
    if not resume:
        output.mkdir(parents=True, exist_ok=False)
    root = output / "src"
    records = output / "wayland" if wayland else output
    port.require(not records.is_symlink(), "Build records cannot be a symlink")
    records.mkdir(exist_ok=True)
    receipt = records / "build-receipt.json"
    source_receipt = output / "source-receipt.json"
    report = {**port.base_report(contract, "BUILD_IN_PROGRESS"), "stage": "sources",
              "target": target, "sandbox_profile": selected, "runtime_authorized": False,
              "source_tree": str(root)}
    with (output / ".build.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise port.PortError("Another build is active in " + str(output)) from error
        try:
            if host_kind:
                report["build_host"] = host_kind
                if mac_host is None:
                    port.require(not os.path.lexists(output / mac.MARKER),
                                 "Use a separate prepared source tree for Linux")
            if resume:
                report.update(resume_source(contract, root, source_receipt, prepared_lock=prepared_lock,
                                            target=target))
                if prepared_lock is not None:
                    report["prepared_lock_sha256"] = sdk.document(source_receipt)["source_lock_sha256"]
            else:
                identity = extract_release(contract, archive, root) if archive else copy_checkout(contract, source, root)
                check_version_and_deps(contract, root)
                report["stage"] = "overlay"
                with tempfile.TemporaryDirectory(dir=output, prefix="port-inputs-") as tmp:
                    overlay = apply_port(contract, root, Path(tmp), target=target)
                prepared = {"source": identity, "port": overlay, "source_lock_sha256": contract.lock_sha256,
                            "full_chromium_checkout": source is not None, "full_source_materialized": True}
                write_receipt(source_receipt, prepared)
                report.update(prepared)
            if prepare_only:
                report.update(status="FULL_SOURCE_PREPARED", stage="prepared")
            else:
                if host_inputs is not None or shell_inputs is not None:
                    if __package__:
                        from . import chromium_content_shell_host as host_tools
                    else:
                        import chromium_content_shell_host as host_tools
                    for group, cache in (("host", host_inputs), ("shell", shell_inputs)):
                        if cache is not None:
                            report["stage"] = group + "-inputs"
                            report[group + "_inputs"] = host_tools.install(root, Path(cache).resolve(strict=True), group)
                # Only Ninja consumes the scoped sources. A graph-only
                # receipt does not attest to the policy or a new binary.
                scope = (policy.installed(root, records / "native-policy")
                         if wayland and not generate_only else nullcontext())
                with scope as applied:
                    if applied:
                        report["resource_policy"] = applied
                    compile_target(contract, report, root, records, out_path, target_sdk, gn, ninja, profile_args,
                                   jobs, mac_host, generate_only, wayland, target)
            return report
        except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError, KeyError, ImportError) as error:
            report.update(status="BUILD_FAILED", error=str(error))
            raise port.PortError(f"{report['stage']}: {error}; receipt: {receipt}") from error
        finally:
            write_receipt(receipt, report)
