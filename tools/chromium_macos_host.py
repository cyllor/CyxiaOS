#!/usr/bin/env python3
"""Prepare the pinned Apple Silicon build tools for Linux/arm64 content_shell."""
import argparse
import hashlib
import json
import os
import plistlib
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from urllib.request import build_opener
import zipfile

if __package__:
    from . import chromium_sdk as sdk
else:
    import chromium_sdk as sdk

MARKER = "mac-host.json"
MAC_SDK_GNI = "c102782943742b0cc45f8121bf8e3b6e3012785e2e4554ca6163f5bb078e5859"
LOCK = sdk.DEFAULT_LOCK.with_name("macos_arm64_host.lock.json")
OUT = "out/CyxiaOSMacArm64"
SNAPSHOT = "//build/toolchain/mac:clang_arm64"
TARGET_LIB = "clang/lib/clang/24/lib/aarch64-unknown-linux-gnu"


def lock(upstream):
    pins = sdk.document(LOCK)
    sdk.require(pins["kind"] == "chromium.mac_arm64_host" and pins["schema_version"] == 1
                and pins["chromium_commit"] == upstream["chromium"]["commit"]
                and pins["gn"]["cipd_path"] == "gn/gn/mac-arm64/+/" + upstream["tools"]["gn"]["cipd_version"]
                and pins["ninja"]["cipd_path"] == "infra/3pp/tools/ninja/mac-arm64/+/" +
                upstream["tools"]["ninja"]["cipd_version"]
                and pins["deps"]["clang"]["object_name"] ==
                "Mac_arm64/clang-" + upstream["tools"]["clang"]["package_version"] + ".tar.xz",
                "macOS host pins differ from Chromium lock")
    return pins


def verify(host, upstream):
    host = sdk.plain(host)
    pins = lock(upstream)
    for name in ("gn", "ninja"):
        binary = host / name
        sdk.require(binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK)
                    and sdk.digest(binary)["sha256"] == pins[name]["sha256"],
                    "Wrong macOS host binary: " + name)
    for name, expected in pins["trees"].items():
        sdk.require(sdk.tree_identity(host / name)["sha256"] == expected,
                    "Modified macOS host tool tree: " + name)
    return pins


def cipd_archive(cache, name, entry, fetch):
    path = cache / (name + ".zip")
    if fetch and not path.exists():
        if __package__:
            from .chromium_content_shell_ci import BuildOrigin
        else:
            from chromium_content_shell_ci import BuildOrigin
        url = "https://chrome-infra-packages.appspot.com/dl/" + entry["cipd_path"]
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            staged = Path(tmp) / path.name
            with build_opener(BuildOrigin()).open(url, timeout=60) as response:
                staged.write_bytes(response.read(entry["archive_bytes"] + 1))
            sdk.verify_archive(staged, entry)
            staged.rename(path)
    sdk.verify_archive(path, entry)
    return path


def unpack_cipd(path, dest):
    """These DEPS packages contain only regular files and directories."""
    sdk.plain(dest, fresh=True).mkdir()
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            target = dest / sdk.archive_path(item.filename)
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            mode = item.external_attr >> 16
            sdk.require(stat.S_IFMT(mode) in (0, stat.S_IFREG), "Unexpected CIPD entry type")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(item) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            target.chmod(0o755 if mode & 0o111 else 0o644)


def assemble(cache, host, target_sdk, fetch=False):
    upstream = sdk.document(sdk.DEFAULT_LOCK)
    pins = lock(upstream)
    sdk.require(sdk.verify_sdk(target_sdk)["inputs_sha256"] == pins["target_sdk_inputs_sha256"],
                "Incompatible target SDK")
    host = sdk.plain(host, fresh=True)
    cache = sdk.plain(cache)
    cache.mkdir(parents=True, exist_ok=True)
    host.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=host.parent, prefix=".mac-host-") as tmp:
        stage = Path(tmp) / "host"
        stage.mkdir()
        for name in ("gn", "ninja"):
            with zipfile.ZipFile(cipd_archive(cache, name, pins[name], fetch)) as archive:
                (stage / name).write_bytes(archive.read(name))
            (stage / name).chmod(0o755)
        for name, entry in pins["cipd_trees"].items():
            unpack_cipd(cipd_archive(cache, name, entry, fetch), stage / name)
        for name, entry in pins["deps"].items():
            archive = cache / ("node-darwin-arm64.tar.gz" if name == "node"
                               else Path(entry["object_name"]).name)
            if fetch:
                sdk.fetch_archive(archive, entry)
            sdk.verify_archive(archive, entry)
            sdk.unpack(archive, (Path(tmp) if name == "llvmobjdump" else stage) / name)
        for tool in (Path(tmp) / "llvmobjdump/bin").iterdir():
            tool.rename(sdk.plain(stage / "clang/bin" / tool.name, fresh=True))
        # Mac Clang ships Darwin runtimes. Only copy the matching target
        # compiler-rt libraries from the SDK, never its Linux executables.
        shutil.copytree(target_sdk / TARGET_LIB, stage / TARGET_LIB)
        verify(stage, upstream)
        stage.rename(host)


def apple_settings():
    """Measure the selected SDK. Command Line Tools do not ship xcodebuild."""
    def read(*cmd):
        return subprocess.check_output(cmd, text=True, timeout=30).strip()

    developer = Path(read("/usr/bin/xcode-select", "-p")).resolve(strict=True)
    xcrun = ["/usr/bin/xcrun", "--sdk", "macosx"]
    sdk_dir = Path(read(*xcrun, "--show-sdk-path")).resolve(strict=True)
    version = read(*xcrun, "--show-sdk-version")
    sdk.require(int(version.split(".")[0]) >= 15 and (sdk_dir / "usr/include").is_dir(),
                "Need macOS SDK 15 or later for host tools")
    sdk.require(shutil.which("pkg-config"), "pkg-config is required for the Linux sysroot")
    result = {"sdk": str(sdk_dir), "sdk_version": version,
              "sdk_build": read(*xcrun, "--show-sdk-build-version"),
              "developer_dir": str(developer), "lock_sha256": sdk.digest(LOCK)["sha256"]}
    if developer == Path("/Library/Developer/CommandLineTools"):
        info = subprocess.check_output(["/usr/sbin/pkgutil", "--pkg-info-plist",
                                        "com.apple.pkg.CLTools_Executables"], timeout=30)
        result["clt_version"] = plistlib.loads(info)["pkg-version"]
    else:
        result["xcode"] = read("/usr/bin/xcodebuild", "-version")
    return result


def link_input(path, expected):
    sdk.plain(path.parent)
    if not os.path.lexists(path):
        path.symlink_to(expected, target_is_directory=expected.is_dir())
    sdk.require(path.is_symlink() and path.resolve(strict=True) == expected,
                "Conflicting macOS build input: " + str(path))


def install_typescript(path, source):
    """Keep tsc's resolved standard library paths under third_party/typescript."""
    sdk.plain(path.parent)
    expected = sdk.tree_identity(source)["sha256"]
    # Migrate only the link installed by earlier Mac builds. Keep existing
    # verified copies (including their mtimes) on every subsequent resume.
    legacy_link = path.is_symlink()
    if legacy_link:
        sdk.require(path.resolve(strict=True) == source, "Conflicting TypeScript symlink")
    elif path.exists():
        sdk.require(sdk.tree_identity(path)["sha256"] == expected, "Modified TypeScript copy")
        return

    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "src"
        shutil.copytree(source, staged, symlinks=True)
        sdk.require(sdk.tree_identity(staged)["sha256"] == expected, "TypeScript copy mismatch")
        if legacy_link:
            path.unlink()
        staged.rename(path)


def clt_config(root, settings):
    """Adapt the release's Xcode lookup only in the private Mac build tree."""
    path = sdk.plain(root / "build/config/mac/mac_sdk.gni")
    # Preserve a pinned baseline so a resume can independently reconstruct the
    # expected file instead of accepting a hash supplied by a mutable marker.
    baseline = sdk.plain(root.parent / "release-mac_sdk.gni")
    original = (baseline if baseline.exists() else path).read_bytes()
    sdk.require(hashlib.sha256(original).hexdigest() == MAC_SDK_GNI, "Unrecognized Chromium mac_sdk.gni")
    # V8's metagen copies only xcode_links into its temporary gn desc tree.
    # Retain the primary SDK path so existing host object flags stay stable.
    for name in ("sdk", "xcode_links"):
        sdk_link = root / OUT / name / "MacOSX.sdk"
        sdk.plain(sdk_link.parent).mkdir(exist_ok=True, parents=True)
        link_input(sdk_link, Path(settings["sdk"]))
    version = [int(part) for part in settings["clt_version"].split(".")]
    sdk.require(len(version) >= 3, "Invalid Command Line Tools package version")
    numeric = version[0] * 100 + version[1] * 10 + version[2]
    # Keep the upstream defaults, SDK input declarations and target flags.
    # Use the real CLT package version when there is no Xcode installation.
    text = original.decode()
    start = text.index('script_name = "//build/config/apple/sdk_info.py"')
    end = text.index("_sdk_root =", start)
    replacement = f'''# CyxiaOS macOS build tools only (Command Line Tools)
assert(host_os == "mac" && target_os == "linux" && use_system_xcode)
mac_sdk_path = "$root_build_dir/sdk/MacOSX.sdk"
if (!path_exists(mac_sdk_path)) {{
  mac_sdk_path = "$root_build_dir/xcode_links/MacOSX.sdk"
}}
mac_sdk_version = "{settings["sdk_version"]}"
mac_sdk_build_version = "{settings["sdk_build"]}"
mac_bin_path = "/Library/Developer/CommandLineTools/usr/bin/"
xcode_version_int = {numeric}
xcode_version = "{numeric}"
xcode_build = "CLT_{settings["clt_version"].replace(".", "_")}"

'''
    updated = (text[:start] + replacement + text[end:]).encode()
    if not baseline.exists():
        with baseline.open("xb") as stream:
            stream.write(original)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            tmp.write(updated)
        os.replace(tmp.name, path)
    sdk.require(path.read_bytes() == updated, "Mac SDK configuration changed")
    return hashlib.sha256(updated).hexdigest()


def configure(root, host):
    """Bind a separate prepared release to one host SDK and tool tree."""
    settings = apple_settings()
    settings["host_path"] = str(host)
    marker = sdk.plain(root.parent / MARKER)
    sdk.plain(root / "out")
    if marker.exists():
        previous = sdk.document(marker)
        sdk.require(previous["settings"] == settings, "Mac host or SDK changed. Use a fresh build.")
    else:
        sdk.require(not (root / "out").exists() or not any((root / "out").iterdir()),
                    "Use a fresh Chromium tree for the macOS host")
    if "clt_version" in settings:
        config_sha = clt_config(root, settings)
    else:
        config_sha = sdk.digest(sdk.plain(root / "build/config/mac/mac_sdk.gni"))["sha256"]
        sdk.require(config_sha == MAC_SDK_GNI, "Unrecognized Chromium mac_sdk.gni")
    if marker.exists():
        sdk.require(config_sha == previous["mac_sdk_gni"], "Mac SDK configuration changed")
    else:
        with marker.open("x") as stream:
            json.dump({"settings": settings, "mac_sdk_gni": config_sha}, stream, indent=2)
    # Preserve the release's Linux binaries outside the private source tree.
    # GN actions such as V8 metagen independently discover the host gn.
    tools = sdk.plain(root / "buildtools/mac")
    tools.mkdir(parents=True, exist_ok=True)
    link_input(tools / "gn", host / "gn")
    third = sdk.plain(root / "third_party")
    for relative, name, backup in (
        ("rust-toolchain", "rust", "release-rust-toolchain"),
        ("cpython3/host", "cpython3", "release-cpython3"),
        ("devtools-frontend/src/third_party/esbuild", "esbuild", "release-esbuild"),
    ):
        path = third / relative
        sdk.plain(path.parent)
        if path.is_dir() and not path.is_symlink():
            path.rename(sdk.plain(root.parent / backup, fresh=True))
        link_input(path, host / name)
    link_input(third / "node/mac_arm64", host / "node")
    install_typescript(third / "typescript/mac-arm64/src", host / "typescript")
    # Dawn invokes the CIPD Go binary at its platform path, ignoring PATH.
    link_input(third / "dawn/tools/golang/mac-arm64", host / "go")
    # The pinned Rust libclang is byte-identical to DEPS rust-libclang.
    link_input(third / "llvm-libclang/lib/libclang.dylib", host / "rust/lib/libclang.dylib")
    return settings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--target-sdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true", help="Download missing pinned inputs")
    args = parser.parse_args()
    try:
        assemble(args.cache, args.output, args.target_sdk, args.fetch)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"macOS host preparation failed: {exc}\n")
    print(json.dumps({"status": "MAC_HOST_TOOLS_VERIFIED", "host": str(args.output),
                      "lock": sdk.digest(LOCK)["sha256"], "target_built": False}))


if __name__ == "__main__":
    main()
