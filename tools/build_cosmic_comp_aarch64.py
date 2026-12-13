"""Build the pinned COSMIC compositor and an independent static Wayland client."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

import build_sysroot
import cosmic_native_pointer_dispatch_v1 as dispatch
import elf64

base = dispatch.base
require = dispatch.require
PORT = base.ROOT / "ports/cosmic/native-comp-aarch64"
TARGET = "aarch64-unknown-linux-musl"
TREES = {
    "comp": "bb2be7cb0cf09bb524f988e5d6577217a6bcd388f49dd59946688802e13fba9e",
    "comp-shm": "214c58126c115703091966c73f56e3e20d358c1945d5a9c8327e0ec8b6bc62b1",
}
ASSETS = "47a4f77c86bb58d4a9e06d83c0078f32ceb0a95196c912356facec5bdb67a4ca"


def source(args):
    """Export only reviewed canonical blobs. The build tree is never the upstream checkout."""
    stage = args.work / ("comp-shm" if args.shm else "comp")
    policy, motion, inputs = dispatch.inputs()
    if not stage.exists():
        dispatch.parent.export(args.upstream, stage)
        dispatch.motion.prepare_baseline(stage, motion)
        dispatch.motion.apply(stage, motion)
        dispatch.motion.apply_patch(stage, dispatch.PATCH)
        require(base.tree_identity(stage)["sha256"] == TREES["comp"], "base compositor tree changed")
        if args.shm:
            dispatch.performance.apply(stage, args.cargo_cache)
    require(base.tree_identity(stage)["sha256"] == TREES[stage.name], "compositor tree changed")
    return stage, dict(commit=policy["commit"], ports=inputs, sha256=TREES[stage.name])


def assets(original, output):
    """The guest needs XKB tables and fonts. No foreign programs enter the boot catalog."""
    for name in ("usr/share/X11", "usr/share/fonts/cosmic", "usr/share/licenses/libX11",
                 "usr/share/licenses/cosmic-fonts", "usr/share/icons/hicolor/index.theme",
                 "etc/dbus-1/session.conf"):
        entry = original / name
        paths = [entry] if entry.is_file() else entry.rglob("*")
        for path in paths:
            if path.name.startswith("._") or path.name == ".DS_Store" or path.is_dir():
                continue
            require(path.is_file() and not path.is_symlink(), "expected regular asset")
            target = output / path.relative_to(original)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    (output / "etc/passwd").write_text("root:x:0:0:root:/:/bin/cyxia-sh\n"
                                      "cyxia:x:1000:1000:Cyxia:/run/user/1000:/bin/cyxia-sh\n")
    (output / "etc/group").write_text("root:x:0:\ncyxia:x:1000:\n")
    require(base.tree_identity(output)["sha256"] == ASSETS, "unexpected rootfs assets")


def environment(args):
    compiler = build_sysroot.Builder(args.work, build_sysroot.toolchain(), args.jobs)
    target = compiler.target
    target.require_report(base.load_json(args.sdk / "build-report.json"))
    directory = args.sdk / "sysroot"
    lib = directory / "usr/lib"
    (args.work / "bin").mkdir(exist_ok=True)
    # Recreate the SDK driver in the build directory so relocated SDKs never
    # follow old absolute library/include paths from another checkout.
    compiler.write_cc_wrapper([compiler.tools["clang"], *target.clang_args,
                               "-nostdinc", "-isystem", str(directory / "usr/include")],
                              lib, args.sdk / "bin/ld.lld")
    cc = target.cc(args.work)
    native = args.work / "native"
    native.mkdir(exist_ok=True)
    rustc = subprocess.check_output(["rustup", "which", "rustc"], text=True).strip()
    libdir = subprocess.check_output([rustc, "--print", "target-libdir", "--target", TARGET],
                                     text=True).strip()
    shutil.copyfile(Path(libdir) / "self-contained/libunwind.a", native / "libunwind.a")
    env = dict(os.environ, RUSTC=rustc, CARGO_HOME=str(args.cargo_cache), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_OPT_LEVEL="s",
               CARGO_PROFILE_RELEASE_DEBUG="0", CARGO_PROFILE_RELEASE_LTO="false",
               CARGO_PROFILE_RELEASE_PANIC="abort", SOURCE_DATE_EPOCH="1791227611",
               CYXIA_COSMIC_UPSTREAM_COMMIT=dispatch.parent.COMMIT,
               CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=str(cc),
               CC_aarch64_unknown_linux_musl=str(cc),
               AR_aarch64_unknown_linux_musl=str(args.sdk / "bin/aarch64-linux-musl-ar"),
               RANLIB_aarch64_unknown_linux_musl=str(args.sdk / "bin/aarch64-linux-musl-ranlib"),
               PKG_CONFIG_ALLOW_CROSS_aarch64_unknown_linux_musl="1",
               PKG_CONFIG_aarch64_unknown_linux_musl=str(args.sdk / "bin/pkg-config-static"),
               PKG_CONFIG_SYSROOT_DIR_aarch64_unknown_linux_musl=str(directory),
               PKG_CONFIG_LIBDIR_aarch64_unknown_linux_musl=os.pathsep.join(
                   [str(lib / "pkgconfig"), str(directory / "usr/share/pkgconfig")]),
               RUSTFLAGS=("-C link-self-contained=no -C relocation-model=static "
                          f"-C target-feature=+crt-static -L native={native} -L native={lib}"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    libraries = [args.mesa / "cxx-runtime/libcyxia-mesa-cxx.a",
                 args.mesa / "build/src/egl/libEGL.a",
                 args.mesa / "build/src/gallium/targets/dri/libgallium-26.2.3.a",
                 args.mesa / "build/src/mesa/glapi/es2api/libGLESv2.a",
                 lib / "libz.a", lib / "libxkbcommon.a", lib / "libpixman-1.a"]
    return env, {p: target.inspect_archive(p) for p in libraries}


def describe(path):
    elf = elf64.decode(path.read_bytes())
    require((elf["kind"], elf["machine"]) == (2, 183), "expected ARM64 ET_EXEC")
    require(all(s["type"] not in (2, 3) for s in elf["segments"]), "dynamic loader requested")
    loads = [s for s in elf["segments"] if s["type"] == 1]
    require(loads and all(0x01000000 <= s["va"] < s["va"] + s["mem"] <= 0x05000000
                          and s["flags"] & 3 != 3 for s in loads), "invalid image layout")
    require(any(s["flags"] & 1 and s["va"] <= elf["entry"] < s["va"] + s["size"]
                for s in loads), "entry is not executable")
    return dict(sha256=base.digest(path), bytes=path.stat().st_size)


def build(args):
    args.work.mkdir(parents=True, exist_ok=True)
    require(not args.catalog.exists(), "use a fresh catalog directory")
    stage, identity = source(args)
    env, libraries = environment(args)
    cargo = subprocess.check_output(["rustup", "which", "cargo"], text=True).strip()
    common = ["--release", "--locked", "--offline", "--target", TARGET, "--jobs", str(args.jobs)]
    comp = args.work / (stage.name + "-target")
    client = args.work / "standalone-target"
    link = [item for p in libraries for item in ("-C", f"link-arg={p}")]
    subprocess.run([cargo, "rustc", *common, "--target-dir", comp, "-p", "cosmic-comp",
                    "--bin", "cosmic-comp", "--no-default-features", "--features", "backend-cyxia",
                    "--", "-C", "link-arg=-Wl,--start-group", *link,
                    "-C", "link-arg=-Wl,--end-group", "-C", "strip=symbols"],
                   cwd=stage, env=env, check=True)
    subprocess.run([cargo, "build", *common, "--target-dir", client], cwd=PORT, env=env, check=True)
    require(base.tree_identity(stage)["sha256"] == identity["sha256"], "source mutated during build")
    require(all(base.digest(p) == info["sha256"] for p, info in libraries.items()),
            "static library mutated during build")
    args.catalog.mkdir(parents=True)
    assets(args.rootfs, args.catalog / "rootfs")
    binaries = {}
    for name, path in (("probe", args.sdk / "probe.elf"),
                       ("cosmic-comp", comp / TARGET / "release/cosmic-comp"),
                       ("wayland-client-probe", client / TARGET / "release/wayland-client-probe")):
        target = args.catalog / (name + ".elf")
        shutil.copyfile(path, target)
        binaries[name] = describe(target)
    report = dict(source=identity, assets=ASSETS, executables=binaries,
                  libraries={p.name: info for p, info in libraries.items()},
                  rustc=subprocess.check_output([env["RUSTC"], "-Vv"], text=True))
    (args.catalog / "build-report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(binaries, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "cargo-cache", "sdk", "mesa", "rootfs", "work", "catalog"):
        cli.add_argument("--" + name, type=lambda x: Path(x).resolve(), required=True)
    cli.add_argument("--jobs", type=int, default=3)
    cli.add_argument("--shm", action="store_true", help="also apply the pinned SHM renderer port")
    build(cli.parse_args())
