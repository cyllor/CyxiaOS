"""Package the offline COSMIC browser session. Never install pins automatically."""
import argparse
from dataclasses import asdict, replace
import json
from pathlib import Path
import shutil
import tempfile

if __package__:
    from . import chromium_wayland_policy as policy
    from . import chromium_start_image as v5, chromium_runtime_package as rp
    from . import chromium_segmented_runtime as segmented, chromium_sdk as sdk
else:
    import chromium_wayland_policy as policy
    import chromium_start_image as v5, chromium_runtime_package as rp
    import chromium_segmented_runtime as segmented, chromium_sdk as sdk

require = v5.require
BASE = 0x58800000
# TEST-ONLY T14: the v0303-browser-wayland-chrome-selftest kernel raises the
# guest from 1 GiB to 1.5 GiB (RAM_MIB = 1536) so the complete, unstripped
# chrome closure fits above MEDIA. Historical content_shell media stay 1 GiB.
END = 0xA000_0000
# T14 review: move MEDIA up to grow the private pool from 100.6 to 256 MiB
# (PRIVATE 0x52000000 .. shm::START 0x61FF0000). The chrome image still fits
# with 22.26 MB headroom. Historical content_shell media stays at BASE.
CHROME_BASE = 0x6200_0000
CHROME_ENTRY = "/app/out/CyxiaOSArm64/chrome"
# The combined desktop reserves an additional 512 MiB below the same image.
DESKTOP_BASE = 0x8200_0000
DESKTOP_END = 0xC000_0000
GUEST = Path("out/CyxiaOSArm64")
# Only the offline page, ANGLE/SwiftShader, ICU, V8, fontconfig and Latin
# fonts are used. Exclude inspector sources, test runner, mock Vulkan ICD,
# Qt shims and trace processor. ELF closure traversal still checks every NEEDED.
LIBS = ("libEGL.so", "libGLESv2.so", "libvk_swiftshader.so", "libvulkan.so.1")
BINARIES = ("content_shell", *LIBS)
ASSETS = ("content_shell.pak", "icudtl.dat", "vk_swiftshader_icd.json",
          "etc/fonts/fonts.conf", "test_fonts/LICENSE", "test_fonts/Arimo-Regular.ttf",
          "test_fonts/Arimo-Bold.ttf", "test_fonts/Tinos-Regular.ttf", "test_fonts/Cousine-Regular.ttf")
PREFIX = "/app/" + str(GUEST) + "/"


def required_files(manifest):
    """Select the target's startup data, even when packaging on a different host."""
    paths = rp.gn_entries(v5.ENTRY, manifest)
    # Chromium 158 Linux builds also list the default blob used to generate
    # the Blink context snapshot. Darwin cross-builds use the default directly.
    context = "v8_context_snapshot.bin"
    snapshot = context if PREFIX + context in paths else "snapshot_blob.bin"
    files = (*BINARIES, *ASSETS, snapshot)
    for name in files:
        require(paths.get(PREFIX + name) is False, "Missing from GN runtime: " + name)
    return files


def stage(out, runtime_root, work):
    out = out.resolve(strict=True)
    files = required_files(out / "content_shell.runtime_deps")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        app = Path(tmp)
        for relative in files:
            origin = out / relative
            require(origin.resolve(strict=True) == origin and origin.is_file() and origin.stat().st_size,
                    "Invalid file: " + relative)
            target = app / GUEST / relative
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(origin, target)
            require(sdk.digest(origin) == sdk.digest(target), "Runtime input changed")
        graph = rp.package(app, runtime_root, work / "package", v5.ENTRY,
                           extra_libraries=[PREFIX + s for s in LIBS],
                           assets=[PREFIX + s for s in files if s not in BINARIES])
    return graph


def check_build(receipt):
    build = sdk.document(receipt)
    args = build["gn_args"]
    binary = Path(build["binary"]["path"])
    out = binary.parent
    require(build["status"] == "CONTENT_SHELL_BUILT" and build["target_built"] is True
            and build.get("resource_policy") == policy.receipt()
            and build["runtime_authorized"] is False and binary.name == "content_shell"
            and args["target_cpu"] == "arm64" and args["target_os"] == "linux"
            and args["ozone_platform"] == "wayland" and args["ozone_platform_headless"] is False
            and args["cyxia_native_owner_trial"] and args["v8_enable_sandbox"]
            and args["v8_cyxiaos_require_secure_sandbox"] and args["v8_cyxiaos_small_va_sandbox"]
            and build["ozone_wayland"]["target"] == "//ui/ozone/platform/wayland:wayland",
            "Native Ozone Wayland build required")
    require(sdk.digest(binary)["sha256"] == build["binary"]["sha256"]
            and sdk.digest(out / "content_shell.runtime_deps")["sha256"] == build["runtime_deps"]["sha256"],
            "Stale shell or runtime manifest")
    return out, build["binary"]["sha256"]

def rust_pin(pin, result):
    windows = {(BASE, 0x8000_0000), (CHROME_BASE, END), (DESKTOP_BASE, DESKTOP_END)}
    require((pin.base, pin.end) in windows and 2 <= pin.elfs <= pin.files <= 6000 and
            result["root"] == pin.root and result["elf"] == pin.elfs and
            result["assets"] == pin.files - pin.elfs and result["closure"] == pin.closure and
            result["bytes"] <= pin.end - pin.base, "inconsistent Wayland binding")
    root = bytes.fromhex(pin.root)
    require(len(root) == 32 and any(root), "invalid Wayland root")
    return (f'//! Offline COSMIC trial. Only this exact public test image is admitted.\n'
            f'pub(crate) const FILES: usize = {pin.files};\n'
            f'pub(crate) const ELFS: usize = {pin.elfs};\n'
            f'pub(crate) const PAGES: usize = {result["pages"]};\n'
            f'pub(super) const PAYLOAD: usize = {result["data_offset"]};\n'
            '#[rustfmt::skip]\n'
            f'pub(super) const ROOT: [u8; 32] = {list(root)};\n')


def propose(receipt, runtime_root, work, checker):
    out, expected = check_build(receipt)
    work.mkdir(exist_ok=False)
    graph = stage(out, runtime_root, work)
    shell = graph["objects"][v5.ENTRY]["sha256"]
    require(shell == expected, "entry changed while packaging")
    count = len(graph["objects"])
    pin = v5.Binding("", graph["closure_sha256"], shell, count + len(graph["assets"]), count, BASE)
    staged = segmented.stage(work / "package", pin.closure, work / "extents", checker)
    require(not staged["errors"], "Wayland loader rejected an object")
    result = v5._pack(work / "package", work / "extents", checker, work / "browser.v5",
                      pin, propose=True)
    pin = replace(pin, root=result["root"])
    (work / "wayland_medium.rs").write_text(rust_pin(pin, result))
    (work / "binding.json").write_text(json.dumps(asdict(pin), indent=2) + "\n")
    return result


def propose_chrome(package, closure, work, checker):
    """TEST-ONLY: pack the complete, unstripped chrome closure as one V5 medium.

    Unlike the content_shell path above, this admits every object and asset
    from an already verified package (no symbol stripping, no asset pruning).
    The 1.5 GiB guest is a local test profile only; the public fixture key
    grants no production authority and the EL1 pin still binds this exact image.
    """
    package = package.resolve(strict=True)
    work.mkdir(exist_ok=False)
    graph = rp.sdk.document(package / "closure.json")
    require(graph.get("closure_sha256") == closure and graph["entrypoints"] == [CHROME_ENTRY],
            "invalid chrome package")
    count = len(graph["objects"])
    pin = v5.Binding("", closure, graph["objects"][CHROME_ENTRY]["sha256"],
                     count + len(graph["assets"]), count, CHROME_BASE, END)
    staged = segmented.stage(package, closure, work / "extents", checker)
    require(not staged["errors"], "Wayland loader rejected an object")
    result = v5._pack(package, work / "extents", checker, work / "browser.v5",
                      pin, propose=True, entry=CHROME_ENTRY)
    pin = replace(pin, root=result["root"])
    (work / "wayland_medium.rs").write_text(rust_pin(pin, result))
    (work / "binding.json").write_text(json.dumps(asdict(pin), indent=2) + "\n")
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("receipt", "runtime-root", "work", "checker"):
        cli.add_argument("--" + name, required=True, type=Path)
    print(json.dumps(propose(**vars(cli.parse_args())), indent=2))
