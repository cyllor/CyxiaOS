"""One local Darwin B02 CPU diagnostic on a signed periodic OFF image."""
import argparse
import json
from pathlib import Path
import shutil
import sys

if __package__:
    from . import qemu_darwin_threads
    from . import verify_v0303_realtime_default as rt
else:
    import qemu_darwin_threads
    import verify_v0303_realtime_default as rt


def compile_workload(rustc, output, case, *, pacing):
    rt.require(case == "periodic" and pacing in ("relative", "absolute"), "unknown B02 workload")
    return rt.compile_periodic_business(rustc, output, rt.TERMS[case], rt.PERIOD_NS,
                                        absolute=pacing == "absolute")


def build(work, pacing):
    """Each arm gets its own fresh signed fixture and work/target."""
    work.mkdir()
    fixture = work / "fixture"
    rustc = shutil.which("rustc")

    def workload(compiler, output, case):
        return compile_workload(compiler, output, case, pacing=pacing)

    prepared = rt.prepare_signed_fixture(fixture, rustc, "periodic", "off", workload, rt.periodic_policy)
    kernel, _ = rt.build(work, fixture, shutil.which("cargo"), rustc)
    rt.require(all(rt.digest(fixture / "catalog" / name) == digest
                   for name, digest in prepared["catalog_sha256"].items()), "catalog changed during build")
    return kernel, fixture


def observe(kernel, fixture, source, output, pacing="relative"):
    rt.require(sys.platform == "darwin", "Darwin diagnostic only")
    binary = source / "build/qemu-system-aarch64"
    identity = rt.attest_production_qemu(binary, source)
    package, compiled = compile_workload(shutil.which("rustc"), output, "periodic", pacing=pacing)
    rt.require(package == (fixture / "catalog/business-package.elf").read_bytes()
               and package in kernel.read_bytes(), "periodic workload differs from supplied kernel")
    image = output / "kernel.elf"
    shutil.copyfile(kernel, image)
    rt.write_json(output / "plan.json", {
        "kind": "DARWIN_PERIODIC_DIAGNOSTIC", "case": "periodic", "control_plane": "off",
        "pacing": pacing, "qemu": identity, "build": compiled, "kernel_sha256": rt.digest(image),
        "seed_sha256": rt.digest(fixture / "seed.raw"), "linux_treatment": "NOT_RUN",
        "judge_sha256": {Path(file).name: rt.digest(file)
                         for file in (__file__, rt.__file__, qemu_darwin_threads.__file__)},
        "timeout_seconds": rt.TIMEOUT_SECONDS, "formal_verdict": False})
    return rt.capture(binary, source, image, fixture, output / "capture", "periodic",
                      darwin_diagnostic=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    image = parser.add_mutually_exclusive_group(required=True)
    image.add_argument("--kernel", type=Path)
    image.add_argument("--build", type=Path, help="new directory for disposable fixture and isolated Cargo target")
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--pacing", choices=("relative", "absolute"), default="relative")
    for arg in ("qemu-source", "output"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    if bool(args.fixture) != bool(args.kernel):
        parser.error("use --kernel with --fixture, or --build alone")
    rt.require(sys.platform == "darwin", "Darwin diagnostic only")
    kernel, fixture = (build(args.build.resolve(), args.pacing) if args.build else
                       (args.kernel.resolve(), args.fixture.resolve()))
    result = observe(kernel, fixture, args.qemu_source.resolve(), args.output.resolve(), args.pacing)
    print(json.dumps(result, indent=2))
    sys.exit(int(result["status"] != "OBSERVED"))
