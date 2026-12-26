"""One local Darwin B02 CPU diagnostic on an existing signed periodic OFF image."""
import argparse
import json
from pathlib import Path
import shutil
import sys

import qemu_darwin_threads
import verify_v0303_realtime_default as rt


def observe(kernel, fixture, source, output):
    rt.require(sys.platform == "darwin", "Darwin diagnostic only")
    binary = source / "build/qemu-system-aarch64"
    identity = rt.attest_production_qemu(binary, source)
    package, build = rt.compile_business(shutil.which("rustc"), output, "periodic")
    rt.require(package == (fixture / "catalog/business-package.elf").read_bytes()
               and package in kernel.read_bytes(), "periodic workload differs from supplied kernel")
    image = output / "kernel.elf"
    shutil.copyfile(kernel, image)
    rt.write_json(output / "plan.json", {
        "kind": "DARWIN_PERIODIC_DIAGNOSTIC", "case": "periodic", "control_plane": "off",
        "qemu": identity, "build": build, "kernel_sha256": rt.digest(image),
        "seed_sha256": rt.digest(fixture / "seed.raw"), "linux_treatment": "NOT_RUN",
        "judge_sha256": {Path(file).name: rt.digest(file)
                         for file in (__file__, rt.__file__, qemu_darwin_threads.__file__)},
        "timeout_seconds": rt.TIMEOUT_SECONDS, "formal_verdict": False})
    return rt.capture(binary, source, image, fixture, output / "capture", "periodic",
                      darwin_diagnostic=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("kernel", "fixture", "qemu-source", "output"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    result = observe(args.kernel.resolve(), args.fixture.resolve(),
                     args.qemu_source.resolve(), args.output.resolve())
    print(json.dumps(result, indent=2))
    sys.exit(int(result["status"] != "OBSERVED"))
