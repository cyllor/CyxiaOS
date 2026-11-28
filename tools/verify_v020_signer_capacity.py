#!/usr/bin/env python3
"""Verify the isolated native test-key Signer at 100 legal jobs and 16 jobs/s."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from check_elf import symbol
from run_qemu import Qmp
from test_v020_signed_scratch_vector import CATALOG, sign_scratch_fixture
from transport import FrameDecoder
from v020_production_qemu import GA_RAM, connect_qmp, sha, shutdown
from v020_tls_peer import FIXTURES
from verify_smp import require
from verify_v0199_sec_n import PEER_NODE
from verify_v020_role_recovery import dump, rows


ROOT = Path(__file__).resolve().parents[1]
GUESTS = ROOT / "target/aarch64-unknown-none/release"
VERIFIER = "cyxia-signer-capacity-verifier"
SIGNER = "cyxia-signer-capacity-signer"
PACKAGES = "cyxia-signer-capacity-packages.sig"
CONTEXT = b" " * 64 + b"TLS 1.3, server CertificateVerify\0"
JOBS, RATE, INTERVAL_NS, DEADLINE_NS = 100, 16, 62_500_000, 250_000_000
START = "V020_SIGNER_CAPACITY_START"
DONE = "V020_SIGNER_CAPACITY_DONE"
FAIL = "V020_SIGNER_CAPACITY_FAIL"
HEADER = struct.Struct("<6Q")
ROW = struct.Struct("<9Q112s64s")
REQUEST = struct.Struct("<IHH7Q32sH14s")


def build(output):
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    env["CARGO_TARGET_DIR"] = str(ROOT / "target")
    with TemporaryDirectory(prefix="cyx-signer-capacity-build-") as name, (output / "build.log").open("wb") as log:
        identity = Path(name)
        shutil.copyfile(FIXTURES / "b-test-cert.der", identity / "cert.der")
        shutil.copyfile(FIXTURES / "b-test-key.der", identity / "key.der")
        (identity / "peer.pin").write_bytes(PEER_NODE)
        guest_env = dict(env, CYXIA_LOCAL_ECHO_IDENTITY=str(identity), CC_aarch64_unknown_none="clang",
                         CFLAGS_aarch64_unknown_none="--target=aarch64-none-elf -ffreestanding -fno-stack-protector "
                         "-mno-outline-atomics -DRING_CORE_NOSTDLIBINC",
                         RUSTFLAGS="-C relocation-model=static -C code-model=large -C strip=debuginfo")
        subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-p", "cyxia-local-echo",
                        "--features", "guest-signer-capacity", "--target", "aarch64-unknown-none",
                        "--bin", VERIFIER, "--bin", "cyxia-echo-signer"], env=guest_env,
                       cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
        shutil.copyfile(GUESTS / "cyxia-echo-signer", GUESTS / SIGNER)
        message = (b"CYX/TLS-PACKAGES/v1" + struct.pack("<3Q", 1, 1, 1) + sha256(CATALOG[2]).digest()
                   + sha256((GUESTS / VERIFIER).read_bytes()).digest() + sha256((GUESTS / SIGNER).read_bytes()).digest())
        (GUESTS / PACKAGES).write_bytes(sign_scratch_fixture(identity, message))
        for name in (VERIFIER, SIGNER, PACKAGES):
            shutil.copyfile(GUESTS / name, output / name)
        subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-p", "cyxia-kernel",
                        "--target", "aarch64-unknown-none-softfloat", "--features", "v020-production-signer-capacity"],
                       env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    kernel = output / "capacity-kernel.elf"
    shutil.copyfile(ROOT / "target/aarch64-unknown-none-softfloat/release/cyxia-kernel", kernel)
    return kernel


def bind_packages(image, directory):
    verifier, signer, signature = [(directory / name).read_bytes() for name in (VERIFIER, SIGNER, PACKAGES)]
    a_key = (FIXTURES / "a-test-key.der").read_bytes()
    b_key = (FIXTURES / "b-test-key.der").read_bytes()
    require(a_key in verifier and b_key not in verifier and b_key in signer and a_key not in signer,
            "installed test client and server key custody differs")
    require(len(signature) == 64 and all(image.count(data) == 1 for data in (verifier, signer, signature)),
            "the measured kernel does not embed the exact fixture packages")
    return {name: sha256(data).hexdigest() for name, data in zip((VERIFIER, SIGNER, PACKAGES),
                                                               (verifier, signer, signature), strict=True)}


def verify_rows(raw, work):
    require(len(raw) == HEADER.size + JOBS * ROW.size
            and HEADER.unpack_from(raw) == (1, JOBS, RATE, INTERVAL_NS, DEADLINE_NS, JOBS),
            "short or incomplete native Signer evidence")
    samples, transcripts = [], set()
    first = ROW.unpack_from(raw, HEADER.size)[0]
    previous_retired = 0
    message_file = work / "message.bin"
    for index in range(JOBS):
        scheduled, prepared, issued, dispatched, finished, cpu, verified, retired, in_flight, request, signature = (
            ROW.unpack_from(raw, HEADER.size + index * ROW.size)
        )
        job = index + 1
        (magic, version, size, boot, verifier, conn_id, generation, key, nonce, expires,
         transcript, purpose, reserved) = REQUEST.unpack(request)
        require((magic, version, size, boot, verifier, conn_id, generation, key, nonce, purpose, reserved)
                == (0x43595347, 2, 112, 1, 1, job, job, 1, job, 1, bytes(14)),
                f"one-time authorization or TLS identity differs for job {job}")
        require(first > 0 and scheduled == first + index * INTERVAL_NS and previous_retired <= prepared <= scheduled
                and 0 <= issued - scheduled <= 1_000_000 and issued <= dispatched <= finished <= verified <= retired
                and expires - issued == DEADLINE_NS and finished < expires and 0 < cpu <= finished - dispatched
                and 1 <= in_flight <= 2,
                f"native release time, credit or deadline differs for job {job}")
        require(transcript != bytes(32) and transcript not in transcripts,
                f"job {job} repeats a CertificateVerify transcript")
        transcripts.add(transcript)
        message_file.write_bytes(CONTEXT + transcript)
        prediction = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER",
                                     "-inkey", FIXTURES / "b-test-key.der", "-in", message_file],
                                    capture_output=True, check=True, timeout=3).stdout
        require(signature == prediction, f"native Signer differs from independent Ed25519 for job {job}")
        samples.append(dict(job=job, scheduled_ns=scheduled, sealed_verifier_prepared_ns=prepared,
                            issued_ns=issued, signer_dispatched_ns=dispatched, signer_finished_ns=finished,
                            signer_cpu_ns=cpu, signer_queue_ns=dispatched-issued, expires_ns=expires,
                            verified_ns=verified, retired_ns=retired, in_flight=in_flight,
                            transcript_sha256=transcript.hex()))
        previous_retired = retired
    return samples


def capture(args, kernel, proof):
    output = args.output
    image = kernel.read_bytes()
    evidence = symbol(image, "V020_SIGNER_CAPACITY_EVIDENCE")
    require(evidence["size"] == HEADER.size + JOBS * ROW.size, "unexpected native Signer evidence layout")
    raw, lines, decoder = bytearray(), [], FrameDecoder()
    deadline = time.monotonic() + args.timeout
    qmp = None
    with TemporaryDirectory(prefix="cyx-capacity-qmp-") as name, (output / "qemu-stderr.log").open("wb") as stderr:
        work = Path(name)
        socket = work / "qmp"
        argv = [str(args.qemu), "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
                "-smp", "4", "-cpu", "cortex-a53", "-m", GA_RAM, "-accel", "tcg,thread=multi", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-qmp", f"unix:{socket},server=on,wait=off",
                "-global", "virtio-mmio.force-legacy=false", "-object", "rng-random,id=seed,filename=/dev/urandom",
                "-device", "virtio-rng-device,rng=seed", "-kernel", str(kernel)]
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=stderr) as process:
            try:
                with connect_qmp(process, str(socket), deadline) as conn:
                    qmp = Qmp(conn)
                    require("QMP" in qmp.receive(deadline), "missing QMP greeting")
                    qmp.execute("qmp_capabilities")
                    while not (rows(lines, DONE) or rows(lines, FAIL)):
                        require(time.monotonic() < deadline, "isolated Signer fixture timed out")
                        if not select.select([process.stdout], [], [], 0.05)[0]:
                            continue
                        chunk = os.read(process.stdout.fileno(), 65536)
                        require(chunk and len(raw) + len(chunk) < 2 * (1 << 20), "incomplete fixture serial")
                        raw.extend(chunk)
                        lines.extend(line.decode("ascii").rstrip("\n") for line in decoder.feed(chunk))
                    qmp.execute("stop")
                    require(qmp.execute("query-status")["status"] == "paused", "unable to stop the native Signer fixture")
                    protected = dump(qmp, output / "raw-signer-evidence.bin", evidence["pa"], evidence["size"])
                    shutdown(process, qmp)
            finally:
                if process.poll() is None:
                    shutdown(process, None)
                (output / "serial.bin").write_bytes(raw)
                (output / "serial.txt").write_text("\n".join(lines) + "\n")
                if qmp is not None:
                    (output / "qmp.jsonl").write_text("".join(json.dumps(line) + "\n" for line in qmp.transcript))
        proof["native_header"] = HEADER.unpack_from(protected)
        require(decoder.loss == decoder.corrupt == 0 and rows(lines, START) == [(JOBS, INTERVAL_NS, DEADLINE_NS)]
                and rows(lines, DONE) == [(JOBS, RATE, 1)] and not rows(lines, FAIL),
                f"native Signer capacity did not complete: {rows(lines, FAIL)}")
        verification_space = rows(lines, "V020_SIGNER_CAPACITY_VERIFIER")
        signing_space = rows(lines, "V020_SEC_N_SIGNER_SPACE")
        require(rows(lines, "V020_SEC_N_PACKAGE_AUTHORITY") == [(1, 1, 1)]
                and len(verification_space) == len(signing_space) == 1
                and verification_space[0][0] == 0x40 and signing_space[0][0] == 0x41
                and verification_space[0][1] > 0 and signing_space[0][1] > 0,
                "missing signed qualification or separate Verifier and Signer address spaces")
        samples = verify_rows(protected, work)
        proof.update(jobs=samples, verified_jobs=len(samples),
                     max_in_flight=max(sample["in_flight"] for sample in samples),
                     max_signer_cpu_ns=max(sample["signer_cpu_ns"] for sample in samples),
                     max_signer_queue_ns=max(sample["signer_queue_ns"] for sample in samples),
                     max_signer_wall_ns=max(sample["signer_finished_ns"]-sample["issued_ns"] for sample in samples),
                     max_release_lateness_ns=max(sample["issued_ns"]-sample["scheduled_ns"] for sample in samples),
                     raw_evidence_sha256=sha256(protected).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "output", "kernel", "packages"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(), required=name in ("qemu", "output"))
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    if (args.kernel is None) != (args.packages is None) or not 1 <= args.timeout <= 120:
        parser.error("supply both prebuilt inputs or neither and a bounded timeout")
    proof = dict(status="FAIL", scope="native isolated test-key Signer with sealed in-memory TLS Verifier")
    try:
        args.output.mkdir(mode=0o700)
    except OSError as error:
        parser.exit(1, f"{error}\n")
    try:
        require(sha(args.qemu) == args.qemu_sha256, "pinned QEMU digest differs")
        kernel = args.kernel or build(args.output)
        proof.update(qemu_sha256=sha(args.qemu), kernel_sha256=sha(kernel),
                     packages=bind_packages(kernel.read_bytes(), args.packages or args.output))
        capture(args, kernel, proof)
        require((sha(kernel), sha(args.qemu)) == (proof["kernel_sha256"], proof["qemu_sha256"]),
                "native fixture inputs changed during the run")
        proof["status"] = "PASS"
    except (OSError, EOFError, RuntimeError, ValueError, struct.error, subprocess.SubprocessError) as error:
        proof["error"] = str(error)
    path = args.output / "verification.json"
    path.write_text(json.dumps(proof, indent=2) + "\n")
    print(f"{proof['status']} {path}")
    return proof["status"] != "PASS"


if __name__ == "__main__":
    raise SystemExit(main())
