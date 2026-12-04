#!/usr/bin/env python3
"""Measure legitimate connections on the signed single-peer QEMU Echo fixture."""

import argparse
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from build_v020_role_recovery_fixture import TEST_TRUST_ANCHOR
from check_elf import symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import connect_qmp, sha, shutdown
from v020_tls_peer import FIXTURES, exchange
from verify_smp import require
from verify_v020_role_recovery import NET_READY, dump, qemu_command, rows
from verify_v020_sec_f import clone_raw


LEGITIMATE_CONNECTIONS_PER_SECOND = 5
CONNECTION_INTERVAL_NS = 1_000_000_000 // LEGITIMATE_CONNECTIONS_PER_SECOND
N10B_PENDING_TARGET_NS = 300_000_000
N13_PENDING_TARGET_NS = 600_000_000
NETWORK_RTT_MAX_US = 20_000
SIGNER_DEADLINE_NS = 250_000_000
BASELINE_INTERVAL_NS = 1_000_000_000
SCHEDULE_TOLERANCE_NS = 50_000_000
MAX_CONNECTIONS = 100
WIRE_SNAPLEN = 65535
FLOW = struct.Struct("<14Q")
PEER = IPv4Address("10.0.2.2")
GUEST = IPv4Address("10.0.2.15")


def retired_flow(raw, connection, epoch, verifier_generation, key_generation, peer):
    (generation, boot, verifier, key, source, admit, started, finished, expires,
     promoted, retired, first_dispatch, signer_cpu, syn_openings) = FLOW.unpack(raw)
    require(generation == connection and syn_openings == generation
            and (boot, verifier, key, source) == (epoch, verifier_generation, key_generation, int(peer)),
            "flow witness, initial SYN budget or connection identity disagrees")
    require(0 < admit <= started <= first_dispatch <= finished <= promoted <= retired and finished < expires
            and 0 < signer_cpu <= finished - first_dispatch
            and 0 < expires - started <= SIGNER_DEADLINE_NS,
            "flow phases or Signer deadline disagree")
    return dict(connection_generation=generation, boot_epoch=boot, verifier_generation=verifier,
                key_generation=key, source=str(peer), admitted_ns=admit, signer_started_ns=started,
                signer_finished_ns=finished, signer_expires_ns=expires,
                authenticated_ns=promoted, retired_ns=retired,
                pending_ns=promoted - admit, signer_wall_ns=finished - started,
                signer_queue_ns=first_dispatch - started, signer_cpu_ns=signer_cpu,
                syn_budget_openings=syn_openings)


def valid_internet_checksum(data):
    # One's-complement sum, including the transmitted checksum and odd-byte padding.
    if len(data) % 2:
        data += b"\0"
    total = sum(word[0] for word in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total == 0xffff


def require_complete_tcp(frame, original):
    # The caller has already identified a candidate with a fixed IPv4 header.
    total = struct.unpack_from("!H", frame, 16)[0]
    fragment = struct.unpack_from("!H", frame, 20)[0]
    require(40 <= total <= original - 14 and total <= len(frame) - 14,
            "incomplete or invalid IPv4 length in handshake evidence")
    require(fragment & 0xbfff == 0, "fragmented or reserved IPv4 flags in handshake evidence")
    require(valid_internet_checksum(frame[14:34]), "invalid IPv4 checksum in handshake evidence")
    tcp = frame[34:14 + total]
    require(20 <= (tcp[12] >> 4) * 4 <= len(tcp), "invalid TCP header length in handshake evidence")
    pseudo = frame[26:34] + struct.pack("!BBH", 0, 6, len(tcp))
    require(valid_internet_checksum(pseudo + tcp), "invalid TCP checksum in handshake evidence")


def wire_rtts(raw, port, count):
    require(24 <= len(raw) <= 4 * (1 << 20) and raw[:8] == bytes.fromhex("d4c3b2a102000400"),
            "unexpected Ethernet capture format")
    snaplen, link_type = struct.unpack_from("<2I", raw, 16)
    require(snaplen in (64, WIRE_SNAPLEN) and link_type == 1, "unexpected Ethernet capture format")
    offset = 24
    opened, replies, durations = {}, {}, {}
    while offset < len(raw):
        require(len(raw) - offset >= 16, "truncated packet header")
        seconds, micros, captured, original = struct.unpack_from("<4I", raw, offset)
        offset += 16
        require(micros < 1_000_000 and captured <= min(snaplen, original, len(raw) - offset),
                "invalid capture timestamp or size")
        frame = raw[offset:offset + captured]
        offset += captured
        if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[14] != 0x45 or frame[23] != 6:
            continue
        from_peer = frame[26:34] == PEER.packed + GUEST.packed
        from_guest = frame[26:34] == GUEST.packed + PEER.packed
        source, target, seq, ack = struct.unpack_from("!HHII", frame, 34)
        flags = frame[47] & 0x17
        stamp = seconds * 1_000_000 + micros
        if from_peer and target == port and flags == 2:
            require_complete_tcp(frame, original)
            # F07 pre-authentication TCP does not support client SYN data/TFO.
            require(struct.unpack_from("!H", frame, 16)[0] == 20 + (frame[46] >> 4) * 4,
                    "client SYN data is not valid handshake evidence")
            require(source not in opened and len(opened) < count, "repeated or unexpected normal TCP opening")
            opened[source] = ((seq + 1) & 0xffff_ffff, stamp)
        if from_guest and source == port and target in opened and flags == 0x12:
            require_complete_tcp(frame, original)
            next_seq, began = opened[target]
            require(ack == next_seq and stamp >= began and target not in replies,
                    "captured SYN-ACK does not match its normal SYN")
            replies[target] = ((seq + 1) & 0xffff_ffff, stamp)
        if from_peer and target == port and source in replies and source not in durations and flags == 0x10:
            next_sequence, sent = replies[source]
            if seq == opened[source][0] and ack == next_sequence:
                require_complete_tcp(frame, original)
                require(stamp >= sent, "captured TCP handshake clock went backwards")
                durations[source] = stamp - sent
    require(len(opened) == len(replies) == len(durations) == count,
            "incomplete normal TCP handshakes at the guest Ethernet tap")
    return [durations[source] for source in opened]


def run(args, proof):
    output = args.output
    manifest = (args.catalog / "key-manifest.bin").read_bytes()
    require((args.catalog / "offline-ed25519-pubkey.bin").read_bytes() == TEST_TRUST_ANCHOR
            and len(manifest) == 184 and manifest[:8] == b"CYXNET01" and manifest[73] == 1,
            "expected the public scratch startup authority and active signed network policy")
    key, verifier_generation = struct.unpack_from("<2Q", manifest, 8)
    port_inside = struct.unpack_from("<H", manifest, 74)[0]
    evidence = symbol(args.elf.read_bytes(), "V020_RESIDENT_NET_FLOW_EVIDENCE")
    require(evidence["size"] == FLOW.size, "unsupported native flow witness size")
    disk = output / "scratch.raw"
    clone_raw(args.scratch_disk, disk)
    deadline = time.monotonic() + args.timeout
    raw, lines = bytearray(), []
    decoder = FrameDecoder()
    qmp = None
    with TemporaryDirectory(prefix="cyx-signed-echo-") as temp, (output / "qemu-stderr.log").open("wb") as stderr:
        socket_path = Path(temp) / "qmp"
        args.tls_server = FIXTURES
        command, port = qemu_command(args, disk, socket_path)
        capture = output / "wire-headers.pcap"
        command += ["-object", f"filter-dump,id=normalecho,netdev=peer,file={capture},maxlen={WIRE_SNAPLEN}"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr) as process:
            def serial(wait):
                if not select.select([process.stdout], [], [], wait)[0]:
                    return
                chunk = os.read(process.stdout.fileno(), 65536)
                require(chunk, "signed guest stopped before Echo measurement completed")
                raw.extend(chunk)
                require(len(raw) <= 2 * (1 << 20), "signed guest exceeded the serial capture bound")
                observed = [line.decode("ascii").rstrip("\n") for line in decoder.feed(chunk)]
                lines.extend(observed)
                require(not any(line.startswith("V020_STARTUP state=SECURE_DEGRADED") for line in observed),
                        "signed guest fenced before Echo measurement completed")

            try:
                with connect_qmp(process, str(socket_path), deadline) as connection:
                    qmp = Qmp(connection)
                    require("QMP" in qmp.receive(deadline), "missing QMP greeting")
                    qmp.execute("qmp_capabilities")
                    while not rows(lines, NET_READY):
                        require(time.monotonic() < deadline, "signed network readiness timed out")
                        serial(0.02)
                    require(rows(lines, NET_READY) == [(args.boot_epoch, key, port_inside)],
                            "signed listener has a different BootEpoch, key generation or port")
                    schedule_start = time.monotonic_ns()
                    warmups = int(args.warmup)
                    for index in range(args.connections + warmups):
                        scheduled = schedule_start + max(0, index - warmups) * args.interval_ns
                        while (remaining := scheduled - time.monotonic_ns()) > 0:
                            serial(min(remaining / 1_000_000_000, 0.02))
                        started = time.monotonic_ns()
                        if started - scheduled > SCHEDULE_TOLERANCE_NS:
                            proof["missed_schedule"] = dict(index=index, expected_ns=scheduled, observed_ns=started)
                        require(time.monotonic() < deadline and "missed_schedule" not in proof,
                                "normal connection missed its host schedule")
                        host = exchange(port, min(0.75, deadline - time.monotonic()), orderly_close=True)
                        completed = time.monotonic_ns()
                        require(host["tls_close_notify_verified"] and host["tcp_orderly_eof"],
                                "pinned peer did not complete the ordinary TLS and TCP close")
                        require(0 <= host["tcp_started_ns"] - scheduled <= SCHEDULE_TOLERANCE_NS,
                                "normal TCP connect missed its host schedule")
                        generation = index + 1
                        while True:
                            serial(0)
                            candidate = dump(qmp, Path(temp) / "flow.bin", evidence["pa"], FLOW.size)
                            seen = struct.unpack_from("<Q", candidate)[0]
                            require(seen <= generation and time.monotonic() < deadline,
                                    "native owner skipped a connection or did not retire it in time")
                            if seen == generation:
                                stable = dump(qmp, Path(temp) / "flow.bin", evidence["pa"], FLOW.size)
                                if stable == candidate:
                                    break
                            serial(0.002)
                        (output / f"flow-{generation:03d}.bin").write_bytes(candidate)
                        observed = dict(
                            host_scheduled_ns=scheduled, host_started_ns=started,
                            host_completed_ns=completed, tls=host,
                            **retired_flow(candidate, generation, args.boot_epoch, verifier_generation, key, PEER),
                        )
                        if index < warmups:
                            proof["warmup"] = observed
                            schedule_start = time.monotonic_ns() + args.interval_ns
                        else:
                            proof["flows"].append(observed)
                    require(decoder.loss == decoder.corrupt == 0, "signed guest serial evidence was lost or corrupt")
                    shutdown(process, qmp)
            finally:
                if process.poll() is None:
                    shutdown(process, None)
                (output / "serial.bin").write_bytes(raw)
                (output / "serial.txt").write_text("\n".join(lines) + "\n")
                if qmp is not None:
                    (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
    observations = ([proof["warmup"]] if args.warmup else []) + proof["flows"]
    all_rtts = wire_rtts(capture.read_bytes(), port_inside, len(observations))
    require(len({sample["tls"]["request_sha256"] for sample in observations}) == len(observations),
            "normal Echo challenges were repeated")
    for sample, rtt in zip(observations, all_rtts, strict=True):
        sample["guest_virtual_wire_rtt_us"] = rtt
    rtts = all_rtts[warmups:]
    pending = max(sample["pending_ns"] for sample in proof["flows"])
    proof.update(
        max_native_tls_pending_ns=pending,
        max_native_signer_wall_ns=max(sample["signer_wall_ns"] for sample in proof["flows"]),
        max_native_signer_queue_ns=max(sample["signer_queue_ns"] for sample in proof["flows"]),
        max_native_signer_cpu_ns=max(sample["signer_cpu_ns"] for sample in proof["flows"]),
        max_guest_virtual_wire_rtt_us=max(rtts),
        observed_within_n10b_pending_target=pending <= N10B_PENDING_TARGET_NS,
        observed_within_n13_pending_target=pending <= N13_PENDING_TARGET_NS,
        observed_within_network_rtt_target=max(rtts) <= NETWORK_RTT_MAX_US,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("qemu", "elf", "catalog", "scratch-disk", "output"):
        parser.add_argument("--" + option, type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--boot-epoch", type=int, required=True)
    parser.add_argument("--connections", type=int, default=10)
    parser.add_argument("--baseline", action="store_true", help="measure positive flows one second apart")
    parser.add_argument("--warmup", action="store_true", help="retire one separately recorded Echo before timing")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    if not (1 <= args.connections <= MAX_CONNECTIONS and 1 <= args.timeout <= 120 and args.boot_epoch > 0):
        parser.error("expected a bounded positive connection count, timeout and BootEpoch")
    args.interval_ns = BASELINE_INTERVAL_NS if args.baseline else CONNECTION_INTERVAL_NS
    proof = dict(status="FAIL", scope="signed legitimate single-peer QEMU loopback", flows=[],
                 offered_connections_per_second=1_000_000_000 // args.interval_ns,
                 frozen_n10b="NOT_RUN", frozen_n13="NOT_RUN", isolated_signer_capacity="NOT_RUN")
    try:
        args.output.mkdir(mode=0o700)
    except OSError as error:
        parser.exit(1, f"{error}\n")
    try:
        proof.update(elf_sha256=sha(args.elf), qemu_sha256=sha(args.qemu))
        require(proof["qemu_sha256"] == args.qemu_sha256, "QEMU binary differs from the expected digest")
        run(args, proof)
        require((sha(args.elf), sha(args.qemu)) == (proof["elf_sha256"], proof["qemu_sha256"]),
                "native test inputs changed during the run")
        proof["status"] = "PASS"
    except (OSError, EOFError, RuntimeError, ValueError, struct.error, subprocess.SubprocessError) as error:
        proof["error"] = str(error)
    (args.output / "verification.json").write_text(json.dumps(proof, indent=2) + "\n")
    print(f"{proof['status']} {args.output / 'verification.json'}")
    return proof["status"] != "PASS"


if __name__ == "__main__":
    raise SystemExit(main())
