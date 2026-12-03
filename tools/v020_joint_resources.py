"""Read back native D5 VirtIO descriptor pressure in a stopped signed guest."""

import struct
from hashlib import sha256

from check_elf import symbol
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES
from verify_smp import require
from verify_v020_role_recovery import dump


WINDOW_NS = 100_000_000
SECTOR = 512
TRANSFER = BLOCK_BYTES // 2
DMA_CHAINS = 8
RECOVERY_CHAINS = BLOCK_BYTES // TRANSFER
SECTORS = (0, 4, 8, 12, BITMAP_START * 8, BITMAP_START * 8 + 4)
OWNERS = ("other", "open_writes", "file_fsync", "audit", "file")
HEADER_WORDS = 14
CHAIN_WORDS = 7
OWNER_WORDS = 7
TRACE_WORDS = HEADER_WORDS + len(SECTORS) * CHAIN_WORDS + len(OWNERS) * OWNER_WORDS
QUEUE_BYTES = (3 + 2 * DMA_CHAINS) * BLOCK_BYTES


def capture_joint_io(qmp, elf, output):
    """Capture actual request, response and ring bytes as well as the CPU witness."""
    trace = symbol(elf, "V020_G1_SHARED_IO_TRACE")
    queue = symbol(elf, "V020_DMA_BLOCK_QUEUE")
    require(trace["size"] == TRACE_WORDS * 8 and queue["size"] == QUEUE_BYTES,
            "unexpected signed D5 resource witness geometry")
    return {
        "trace": dump(qmp, output / "shared-io-trace.bin", trace["pa"], trace["size"]),
        "queue": dump(qmp, output / "shared-io-queue.bin", queue["pa"], queue["size"]),
        "pa": queue["pa"],
    }


def verify_joint_io(raw, seed, epoch, *, required=("open_writes", "file_fsync", "audit"), windows=(),
                    requalified_open=False):
    """Require real held read completions, refusal at the boundary, and real reserved I/O."""
    trace, queue, queue_pa = raw["trace"], raw["queue"], raw["pa"]
    require(set(required) <= set(OWNERS), "unknown signed D5 resource observation owner")
    require(len(trace) == TRACE_WORDS * 8 and len(queue) == QUEUE_BYTES
            and queue_pa > 0 and queue_pa % BLOCK_BYTES == 0,
            "incomplete stopped signed D5 resource witness")
    words = struct.unpack(f"<{TRACE_WORDS}Q", trace)
    (version, owner_epoch, start, capacity, ordinary, reserve, held_descriptors,
     before_published, before_completed, refused, peak, last, published, completed) = words[:HEADER_WORDS]
    require((version, owner_epoch, capacity, ordinary, reserve, held_descriptors, refused, peak)
            == (1, epoch, DMA_CHAINS, len(SECTORS), RECOVERY_CHAINS, 2 * len(SECTORS), 1, 2 * DMA_CHAINS)
            and completed == published and before_published == before_completed and 0 < start < last,
            "the ordinary boundary or complete-block recovery reserve was not exercised")
    avail_idx = struct.unpack_from("<H", queue, BLOCK_BYTES + 2)[0]
    used_idx = struct.unpack_from("<H", queue, 2 * BLOCK_BYTES + 2)[0]
    require(avail_idx == published % (1 << 16) and used_idx == completed % (1 << 16),
            "device ring cursors disagree with completed native operations")

    chains = []
    nonzero_seed_bytes = False
    with seed.open("rb") as disk:
        for offset, expected_sector in enumerate(SECTORS):
            at = HEADER_WORDS + offset * CHAIN_WORDS
            sector, slot, generation = words[at:at + 3]
            require((sector, slot) == (expected_sector, offset) and generation != 0,
                    "missing, stale or duplicate ordinary token")
            request = (3 + slot) * BLOCK_BYTES
            response = (3 + DMA_CHAINS + slot) * BLOCK_BYTES
            read_desc = struct.unpack_from("<QIHH", queue, slot * 32)
            write_desc = struct.unpack_from("<QIHH", queue, slot * 32 + 16)
            require(read_desc == (queue_pa + request, 16, 1, slot * 2 + 1)
                    and write_desc == (queue_pa + response, TRANSFER + 1, 2, 0)
                    and struct.unpack_from("<IIQ", queue, request) == (0, 0, sector)
                    and queue[response + TRANSFER] == 0, "retained READ chain was repurposed")
            disk.seek(sector * SECTOR)
            data = disk.read(TRANSFER)
            digest = sha256(data).digest()
            require(len(data) == TRANSFER and queue[response:response + TRANSFER] == data
                    and trace[(at + 3) * 8:(at + 7) * 8] == digest,
                    "completed read does not match the independent scratch seed and DMA response")
            nonzero_seed_bytes |= any(data)
            chains.append({"sector": sector, "slot": slot, "generation": generation,
                           "sha256": digest.hex()})
    require(nonzero_seed_bytes, "read-back data did not contain a canary")
    for slot in range(ordinary, capacity):
        request = (3 + slot) * BLOCK_BYTES
        response = (3 + DMA_CHAINS + slot) * BLOCK_BYTES
        require(queue[request:request + 16] == bytes(16)
                and queue[response:response + TRANSFER + 1] == bytes(TRANSFER + 1),
                "the reserved chain retained an unacknowledged operation")

    start_window = start // WINDOW_NS
    replayed = {row["window"] for row in windows}
    activity = {}
    extra_chains = 0
    latest_owner = start
    for i, owner in enumerate(OWNERS):
        at = HEADER_WORDS + ordinary * CHAIN_WORDS + i * OWNER_WORDS
        reads, writes, flushes, first, finish, active, durable = words[at:at + OWNER_WORDS]
        count = reads + writes + flushes
        require(not durable & ~active and active.bit_count() <= count and durable.bit_count() <= flushes
                and (start <= first <= finish <= last if count else first == finish == active == durable == 0),
                f"inconsistent protected operation counts for {owner}")
        # record_transfer derives first/last and both bitmaps from the same
        # completion timestamp. It records only the first 64 windows after
        # START, so later operations must not fabricate a represented window.
        if count:
            first_bit = first // WINDOW_NS - start_window
            last_bit = finish // WINDOW_NS - start_window
            allowed = (((1 << (min(last_bit, 63) + 1)) - 1) ^ ((1 << first_bit) - 1)
                       if first_bit < 64 else 0)
            endpoints = ((1 << first_bit) if first_bit < 64 else 0) | (
                (1 << last_bit) if last_bit < 64 else 0)
            require(not active & ~allowed and active & endpoints == endpoints,
                    f"inconsistent protected operation windows for {owner}")
            # A non-FLUSH window requires a read/write; any later unrecorded
            # completion also needs its own operation. A stopped half-published
            # record cannot establish a complete witness.
            require((active & ~durable).bit_count() <= reads + writes
                    and (last_bit >= 64 or not flushes or bool(durable))
                    and active.bit_count() + int(last_bit >= 64) <= count
                    and (count != 1 or first == finish),
                    f"inconsistent protected operation kinds or endpoints for {owner}")
            latest_owner = max(latest_owner, finish)
        if owner == "open_writes" and requalified_open:
            require(reads > 0 and writes == flushes == 0,
                    "OPEN requalification did not remain read-only under pressure")
        elif owner in required:
            require(reads > 0 and writes > 0 and flushes > 0, f"no durable {owner} I/O under pressure")
        windows_with_io = {start_window + bit for bit in range(64) if active & 1 << bit}
        activity[owner] = {
            "reads": reads, "writes": writes, "flushes": flushes,
            "first_ns": first, "last_ns": finish,
            "windows_with_io": sorted(windows_with_io),
            "windows_with_flush": [start_window + bit for bit in range(64) if durable & 1 << bit],
            "replayed_windows_with_io": sorted(windows_with_io & replayed),
        }
        extra_chains += RECOVERY_CHAINS * (reads + writes) + flushes
    require(last == latest_owner, "global LAST differs from latest owner completion")
    require(published - before_published == ordinary + extra_chains,
            "driver submitted or discarded a chain outside the protected accounting")
    return {
        "status": "PASS",
        "scope": "signed same-device VirtIO-blk descriptor retention",
        "ordinary_held": ordinary, "ordinary_refused": refused,
        "reserved_chains": reserve, "peak_descriptors": peak,
        "hold_started_ns": start, "last_live_check_ns": last,
        "replayed_full_windows_while_held": sorted(window for window in replayed if window * WINDOW_NS >= start),
        "operations": activity, "held_reads": chains,
    }
