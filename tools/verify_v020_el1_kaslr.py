"""Verify actual EL1 placement, relocation words, and aliases on pinned QEMU."""

import argparse
import base64
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time

from elf64 import decode, require, symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import connect_qmp, qemu_args, sha, shutdown
from verify_v020_signed_resident import frame_geometry, verify_frame_table, verify_role_mappings
from verify_v13_storage_faults import copy_sparse


PAGE = 4096
LINK_DIRECT = 0xFFFFFFC000000000
PLACEMENT_BASE = 0xFFFFFF8002000000
PLACEMENT_ALIGN = 0x200000
PHYS_ENTRY = 0x40200000
PHYS_END = 0x44000000
PA_MASK = (1 << 40) - PAGE
RO_RX = 0x0040000000000783
RO_XN = 0x0060000000000783
RW_XN = 0x0060000000000703
RELA = struct.Struct("<QQQ")
MALFORMED_RELOCATIONS = ("invalid-reloc", "duplicate-reloc", "outside-reloc")
USER_LEAF = (1 << 53) | 0xf43
USER_RO, USER_XN = 1 << 7, 1 << 54


def linked_view(image):
    layout = decode(image)
    require(layout["kind"] == 3 and layout["machine"] == 183 and layout["entry"] == PHYS_ENTRY,
            "expected a freestanding AArch64 PIE with the pinned physical entry")
    loads = layout["segments"]
    require(all(row["type"] == 1 for row in loads) and [row["flags"] for row in loads] == [5, 6, 5, 4, 6],
            "unexpected W^X or loader program headers")
    previous = PHYS_ENTRY
    for index, row in enumerate(loads):
        pa, va, size = row["pa"], row["va"], row["mem"]
        require(previous <= pa < pa + size <= PHYS_END and pa % PAGE == 0,
                "overlap or overflow in the pinned kernel pool")
        require(va == pa + (LINK_DIRECT if index >= 2 else 0), "unexpected linked alias")
        previous = pa + size

    def addr(name):
        return symbol(image, name, loads)

    def file_pos(virtual, width):
        matches = [row["offset"] + virtual - row["va"] for row in loads
                   if row["va"] <= virtual < virtual + width <= row["va"] + row["size"]]
        require(len(matches) == 1, "RELA word outside a file-backed load")
        return matches[0]

    first, last = (addr(name)["va"] for name in ("__el1_rela_start", "__el1_rela_end"))
    length = last - first
    require(0 < length <= 16_384 * RELA.size and length % RELA.size == 0, "invalid RELA length")
    offset = file_pos(first, length)
    records = tuple(RELA.iter_unpack(image[offset:offset + length]))
    last_target = 0
    for target, kind, addend in records:
        require(kind == 1027 and target % 8 == 0 and target > last_target,
                "ELF RELA type, order or uniqueness check failed")
        require(not first <= target < last, "RELA target overlaps its own table")
        require(struct.unpack_from("<Q", image, file_pos(target, 8))[0] == addend,
                "file-backed relocation word lacks its pre-applied fixed addend")
        last_target = target
    return addr, loads, records, offset


def business_mappings(addr, read):
    backing = addr("V020_SIGNED_BUSINESS_BACKING")
    role_bytes = 29 * PAGE
    require(backing["size"] == 4 * role_bytes, "invalid signed business backing geometry")
    start = backing["pa"]
    tables = struct.Struct("<512Q")
    rights = {}
    contexts = []
    # Four explicit records in the fixed order [CPU1, CPU2, CPU3, CPU0].
    for record, slot in enumerate((1, 2, 3, 0)):
        base = start + record * role_bytes
        root_pa = base + (16 + 8) * PAGE
        pages = read(f"business-{slot}-tables.bin", root_pa, 5 * PAGE)
        root, image_mid, stack_mid, image_l3, stack_l3 = tables.iter_unpack(pages)
        def single(entries, target):
            indices = [i for i, desc in enumerate(entries) if desc == (target | 3)]
            require(len(indices) == 1, "missing dedicated signed business table")
            return indices[0]

        require(sum(bool(entry) for entry in root) == 2 and not any(image_l3[16:]),
                "business root or image references unrelated pages")
        require(sum(bool(entry) for entry in image_mid) == sum(bool(entry) for entry in stack_mid) == 1,
                "business middle table references unrelated pages")
        image_va = (single(root, root_pa + PAGE) << 30) | (single(image_mid, root_pa + 3 * PAGE) << 21)
        stack_va = (single(root, root_pa + 2 * PAGE) << 30) | (single(stack_mid, root_pa + 4 * PAGE) << 21)
        text = set()
        for idx, desc in enumerate(image_l3[:16]):
            pa = base + idx * PAGE
            if desc == 0:
                continue
            require(desc == pa | USER_LEAF | (desc & (USER_RO | USER_XN)),
                    "business image maps an unexpected frame or permissions")
            require(desc & (USER_RO | USER_XN), "writable executable business code")
            rights[pa] = pa | RO_XN if desc & USER_RO else 0
            if not desc & USER_XN:
                text.add(image_va + idx * PAGE)
        stack_slots = [idx for idx, desc in enumerate(stack_l3) if desc]
        require(text and len(stack_slots) == 8 and stack_slots[0] > 0
                and stack_slots == list(range(stack_slots[0], stack_slots[0] + 8)),
                "business image or stack guard is invalid")
        for rank, idx in enumerate(stack_slots):
            pa = base + (16 + rank) * PAGE
            require(stack_l3[idx] == pa | USER_LEAF | USER_XN, "business stack has an unexpected alias")
            rights[pa] = 0
        stack = stack_va + stack_slots[0] * PAGE
        contexts.append((text, stack, stack + 8 * PAGE))
    return rights, contexts


def read_live(qmp, output, addr, loads, records, pcs, sps, modes, position_required, signed):
    def read(name, pa, size):
        blob = output / name
        qmp.execute("pmemsave", {"val": pa, "size": size, "filename": str(blob.resolve())})
        data = blob.read_bytes()
        require(len(data) == size, "short physical memory read")
        return data

    def page(pa):
        require(pa % PAGE == 0 and PHYS_ENTRY <= pa <= PHYS_END - PAGE, "invalid page table PA")
        if pa not in pages:
            pages[pa] = struct.unpack("<512Q", read(f"table-{pa:x}.bin", pa, PAGE))
        return pages[pa]

    pages = {}
    low = addr("low_l1")["pa"]
    require(not any(page(low)), "TTBR0 identity root survived all PSCI acknowledgements")
    slide, = struct.unpack("<Q", read("slide.bin", addr("el1_kaslr_slide")["pa"], 8))
    mapped = slide != 0
    require(mapped == position_required and len(pcs) == len(sps) == len(modes) == 4,
            "unexpected relocation or CPU count")
    first = addr("__text_start")["va"]
    end = addr("__stack_guard")["va"]
    text_end = addr("__text_end")["va"]
    ro_end = addr("__ro_end")["va"]
    base = (first + slide) % (1 << 64)
    if mapped:
        slot, intra = divmod(base - PLACEMENT_BASE, PLACEMENT_ALIGN)
        require(0 <= slot < 256 and intra == 0, "executing base is outside frozen slots")
    else:
        slot = None
    high = page(addr("high_l1")["pa"])
    l2_pa = addr("el1_kaslr_l2")["pa"]
    require(high[0] == l2_pa | 3, "upper image root does not name its reserved L2")
    require(page(addr("__copy_secondary_l1")["pa"])[0] == high[0], "PSCI root differs from CPU0")
    l2 = page(l2_pa)
    l3_pa = addr("el1_kaslr_l3")["pa"]
    overrides = {}
    report = {}
    contexts = []
    if signed is not None and mapped:
        image, lines = signed
        find = lambda _, label: addr(label)
        role = addr("V020_SIGNED_ROLE_BACKING")
        report.update(verify_role_mappings(qmp, output, image, role, find=find,
                                           image_leaves=(first - LINK_DIRECT, l3_pa)))
        roles = (output / "signed-role-aliases.bin").read_bytes()
        for idx, (desc,) in enumerate(struct.iter_unpack("<Q", roles)):
            overrides[role["pa"] + idx * PAGE] = desc
        roots = (output / "signed-role-tables.bin").read_bytes()
        role_text = set()
        for idx in range(8):
            leaf = struct.unpack_from("<512Q", roots, (idx * 3 + 2) * PAGE)
            role_text.update(i * PAGE for i, pte in enumerate(leaf) if pte and not pte & USER_XN)
        contexts.append((role_text, 0x30000, 0x38000))
        business, business_contexts = business_mappings(addr, read)
        contexts.extend(business_contexts)
        require(not overrides.keys() & business.keys(), "control and business share private backing")
        overrides.update(business)
        report["business_private_pages"] = len(business)
        table, nbytes, permanent, bounds = frame_geometry(lines)
        read("dense-frame-meta.bin", table, nbytes)
        report.update(verify_frame_table(qmp, image, output / "dense-frame-meta.bin", nbytes,
                                         permanent, bounds, {"block", "rng"}, find=find))
    require("EL1h" in modes, "no CPU observed executing EL1")
    for idx, (pc, sp, mode) in enumerate(zip(pcs, sps, modes, strict=True)):
        require(sp % 16 == 0, "CPU stack is unaligned")
        if mode == "EL1h":
            require(base <= pc < base + text_end - first and sp >= LINK_DIRECT + PHYS_ENTRY,
                    "CPU is outside its relocated image or fixed kernel stack")
        else:
            require(mode == "EL0t" and idx < len(contexts), "unexpected EL0 entry")
            executable, stack_start, stack_end = contexts[idx]
            require((pc & -PAGE) in executable and stack_start < sp <= stack_end,
                    "EL0 PC or stack falls outside its signed image")
    count = (end - first) // PAGE
    used_tables = (count + 511) // 512 if mapped else 0
    require(sum(bool(desc) for desc in l2) == used_tables, "unexpected executable image subtree")
    direct = addr("ram_l3")["pa"]
    slide_pa = addr("el1_kaslr_slide")["pa"]
    slide_index = (slide_pa - 0x40000000) // PAGE
    require(page(direct + PAGE * (slide_index // 512))[slide_index % 512]
            == slide_pa | (RO_XN if mapped else RW_XN), "placement word was writable after publication")
    for index in range(count):
        linked = first + PAGE * index
        pa = linked - LINK_DIRECT
        attrs = RO_RX if linked < text_end else (RO_XN if linked < ro_end else RW_XN)
        expected_direct = overrides.get(pa, pa | (RO_XN if mapped and linked < text_end else attrs))
        direct_index = (pa - 0x40000000) // PAGE
        require(page(direct + PAGE * (direct_index // 512))[direct_index % 512] == expected_direct,
                "direct alias has an unexpected PA or permission")
        if mapped:
            table = l3_pa + PAGE * (index // 512)
            require(l2[((base + PAGE * index) >> 21) & 511] == table | 3,
                    "relocated ancestor outside reserved table")
            require(page(table)[index % 512] == overrides.get(pa, pa | attrs),
                    "relocated PA/permission mismatch")
    require(all(first - LINK_DIRECT <= pa < end - LINK_DIRECT for pa in overrides),
            "verified user backing escaped the image alias audit")
    if mapped and count % 512:
        require(not any(page(l3_pa + (used_tables - 1) * PAGE)[count % 512:]),
                "relocated window extends into stack or padding")

    # Capture only relocation words from the stopped image. Adjacent opaque
    # bytes (including provisioned signing material) never enter this output.
    changed = 0
    words = []
    for target, _, addend in records:
        segment = next(load for load in loads
                       if load["va"] <= target < target + 8 <= load["va"] + load["size"])
        rebase = mapped and target >= first and first <= addend < end
        expected = (addend + (slide if rebase else 0)) % (1 << 64)
        words.append((segment["pa"] + target - segment["va"], expected))
        changed += bool(rebase)
    cursor = 0
    while cursor < len(words):
        pa, first_word = words[cursor]
        expected = [first_word]
        cursor += 1
        while cursor < len(words) and words[cursor][0] == pa + 8 * len(expected):
            expected.append(words[cursor][1])
            cursor += 1
        raw = read(f"words-{pa:x}.bin", pa, 8 * len(expected))
        require(raw == struct.pack(f"<{len(expected)}Q", *expected), f"incorrect relocation at {pa:#x}")
    require(not mapped or changed > 0, "positive boot applied no image fixups")
    timer, = struct.unpack("<Q", read("cpu0-timer-count.bin", addr("CYXIA_TIMER_IRQS")["pa"], 8))
    require(timer >= 3, "CPU0 did not service recurring architectural timer IRQs")
    return {**report, "relocated": mapped, "slot": slot, "base_va": f"{base:#x}",
            "cpu_pcs": [f"{pc:#x}" for pc in pcs], "mapped_pages": count if mapped else 0,
            "cpu_sps": [f"{sp:#x}" for sp in sps], "cpu_modes": modes, "cpu0_timer_irqs": timer,
            "relative_words": len(records), "changed_words": changed, "identity_retired": True}


def verify(elf, qemu, qemu_hash, output, case, timeout, signed_seed=None, boot_epoch=None):
    require(1 <= timeout <= 120 and sha(qemu) == qemu_hash, "bad timeout or unlocked QEMU")
    output.mkdir(parents=True, exist_ok=False)
    original = elf.read_bytes()
    addr, loads, records, offset = linked_view(original)
    if case in MALFORMED_RELOCATIONS:
        image = bytearray(original)
        if case == "invalid-reloc":
            struct.pack_into("<Q", image, offset + 8, 0)
        elif case == "duplicate-reloc":
            image[offset + RELA.size:offset + 2 * RELA.size] = image[offset:offset + RELA.size]
        else:
            struct.pack_into("<Q", image, offset, 0x40000000)
        elf = output / "wrong-reloc.elf"
        elf.write_bytes(image)
    report = {"scope": "signed-resident-business-el1-relocation" if signed_seed is not None
              else "default-readonly-resident-el1-relocation", "case": case,
              "status": "FAIL", "elf_sha256": sha(elf), "qemu_sha256": qemu_hash}
    disk = None
    if signed_seed is not None:
        require(signed_seed.stat().st_size == 512 << 20 and boot_epoch is not None and boot_epoch > 0,
                "signed replay needs the authorized 512 MiB seed and expected BootEpoch")
        disk = output / "signed-replay.raw"
        copy_sparse(signed_seed, disk)
        report["seed_sha256"] = sha(disk)
    deadline = time.monotonic() + timeout
    serial = bytearray()
    decoder = FrameDecoder()
    with tempfile.TemporaryDirectory(prefix="cyx-kaslr-") as directory:
        sockname = str(Path(directory) / "q")
        argv = qemu_args(str(qemu), sockname, elf, 0, scratch=disk, nic=False, rng=case != "no-rng")
        argv[argv.index("-m") + 1] = "1024M"
        report["argv"] = argv
        if case == "zero-rng":
            index = argv.index("rng-random,id=rng0,filename=/dev/urandom")
            argv[index] = "rng-random,id=rng0,filename=/dev/zero"
        with (output / "qemu-stderr.log").open("wb") as stderr:
            process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr)
            sock = qmp = None
            try:
                sock = connect_qmp(process, sockname, deadline)
                qmp = Qmp(sock)
                require("QMP" in qmp.receive(deadline), "missing QMP greeting")
                qmp.execute("qmp_capabilities")
                signed_positive = disk is not None and case == "healthy"
                terminal = (b"V020_SIGNED_BUSINESS_PROGRESS " if signed_positive
                            else b"V020_STARTUP state=SECURE_DEGRADED ")
                while terminal not in serial:
                    require(time.monotonic() < deadline, "resident startup timed out")
                    raw = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536,
                                                       "format": "base64"})
                    for line in decoder.feed(base64.b64decode(raw, validate=True)):
                        serial.extend(line + b"\n")
                    require(len(serial) <= 1024 * 1024, "serial evidence exceeded capture limit")
                    if signed_positive:
                        require(b"V020_STARTUP state=SECURE_DEGRADED " not in serial,
                                "signed production withheld admission after relocation")
                    time.sleep(0.01)
                require(b"SMP_BOOT_OK a=4 b=15 c=0" in serial and decoder.loss == decoder.corrupt == 0,
                        "incomplete native boot evidence")
                required = dict.fromkeys(MALFORMED_RELOCATIONS,
                                         b"V020_KASLR state=SECURE_DEGRADED reason=relocations")
                required["healthy"] = b"V020_KASLR state=RELOCATED"
                require(required.get(case, b"V020_KASLR state=SECURE_DEGRADED reason=boot_entropy") in serial,
                        "unexpected KASLR console state")
                if signed_positive:
                    require(f"V020_SIGNED_RESIDENT_BOOT a={boot_epoch} b=8 c=0\n".encode() in serial
                            and f"V020_SIGNED_BUSINESS_READY a={boot_epoch} b=14 c=0\n".encode() in serial,
                            "native role roster or business startup differs from the expected epoch")
                    report["boot_epoch"] = boot_epoch
                else:
                    if disk is not None:
                        require(b"V020_STARTUP state=SECURE_DEGRADED reason=kaslr_unavailable " in serial
                                and b"V020_SIGNED_RESIDENT_BOOT " not in serial
                                and b"V020_W11_MEDIA_STEP " not in serial,
                                "invalid KASLR state entered signed media or role startup")
                    time.sleep(0.04)
                qmp.execute("stop")
                regs = qmp.execute("human-monitor-command", {"command-line": "info registers -a"})
                (output / "registers.txt").write_text(regs)
                pcs = [int(pc, 16) for pc in re.findall(r"\bPC=([0-9a-fA-F]+)\b", regs)]
                sps = [int(sp, 16) for sp in re.findall(r"\bSP=([0-9a-fA-F]+)\b", regs)]
                modes = re.findall(r"\b(?:EL0t|EL1h)\b", regs)
                require(sha(elf) == report["elf_sha256"], "boot image changed during native readback")
                signed = (original, serial.decode("ascii").splitlines()) if signed_positive else None
                report.update(**read_live(qmp, output, addr, loads, records, pcs, sps, modes,
                                          case == "healthy", signed),
                              status="PASS")
            except (OSError, RuntimeError, ValueError, struct.error) as error:
                report["error"] = str(error)
                if qmp is not None and process.poll() is None and not (output / "registers.txt").exists():
                    try:
                        qmp.execute("stop")
                        regs = qmp.execute("human-monitor-command", {"command-line": "info registers -a"})
                        (output / "registers.txt").write_text(regs)
                        fault = output / "exception-scratch.bin"
                        qmp.execute("pmemsave", {"val": addr("__exception_scratch")["pa"], "size": PAGE,
                                                 "filename": str(fault.resolve())})
                    except (OSError, RuntimeError, ValueError):
                        pass
            finally:
                shutdown(process, qmp)
                if qmp is not None:
                    (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
                if sock is not None:
                    sock.close()
    (output / "serial.txt").write_bytes(serial)
    if disk is not None:
        report["signed_disk_after_sha256"] = sha(disk)
        if case != "healthy" and report["signed_disk_after_sha256"] != report["seed_sha256"]:
            report.update(status="FAIL", error="refused boot changed the durable seed")
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--case", choices=("healthy", "no-rng", "zero-rng", *MALFORMED_RELOCATIONS),
                        default="healthy")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--signed-seed", type=Path)
    parser.add_argument("--boot-epoch", type=int)
    args = parser.parse_args()
    report = verify(args.elf.resolve(), args.qemu.resolve(), args.qemu_sha256,
                    args.output, args.case, args.timeout, args.signed_seed, args.boot_epoch)
    print(json.dumps(report, indent=2))
    raise SystemExit(report["status"] != "PASS")
