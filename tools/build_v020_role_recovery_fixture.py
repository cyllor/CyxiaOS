#!/usr/bin/env python3
"""Build signed SEC-P/S role-recovery fixtures with the public scratch test key."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from package_v020_recovery_store import prepare as prepare_carrier
from package_v020_role_services import ROLES, prepare as prepare_grants
from package_v0301_group_grants import SCOPE_FIELDS, parse_scope, prepare as prepare_group_grants
from test_v020_signed_scratch_vector import sign_scratch_fixture
from v020_g1_genesis import ACL, ROOT
from v020_snapshot_envelopes import (BITMAP_START, BLOCK_BYTES, BLOCK_COUNT, INODE_BYTES,
                                    INODE_START, crc32c_zeroed)
from verify_smp import require


REPO = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
CATALOG_FILES = ("offline-config.bin", "offline-ed25519-pubkey.bin", "rule-profile.bin",
                 "security-profile.bin", "key-generation.txt", "key-manifest.bin")
TLS_FILES = ("tls-verifier.elf", "tls-signer.elf", "tls-ingress.elf")
TEST_TRUST_ANCHOR = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")



def checked_carrier_metadata(initial, donor, locator: bytes) -> dict[int, bytes]:
    """Bind the fixture-only graft to one new inode, ACL and directory entry."""
    def page(disk, block):
        disk.seek(block * BLOCK_BYTES)
        raw = disk.read(BLOCK_BYTES)
        require(len(raw) == BLOCK_BYTES, "short carrier metadata")
        return raw

    def crc_ok(raw, offset):
        return struct.unpack_from("<I", raw, offset)[0] == crc32c_zeroed(raw, offset)

    seed_inode, donor_inode = (page(disk, INODE_START) for disk in (initial, donor))
    seed_acl, donor_acl = (page(disk, ACL) for disk in (initial, donor))
    seed_root, donor_root = (page(disk, ROOT) for disk in (initial, donor))
    acl_bytes, dir_bytes = 64, 128
    old_inode = seed_inode[INODE_BYTES:2 * INODE_BYTES]
    new_inode = donor_inode[INODE_BYTES:2 * INODE_BYTES]
    old_acl = seed_acl[acl_bytes:2 * acl_bytes]
    new_acl = donor_acl[acl_bytes:2 * acl_bytes]
    require(old_inode[:252] == b"NIYC" + bytes(248) and crc_ok(old_inode, 252),
            "seed carrier inode must be canonical free")
    require(old_acl[:60] == struct.pack("<I", 1) + bytes(56) and crc_ok(old_acl, 60),
            "seed carrier ACL must be canonical free")
    require(seed_inode[:INODE_BYTES] == donor_inode[:INODE_BYTES]
            and seed_inode[2 * INODE_BYTES:] == donor_inode[2 * INODE_BYTES:],
            "donor changed unrelated inode records")
    require(seed_acl[:acl_bytes] == donor_acl[:acl_bytes]
            and seed_acl[2 * acl_bytes:] == donor_acl[2 * acl_bytes:],
            "donor changed unrelated ACL records")
    require(sha256(new_inode + new_acl).digest() == locator[72:104],
            "carrier metadata differs from checked locator")
    root_record = seed_inode[:INODE_BYTES]
    root_generation, root_size = struct.unpack_from("<QQ", root_record, 8)
    generation, = struct.unpack_from("<Q", locator, 64)
    require(root_record[:8] == struct.pack("<IHH", 0x4359494E, 2, 0)
            and root_generation != 0 and crc_ok(root_record, 252)
            and 0 < root_size <= BLOCK_BYTES and root_size % dir_bytes == 0
            and struct.unpack_from("<IQ", new_inode, 36) == (0, root_generation),
            "carrier must belong to the existing fixture root")
    # This fixture only grafts the fixed Genesis root, not a relocated or
    # multi-extent directory. Bind the physical block before copying it.
    require(struct.unpack_from("<HH", root_record, 32) == (1, 0)
            and struct.unpack_from("<III", root_record, 48) == (0, ROOT, 1)
            and not any(root_record[60:252]),
            "fixture root must own exactly the fixed directory extent")
    for disk in (initial, donor):
        disk.seek(BITMAP_START * BLOCK_BYTES + ROOT // 8)
        bit = disk.read(1)
        require(len(bit) == 1 and bit[0] & (1 << (ROOT % 8)),
                "fixture root directory must be allocated")
    changed = [offset for offset in range(0, BLOCK_BYTES, dir_bytes)
               if seed_root[offset:offset + dir_bytes] != donor_root[offset:offset + dir_bytes]]
    require(len(changed) == 1 and changed[0] + dir_bytes <= root_size,
            "donor must add exactly one carrier entry inside the existing directory")
    offset = changed[0]
    old_entry = seed_root[offset:offset + dir_bytes]
    entry = donor_root[offset:offset + dir_bytes]
    require(old_entry[:124] == b"\xff" * 4 + bytes(120) and crc_ok(old_entry, 124),
            "seed carrier directory slot must be canonical free")
    inode_id, name_len, reserved, entry_generation = struct.unpack_from("<IHHQ", entry)
    name = entry[16:16 + name_len]
    require(inode_id == 1 and entry_generation == generation and reserved == 0
            and 1 <= name_len <= 63 and not any(entry[16 + name_len:124])
            and b"\0" not in name and b"/" not in name and name not in (b".", b"..")
            and crc_ok(entry, 124),
            "carrier directory entry does not bind the checked inode generation")
    try:
        name.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("carrier directory name must be strict UTF-8") from error
    for other in range(0, root_size, dir_bytes):
        if other == offset:
            continue
        raw = seed_root[other:other + dir_bytes]
        other_inode, other_len = struct.unpack_from("<IH", raw)
        require(other_inode != 1 and not (other_inode != 0xffffffff and
                other_len == name_len and raw[16:16 + other_len] == name),
                "seed already has a conflicting carrier directory entry")
    return {INODE_START: donor_inode, ACL: donor_acl, ROOT: donor_root}


def provision_disk(seed: Path, carrier: Path, output: Path, envelope: bytes) -> None:
    with seed.open("rb") as initial, carrier.open("rb") as donor:
        require(seed.stat().st_size == carrier.stat().st_size == BLOCK_COUNT * BLOCK_BYTES,
                "expected disposable 512 MiB v1 fixture volumes")
        require(initial.read(32)[16:32] == donor.read(32)[16:32] == envelope[16:32],
                "the fixture's prepared carrier and seed volume use different file identities")
        # This is a fixture-only graft of one empty, independently prepared
        # carrier, not a general disk merge or an authorization to mount.
        locator, _ = prepare_carrier(envelope, donor, 1)
        first_block, = struct.unpack_from("<I", locator, 60)
        bitmap_bytes = BLOCK_COUNT // 8
        initial.seek(BITMAP_START * BLOCK_BYTES)
        donor.seek(BITMAP_START * BLOCK_BYTES)
        expected = bytearray(initial.read(bitmap_bytes))
        donor_bitmap = donor.read(bitmap_bytes)
        require(len(expected) == len(donor_bitmap) == bitmap_bytes, "short allocation bitmap")
        for block in (first_block, first_block + 1):
            byte, bit = divmod(block, 8)
            require(not expected[byte] & (1 << bit), "seed already owns carrier extent")
            expected[byte] |= 1 << bit
        require(expected == donor_bitmap,
                "donor bitmap must differ from seed only by the two carrier allocations")
        # All four allocation pages belong to the checked bitmap. Do not
        # silently import allocations from a different donor filesystem.
        carrier_metadata = checked_carrier_metadata(initial, donor, locator)
        # The fixture graft creates an empty carrier. Its extent is newly
        # allocated in the seed; never publish stale seed bytes or silently
        # discard a donor payload. Do not modify either input image.
        for block in (first_block, first_block + 1):
            donor.seek(block * BLOCK_BYTES)
            require(donor.read(BLOCK_BYTES) == bytes(BLOCK_BYTES),
                    "prepared recovery carrier must contain only zero bytes")
            carrier_metadata[block] = bytes(BLOCK_BYTES)
        for block in range(BITMAP_START, INODE_START):
            start = (block - BITMAP_START) * BLOCK_BYTES
            carrier_metadata[block] = bytes(expected[start:start + BLOCK_BYTES])
        with output.open("xb") as disk:
            disk.truncate(seed.stat().st_size)
            for first in range(0, seed.stat().st_size, 1 << 20):
                initial.seek(first)
                chunk = bytearray(initial.read(1 << 20))
                for block, data in carrier_metadata.items():
                    offset = block * BLOCK_BYTES - first
                    if 0 <= offset < len(chunk):
                        require(len(data) == BLOCK_BYTES, "short carrier metadata")
                        chunk[offset:offset + BLOCK_BYTES] = data
                if chunk.count(0) != len(chunk):
                    disk.seek(first)
                    disk.write(chunk)
            disk.flush()


def provision_network(catalog: Path, source: Path, predecessor: Path, sign) -> bytes:
    predecessor.mkdir()
    for name in CATALOG_FILES:
        shutil.copyfile(catalog / name, predecessor / name)
    prior = (catalog / "offline-config.bin").read_bytes()
    manifest = bytearray((source / "key-manifest.bin").read_bytes())
    require(len(manifest) == 184 and manifest[:8] == b"CYXNET01" and manifest[73] == 1,
            "expected an active disposable TLS fixture")
    key, verifier, signer = struct.unpack_from("<3Q", manifest, 8)
    require(key == struct.unpack_from("<Q", prior, 56)[0] + 1,
            "the TLS key generation does not follow the seed policy")
    manifest[32:64] = sha256(prior).digest()
    packages = []
    for name in TLS_FILES:
        shutil.copyfile(source / name, catalog / name)
        packages.append(sha256((catalog / name).read_bytes()).digest())
    require(manifest[152:184] == packages[2], "TLS fixture ingress is not bound to its manifest")
    manifest_hash = sha256(manifest).digest()
    tls_signing = b"CYX/TLS-PACKAGES/v1" + struct.pack("<3Q", verifier, signer, key)
    (catalog / "tls-packages.sig").write_bytes(sign(tls_signing + manifest_hash + packages[0] + packages[1]))
    (catalog / "key-manifest.bin").write_bytes(manifest)
    (catalog / "key-generation.txt").write_text(f"{key}\n", encoding="ascii")
    current = bytearray(prior[:-64])
    struct.pack_into("<Q", current, 32, struct.unpack_from("<Q", prior, 32)[0] + 1)
    struct.pack_into("<Q", current, 56, key)
    current[128:160] = manifest_hash
    envelope = bytes(current) + sign(b"CYX/OFFLINE/v1" + current)
    (catalog / "offline-config.bin").write_bytes(envelope)
    return envelope


def compile_roles(roles: Path, environment: dict, source_for_role) -> None:
    sources = REPO / "user/v0199-control"
    options = ("-pie", "--no-dynamic-linker", "-Bsymbolic", "--no-undefined",
               "--build-id=none", "-zmax-page-size=4096", "-zcommon-page-size=4096",
               f"-T{sources / 'linker.ld'}")
    for role in ROLES:
        source, extra = source_for_role(role)
        argv = ["rustc", str(sources / source), "--edition=2024", "--target", TARGET,
                "--crate-name", "cyxia_native_control_role", "--cfg", f'control_role="{role}"',
                "-A", "dead_code", *extra, "-C", "opt-level=2", "-C", "panic=abort", "-C",
                "relocation-model=pic", "-C", "overflow-checks=yes", "-C", "strip=debuginfo"]
        for flag in options:
            argv += ["-C", f"link-arg={flag}"]
        subprocess.run([*argv, "-o", str(roles / f"v0199-role-{role}.elf")],
                       cwd=REPO, env=environment, check=True)


def build_roles(roles: Path, environment: dict) -> None:
    def source_for_role(role):
        if role in (6, 7, 11):
            return "sec_ps_recovery.rs", []
        if role in (2, 8):
            return "sec_s_control.rs", ["--cfg", "sec_ps_recovery"]
        return "main.rs", []

    compile_roles(roles, environment, source_for_role)


def build_kernel(output: Path, environment: dict, network: bool, *, features=()) -> None:
    argv = ["cargo", "build", "--locked", "--offline", "-p", "cyxia-kernel", "--release",
            "--target", TARGET, "--features", "prototype-memory"]
    if network:
        argv.extend(("--features", "v020-production-resident-net"))
    if features:
        argv.extend(("--features", ",".join(features)))
    with output.open("wb") as log:
        result = subprocess.run(argv, cwd=REPO, env=environment, stdout=log, stderr=subprocess.STDOUT)
    require(result.returncode == 0, f"kernel fixture build failed, see {output}")


def build(args) -> None:
    os.umask(0o077)
    output = args.output.resolve()
    output.mkdir()
    catalog, roles, target = (output / name for name in ("catalog", "roles", "target"))
    catalog.mkdir()
    roles.mkdir()
    for name in CATALOG_FILES:
        shutil.copyfile(args.catalog / name, catalog / name)
    require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == TEST_TRUST_ANCHOR,
            "the fixture must use the public RFC 8032 scratch test trust anchor")
    envelope = (catalog / "offline-config.bin").read_bytes()
    disk = output / "seed.raw"
    provision_disk(args.seed, args.carrier, disk, envelope)
    environment = {key: value for key, value in os.environ.items() if key not in (
        "CYXIA_TLS_SIGNER_KEY_FILE", "CYXIA_PREDECESSOR_STARTUP_CATALOG_DIR")}
    with TemporaryDirectory(prefix="cyx-ps-sign-") as work:
        def sign(message):
            return sign_scratch_fixture(Path(work), message)

        if args.network_catalog is not None:
            predecessor = output / "predecessor"
            envelope = provision_network(catalog, args.network_catalog, predecessor, sign)
            environment["CYXIA_PREDECESSOR_STARTUP_CATALOG_DIR"] = str(predecessor)
            environment["CYXIA_TLS_SIGNER_KEY_FILE"] = str(args.tls_test_key.resolve())
        with disk.open("rb") as raw:
            locator, signing = prepare_carrier(envelope, raw, 1)
        (catalog / "recovery-store.bin").write_bytes(locator)
        (catalog / "recovery-store.sig").write_bytes(sign(signing))
        shutil.copyfile(args.business_elf, catalog / "business-package.elf")
        config_hash = sha256(envelope).digest()
        business_hash = sha256(args.business_elf.read_bytes()).digest()
        (catalog / "business-package.sig").write_bytes(sign(
            b"CYX/STARTUP-BUSINESS-PACKAGE/v1" + config_hash + business_hash))
        environment.update(CYXIA_STARTUP_CATALOG_DIR=str(catalog),
                           CYXIA_STARTUP_ROLE_PACKAGES_DIR=str(roles), CARGO_TARGET_DIR=str(target),
                           CYX_CONTROL_CATALOG_DIGEST_HEX=config_hash.hex(),
                           CYX_CONTROL_RULE_HASH_HEX=sha256((catalog / "rule-profile.bin").read_bytes()).hexdigest())
        build_roles(roles, environment)
        features_net = args.network_catalog is not None
        build_kernel(output / "kernel-prepare.log", environment, features_net)
        inputs = sorted((target / TARGET / "release/build").glob(
            "cyxia-kernel-*/out/startup-catalog/lifecycle-packages-to-sign.bin"))
        require(len(inputs) == 1, "expected one trusted role signing message")
        roster = inputs[0].read_bytes()
        (catalog / "lifecycle-packages.sig").write_bytes(sign(roster))
        grants, message = prepare_grants(roster, ["6:1", "7:1", "2:0x11", "8:0x60", "11:0x42000"], [], [])
        (catalog / "role-services.bin").write_bytes(grants)
        (catalog / "role-services.sig").write_bytes(sign(message))
        features = ()
        if args.group_grant:
            wire, message = prepare_group_grants(roster, args.group_grant, args.group_max_actions,
                                                 args.group_last_boot_epoch)
            (catalog / "group-grants.bin").write_bytes(wire)
            (catalog / "group-grants.sig").write_bytes(sign(message))
            (output / "lifecycle-packages-to-sign.bin").write_bytes(roster)
            (output / "group-grants-to-sign.bin").write_bytes(message)
            features = ("v0301-signed-group-grants",)
        build_kernel(output / "kernel-build.log", environment, features_net, features=features)
    shutil.copyfile(target / TARGET / "release/cyxia-kernel", output / "kernel.elf")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("catalog", "seed", "carrier", "business-elf", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--network-catalog", type=Path, help="disposable deployed TLS fixture assets")
    parser.add_argument("--tls-test-key", type=Path, help="private path for the disposable TLS fixture only")
    parser.add_argument("--group-grant", type=parse_scope, metavar=SCOPE_FIELDS, action="append",
                        help="opt in to signing group grants with the public RFC 8032 test key")
    parser.add_argument("--group-max-actions", type=int)
    parser.add_argument("--group-last-boot-epoch", type=int)
    args = parser.parse_args()
    if (args.network_catalog is None) != (args.tls_test_key is None):
        parser.error("network fixture requires both the public catalog and its test signer key")
    group_options = (args.group_grant, args.group_max_actions, args.group_last_boot_epoch)
    present = sum(option is not None for option in group_options)
    if present not in (0, len(group_options)):
        parser.error("group fixture requires scopes, an action cap and an inclusive last boot epoch")
    try:
        build(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
