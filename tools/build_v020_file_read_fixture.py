#!/usr/bin/env python3
"""Build disposable signed role12 file fixtures with the public test trust root."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from build_v020_role_recovery_fixture import TARGET, build_kernel, compile_roles
from package_v020_file_client import prepare as client_grant
from package_v020_file_owner import prepare as owner_grant
from package_v020_file_volume import prepare as volume_grant
from package_v020_role_services import prepare as role_grants
from package_v020_snapshot_authority import prepare as snapshot_authority
from package_v020_snapshot_authority import prepare_restore
from test_v020_signed_scratch_vector import sign_scratch_fixture
from v020_g1_genesis import ACL, ROOT as FILE_ROOT, SNAPSHOT_HEADS, _inode
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES, INODE_BYTES, INODE_START
from verify_smp import require
from verify_v020_sec_f import create_raw, nonempty_pages, opening_pages, seal, write_pages


PUBLIC_TEST_ROOT = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
ROOT = Path(__file__).resolve().parents[1]
NAMESPACE_FILE_RIGHTS = 1 << 8
NAMESPACE_DIR_RIGHTS = (1 << 10) | (1 << 11) | (1 << 14)


def writable_pages(config):
    pages = nonempty_pages(config)
    first_snapshot = SNAPSHOT_HEADS["catalog"]
    for block in range(first_snapshot, FILE_ROOT):
        pages.pop(block, None)
    for block in (FILE_ROOT + 2, FILE_ROOT + 3):
        del pages[block]

    bitmap = bytearray(BLOCK_BYTES)
    for block in range(first_snapshot):
        bitmap[block // 8] |= 1 << (block % 8)
    for block in (FILE_ROOT, FILE_ROOT + 1):
        bitmap[block // 8] |= 1 << (block % 8)
    pages[BITMAP_START] = bytes(bitmap)

    system_home = INODE_START + (224 * INODE_BYTES) // BLOCK_BYTES
    system_inodes = bytearray(pages[system_home])
    system_acl = bytearray(pages[ACL + 3])
    for inode in (224, 226, 227, 228):
        offset = inode * INODE_BYTES % BLOCK_BYTES
        system_inodes[offset:offset + INODE_BYTES] = _inode()
        offset = inode * 64 % BLOCK_BYTES
        empty_acl = bytearray(struct.pack("<I", inode).ljust(64, b"\0"))
        system_acl[offset:offset + 64] = seal(empty_acl, 60)
    pages[system_home] = bytes(system_inodes)
    pages[ACL + 3] = bytes(system_acl)

    enable_file_write(pages)
    return pages


def enable_file_write(pages):
    file_acl_page = bytearray(pages[ACL])
    file_acl = bytearray(file_acl_page[64:128])
    struct.pack_into("<I", file_acl, 32, (1 << 8) | (1 << 9) | (1 << 13))
    file_acl_page[64:128] = seal(file_acl, 60)
    pages[ACL] = bytes(file_acl_page)


def unified_writable_pages(config):
    pages, _, _ = opening_pages(config)
    # Keep the RESTORE checkpoint, two retained roots and frozen protection.
    # The signed Supervisor performs OPEN_WRITES on the next boot.
    pages = {home: raw for home, raw in pages.items() if home < 2 or home >= BITMAP_START}
    enable_file_write(pages)
    return pages


def namespace_config(config, sign):
    """Append the baseline creation table to a public, empty-list scratch configuration."""
    require(len(config) == 588 and not any(config[512:524]),
            "namespace fixture needs the public empty-list policy")
    generation, = struct.unpack_from("<Q", config, 40)
    rule_prefix = config[64:80]
    rows = b"".join(struct.pack("<IHHQ4IQ16s8x", 0x43594F43, 1, 64, principal,
                                3 if group == 0 else 0,
                                NAMESPACE_FILE_RIGHTS if group == 0 else 0,
                                NAMESPACE_DIR_RIGHTS if group == 0 else 0, 0, generation, rule_prefix)
                    for group, (principal, _) in enumerate(struct.iter_unpack("<QQ", config[256:512])))
    payload = config[256:512] + struct.pack("<3I", 0, 0, len(rows)) + rows
    header = bytearray(config[:256])
    struct.pack_into("<2I", header, 8, 256 + len(payload) + 64, len(payload))
    header[160:192] = sha256(payload).digest()
    message = bytes(header) + payload
    return message + sign(b"CYX/OFFLINE/v1" + message)


def namespace_pages(config):
    pages = unified_writable_pages(config)
    acl = bytearray(pages[ACL])
    root_acl = bytearray(acl[:64])
    struct.pack_into("<I", root_acl, 32, NAMESPACE_DIR_RIGHTS)
    acl[:64] = seal(root_acl, 60)
    pages[ACL] = bytes(acl)
    return pages


def build_unified_kernel(output, catalog, config, *, gc_reuse_restore=None, same_boot_restore=None,
                         online_gc=False, namespace=False, joint_budget=False):
    roles = output / "roles"
    roles.mkdir()
    volume = output / "volume-id.bin"
    volume.write_bytes(config[16:32])
    generation = output / "recovery-principal-generation.bin"
    generation.write_bytes(config[504:512])
    environment = dict(os.environ, CYXIA_STARTUP_CATALOG_DIR=str(catalog),
                       CYXIA_STARTUP_ROLE_PACKAGES_DIR=str(roles),
                       CYX_SNAPSHOT_AUTHORITY_TEST_OPEN_WRITES="1",
                       CYX_SNAPSHOT_AUTHORITY_TEST_VOLUME=str(volume),
                       CYX_SNAPSHOT_AUTHORITY_TEST_PRINCIPAL_GENERATION=str(generation))
    for name in ("CYXIA_TLS_SIGNER_KEY_FILE", "CYXIA_PREDECESSOR_STARTUP_CATALOG_DIR"):
        environment.pop(name, None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_GC_REUSE", None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_ALLOCATOR_ONLY", None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_RESTORE_REISSUE", None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_ONLINE_GC", None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_NAMESPACE", None)
    if gc_reuse_restore is not None:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_GC_REUSE"] = "1"
    if same_boot_restore is not None:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_RESTORE_REISSUE"] = "1"
    if online_gc:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_ONLINE_GC"] = "1"
    if namespace:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_NAMESPACE"] = "1"
    target = output / "target"
    environment["CARGO_TARGET_DIR"] = str(target)
    build_options = ({"features": ("v020-production-sec-s-load", "v020-production-g1-shared-io-load")}
                     if joint_budget else {})

    def role_source(role):
        if role == 11:
            return "snapshot_authority_fixture.rs", ["--cfg", "cyxia_joint_audit"] if joint_budget else []
        flags = ["--cfg", "cyx_joint_snapshot_load"] if joint_budget and role in (6, 7) else []
        return "main.rs", flags

    compile_roles(roles, environment, role_source)
    # The startup build always emits the exact roster it compiled.
    build_kernel(output / "prepare.log", environment, False, **build_options)
    rosters = tuple((target / TARGET / "release/build").glob(
        "cyxia-kernel-*/out/startup-catalog/lifecycle-packages-to-sign.bin"))
    require(len(rosters) == 1, "expected the compiled protected lifecycle roster")
    roster = rosters[0].read_bytes()
    authority, message = snapshot_authority(config, (catalog / "file-volume.bin").read_bytes(), roster)
    with TemporaryDirectory(prefix="cyx-file-snapshot-signing-") as staged:
        def sign(data):
            return sign_scratch_fixture(Path(staged), data)

        (catalog / "lifecycle-packages.sig").write_bytes(sign(roster))
        (catalog / "snapshot-authority.bin").write_bytes(authority)
        (catalog / "snapshot-authority.sig").write_bytes(sign(message))
        if joint_budget:
            from v020_joint_audit import install_carrier

            wire, message = role_grants(roster, ["6:1", "7:1", "11:0x42000"], [], [])
            (catalog / "role-services.bin").write_bytes(wire)
            (catalog / "role-services.sig").write_bytes(sign(message))
            install_carrier(catalog, output / "seed.raw", config, sign)
        request = gc_reuse_restore if gc_reuse_restore is not None else same_boot_restore
        if request is not None:
            epoch, protection = (4, 2) if gc_reuse_restore is not None else (1, 1)
            intent, signed = prepare_restore(config, message, request, epoch, protection)
            (catalog / "snapshot-restore.bin").write_bytes(intent)
            (catalog / "snapshot-restore.sig").write_bytes(sign(signed))
    build_kernel(output / "build.log", environment, False, **build_options)
    shutil.copyfile(target / TARGET / "release/cyxia-kernel", output / "kernel.elf")


def build(source, output, *, writable=False, unified_open=False, unified_cross_page=False,
          write_epoch=None, gc_reuse_restore=None, same_boot_restore=False, online_gc=False,
          namespace=False, joint_budget=False):
    require((source / "offline-ed25519-pubkey.bin").read_bytes() == PUBLIC_TEST_ROOT,
            "the fixture builder only accepts the repository's public test trust root")
    require(write_epoch is None or writable and 1 <= write_epoch < (1 << 48) - 1,
            "write epoch requires a writable fixture and must allow a cold boot")
    require(gc_reuse_restore is None or unified_open and writable and write_epoch == 5,
            "GC reuse requires the signed unified write fixture at BootEpoch 5")
    require(not same_boot_restore or unified_open and writable and unified_cross_page
            and write_epoch == 1 and gc_reuse_restore is None,
            "same-boot restore requires the cross-page signed file fixture at BootEpoch 1")
    require(not online_gc or unified_open and writable and write_epoch == 2
            and gc_reuse_restore is None and not same_boot_restore and not unified_cross_page,
            "online GC requires signed one-page FSYNC at BootEpoch 2")
    require(not namespace or unified_open and writable and write_epoch == 2
            and gc_reuse_restore is None and not same_boot_restore and not online_gc and not unified_cross_page,
            "namespace integration needs the signed BootEpoch 2 unified volume")
    require(not joint_budget or unified_open and writable and unified_cross_page and write_epoch in (None, 2)
            and gc_reuse_restore is None and not same_boot_restore and not online_gc and not namespace,
            "joint budget verification needs the signed BootEpoch 2 cross-page fixture")
    output.mkdir()
    catalog = output / "catalog"
    catalog.mkdir()
    names = ("offline-ed25519-pubkey.bin", "offline-config.bin", "rule-profile.bin",
             "security-profile.bin", "key-manifest.bin", "key-generation.txt",
             "lifecycle-packages.sig")
    if not writable or unified_open:
        names += ("file-volume.bin", "file-volume.sig")
    for name in names:
        shutil.copyfile(source / name, catalog / name)
    config = (catalog / "offline-config.bin").read_bytes()
    if namespace:
        with TemporaryDirectory(prefix="cyx-namespace-config-signing-") as staged:
            def sign(wire):
                return sign_scratch_fixture(Path(staged), wire)

            config = namespace_config(config, sign)
            (catalog / "offline-config.bin").write_bytes(config)
            volume, message = volume_grant(config, struct.unpack_from("<QQ", config, 256))
            (catalog / "file-volume.bin").write_bytes(volume)
            (catalog / "file-volume.sig").write_bytes(sign(message))
    business_package = catalog / "business-package.elf"
    linker = ROOT / "user/v0199-control/linker.ld"
    compile_env = dict(os.environ, CYXIA_FIXTURE_FS_UUID_HEX=config[16:32].hex())
    compile_env.pop("CYXIA_FIXTURE_WRITE_BOOT", None)
    if write_epoch is not None:
        compile_env["CYXIA_FIXTURE_WRITE_BOOT"] = str(write_epoch)
    subprocess.run([
        "rustc", str(ROOT / "user/v0199-control/file_owner_read_fixture.rs"), "--edition=2024",
        "--target", "aarch64-unknown-none-softfloat", "--crate-name", "cyxia_file_reader",
        "-C", "opt-level=2", "-C", "panic=abort", "-C", "relocation-model=pic",
        "-C", "overflow-checks=yes", "-C", "strip=debuginfo",
        "-C", "link-arg=-pie", "-C", "link-arg=--no-dynamic-linker", "-C", "link-arg=-Bsymbolic",
        "-C", "link-arg=--no-undefined", "-C", "link-arg=--build-id=none",
        "-C", "link-arg=-zmax-page-size=4096", "-C", "link-arg=-zcommon-page-size=4096",
        "-C", f"link-arg=-T{linker}", "-o", str(business_package),
        *(["--cfg", "cyxia_fixture_write"] if writable else []),
        *(["--cfg", "cyxia_fixture_unified_write"] if unified_open else []),
        *(["--cfg", "cyxia_fixture_general_write"] if unified_cross_page else []),
        *(["--cfg", "cyxia_fixture_restore_reissue"] if same_boot_restore else []),
        *(["--cfg", "cyxia_fixture_online_gc"] if online_gc else []),
        *(["--cfg", "cyxia_fixture_namespace"] if namespace else []),
    ], check=True, env=compile_env)
    package = business_package.read_bytes()
    (catalog / "file-owner.elf").write_bytes(package)
    with TemporaryDirectory(prefix="cyx-file-read-scratch-signing-") as staged:
        def sign(wire):
            return sign_scratch_fixture(Path(staged), wire)

        (catalog / "business-package.sig").write_bytes(sign(
            b"CYX/STARTUP-BUSINESS-PACKAGE/v1" + sha256(config).digest() + sha256(package).digest()))
        for name, (grant, message) in (
            ("file-owner", owner_grant(config, package, 12_000_000)),
            ("file-client", client_grant(config, package, package, 0, 0 if namespace else 1, 1, 1,
                                         writable=writable and not namespace, namespace=namespace)),
        ):
            (catalog / f"{name}.bin").write_bytes(grant)
            (catalog / f"{name}.sig").write_bytes(sign(message))
    request = None
    if gc_reuse_restore is None and not online_gc:
        if namespace:
            pages = namespace_pages(config)
        elif same_boot_restore:
            from verify_v020_snapshot_authority import restore_fixture
            pages, request, _ = restore_fixture(config, multi_page=True, writable=True)
        else:
            pages = unified_writable_pages(config) if unified_open else (
                writable_pages(config) if writable else nonempty_pages(config))
        if joint_budget:
            from v020_joint_audit import add_carrier

            pages = add_carrier(pages, config)
        with create_raw(output / "seed.raw") as seed:
            write_pages(seed, pages)
    if unified_open:
        build_unified_kernel(output, catalog, config, gc_reuse_restore=gc_reuse_restore,
                             same_boot_restore=request, online_gc=online_gc, namespace=namespace,
                             joint_budget=joint_budget)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--writable", action="store_true", help="package a writable baseline-v1 fixture")
    modes.add_argument("--unified-open", action="store_true", help="build the signed unified CoW fixture")
    modes.add_argument("--unified-cross-page", action="store_true",
                       help="build the signed unified cross-page CoW and extension fixture")
    modes.add_argument("--same-boot-restore", action="store_true",
                       help="restore, renew write authority and execute cross-page FSYNC in BootEpoch 1")
    modes.add_argument("--native-namespace", action="store_true",
                       help="build the signed CREATE, MKDIR and UNLINK fixture")
    modes.add_argument("--joint-budget", action="store_true",
                       help="build the signed D01, audit, shared I/O and cross-page FSYNC fixture")
    parser.add_argument("--write-epoch", type=int, help="BootEpoch for the first write on a prepared volume")
    args = parser.parse_args()
    try:
        unified = any((args.unified_open, args.unified_cross_page, args.same_boot_restore,
                       args.native_namespace, args.joint_budget))
        require(not args.same_boot_restore or args.write_epoch in (None, 1),
                "same-boot restore writes in BootEpoch 1")
        build(args.catalog, args.output.resolve(), writable=args.writable or unified,
              unified_open=unified, unified_cross_page=(args.unified_cross_page or args.same_boot_restore
                                                        or args.joint_budget),
              write_epoch=1 if args.same_boot_restore else 2 if args.native_namespace else args.write_epoch,
              same_boot_restore=args.same_boot_restore, namespace=args.native_namespace,
              joint_budget=args.joint_budget)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"file fixture: {error}\n")


if __name__ == "__main__":
    main()
