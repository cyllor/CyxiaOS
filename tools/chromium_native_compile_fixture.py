#!/usr/bin/env python3
"""Produce public-test-key inputs for compiling native Chromium-port branches.

This reuses the repository's signed genesis and AArch64 task/VM fixtures. It
never boots a guest, builds a disk image, or accepts a production signing key.
The output is COMPILE_ONLY_NOT_BOOT_AUTHORIZED, including when signatures verify.
"""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from elf64 import decode, require
from package_v020_file_owner import prepare as prepare_file_owner
from package_v020_file_volume import prepare as prepare_volume
from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
import v020_task_vm_fixture as business_fixture
from verify_ed25519 import signature as verify_signature


STATUS = "COMPILE_ONLY_NOT_BOOT_AUTHORIZED"
PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
# Same nonzero, explicitly test-only identity as SignedGenesisTests.
FIXTURE_UUID = bytes.fromhex("a91c64eff4c35e0b9d3d58ffb774e9ff")
ASSETS = (
    ("rule-profile.bin", b"rule profile test vector".ljust(32, b"\0"), 64),
    ("security-profile.bin", b"security profile test vector".ljust(256, b"\0"), 96),
    ("key-manifest.bin", b"key manifest test vector", 128),
)


def file_identity(path):
    digest = sha256()
    with path.open("rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    return {"sha256": digest.hexdigest(), "bytes": path.stat().st_size}


@contextmanager
def selected_toolchain(clang, rustc):
    values = {"CYXIA_CC": str(clang), "RUSTC": str(rustc)}
    previous = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def tool_identity(path, version_args):
    return {"path": str(path), **file_identity(path), "version": subprocess.check_output(
        [str(path), *version_args], text=True, timeout=15).strip()}


def compile_file_owner(output, config, rustc, linker):
    """Compile the existing read-only role12 fixture without creating a disk.

    This is the ELF-only part of build_v020_file_read_fixture.py. The full
    builder also emits storage and lifecycle inputs, which are outside this
    compile-only fixture's authority.
    """
    root = Path(__file__).resolve().parents[1]
    output.mkdir()
    package = output / "file-owner.elf"
    environment = dict(os.environ, CYXIA_FIXTURE_FS_UUID_HEX=config[16:32].hex())
    environment.pop("CYXIA_FIXTURE_WRITE_BOOT", None)
    command = [
        str(rustc), str(root / "user/v0199-control/file_owner_read_fixture.rs"),
        "--edition=2024", "--target", "aarch64-unknown-none-softfloat",
        "--crate-name", "cyxia_file_reader", "-C", "opt-level=2", "-C", "panic=abort",
        "-C", "relocation-model=pic", "-C", "overflow-checks=yes", "-C", "strip=debuginfo",
        "-C", f"linker={linker}", "-C", "link-arg=-pie", "-C", "link-arg=--no-dynamic-linker",
        "-C", "link-arg=-Bsymbolic", "-C", "link-arg=--no-undefined",
        "-C", "link-arg=--build-id=none", "-C", "link-arg=-zmax-page-size=4096",
        "-C", "link-arg=-zcommon-page-size=4096",
        "-C", f"link-arg=-T{root / 'user/v0199-control/linker.ld'}", "-o", str(package),
    ]
    result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=120)
    (output / "compile.stdout").write_text(result.stdout, encoding="utf-8")
    (output / "compile.stderr").write_text(result.stderr, encoding="utf-8")
    record = {"command": command, "exit_code": result.returncode,
              "environment": {"CYXIA_FIXTURE_FS_UUID_HEX": environment["CYXIA_FIXTURE_FS_UUID_HEX"],
                              "CYXIA_FIXTURE_WRITE_BOOT": "UNSET"}}
    (output / "compile.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    result.check_returncode()
    elf = decode(package.read_bytes())
    require((elf["kind"], elf["machine"], elf["entry"]) == (3, 183, 4096),
            "file-owner fixture must be an AArch64 static PIE at the frozen entry")
    return package, elf, record


def generate(output, clang, rustc, with_task_services=False, with_file_owner=False):
    output = output.absolute()
    clang, rustc = clang.resolve(strict=True), rustc.resolve(strict=True)
    require(clang.is_file() and os.access(clang, os.X_OK), "clang is not executable")
    require(rustc.is_file() and os.access(rustc, os.X_OK), "rustc is not executable")
    openssl = shutil.which("openssl")
    require(openssl is not None, "OpenSSL is required; no signing fallback exists")
    require(output.parent.is_dir(), "output parent must already exist")
    # mkdir is exclusive: an existing destination, including a symlink, survives.
    output.mkdir()
    (output / "COMPILE_ONLY_NOT_BOOT_AUTHORIZED.txt").write_text(
        STATUS + "\nPublic RFC 8032 test key; no production authority.\n"
        "Guest execution: false. No boot image or lifecycle package authorization.\n",
        encoding="ascii")
    catalog = output / "catalog"
    catalog.mkdir()
    (output / "bootstrap-public.bin").write_bytes(PUBLIC_KEY)
    (catalog / "offline-ed25519-pubkey.bin").write_bytes(PUBLIC_KEY)
    config = bytearray(unsigned_bytes(FIXTURE_UUID))
    for name, data, offset in ASSETS:
        require(any(data), "test assets must not be all-zero authorization placeholders")
        (catalog / name).write_bytes(data)
        config[offset:offset + 32] = sha256(data).digest()
    (catalog / "key-generation.txt").write_text("1\n", encoding="ascii")
    proofs = []
    file_owner_receipt = None

    with tempfile.TemporaryDirectory(prefix="cyx-public-key-signing-") as directory:
        scratch = Path(directory)

        def sign_and_verify(name, message):
            signed = sign_scratch_fixture(scratch, message)
            require(len(signed) == 64 and any(signed), "invalid test signature")
            verify_signature(PUBLIC_KEY, message, signed)
            proofs.append({"name": name, "message_sha256": sha256(message).hexdigest(),
                           "signature_sha256": sha256(signed).hexdigest(),
                           "verification": "OPENSSL_ED25519_VERIFIED"})
            return signed

        message = LABEL + config
        signed_config = bytes(config) + sign_and_verify("offline-config", message)
        (catalog / "offline-config-to-sign.bin").write_bytes(message)
        (catalog / "offline-config.bin").write_bytes(signed_config)
        volume, message = prepare_volume(signed_config, (2, 1))
        require(len(volume) == 168, "unexpected file-volume fixture length")
        (catalog / "file-volume.bin").write_bytes(volume)
        (catalog / "file-volume-to-sign.bin").write_bytes(message)
        (catalog / "file-volume.sig").write_bytes(sign_and_verify("file-volume", message))

        business = output / "business"
        with selected_toolchain(clang, rustc):
            business_fixture.build(catalog / "offline-config.bin", business)
            linker = (business_fixture.toolchain_bin() / "rust-lld").resolve(strict=True)
        package = (business / "business-package.elf").read_bytes()
        elf = decode(package)
        require((elf["kind"], elf["machine"], elf["entry"]) == (3, 183, 4096),
                "business fixture must be an AArch64 static PIE at the frozen entry")
        message = (business / "business-package-to-sign.bin").read_bytes()
        binding = sha256(signed_config).digest() + sha256(package).digest()
        require(message == b"CYX/STARTUP-BUSINESS-PACKAGE/v1" + binding,
                "business message does not bind this config and ELF")
        (business / "business-package.sig").write_bytes(sign_and_verify("business-package", message))
        for name in ("business-package.elf", "business-package.sig"):
            shutil.copyfile(business / name, catalog / name)
        if with_task_services:
            grants = (business / "business-task-services.bin").read_bytes()
            require(len(grants) == 32 and any(grants), "invalid task-service fixture length")
            message = (business / "business-task-services-to-sign.bin").read_bytes()
            require(message == b"CYX/STARTUP-BUSINESS-TASK-SERVICES/v1" + binding + grants,
                    "task-service message does not bind this config and ELF")
            (business / "business-task-services.sig").write_bytes(
                sign_and_verify("business-task-services", message))
            for name in ("business-task-services.bin", "business-task-services.sig"):
                shutil.copyfile(business / name, catalog / name)
        if with_file_owner:
            file_owner = output / "file-owner"
            path, parsed, compile_record = compile_file_owner(file_owner, signed_config, rustc, linker)
            owner_package = path.read_bytes()
            grant, message = prepare_file_owner(signed_config, owner_package, 12_000_000)
            require(len(grant) == 24 and any(grant), "invalid file-owner fixture length")
            require(message == b"CYX/STARTUP-FILE-OWNER/v1" + sha256(signed_config).digest()
                    + sha256(owner_package).digest() + grant,
                    "file-owner message does not bind this config, ELF and grant")
            (file_owner / "file-owner.bin").write_bytes(grant)
            (file_owner / "file-owner-to-sign.bin").write_bytes(message)
            (file_owner / "file-owner.sig").write_bytes(sign_and_verify("file-owner", message))
            for name in ("file-owner.elf", "file-owner.bin", "file-owner.sig"):
                shutil.copyfile(file_owner / name, catalog / name)
            file_owner_receipt = {
                "kind": parsed["kind"], "machine": parsed["machine"], "entry": parsed["entry"],
                "segments": parsed["segments"], "budget_ns": 12_000_000,
                "validation": "EXISTING_READ_FIXTURE_SOURCE_AND_ELF64_READER",
                "compile": compile_record, "file_client_created": False,
            }

    sources = [Path(__file__).resolve(), *(
        Path(__file__).with_name(name) for name in (
            "test_v020_g1_genesis.py", "test_v020_signed_scratch_vector.py",
            "package_v020_file_volume.py", "v020_task_vm_fixture.py", "elf64.py",
            "verify_ed25519.py")), Path(__file__).with_name("fixtures") / "v020-task-vm.S"]
    if with_file_owner:
        root = Path(__file__).resolve().parents[1]
        sources.extend([Path(__file__).with_name("package_v020_file_owner.py"),
                        *(root / "user/v0199-control" / name for name in (
                            "file_owner_read_fixture.rs", "audit_hash.rs", "linker.ld"))])
    tools = {"clang": tool_identity(clang, ["--version"]),
             "rustc": tool_identity(rustc, ["-vV"]),
             "rust_lld": tool_identity(linker, ["-flavor", "gnu", "--version"]),
             "openssl": tool_identity(Path(openssl).resolve(), ["version"])}
    receipt = {
        "schema_version": 1, "status": STATUS, "guest_execution": False,
        "boot_image_created": False, "boot_authorized": False,
        "lifecycle_package_signature": "NOT_CREATED",
        "signing_key": {"kind": "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
                        "public_key_hex": PUBLIC_KEY.hex(), "production_key_used": False},
        "fs_uuid": FIXTURE_UUID.hex(), "root_principal": {"id": 2, "generation": 1},
        "with_task_services": with_task_services,
        "with_file_owner": with_file_owner,
        "catalog_env": {"CYXIA_STARTUP_CATALOG_DIR": str(catalog)},
        "compile_cfg_expected": ["cyxia_startup_catalog", "cyxia_signed_resident", "cyxia_business_package"]
            + (["cyxia_business_task_services"] if with_task_services else [])
            + (["cyxia_file_owner_package"] if with_file_owner else []),
        "compile_cfg_note": "Build-script inputs only; no kernel build or runtime claim. Task services and file owner require prototype-memory.",
        "sources": [{"path": str(p.resolve()), **file_identity(p)} for p in sources],
        "tools": tools, "signature_checks": proofs,
        "business_elf": {"kind": elf["kind"], "machine": elf["machine"],
                         "entry": elf["entry"], "segments": elf["segments"],
                         "validation": "EXISTING_FIXTURE_BUILDER_AND_ELF64_READER"},
        "outputs": [{"path": str(p.relative_to(output)), **file_identity(p)}
                    for p in sorted(output.rglob("*")) if p.is_file()],
    }
    if file_owner_receipt is not None:
        receipt["file_owner_elf"] = file_owner_receipt
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new, absent output directory")
    parser.add_argument("--clang", required=True, type=Path)
    parser.add_argument("--rustc", required=True, type=Path)
    parser.add_argument("--with-task-services", action="store_true")
    parser.add_argument("--with-file-owner", action="store_true",
                        help="compile and sign the public-test role12 reader fixture; creates no disk")
    args = parser.parse_args()
    try:
        receipt = generate(args.output, args.clang, args.rustc, args.with_task_services,
                           args.with_file_owner)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"compile fixture failed: {error}\n")
    print(json.dumps({"status": receipt["status"], "guest_execution": False,
                      "catalog": receipt["catalog_env"]["CYXIA_STARTUP_CATALOG_DIR"],
                      "receipt": str(args.output.absolute() / "receipt.json"),
                      "signature_checks": len(receipt["signature_checks"]),
                      "business_elf_machine": receipt["business_elf"]["machine"]}, indent=2))


if __name__ == "__main__":
    main()
