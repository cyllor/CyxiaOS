#!/usr/bin/env python3
"""Add a separately signed, static-only runtime manifest to a PUBLIC trial.

The signature uses only RFC 8032 test vector 1. This helper consumes the exact
policy and already signed Linux ELF bytes from an isolated test catalog. It
does not install a runtime, execute a guest, sign production deployment data,
or claim dynamic loader/library compatibility.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile

from elf64 import decode, require
from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture
from verify_ed25519 import signature as verify_signature


PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
LINUX_LABEL = b"CYX/STARTUP-LINUX-PROCESS-TRIAL/v1"
SIGNATURE_LABEL = b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v1"
LINUX_DERIVATION_LABEL = b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v2"
LINUX_FORK, LINUX_VFORK = 1, 2
MANIFEST_BYTES = 128
MAX_IMAGE_BYTES = 128 * 1024
ROLES = ("browser", "zygote", "renderer", "network", "graphics")
CHILD_MASKS = ((1 << 1) | (1 << 3) | (1 << 4), 1 << 2, 0, 0, 0)


def check_static_elf(raw, execution_model=1):
    require(type(execution_model) is int and execution_model in (1, 2, 3), "unknown native execution model")
    require(64 <= len(raw) <= MAX_IMAGE_BYTES, "static trial ELF extent is invalid")
    elf = decode(raw)
    require((elf["kind"], elf["machine"]) == (3, 183)
            and 0 < len(elf["segments"]) <= 16,
            "static owner trial requires AArch64 PIE")
    require(all(row["type"] in ((0, 1, 4, 6, 0x6474E551, 0x6474E552) + ((7,) if execution_model in (2, 3) else ()) + ((2,) if execution_model == 3 else ()))
                for row in elf["segments"]),
            "dynamic, interpreter, TLS or unknown segment is not a static closure")
    loads = [row for row in elf["segments"] if row["type"] == 1]
    require(loads and elf["entry"] != 0 and elf["entry"] % 4 == 0,
            "static trial has no loads or aligned entry")
    load_alignments = (4096, 65536) if execution_model in (2, 3) else (4096,)
    for index, row in enumerate(loads):
        alignment = row["align"]
        require(row["mem"] > 0 and row["flags"] & ~7 == 0 and row["flags"] & 4
                and row["flags"] & 3 != 3 and alignment in load_alignments
                and row["va"] % alignment == row["offset"] % alignment,
                "invalid static load permissions or alignment")
        start, end = row["va"] // 4096, (row["va"] + row["mem"] + 4095) // 4096
        for old in loads[:index]:
            old_start, old_end = old["va"] // 4096, (old["va"] + old["mem"] + 4095) // 4096
            require(not (start < old_end and old_start < end), "overlapping static load pages")
    require(any(row["flags"] & 1 and row["va"] <= elf["entry"]
                and elf["entry"] + 4 <= row["va"] + row["size"] for row in loads),
            "static entry is not in executable file bytes")
    require(all(row["flags"] & 1 == 0 for row in elf["segments"]
                if row["type"] == 0x6474E551), "executable stack is unsupported")
    if execution_model == 2:
        from native_owner_static_image import validate
        validate(raw, elf)
    elif execution_model == 3:
        from native_owner_dynamic_image import validate
        validate(raw, elf)
    return elf


def encode_manifest(elf_digest, *, generation=1, template_generation=1, role=1,
                    allowed_child_roles=1 << 2, max_processes=2,
                    max_threads_per_process=2, max_fds=16, max_ipc=8,
                    max_contexts=2, execution_model=1, linux_derivations=0):
    require(len(elf_digest) == 32 and elf_digest != bytes(32), "invalid ELF digest")
    require(type(execution_model) is int and execution_model in (1, 2, 3), "unknown native execution model")
    values = (generation, template_generation, role, allowed_child_roles, max_processes,
              max_threads_per_process, max_fds, max_ipc, max_contexts, linux_derivations)
    require(all(type(value) is int for value in values), "profile values must be integers")
    require(0 < generation < 1 << 64 and 0 < template_generation < 1 << 64,
            "runtime/template generation must be nonzero u64")
    require(0 <= role < len(ROLES) and 0 <= allowed_child_roles < 1 << 32,
            "invalid role or child mask")
    require(allowed_child_roles & ~CHILD_MASKS[role] == 0,
            "child template is outside the declared direct derivation graph")
    if linux_derivations:
        require(linux_derivations & ~(LINUX_FORK | LINUX_VFORK) == 0
                and allowed_child_roles == 0 and execution_model == 1
                and (max_processes, max_threads_per_process, max_contexts) == (2, 1, 2),
                "Linux derivation needs a dedicated static two-process profile")
    require(1 <= max_processes <= 2 and 1 <= max_threads_per_process <= 2
            and 1 <= max_contexts <= 2 and 3 <= max_fds <= 16 and 1 <= max_ipc <= 8
            and max_processes <= max_contexts and max_threads_per_process <= max_contexts
            and (allowed_child_roles == 0 or max_processes == 2),
            "runtime profile exceeds actual bounded owner capacities")
    raw = bytearray(MANIFEST_BYTES)
    raw[:8] = b"CYXOWNR2" if linux_derivations else b"CYXOWNR1"
    version = 2 if linux_derivations else 1
    struct.pack_into("<HHIQIIHHHHQ", raw, 8, version, MANIFEST_BYTES, execution_model, generation,
                     role, linux_derivations or allowed_child_roles, max_processes, max_threads_per_process,
                     max_fds, max_ipc, template_generation)
    raw[48:80] = elf_digest
    struct.pack_into("<H", raw, 80, max_contexts)
    return bytes(raw)


def prepare(catalog, **profile):
    catalog = Path(catalog)
    outputs = [catalog / "native-owner-runtime.bin", catalog / "native-owner-runtime.sig"]
    require(not any(path.exists() or path.is_symlink() for path in outputs),
            "native owner trial inputs already exist")
    require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == PUBLIC_KEY,
            "this helper only signs isolated catalogs using the PUBLIC RFC test key")
    config = (catalog / "offline-config.bin").read_bytes()
    require(len(config) >= 320 and config[:8] == b"FOYC\x01\x00\x00\x01"
            and struct.unpack_from("<I", config, 8)[0] == len(config),
            "invalid offline policy envelope extent")
    verify_signature(PUBLIC_KEY, LABEL + config[:-64], config[-64:])
    elf = (catalog / "linux-process.elf").read_bytes()
    elf_digest = sha256(elf).digest()
    config_digest = sha256(config).digest()
    verify_signature(PUBLIC_KEY, LINUX_LABEL + config_digest + elf_digest,
                     (catalog / "linux-process.sig").read_bytes())
    check_static_elf(elf, profile.get("execution_model", 1))
    manifest = encode_manifest(elf_digest, **profile)
    manifest_digest = sha256(manifest).digest()
    derivations = profile.get("linux_derivations", 0)
    domain = LINUX_DERIVATION_LABEL if derivations else SIGNATURE_LABEL
    message = domain + config_digest + elf_digest + manifest_digest
    with tempfile.TemporaryDirectory(prefix="cyx-native-owner-sign-") as temporary:
        signed = sign_scratch_fixture(Path(temporary), message)
    verify_signature(PUBLIC_KEY, message, signed)
    # Exclusive creation preserves the caller's previous inputs. A partial
    # write still fails the build's complete-pair requirement; no fallback is
    # introduced if an I/O error prevents the second file from being created.
    with outputs[0].open("xb") as stream:
        stream.write(manifest)
    with outputs[1].open("xb") as stream:
        stream.write(signed)
    return {
        "schema_version": 1, "kind": "ISOLATED_NATIVE_OWNER_RUNTIME_INPUT",
        "feature": "v0303-native-owner-trial", "execution_model": {1: "STATIC_SELF_CONTAINED", 2: "STATIC_TLS_RELATIVE", 3: "DYNAMIC_RELATIVE"}[profile.get("execution_model", 1)],
        "guest_execution": False, "production_authority": False,
        "test_signing_key": "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
        "policy_sha256": config_digest.hex(), "elf_sha256": elf_digest.hex(),
        "manifest_sha256": manifest_digest.hex(), "manifest_bytes": len(manifest),
        "signature_sha256": sha256(signed).hexdigest(),
        "signed_message_sha256": sha256(message).hexdigest(),
        "generation": struct.unpack_from("<Q", manifest, 16)[0],
        "initial_role": ROLES[struct.unpack_from("<I", manifest, 24)[0]],
        "allowed_child_roles": 0 if derivations else struct.unpack_from("<I", manifest, 28)[0],
        **({"linux_derivations": derivations} if derivations else {}),
        "template_generation": struct.unpack_from("<Q", manifest, 40)[0],
        "limits": dict(zip(("processes", "threads_per_process", "fds", "ipc_endpoints"),
                           struct.unpack_from("<HHHH", manifest, 32), strict=True),
                       contexts=struct.unpack_from("<H", manifest, 80)[0]),
        "closure": [{"path": "linux-process.elf", "sha256": elf_digest.hex(),
                     "bytes": len(elf), "interpreter": None, "dynamic_dependencies": []}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--role", choices=ROLES, default="zygote")
    parser.add_argument("--generation", type=int, default=1)
    parser.add_argument("--template-generation", type=int, default=1)
    parser.add_argument("--linux-derivation", choices=("fork", "vfork", "both"),
                        help="issue a dedicated same-role profile with no launcher edges")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    role = ROLES.index(args.role)
    profile = {"allowed_child_roles": CHILD_MASKS[role]}
    if args.linux_derivation:
        rights = {"fork": LINUX_FORK, "vfork": LINUX_VFORK, "both": LINUX_FORK | LINUX_VFORK}
        profile.update(allowed_child_roles=0, max_threads_per_process=1,
                       linux_derivations=rights[args.linux_derivation])
    result = prepare(args.catalog, role=role, generation=args.generation,
                     template_generation=args.template_generation, **profile)
    encoded = json.dumps(result, indent=2) + "\n"
    if args.receipt:
        with args.receipt.open("x", encoding="utf-8") as stream:
            stream.write(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
