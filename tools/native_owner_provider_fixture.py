"""Compile the real strong C++ owner provider as a bounded signed static PIE.

Uses the pinned target SDK and libc++ headers. No target shared library or
host implementation is linked. Guest execution remains the native CI's job.
"""
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import chromium_cxx
import chromium_sdk
import native_owner_runtime_fixture as runtime_input
from native_owner_static_image import validate
from native_owner_dynamic_image import validate as validate_dynamic
from elf64 import decode, require, symbol

ROOT = Path(__file__).resolve().parents[1]
SOURCES = tuple(ROOT / path for path in (
    'ports/chromium/native/native_owner.cc',
    'ports/chromium/native/runtime_bridge.cc',
    'tools/fixtures/v0303-native-provider.cc',
    'tools/fixtures/v0303-native-provider.S',
    'tools/fixtures/v0303-native-provider-memory.c',
))
HEADERS = tuple(ROOT / ('ports/chromium/native/' + name) for name in (
    'runtime_owner.h', 'runtime_bridge.h', 'jit_owner.h', 'native_owner_protocol.h',
))
# This fixed input closure can be independently rehashed without an installed
# SDK. External SDK/source trees are separately verified against these locks
# before and after compilation; their paths confer no authority.
INPUTS = SOURCES + HEADERS + tuple(ROOT / path for path in (
    'tools/native_owner_provider_fixture.py',
    'tools/native_owner_runtime_fixture.py',
    'tools/native_owner_static_image.py',
    'tools/native_owner_dynamic_image.py',
    'tools/elf64.py',
    'tools/verify_ed25519.py',
    'tools/test_v020_signed_scratch_vector.py',
    'tools/chromium_sdk.py',
    'tools/chromium_cxx.py',
    'tools/chromium_debian_runtime.py',
    'tools/chromium_runtime_closure.py',
    'ports/chromium/upstream.lock.json',
    'ports/chromium/sdk_materialization.lock.json',
    'ports/chromium/cxx_sources.lock.json',
    'ports/chromium/cxx-upstream/buildtools/third_party/libc++/BUILD.gn',
    'ports/chromium/cxx-upstream/buildtools/third_party/libc++/__config_site',
    'ports/chromium/cxx-upstream/buildtools/third_party/libc++/__assertion_handler.b64',
    'ports/chromium/cxx-upstream/buildtools/third_party/libc++abi/BUILD.gn',
    'ports/chromium/cxx-upstream/build/config/c++/BUILD.gn',
    'ports/chromium/cxx-upstream/build/config/c++/c++.gni',
    'ports/chromium/cxx-upstream/build/config/unwind.gni',
    'ports/chromium/cxx-upstream/third_party/llvm-libc/BUILD.gn',
))
LINKER = '''ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); tls PT_TLS FLAGS(4); }
SECTIONS {
  . = 0x1000;
  .text : { KEEP(*(.text.start)) *(.text .text.*) *(.rodata .rodata.*) } :text
  .rela.dyn : { *(.rela.dyn) } :text
  . = ALIGN(4096);
  .data : { *(.data .data.*) *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) } :data
  . = ALIGN(16);
  .tdata : { *(.tdata .tdata.*) } :data :tls
  .tbss : { *(.tbss .tbss.*) } :data :tls
  .bss : { *(.bss .bss.*) *(COMMON) } :data
  /DISCARD/ : { *(.dynamic .dynsym .dynstr .hash .gnu.hash .comment .eh_frame .eh_frame_hdr) }
}
'''

DYNAMIC_LINKER = '''ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); tls PT_TLS FLAGS(4); dynamic PT_DYNAMIC FLAGS(6); }
SECTIONS {
  . = 0x1000;
  .text : { KEEP(*(.text.start)) *(.text .text.*) *(.rodata .rodata.*) } :text
  .rela.dyn : { *(.rela.dyn) } :text
  .dynsym : { *(.dynsym) } :text
  .dynstr : { *(.dynstr) } :text
  .hash : { *(.hash) } :text
  .gnu.hash : { *(.gnu.hash) } :text
  . = ALIGN(4096);
  .data : { *(.data .data.*) *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) } :data
  .dynamic : { *(.dynamic) } :data :dynamic
  . = ALIGN(16);
  .tdata : { *(.tdata .tdata.*) } :data :tls
  .tbss : { *(.tbss .tbss.*) } :data :tls
  .bss : { *(.bss .bss.*) *(COMMON) } :data
  /DISCARD/ : { *(.comment .eh_frame .eh_frame_hdr) }
}
'''


def contract(raw, parsed=None, *, execution_model=2):
    require(execution_model in (2, 3), 'provider requires its explicit TLS execution model')
    parsed = runtime_input.check_static_elf(raw, execution_model)
    metadata = (validate_dynamic if execution_model == 3 else validate)(raw, parsed)
    loads = [row for row in parsed['segments'] if row['type'] == 1]
    require(len(loads) == 2 and len(parsed['segments']) == (4 if execution_model == 3 else 3)
            and parsed['entry'] == 4096 and all(row['va'] + row['mem'] <= 65536 for row in loads),
            'provider exceeds its fixed two-LOAD 64 KiB image')
    require(metadata['tls'] is not None and metadata['tls']['file_bytes'] >= 8
            and metadata['tls']['memory_bytes'] > metadata['tls']['file_bytes'],
            'provider requires real initialized TLS and zero-fill TLS')
    require(0 < len(metadata['relocations']) <= 128, 'provider vtable relocations are missing')
    for name in ('_start', 'cyxia_native_provider_main', '_ZN5cyxia15GetRuntimeOwnerEv',
                 '_ZN5cyxia11GetJitOwnerEv', '_ZN5cyxia23ExpectedRuntimeIdentityEv'):
        found = symbol(raw, name, loads)
        require(found['size'] > 0, 'missing actual provider symbol ' + name)
    off, count = parsed['section_offset'], parsed['section_count']
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, off + i * 64) for i in range(count)]
    undefined = []
    for section in sections:
        if section[1] != 2:
            continue
        require(section[9] == 24 and section[5] % 24 == 0 and section[4] + section[5] <= len(raw), 'bad provider symbol table')
        for at in range(section[4] + 24, section[4] + section[5], 24):
            name, info, _, index, _, _ = struct.unpack_from('<IBBHQQ', raw, at)
            if index == 0 and info >> 4 in (1, 2):
                undefined.append(name)
    require(not undefined, 'strong provider still has unresolved runtime symbols')
    return {'case': 'provider-dynamic' if execution_model == 3 else 'provider',
            'execution_model': metadata['execution_model'],
            'file_bytes': len(raw), 'elf_sha256': sha256(raw).hexdigest(),
            'tls': metadata['tls'], 'relative_relocation_count': len(metadata['relocations']),
            'generated_return_values': [42, 7], 'source_kind': 'REAL_STRONG_CPP_PROVIDER',
            'guest_execution': False, 'normal_v8_execution': 'NOT_RUN',
            'dynamic_runtime_bundle': 'NOT_IMPLEMENTED',
            'source_sha256': {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in INPUTS},
            'sdk_lock_sha256': sha256(chromium_sdk.DEFAULT_LOCK.read_bytes()).hexdigest(),
            'cxx_lock_sha256': sha256(chromium_cxx.DEFAULT_LOCK.read_bytes()).hexdigest()}


def compile_provider(clang, linker, output, sdk_root=None, cxx_sources=None, *, execution_model=2):
    require(execution_model in (2, 3), 'provider requires its explicit TLS execution model')
    sdk_root = Path(sdk_root or os.environ['CYXIA_NATIVE_TARGET_SDK']).resolve()
    cxx_sources = Path(cxx_sources or os.environ['CYXIA_NATIVE_CXX_SOURCES']).resolve()
    sdk_receipt = chromium_sdk.verify_sdk(sdk_root)
    cxx_receipt = chromium_cxx.verify_sources(cxx_sources)
    before = {path: sha256(path.read_bytes()).hexdigest() for path in INPUTS}
    # Compilation must use the exact verified target compiler; a separately
    # supplied tool path may select an identical pinned copy, never host C++.
    compiler = sdk_root / 'clang/bin/clang++'
    require(sha256(Path(clang).read_bytes()).digest() == sha256((sdk_root / 'clang/bin/clang').read_bytes()).digest(),
            'provider compiler is not the verified pinned SDK')
    commands = []
    with tempfile.TemporaryDirectory(prefix='cyx-owner-provider-') as directory:
        temporary = Path(directory)
        (temporary / 'cyxia').symlink_to(ROOT / 'ports/chromium/native', target_is_directory=True)
        script = temporary / 'provider.ld'
        script.write_text(DYNAMIC_LINKER if execution_model == 3 else LINKER)
        flags = [str(compiler), '--target=aarch64-linux-gnu', '--sysroot=' + str(sdk_root / 'sysroot'),
                 '--gcc-toolchain=' + str(sdk_root / 'sysroot/usr'), '-std=c++23', '-O2', '-fPIC',
                 '-fno-exceptions', '-fno-rtti', '-fno-stack-protector', '-fno-unwind-tables',
                 '-fno-asynchronous-unwind-tables', '-fno-c++-static-destructors', '-ftls-model=local-exec',
                 '-mno-outline-atomics', '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden',
                 '-fno-builtin', '-DCYXIAOS_BROWSER_NATIVE=1', '-I' + str(temporary),
                 *chromium_cxx.header_flags(cxx_sources)]
        objects = []
        for index, source in enumerate(SOURCES):
            obj = temporary / (str(index) + '.o')
            selected = [str(clang), '--target=aarch64-none-elf'] if source.suffix == '.S' else flags
            if source.suffix == '.c':
                selected = [str(clang), '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-fno-builtin', '-fPIC', '-ffunction-sections', '-fdata-sections']
            command = selected + ['-c', str(source), '-o', str(obj)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
            require(result.returncode == 0, 'provider compile failed: ' + result.stderr)
            commands.append(command)
            objects.append(str(obj))
        command = [str(linker), '-flavor', 'gnu', '-m', 'aarch64elf', '-pie',
                   *(['-Bsymbolic'] if execution_model == 2 else []),
                   '--no-dynamic-linker', '--gc-sections', '--no-undefined', '--build-id=none',
                   '--pack-dyn-relocs=none', '-z', 'max-page-size=4096', '-T', str(script), *objects, '-o', str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        require(result.returncode == 0, 'provider link failed: ' + result.stderr)
        commands.append(command)
    raw = Path(output).read_bytes()
    require(chromium_sdk.verify_sdk(sdk_root) == sdk_receipt,
            'verified SDK changed during provider compilation')
    require(chromium_cxx.verify_sources(cxx_sources) == cxx_receipt,
            'verified libc++ sources changed during provider compilation')
    require(before == {path: sha256(path.read_bytes()).hexdigest() for path in INPUTS},
            'provider source input changed during compilation')
    result = contract(raw, execution_model=execution_model)
    return decode(raw), commands, result
