#!/usr/bin/env python3
"""Compose pinned upstream adapters and cross-compile their real AArch64 code.

This deliberately does not link a provider, build full V8/content_shell, or run
native code. The missing-provider negative controls live in the host tests.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from urllib.request import urlopen
import zipfile

if __package__:
    from . import chromium_port as port
    from . import chromium_runtime as runtime
    from . import chromium_runtime_gn as runtime_gn
    from . import chromium_sdk as sdk
    from . import chromium_cxx as cxx
else:
    import chromium_port as port
    import chromium_runtime as runtime
    import chromium_runtime_gn as runtime_gn
    import chromium_sdk as sdk
    import chromium_cxx as cxx

ROOT = Path(__file__).resolve().parents[1]


def command(argv, output, name, *, cwd=None):
    env = {k: v for k, v in os.environ.items() if k in ('PATH', 'LANG', 'LC_ALL', 'TMPDIR')}
    env.update({'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'})
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120, env=env)
    (output / (name + '.stdout')).write_text(result.stdout)
    (output / (name + '.stderr')).write_text(result.stderr)
    port.require(result.returncode == 0, name + ' failed; see retained stdout/stderr')
    return {'command': argv, 'exit_code': result.returncode,
            'stdout': sdk.digest(output / (name + '.stdout')),
            'stderr': sdk.digest(output / (name + '.stderr'))}, result.stdout


def gn_tool(contract, output, supplied, fetch_origin):
    bound = contract.lock['tools']['gn']
    if supplied:
        path = Path(supplied).absolute()
    else:
        port.require(fetch_origin is not None, 'Supply the pinned --gn or explicitly permit fetching')
        with urlopen(bound['archive_url'], timeout=45) as response:
            data = response.read(bound['archive_bytes'] + 1)
        port.require(len(data) == bound['archive_bytes'] and port.sha256(data) == bound['archive_sha256'],
                     'GN archive identity mismatch')
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            raw = archive.read('gn')
        port.require(port.sha256(raw) == bound['binary_sha256'], 'GN binary identity mismatch')
        path = output / 'gn'
        path.write_bytes(raw)
        path.chmod(0o755)
    port.require(sdk.digest(path)['sha256'] == bound['binary_sha256'], 'GN binary identity mismatch')
    return path


def run(sdk_root, sources, output, *, source_root=None, fetch_origin=None, gn=None):
    sdk_root, sources = sdk.plain(sdk_root), sdk.plain(sources)
    output = sdk.plain(output, fresh=True)
    output.mkdir(parents=True)
    contract = port.load_contract()
    sdk_receipt = sdk.verify_sdk(sdk_root)
    cxx_receipt = cxx.verify_sources(sources)
    adapters = [runtime.load_adapter(ROOT / p, contract) for p in runtime.DEFAULT_ADAPTERS]
    if source_root is None:
        port.require(fetch_origin is not None, 'Supply --source-root or explicitly choose --fetch-origin')
        runtime.fetch(contract, adapters, output / 'fetched', origin=fetch_origin)
        source_root = output / 'fetched/source'
    prepared = runtime.prepare(contract, adapters, source_root, output / 'prepared')
    tree = output / 'prepared/src'
    compiler = sdk_root / 'clang/bin/clang++'
    readelf = shutil.which('readelf')
    port.require(readelf is not None, 'readelf is required to retain actual target symbol evidence')
    args = [str(compiler), '--target=aarch64-linux-gnu', '--sysroot=' + str(sdk_root / 'sysroot'),
            '--gcc-toolchain=' + str(sdk_root / 'sysroot/usr'), '-std=c++23', '-O2',
            '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra', '-Werror',
            '-I' + str(tree), *cxx.header_flags(sources)]
    objects = []
    for stem, symbols in (
            ('runtime_bridge', ('GetRuntimeOwner', 'ExpectedRuntimeIdentity')),
            ('jit_bridge', ('GetJitOwner', 'GetRuntimeOwner', 'ExpectedRuntimeIdentity'))):
        source, obj = tree / ('cyxia/' + stem + '.cc'), output / (stem + '.o')
        compiled, _ = command(args + ['-c', str(source), '-o', str(obj)], output, stem + '-compile')
        raw = obj.read_bytes()
        port.require(raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64,
                     'Adapter is not ELF64 little-endian')
        kind, machine = struct.unpack_from('<HH', raw, 16)
        port.require(kind == 1 and machine == 183, 'Adapter is not an AArch64 relocatable object')
        symbol_command, symbol_text = command([readelf, '--symbols', '--wide', str(obj)], output, stem + '-symbols')
        undefined = [line for line in symbol_text.splitlines() if ' GLOBAL ' in line and ' UND ' in line]
        for symbol in symbols:
            port.require(any(symbol in line for line in undefined), 'Required strong provider symbol absent: ' + symbol)
        objects.append({'name': stem, 'source': sdk.digest(source), 'object': sdk.digest(obj),
                        'compile': compiled, 'symbols': symbol_command, 'strong_undefined_providers': list(symbols)})
    gn_path = gn_tool(contract, output, gn, fetch_origin)
    parsed = []
    for path in sorted(tree.rglob('*')):
        if path.is_file() and (path.name == 'BUILD.gn' or path.suffix == '.gni'):
            name = 'gn-' + path.relative_to(tree).as_posix().replace('/', '_')
            result, _ = command([str(gn_path), 'format', '--dump-tree=json', str(path)], output, name)
            parsed.append({'path': path.relative_to(tree).as_posix(), 'source': sdk.digest(path), 'parse': result})
    guard = runtime_gn.verify_native_toolchains(gn_path, tree, output / 'gn-toolchains')
    # The local cross-compile cannot bless a later mutation of the SDK or C++
    # inputs. Revalidate after producing the object and syntax receipts.
    sdk.verify_sdk(sdk_root)
    cxx.verify_sources(sources)
    report = {'schema_version': 1, 'kind': 'chromium.native_adapter_compile',
              'status': 'AARCH64_ADAPTER_OBJECTS_COMPILED_NOT_LINKED_OR_RUN',
              'source_classification': 'SOURCE_PORT',
              'sdk_inputs_sha256': sdk_receipt['inputs_sha256'],
              'cxx_lock_sha256': cxx_receipt['lock_sha256'],
              'source_lock_sha256': contract.lock_sha256,
              'adapter_preparation_receipt': sdk.digest(output / 'prepared/receipt.json'),
              'adapters': prepared['adapters'], 'objects': objects, 'gn_syntax': parsed,
              'gn_toolchain_guard': {'status': guard['status'], 'scope': guard['scope'],
                                    'receipt': sdk.digest(output / 'gn-toolchains/gn-guard-receipt.json')},
              'compiler': sdk.digest(compiler), 'gn': sdk.digest(gn_path), 'readelf': sdk.digest(readelf),
              'full_upstream_translation_units': 'NOT_BUILT', 'full_gn_generation': 'NOT_RUN',
              'native_provider': 'UNBOUND', 'normal_v8_jit': 'NOT_RUN',
              'multiprocess_content_shell': 'NOT_RUN', 'native_execution': 'NOT_RUN'}
    (output / 'adapter-compile-receipt.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--cxx-sources', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-root', type=Path)
    parser.add_argument('--fetch-origin', choices=('gitiles', 'github-mirror'))
    parser.add_argument('--gn', type=Path)
    args = parser.parse_args(argv)
    try:
        report = run(args.sdk, args.cxx_sources, args.output, source_root=args.source_root,
                     fetch_origin=args.fetch_origin, gn=args.gn)
        print(json.dumps({k: report[k] for k in ('kind', 'status', 'native_provider',
                         'normal_v8_jit', 'multiprocess_content_shell', 'native_execution')}, indent=2))
        return 0
    except (port.PortError, sdk.SdkError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print('chromium-runtime-ci: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
