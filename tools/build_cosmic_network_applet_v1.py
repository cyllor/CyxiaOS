#!/usr/bin/env python3
"""Build the genuine Epoch 1.10.0 network applet, offline."""
import argparse
import json
import os
from pathlib import Path

import build_cosmic_time_applet_v2 as driver
import cosmic_network_applet_v1 as contract
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease

PROGRAMS = ('cosmic-applet-network',)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sysroot', type=Path, default=contract.base.ROOT / 'artifacts/sysroot/x86_64-musl')
    parser.add_argument('--source-cache', type=Path, default=contract.base.ROOT / 'artifacts/cosmic-sources')
    parser.add_argument('--native-cache', type=Path, default=contract.base.ROOT / 'artifacts/cosmic-native-sources')
    parser.add_argument('--cargo-cache', type=Path, default=contract.base.ROOT / 'artifacts/cosmic-comp-cache')
    parser.add_argument('--rust-root', type=Path,
                        default=Path('/Users/robin/.rustup/toolchains/stable-aarch64-apple-darwin'))
    parser.add_argument('--host-cc', type=Path, default=Path('/usr/bin/clang'))
    parser.add_argument('--cache-from', type=Path)
    args = parser.parse_args()
    # `git cyx-run` sets umask 077; the contract exports canonical 0644 blobs and
    # `git apply` rewrites patched files under the umask (0600), failing its own
    # mode check (cosmic_network_applet_v1.verify_export). Restore canonical modes.
    os.umask(0o022)
    with native_lease(DEFAULT_NATIVE_LOCK):
        idle_native_host()
        report = driver.build(args.output, args.sysroot, args.source_cache, args.native_cache,
                              args.cargo_cache, args.rust_root, args.host_cc, args.cache_from,
                              contract_module=contract, programs=PROGRAMS, producer_entry=__file__)
    print(json.dumps({name: report[name] for name in ('status', 'elapsed_seconds', 'binaries')}, indent=2))


if __name__ == '__main__':
    main()
