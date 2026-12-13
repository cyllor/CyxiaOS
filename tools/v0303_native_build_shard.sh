#!/usr/bin/env bash
# Independent build jobs; reference execution and paired measurements stay together.
set -euo pipefail

shard="${1:?native build shard is required}"
case "$shard" in
  arm|x86|cdcf-native|cdcf-compat|support) ;;
  *) printf 'Unknown native build shard: %s\n' "$shard" >&2; exit 2 ;;
esac
packet="artifacts/native-shard-$shard"
native="$packet/payload/v0302-native"
if [[ "$shard" != x86 ]]; then
  mkdir -p "$native"
fi
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"

complete_case() {
  python3 -B tools/v0303_native_artifacts.py complete --directory "$packet" --case "$1"
}

case "$shard" in
  arm)
    cargo build --locked --offline -p cyxia-kernel \
      --target aarch64-unknown-none-softfloat --features v0302-candidate \
      2>&1 | tee "$native/aarch64-build.log"
    sha256sum target/aarch64-unknown-none-softfloat/debug/cyxia-kernel \
      > "$native/aarch64-elf.sha256"
    complete_case aarch64-candidate
    ;;
  x86)
    x86="$packet/payload/v0302-x86"
    python3 -B tools/os_x86.py build --feature v0302-candidate --output "$x86"
    complete_case x86-candidate
    python3 -B - "$x86/build-manifest.json" <<'PY'
import json
import sys
from pathlib import Path
m = json.loads(Path(sys.argv[1]).read_text())
expected = ['os-runtime', 'v0302-candidate']
argv = m['build_argv']
if (m['target'] != 'x86_64-unknown-none' or m['features'] != expected
    or '--no-default-features' not in argv
    or argv[argv.index('--features') + 1] != ','.join(expected)
    or argv[argv.index('--target') + 1] != m['target']
    or argv[argv.index('-p') + 1] != 'cyxia-kernel'):
    raise SystemExit('x86 build profile mismatch')
PY
    complete_case x86-build-profile
    ;;
  cdcf-native|cdcf-compat)
    if [[ "$shard" == cdcf-native ]]; then
      profiles=(native-off native-on irq-off irq-storm-off)
    else
      profiles=(linux-off linux-on port-off port-on)
    fi
    target=aarch64-unknown-none-softfloat
    for profile in "${profiles[@]}"; do
      case "$profile" in
        native-*) feature=v0302-cdcf-bench-selftest ;;
        linux-*) feature=v0302-cdcf-ring-selftest,v0302-cdcf-bench-selftest ;;
        port-*) feature=v0302-cdcf-port-rng-selftest,v0302-cdcf-bench-selftest ;;
        irq-off) feature=v0302-cdcf-irq-selftest ;;
        irq-storm-off) feature=v0302-cdcf-irq-storm-selftest ;;
      esac
      plane="${profile##*-}"
      out="$native/cdcf/$profile"
      mkdir -p "$out"
      CYXIA_CONTROL_PLANE="$plane" cargo build --locked --offline -p cyxia-kernel \
        --target "$target" --release --no-default-features --features "$feature" \
        --message-format=json-render-diagnostics > "$out/cargo.jsonl" 2> "$out/build.log"
      cp "target/$target/release/cyxia-kernel" "$out/kernel.elf"
      python3 -B tools/cdcf_dpt.py artifact --elf "$out/kernel.elf" \
        --cargo-messages "$out/cargo.jsonl" --output "$out/receipt.json"
      python3 -B tools/cdcf_dpt.py verify --elf "$out/kernel.elf" --receipt "$out/receipt.json"
      python3 -B -c 'import json,sys; assert json.load(open(sys.argv[1]))["configuration"]["control_plane"] == sys.argv[2]' \
        "$out/receipt.json" "$plane"
      (cd "$out" && sha256sum kernel.elf receipt.json > SHA256SUMS)
      complete_case "$profile"
    done
    ;;
  support)
    cargo metadata --locked --offline --all-features --format-version 1 > "$native/workspace.json"
    python3 -B tools/verify_v0199_local_link_graph.py "$native/workspace.json" \
      --profile workspace --output "$native/workspace-closure.json"
    complete_case workspace-closure
    for target in aarch64-unknown-none-softfloat x86_64-unknown-none; do
      cargo tree --locked --offline -p cyxia-kernel --features v0302-candidate \
        --target "$target" --edges normal,build --prefix none --format '{p} [{f}]' \
        > "$native/$target.tree"
      python3 -B tools/verify_v0199_local_link_graph.py \
        "$native/$target.tree" --output "$native/$target.json"
      if [[ "$target" == aarch64-unknown-none-softfloat ]]; then
        complete_case aarch64-closure
      else
        complete_case x86-closure
      fi
    done
    cargo tree --locked --offline --manifest-path user/local-echo/Cargo.toml \
      --features guest-resident --target aarch64-unknown-none \
      --edges normal,build --prefix none --format '{p} [{f}]' \
      > "$native/local-echo.tree"
    python3 -B tools/verify_v0199_local_link_graph.py "$native/local-echo.tree" \
      --profile local-echo --output "$native/local-echo.json"
    complete_case local-echo-closure
    cargo tree --locked --offline -p cyxia-kernel --no-default-features \
      --features os-runtime,v0302-candidate --target x86_64-unknown-none \
      --edges normal,build --prefix none --format '{p} [{f}]' \
      > "$native/x86-os-runtime.tree"
    python3 -B tools/verify_v0199_local_link_graph.py "$native/x86-os-runtime.tree" \
      --output "$native/x86-os-runtime.json"
    complete_case x86-os-runtime-closure
    python3 -B tools/build_v15_registers.py --output "$native/register-build" \
      > "$native/register-build-receipt.json"
    (cd "$native"; sha256sum register-build/registers.elf \
      register-build/build-manifest.json register-build/build.log > register-build.sha256)
    complete_case a06-register-build
    identity="$(mktemp -d)"
    trap 'rm -f -- "$identity/cert.der" "$identity/peer.pin"; rmdir -- "$identity"' EXIT
    cp crates/net-transport/tests/fixtures/b-test-cert.der "$identity/cert.der"
    PYTHONPATH=tools python3 -B -c \
      'from pathlib import Path; import sys; from verify_v0199_sec_n import PEER_NODE; Path(sys.argv[1]).write_bytes(PEER_NODE)' \
      "$identity/peer.pin"
    CYXIA_LOCAL_ECHO_IDENTITY="$identity" \
    CC_aarch64_unknown_none=clang \
    CFLAGS_aarch64_unknown_none='--target=aarch64-none-elf -ffreestanding -fno-stack-protector -mno-outline-atomics -DRING_CORE_NOSTDLIBINC' \
    RUSTFLAGS='-C relocation-model=static -C code-model=large -C strip=debuginfo' \
      cargo build --locked --offline --release --manifest-path user/local-echo/Cargo.toml \
        --features guest-resident --target aarch64-unknown-none \
        2>&1 | tee "$native/local-echo-build.log"
    sha256sum target/aarch64-unknown-none/release/cyxia-{local-echo,echo-signer,echo-ingress} \
      > "$native/local-echo-elf.sha256"
    complete_case local-echo-build
    ;;
esac
