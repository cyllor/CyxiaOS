#!/usr/bin/env bash
# Stock QEMU only. PMU/CNTPCT trial builds have separate identities.
set -euo pipefail
commit=f8ed81651e61d9c2166df6121ce2af0f44f06b3e
archive=cyxia-qemu-10.2.2.tar.gz
cache="$RUNNER_TEMP/stock-qemu-cache"
evidence="$RUNNER_TEMP/native-evidence"
prefix="$RUNNER_TEMP/qemu-tools"
binary="$prefix/bin/qemu-system-aarch64"
options=(--target-list=aarch64-softmmu --disable-docs --disable-werror)
case "$PROFILE" in
  network) options+=(--enable-slirp --disable-gtk --disable-sdl --disable-opengl) ;;
  scanout) options+=(--without-default-features --enable-tcg --enable-pixman --enable-fdt) ;;
  *) exit 2 ;;
esac
mkdir -p "$evidence"
if [[ "$1" == key ]]; then
  {
    echo "$commit $PROFILE ${options[*]}"
    sha256sum tools/ci_stock_qemu.sh tools/native_owner_qemu_deps.sh .github/actions/stock-qemu/action.yml
    cc -v 2>&1
    ld --version
    dpkg-query -W
  } > "$evidence/qemu-recipe.txt"
  fingerprint=$(sha256sum "$evidence/qemu-recipe.txt" | cut -d' ' -f1)
  echo "key=stock-qemu-$RUNNER_ARCH-$PROFILE-$commit-$fingerprint" >> "$GITHUB_OUTPUT"
  exit 0
fi
[[ "$1" == prepare ]]
check_features() {
  "$binary" --version > "$evidence/qemu-version.txt" &&
    grep -Fq 'QEMU emulator version 10.2.2' "$evidence/qemu-version.txt" &&
    ldd "$binary" > "$evidence/qemu-libraries.txt" &&
    ! grep -Fq 'not found' "$evidence/qemu-libraries.txt" || return 1
  "$binary" -machine virt -device help > "$evidence/devices.txt" || return 1
  if [[ "$PROFILE" == network ]]; then
    grep -q virtio-net-device "$evidence/devices.txt" &&
      "$binary" -machine virt -netdev help > "$evidence/netdev.txt" &&
      grep -qw user "$evidence/netdev.txt"
  else
    grep -q virtio-gpu-device "$evidence/devices.txt"
  fi
}
restore() {
  [[ "$HIT" == true && -f "$cache/$archive" && -f "$cache/manifest" ]] || return 1
  local actual
  actual=$(sha256sum "$cache/$archive" | cut -d' ' -f1) || return 1
  [[ "$(cat "$cache/manifest")" == "$RECIPE $actual" ]] || return 1
  # Extract to an empty private directory. Reject devices and escaping links.
  local staging
  staging=$(mktemp -d "$RUNNER_TEMP/stock.XXXXXXXX") || return 1
  python3 - "$cache/$archive" "$staging" <<'PY' || return 1
import sys, tarfile
with tarfile.open(sys.argv[1], 'r:gz') as tar:
    tar.extractall(sys.argv[2], filter='data')
PY
  mv "$staging/qemu-tools" "$prefix" || return 1
  if ! check_features; then
    mv "$prefix" "$staging/rejected"
    return 1
  fi
  cp "$cache/$archive" "$RUNNER_TEMP/$archive"
}
test ! -e "$prefix"
if ! restore; then
  echo 'Building stock QEMU from reviewed source'
  source_dir="$RUNNER_TEMP/qemu-source"
  git clone --depth=1 --branch v10.2.2 --single-branch https://github.com/qemu/qemu.git "$source_dir"
  test "$(git -C "$source_dir" rev-parse HEAD)" = "$commit"
  mkdir "$RUNNER_TEMP/qemu-build"
  cd "$RUNNER_TEMP/qemu-build"
  "$source_dir/configure" --prefix="$prefix" "${options[@]}" 2>&1 | tee "$evidence/qemu-configure.log"
  make -j4 2>&1 | tee "$evidence/qemu-build.log"
  make install
  mkdir -p "$prefix/lib"
  cp -L /usr/lib/x86_64-linux-gnu/libfdt.so.1 "$prefix/lib/"
  check_features
  tar -C "$RUNNER_TEMP" -czf "$RUNNER_TEMP/$archive" qemu-tools
  if [[ "$HIT" != true ]]; then
    mkdir -p "$cache"
    cp "$RUNNER_TEMP/$archive" "$cache/"
    echo "$RECIPE $(sha256sum "$cache/$archive" | cut -d' ' -f1)" > "$cache/manifest"
  fi
fi
sha256sum "$RUNNER_TEMP/$archive" > "$evidence/qemu-archive.sha256"
echo "$prefix/bin" >> "$GITHUB_PATH"
