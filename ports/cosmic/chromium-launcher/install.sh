#!/bin/sh
# Install the pinned Chromium applet into a staged ARM64 desktop catalog.
set -eu
dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
catalog=${1:?pass the staging catalog as the first argument}
target=${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to an external build directory}
dock=$catalog/rootfs/usr/share/cosmic/com.system76.CosmicPanel.Dock/v1
apps=$catalog/rootfs/usr/share/applications
test -d "$dock" && test -d "$apps" && test -f "$catalog/cosmic-applet-workspaces.elf" || {
    echo 'Expected a staged COSMIC panel, dock and workspace applet' >&2
    exit 1
}
export RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static -C linker=rust-lld -C link-arg=--image-base=0x01000000 -C link-arg=-z -C link-arg=max-page-size=4096 -C link-arg=-z -C link-arg=separate-code'
cargo build --manifest-path "$dir/Cargo.toml" --locked --release --offline --target aarch64-unknown-linux-musl --target-dir "$target"
cp "$target/aarch64-unknown-linux-musl/release/chromium-launcher" "$catalog/chromium-launcher.elf"
cp "$dir/org.cyxia.Chromium.desktop" "$apps/"
printf '%s' 'Some(["com.system76.CosmicAppletWorkspaces","org.cyxia.Chromium"])' > "$dock/plugins_center"
printf '%s' 'None' > "$dock/plugins_wings"
printf '%s\n' 'Never' > "$dock/autohide"
printf '%s' '20' > "$dock/border_radius"
