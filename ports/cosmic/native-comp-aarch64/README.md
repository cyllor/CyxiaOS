# COSMIC on the AArch64 CPU0 guest

The opt-in `v0303-browser-wayland-selftest` profile runs the native
`cosmic-comp` Cyxia backend with a static Mesa surfaceless renderer. It
starts the compositor directly, without XWayland, a session bus or the
COSMIC panel and applets. The independent client in this directory uses
the Rust Wayland implementation and a v7 seat for the sealed keymap.
Its own Cargo workspace keeps the compositor’s optional dynamic client
features out of the static test executable.

## Inputs

Use a separate worktree on the build volume. Set `D` to a new external
build directory, `T` to the existing AArch64 musl SDK with the pinned
pixman and zlib archives, and `Q` to the directory containing the patched
QEMU 10.2.2 executable. Keep `TMPDIR` short enough for QEMU’s Unix sockets.
The validated host used Rust 1.95.0 with both
`aarch64-unknown-linux-musl` and `aarch64-unknown-none-softfloat` installed.

The compositor source is a clean Git checkout of
`41497b42d9744d9963c4c6d17e8add49489b45ee`. The build exports the canonical
blobs and checks the tree after the repository’s Cyxia, presentation and
pointer patches. The source cache and asset catalog can be mounted
read-only. On the reference Mac, the following commands prepare private
inputs from the existing archives. Use a Git clone to restore tracked
file modes when the archive volume synthesizes executable bits.

```sh
V=/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts
D=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-arm64-run
T="$PWD/artifacts/sysroot/aarch64-musl"
Q=/Volumes/MacData/CyxiaOS/v0.30.3/history/private-tmp/cyx-browser10-verification/qemu/build
mkdir -p "$D"
git cyx-run git clone --no-local "$V/cosmic-sources/cosmic-comp-epoch" "$D/upstream"
git cyx-run rsync -rlt --exclude='._*' --exclude='.DS_Store' "$V/cosmic-comp-cache/" "$D/cache/"
ASSETS="$V/cosmic-response-20261206/desktop-ready-catalog/rootfs"
```

The rootfs selection includes XKB tables, fonts, notices and session data.
Its SHA-256 tree identity is
`47a4f77c86bb58d4a9e06d83c0078f32ceb0a95196c912356facec5bdb67a4ca`.
The ARM catalog does not admit X.Org or a window manager from the SDK.

## Build and boot

The SDK needs libxkbcommon, the Bison 3.8.2 host tools and the native
surfaceless Mesa build. For an existing Mesa build set `M` directly to
its `mesa-native-port` directory. Otherwise prepare the dependency archives
in a dedicated SDK copy with the repository tools.

```sh
git cyx-run python3 -B tools/build_xkbcommon.py build --arch aarch64 --output "$T" --jobs 3
git cyx-run python3 -B tools/build_mesa.py build --arch aarch64 --profile native-surfaceless \
  --sysroot "$T" --jobs 3 --fetch --host-python /opt/homebrew/bin/python3.14
M="$T/mesa-native-port"
```

When Mesa uses a separate SDK copy, point its `xkbcommon-host-tools` at
the verified tools from `T` before invoking the Mesa build. Use a fresh
catalog path for each build. The script checks the architecture of every
static archive, runs Cargo with the lock files and offline cache, and
records all linked archive and ELF identities in `build-report.json`.

```sh
C="$D/catalog"
git cyx-run python3 -B tools/build_cosmic_comp_aarch64.py \
  --upstream "$D/upstream" --cargo-cache "$D/cache" --work "$D/build" \
  --sdk "$T" --mesa "$M" --rootfs "$ASSETS" --catalog "$C" --jobs 3
git cyx-run env CYXIA_SYSROOT="$C" CYXIA_CONTROL_PLANE=off \
  CYXIA_CC=/Volumes/CyxChromiumMac158/host/clang/bin/clang \
  cargo build --release --locked --offline --no-default-features \
  --features v0303-browser-wayland-selftest -p cyxia-kernel --jobs 2 \
  --target aarch64-unknown-none-softfloat --target-dir "$D/kernel"
K="$D/kernel/aarch64-unknown-none-softfloat/release/cyxia-kernel"
git cyx-run env PATH="$Q:$PATH" TMPDIR="$D" python3 -B tools/check_cosmic_comp_aarch64.py \
  --elf "$K" --catalog "$C" --output "$D/control" \
  --qemu-sha256 2b2212ff132655c3de5a0b893e2782b4d885021d9948b1c7dd75356d29d603bc
```

The base compositor tree is
`11e790c141c34c6fe06a387295a6211d1c5b3ec040398e837cd2a0c570466ee2`.
The reference build before wheel support took 7,804 executable pages
including its stack. Its compositor ELF SHA-256 was
`74fca2dbd05fcd9ec12e3704fe5fe3b0b9f2ab733d24e5f88e151641ef81c0d8`.
The matching standalone client ELF SHA-256 was
`77afbe7bcef5dc5d2071f66b2cc515ca16f450d66f0436dd773fbcf72d2354fb`.
An optional `--shm` build applies the repository’s pinned
`native-compositor-performance-v1` and Smithay patches in a separate
tree, with identity
`dbf36ff81917434b03841ef6d5c474c77cc0e2fcd1564a8d43a2f66eaa8681d5`.
The `--shm` tree is the only one that compiles
`src/backend/cyxia/software.rs`; the plain `comp` tree (the one used by
the 2026-12-15 V5 Chromium image) renders every frame through GLES.
T12 adds the reject-reason counters and lets a window frame stay on the
pixman path: `alpha != 1.0` is composited by Pixman instead of rejected,
`ClippedSurfaceRenderElement` exposes the inner surface storage on the
Cyxia backend, and shader-only decoration layers with no sampleable
storage (COSMIC focus indicator, window border and shadow) are skipped
on SHM frames rather than forcing the whole frame back to GLES. GLES
frames still draw them; the first frame always uses GLES.
Use the report generated in your own build directory to identify binaries
since Rust can include build paths in the output.

## Mouse wheel

Both compositor builds apply `native-pointer-dispatch-v1/dispatch.patch`.
The input decoder translates evdev wheel detents to Wayland units of 120.
Up is negative and right is positive. High-resolution values take precedence
over whole detents on the same axis within a SYN frame. A QEMU gear-button
release paired with a wheel tick does not change the held-button bitmap.

Run the decoder tests against the generated source. Use `comp` for GLES
or `comp-shm` for the shared-memory build.

```sh
rustc --edition=2024 --test "$D/build/comp-shm/src/backend/cyxia/native.rs" -o "$D/input-tests"
"$D/input-tests"
```

To test a desktop image, install the rebuilt `cosmic-comp.elf` in a fresh
desktop catalog and rebuild the kernel with that catalog. In Chromium,
place the pointer over a long page with distinct color bands. Send five
QMP `wheel-down` press/release pairs followed by five `wheel-up` pairs.
Check the band boundary and scrollbar after each direction. Both should
move and then return to their initial positions.

## Evidence and scope

The control checks that both native ELF files are embedded in the
selected kernel. It waits for a complete scanout before opening an
independent `xdg_toplevel`. The test locates a solid blue region, clicks
inside it and sends the A key via QMP. The client commits a green buffer
only after both input events. The verifier requires ordered press and
release receipts and checks the new pixels on the displayed output.
Keep `control.json`, `console.txt`, `serial.bin`, `qmp.json` and the three
PPM snapshots together. A control run never starts Chromium. The
browser observation uses `tools/chromium_wayland_session.py` in a fresh
guest with the matching Chromium medium.

The 1 GiB profile bounds three anonymous arenas at 48 MiB each, reserves
64 MiB for executable pages and 16 MiB for shared pages. The browser
private pool begins at `0x52000000` and the medium at `0x58800000`. The
guest compositor and client both run as UID/GID 1000 with a private
0700 `/run/user/1000` and the first Smithay display `wayland-1`.

Only the compositor receives `RUST_MIN_STACK=1048576` for its workers.
Its initial executable stack remains 2 MiB. In the reference eight-thread
control, this reduced peak anonymous use from 11,436 to 9,644 of 12,288
pages and increased the largest free run from 858 to 2,650 pages.
Both runs produced identical compositor, client and interaction screenshots.
The verifier records the guest's final `posix list` counters in
`control.json` and requires both processes to be active with no thread
admission failures. Recheck the counters when changing the compositor,
Mesa or the screen dimensions.
