# Genuine Epoch 1.10.0 network applet, static Wayland XKB

Upstream: `pop-os/cosmic-applets` commit
`406d1b7d627138fdf4078f654268d3d8774e50f1` (same commit and complete Git tree
identity as `ports/cosmic/native-time-applet-v2`). All 19 workspace members,
default members, GUI features, translations, the NetworkManager/secret-agent
code and every other source file are retained. Only three manifest/lock files
change:

* root `Cargo.toml`: `exclude` the three `native-deps/*` crates and
  `[patch.crates-io]` them to `native-deps/wayland-sys`,
  `native-deps/wayland-backend`, `native-deps/xkbcommon-dl`;
* `Cargo.lock`: those three packages lose `source`/`checksum`;
  `cosmic-applet-network` gains `wayland-sys` and `xkbcommon-dl`;
* `cosmic-applet-network/Cargo.toml`: two path dependencies and
  `[features] cyxia-native = ["wayland-sys/cyxia-static-client",
  "wayland-sys/cyxia-static-egl", "xkbcommon-dl/static-wayland"]`.

The network applet's own GUI/default features are not altered.

## Identities (sha256)

| item | before | after |
| --- | --- | --- |
| `Cargo.toml` | `3b79811324600c6778a1b873585e18581135959b498785aa5394b42a4f47f323` | `a35076042dc2f4a21fbd95e73d97675f406c3ba539c165563147c74806ccf410` |
| `Cargo.lock` | `0bb890b60ec1f55d9fb915bc701f244a3bfe32396d24a3ee61076211e512236d` | `7902316e6b5ec80ddbb073e435a9207184b63038ed6af4cc87b54de29070b916` |
| `cosmic-applet-network/Cargo.toml` | `9bd33ab271969302086f3658ad9d8f5168d0b9aa5d2d8ea54c483983fcb4c316` | `1929438b87b641e27cbf87417a3b87ad61e00727daaafde46af1b7b6ce2708e0` |

`native.patch` sha256: `b818a332ca379cbd288357d49f4ae08a2f0509a42254d78daba9e07b27d927a5`.
Only the `before` files were read from the clean snapshot for these hashes; the
`after` hashes were measured after `git apply` in a temporary copy (round-trip
and `git apply -R --check` were re-run there).

## Native bindings / SDK

`source-policy.json.native_bindings[*].path` points at the actual working tree
`/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/cosmic-rebuild-b17a54ba/clock-src/native-deps/{wayland-sys,wayland-backend,xkbcommon-dl}`
(14 / 42 / 11 reviewed files; full file+bytes+sha256 records match the time v2
policy). That host volume carries AppleDouble metadata sidecars (`._*`,
`.DS_Store`) beside the crate files. They are not crate bytes: the policy lists
them in `native_binding_host_metadata`, `binding_tree()` skips them for hashing,
and `export()` copies only the 71 reviewed files (mode 0644) so they never
enter an export. The policy `original` tree is the clean snapshot at
`artifacts/cosmic-network-v1/cosmic-sources/cosmic-applets-406d1b7` (its git
`origin` is a local clone path; `original_inputs` accepts a local remote only
when its HEAD is the pinned commit and its own origin is the reviewed GitHub URL).

`native_inputs`, `static_link_inputs` and `native_sdk_origin` and the
`resource_profile` string are byte-for-byte the time v2 recipe values, and the
resource-profile bounds equal time v2 except the `purpose` text. No additional
SDK libraries or licences are added by this port.

## XKB choice

`xkbcommon-dl` is the already reviewed static-XKB variant (files equal
`xkb_after`). `xkb_before`/`xkb_after`/`xkb_registry_input` are retained from
time v2 and `xkb_patch` points at the existing reviewed
`ports/cosmic/native-time-applet-v2/xkbcommon-static.patch`
(sha256 `73840482ac4a9e48c55b6237c9d7499e0fb1d4d25361254ba798a8af65966201`);
`contract()` re-checks that file's digest. This port deliberately does **not**
re-run `registry_snapshot()`: the old cargo cache's `registry/src` extraction
also contains AppleDouble `._*` files there, which makes that helper report
`Registry extraction inventory changed`. The binding-tree hashes and patch
pointer are the checked provenance. X11 keeps its original dynamic loader and
is not guest validated.

## Contract / tooling

`tools/cosmic_network_applet_v1.py` is a standalone contract module with the
same API as `cosmic_time_applet_v2` (`contract`, `original_inputs`, `export`,
`verify_export`, `resolution`, `metadata_identity`, `commands`), plus `KIND`,
`PROGRAMS`, `FEATURES`. It **does not call** `cosmic_time_applet_v2.contract()`
(the old `parent_build` report path is gone); it validates its own policy
against the time v2 native-input recipe/profile instead. `metadata_identity`
returns no `programs` key, so `build()` selects
`resolution['package_id']` (single `cosmic-applet-network` package).

Validation done in this slice (no cargo build, no QEMU): `contract()` passes;
`export()` into `/private/tmp` produced 1296 files and `verify_export()` passed;
`cargo metadata --locked --offline --filter-platform x86_64-unknown-linux-musl
--features cosmic-applet-network/cyxia-native` (rustup stable, old cargo cache)
resolved 637 packages / 19 members and `resolution()` passed (network features
`['cyxia-native']`; native packages are path packages). Not done here: full
compile/link, nmrs/zbus secret-agent runtime, D-Bus policy installation.
The upstream `cosmic-applet-network/data/dbus-1/system.d/com.system76.CosmicSettings.Applet.NetworkManager.SecretAgent.conf`
remains in the retained source tree, but this port does not install it into a
rootfs; the installer/catalog side must decide that.

```python
import cosmic_network_applet_v1
from build_cosmic_time_applet_v2 import build
build(output, sysroot, source_cache, native_cache, cargo_cache, rust_root,
      host_cc, contract_module=cosmic_network_applet_v1,
      programs=('cosmic-applet-network',))
```

## Catalog icon assets (`icons-policy.json`)

The network applet draws its tray/status icons from cosmic-icons names, not
from the applet package icon. `icons-policy.json` pins cosmic-icons commit
`f1a282a0822aed1f0083dd2ab2e6c65bd5b401eb`: 15 referenced SVGs from
`extra/scalable/status/` (10) and `freedesktop/scalable/actions/` (5), each with
its source path, sha256, byte count and git blob sha1. The SVGs are vendored
under `icons/` at their source-relative paths; the CC-BY-SA-4.0 `LICENSE` and
`COPYING` text is vendored beside them but is not installed in the catalog.
`network-vpn-symbolic` (the 16th `app.rs` reference) is recorded as missing at
that commit. `assemble_cosmic_network_applet_v1.py` re-derives the referenced
names from the retained `cosmic-applet-network/src/app.rs`, revalidates every
SVG against the policy, adds them under
`rootfs/usr/share/icons/hicolor/scalable/{status,actions}/`, and writes an
`icons` provenance block into the catalog origin receipt.

## NetworkManager D-Bus shim (prototype source, tracked)

`nm-shim/` is the standalone zbus 5.19 prototype crate (`cyxia-nm-shim`,
`Cargo.toml`+`Cargo.lock`+`src/main.rs`+fixtures) that serves the minimal
read-only `org.freedesktop.NetworkManager` read surface for the applet. Its
design is `nm-shim-design.md` in this port directory. The static musl build
driver is `tools/build_cosmic_network_shim_v1.py`
(`DEFAULT_SOURCE = ports/cosmic/native-network-applet-v1/nm-shim`). The crate
is standalone (`[workspace]`) and is not a member of the CyxiaOS workspace.
