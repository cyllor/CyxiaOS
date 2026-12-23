# cyxia-nm-shim — minimal NetworkManager D-Bus shim (PROTOTYPE)

**Status:** prototype only. Not a workspace member, not in any image/build, not exercised
over a real D-Bus connection yet. Source is tracked at
`ports/cosmic/native-network-applet-v1/nm-shim/` (moved out of the gitignored
artifacts tree in Phase 5, 2026-12-23). Design: `../nm-shim-design.md`.

It answers the nmrs 3.5.5 read surface used by `cosmic-applet-network` (406d1b7):
`NetworkManager::snapshot()` and `network_events()`. State comes from the
network-backend-state lane's `CYXIA_NET v1` line (`/proc/cyxia/network`, or a test
fixture via `--state-file`). Missing/malformed state = `stack=absent` = no devices.

**Mutable part (Phase 5):** `WirelessEnabled` and `WwanEnabled` are two volatile,
in-memory, software-only radio preference flags. They create no radio, no device and
no connection: nmrs still derives `wifi.present`/`wwan.present` from the device list
(no WIFI/MODEM device exists). Every real connection action still answers
`org.freedesktop.DBus.Error.NotSupported`. The action matrix and the missing kernel
pieces for a real connection path are in `../nm-shim-actions.md`.

**Phase 8 (write wiring):** `NM.ActivateConnection`, `AddAndActivateConnection`,
`DeactivateConnection` and `Device.Disconnect` now forward through the
`ControlClient` trait (`src/control.rs`) to the not-yet-existing kernel config store /
connect state machine boundary. The default `UnavailableControl` returns
`ControlError::Unavailable` → `org.freedesktop.DBus.Error.NotSupported`; an accepted
control reply never changes the `/proc/cyxia/network`-derived snapshot. The interface
proposal (for lane1/lane2) is `../nm-shim-control-api.md`.

**Stage 7 (real config transport):** `Source::new()` uses `NetcfgControl`: it writes
one canonical `CYXIA_NETCFG v1` line to `/proc/cyxia/network-config` — `mode=dhcp\n`
for wired `ActivateConnection` / ethernet `AddAndActivateConnection`, and
`mode=none\n` (clear → lane2 disconnect) for `DeactivateConnection` / `Device.Disconnect`.
The kernel only accepts the write from the `cyxia-nm-shim` Runner
(ConfigAuthority::NmShim). Accepted is only a proposal: state/IP still come from
`/proc/cyxia/network`. See `../nm-shim-control-api.md` §7.

**Stage 8 (wired Settings.Connection + StateChanged/poll):** Settings now serves one
synthetic wired profile at `/org/freedesktop/NetworkManager/Settings/1`
(`uuid=CONNECTION_UUID`, `type=802-3-ethernet`, `ipv4.method=auto`):
`ListConnections`, `GetConnectionByUuid`, `GetSettings` / Unsaved / Filename / Flags
work; `ActiveConnection.Connection` points to it. A volatile activating hint makes
`ActiveConnection.State` 2 only from /proc (ipv4+prefix), 1 while a control request was
accepted or `dhcp=pending`, else 4; the pending object is deliberately not listed in
`NM.ActiveConnections` (the applet Wired row has no state field and would say
"connected"). A 250 ms poll loop emits Device.StateChanged, Connection.Active.StateChanged,
ActiveConnections PropertiesChanged and DeviceAdded/Removed from the `/proc` state.
See `../nm-shim-control-api.md` §8.

## Files

| path | purpose |
|---|---|
| `src/main.rs` | the shim (zbus interfaces + CYXIA_NET v1 parser + tests) |
| `src/control.rs` | `ControlClient` trait, request/reply types, error classes, `UnavailableControl`, file-backed `NetcfgControl` |
| `Cargo.toml` | standalone crate (`[workspace]` prevents attachment to the CyxiaOS workspace) |
| `Cargo.lock` | copied from the applet 406d1b7 lock + appended `cyxia-nm-shim` root; needed offline because the registry now yanks `pin-project-lite 0.2.17` |
| `fixtures/state-absent.txt` | no stack |
| `fixtures/state-wired-down.txt` | ready stack, virtio-net device, no IPv4 |
| `fixtures/state-wired-up.txt` | ready stack, virtio-net, 10.0.2.15/24 gw 10.0.2.2 |

## Build / test (host, already done 2026-12-23)

The registry sources were taken from the existing cosmic-comp cargo cache
(zbus 5.19.0). This crate is a standalone `[workspace]` tree under the tracked
port, not part of the CyxiaOS cargo workspace.

```sh
# Host-only check; registry and target live outside the worktree.
CARGO_HOME=/tmp/nm-shim-cargo CARGO_TARGET_DIR=/tmp/nm-shim-target \
  cargo check --offline
CARGO_HOME=/tmp/nm-shim-cargo CARGO_TARGET_DIR=/tmp/nm-shim-target \
  cargo test  --offline
```

Observed: `cargo check` OK; **34 tests pass** (7 parser + 8 interface/mapping/
introspection + 1 control module + 4 netcfg + 5 control_tests + 3 netcfg_transport +
6 wired_profile; 2026-12-23). No release build, no guest/QEMU run, no dbus-daemon
(host has none).

## Run (on a host/guest that has a D-Bus bus)

The shim uses `zbus::connection::Builder::system()`, which honours
`DBUS_SYSTEM_BUS_ADDRESS`. It owns the name `org.freedesktop.NetworkManager`.

```sh
# Example: reuse the COSMIC session bus, as in design option A.
DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus \
  ./cyxia-nm-shim --state-file /proc/cyxia/network
# local dry run without the kernel file:
DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus \
  ./cyxia-nm-shim --state-file fixtures/state-wired-up.txt

# and the network applet must be launched with the same env var.
```

Ordering matters: start the shim and let it acquire the name before the applet's
first snapshot; there is no service activation on this session bus.

### Smoke queries (need gdbus or another D-Bus CLI in the test host)

These were **not** run (no dbus-daemon on the authoring host).

```sh
A=unix:path=/run/user/0/bus
gdbus call --address "$A" --dest org.freedesktop.NetworkManager \
  --object-path /org/freedesktop/NetworkManager \
  --method org.freedesktop.NetworkManager.GetDevices
# with state-wired-up.txt: (['/org/freedesktop/NetworkManager/Devices/1'],)

gdbus call --address "$A" --dest org.freedesktop.NetworkManager \
  --object-path /org/freedesktop/NetworkManager \
  --method org.freedesktop.DBus.Properties.GetAll org.freedesktop.NetworkManager
# 8 properties incl. WirelessEnabled(false), ActiveConnections, Connectivity(0)

gdbus call --address "$A" --dest org.freedesktop.NetworkManager \
  --object-path /org/freedesktop/NetworkManager/Settings \
  --method org.freedesktop.NetworkManager.Settings.ListConnections
# ([])

gdbus call --address "$A" --dest org.freedesktop.NetworkManager \
  --object-path /org/freedesktop/NetworkManager \
  --method org.freedesktop.DBus.Properties.Set \
  org.freedesktop.NetworkManager WirelessEnabled '<true>'
# -> () ; a PropertiesChanged(WirelessEnabled) follows; still no Wi-Fi device.
# (WwanEnabled accepts the same software-only preference; all other setters still
#  return org.freedesktop.DBus.Error.NotSupported.)

gdbus call --address "$A" --dest org.freedesktop.NetworkManager \
  --object-path /org/freedesktop/NetworkManager/AgentManager \
  --method org.freedesktop.NetworkManager.AgentManager.RegisterWithCapabilities x 1
# org.freedesktop.DBus.Error.NotSupported (applet only logs this)
```

## What it exposes

Full tables with signatures and nmrs source lines: `../nm-shim-design.md` §3.
Summary:

- `/org/freedesktop/NetworkManager` — `org.freedesktop.NetworkManager`
  (`GetDevices`, 8 properties, signals `DeviceAdded/DeviceRemoved/StateChanged`,
  4 NotSupported action methods).
- `/org/freedesktop/NetworkManager/Settings` — `...Settings`
  (`ListConnections`, `Connections`, `NewConnection/ConnectionRemoved`).
- `/org/freedesktop/NetworkManager/AgentManager` — `...AgentManager` (2 NotSupported methods).
- `/org/freedesktop/NetworkManager/Devices/1` — `...Device` (+ `StateChanged`),
  only listed by `GetDevices` while `stack=ready` and `device!=absent`.
- `/org/freedesktop/NetworkManager/ActiveConnection/1` — `...Connection.Active`,
  listed only when also `ipv4` (valid IPv4) + `prefix` (<=32) are present.
- `/org/freedesktop/NetworkManager/IP4Config/1` — `...IP4Config` (`AddressData`, `Gateway`).

No Wi-Fi/VPN/saved-profiles/secret-service: nothing is fabricated. `Connectivity`
is always `0` (Unknown). `Connection` on the active connection is `/` (no saved
settings object); nmrs classifies it Wired by `DeviceType=1` instead.

## Known limits

- The write path reaches `/proc/cyxia/network-config` via `NetcfgControl`; lane2 applies
  the proposal and `/proc/cyxia/network` remains the only state/IP source. Accepted is
  not connected: State=1 until /proc says connected (2).
- A 250 ms poll loop now emits StateChanged/PropertiesChanged/DeviceAdded/Removed when
  the observed /proc state changes. WiFi/VPN remain absent; the applet still has no
  wired connect/disconnect button, so these paths are reachable only via the nmrs API
  (e.g. `connect_by_uuid(CONNECTION_UUID)`, `connect_wired`), not the UI.
- A device with no IPv4 is `State=30` (disconnected), `ActiveConnections=[]`.
- No MAC, driver, speed, IPv6, DNS, route, or connectivity probing.
- `DeviceType=1` (Ethernet) is a presentation mapping for the backend's
  `virtio-net` device; the `device` string is used verbatim as `Interface`/Id.
- Unknown methods not stubbed return zbus' `UnknownMethod` rather than NotSupported.
- Bus/limit/env/launch wiring is deliberately NOT done here — see design §5, §6
  and the pending items in §8.

## Integration patch sketch (NOT applied; for the integration lane)

The shim source now lives in the tracked
`ports/cosmic/native-network-applet-v1/nm-shim/` tree. The changes another lane
would need are documented, not made:

1. Add a static build for this crate and put `cyxia-nm-shim` in the image/catalog.
2. Start it (before the applet) on the chosen bus; it acquires
   `org.freedesktop.NetworkManager` itself. Needs one more process slot.
3. Provide `DBUS_SYSTEM_BUS_ADDRESS` to the applet process (env inheritance —
   see design §5.2 item 5; the kernel's per-image env tables are the likely place).
4. If reusing the session bus: bump its two 32 limits in
   `ports/cosmic/native-workspace-applets-v1/session-bus.conf` and the
   `session_bus_connections=32` contract values
   (`tools/cosmic_applet_object_profile_v1.py:14`,
   `tools/assemble_cosmic_workspace_applets_v1.py:168`,
   `kernel/build/os.rs:310`, corresponding tests + `session_bus_sha256` recompute).
5. Or use a second dbus-daemon with its own config/socket (design option B) if the
   32-limit contract cannot be changed.
6. No nmrs or applet code change is required for this state+preference subset.
