# nm-shim Settings.Connection / StateChanged QEMU e2e（lane 3 续）

2026-12-23；`work-cosmic-network-write-v1` @ `345b8dbc` + 未提交。**结果：PASS**（direct
compositor 模式；见 §3 的 full-session Nomem 限制）。不是 WiFi/VPN/UI 验收。

## 1. 新增

- `user/nmshim-probe/`（standalone guest probe）：通过 **nmrs 3.5.5** `NetworkManager`
  调 `Settings.ListConnections`/`GetConnectionByUuid`、`list_saved_connections`、
  `disconnect_by_uuid`、`connect_by_uuid`（默认 ConnectByUuidConfig）；
  同时订阅 zbus `Device.StateChanged` 与 `Connection.Active.StateChanged`；
  用 `std::fs::read_to_string("/proc/cyxia/network")` 读真值。打印 `NMSHIM_PROBE …`。
- `tools/build_cosmic_nmshim_probe_v1.py`（cross-build，静态 ET_EXEC）→
  `artifacts/cosmic-network-v1/nmshim-probe-build-v2/nmshim-probe.elf`
  sha256 `01a0c02f9b832f78abfaccd1eab0a32222ed7926f4f303108e8b7c507daa1c3c`, 4,408,272 B。
- `tools/os_cosmic_nmshim_probe.py`：QEMU harness（startup probe 的 after_observation）。
  自动加 `--nm-shim`、要求 `--net user`，用 nmrs probe 驱动并 assess serial。
  支持 `--accept-source-drift`（用 `os_cosmic_network_probe.validate_existing_build`）。
- wiring：`kernel/build/os.rs` 在 `v0303-cosmic-net-state` names 加 `nmshim-probe`；
  `crates/shell/src/lib.rs` console `posix exec` whitelist 加 `nmshim-probe`。
- 新 shim ELF（stage8 源码重建）：`nm-shim-build-v3/cyxia-nm-shim.elf` sha
  `a90bc3ce9719fb5e4cdb0addc230436f817df8f8cdf886c86582185c2ef2b93a` (3,226,736 B)。
- `network-catalog-v10`（原本已有 netcfg-probe 的 catalog）：替换 `cyxia-nm-shim.elf`，
  新增 `nmshim-probe.elf`，同步 origin inputs/nmshim_probe/producers/raw_bytes；
  257 entries / 250,126,174 raw bytes；`network-catalog-v11` 未动。
- image `os-network-nmshim-v2`（release graphics ported，features = 同 tls-v2:
  os-runtime/graphics/ported/cosmic-app-library-v1/cosmic-network-applet-v1/full-os
  + v0303-cosmic-net-config/-dhcp/-internet/-state）：
  boot.bin sha `88b3ccb4e112a0aef2ebeaed1423247cb83c32a807606dc09b10fc2e696dbf7e`,
  manifest sha `ca89db7141e1bda65e4a28df813a4f07779618b7a600d69952eba473d6cf05ca`。

## 2. 实跑证据（`artifacts/cosmic-network-v1/nmshim-session-v5/`）

`git cyx-run python3 tools/os_cosmic_nmshim_probe.py --build …/os-network-nmshim-v2
--output …/nmshim-session-v5 --net user --direct --accept-source-drift` → **exit 0**,
`nmshim-result.json` status PASS，`result.json` status PASS（normal_session=false，
gate 45.007s），probe exit code 0，serial sha
`a7166236f8cc8e7fd7110c8579aa7cab03a299cf46b188e1dafb16d0445d8ada`。
validation = `manifest_artifacts_and_current_catalog`（由于改 host assess 后 source drift）。
前一次 `nmshim-session-v4` 在 `os_x86.validate_build` strict PASS 下已得同一 guest 全
证据，只有 host assess 的 `wired=True`（Rust bool 是小写）误报 FAIL；修 host 正则后对
同一 serial reassess → PASS，再重跑 v5（带 drift 记录）→ exit 0。guest 未因该修复重跑语义变化。

guest 串口（关键行）：
```
settings_list_connections count=1 wired=true
settings_get_connection_by_uuid path=/org/freedesktop/NetworkManager/Settings/1
nmrs_saved_connections count=1 has_uuid=true
nmrs_disconnect_by_uuid phase=initial result=OK
state phase=down  ipv4=none … source=none dhcp=none
signal device_state_changed new=30 old=100 reason=1
signal activation_state_changed state=4 reason=1
nmrs_connect_by_uuid result=OK elapsed_ms=32
state phase=up    ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp dhcp=assigned
signal device_state_changed new=100 old=30 reason=1
signal activation_state_changed state=2 reason=1
device_state phase=up value=100
nmrs_disconnect_by_uuid phase=down result=OK
state phase=after_disconnect ipv4=none … source=none dhcp=none
signal device_state_changed new=30 old=100 reason=1
signal activation_state_changed state=4 reason=1
device_state phase=after_disconnect value=30
NMSHIM_PROBE done result=OK
```
- 说明：`connect_by_uuid` 32ms 就成功——很可能 nmrs wait 的首读已是 state=2（不需要等
  信号）；独立 zbus 订阅确实在 connect 返回后收到了 Device/Active StateChanged。
  因此这不是“nmrs 在 wait 中阻塞后才唤醒”的证明，只证明 StateChanged 真被 bus 送达
  （并已由 probe listener 记录）。StateChanged 1（activating）未被记录。
- 顺序：boot initial 已 dhcp assigned → disconnect_by_uuid 先下到 none → connect_by_uuid
  上到 DHCP → disconnect_by_uuid 回到 none。所有 state 行均来自 `/proc/cyxia/network`。

## 3. 限制/失败路

- 全 cosmic-session 模式（`nmshim-session-v2`，带 --nm-shim）启动 nmshim-probe 时
  serial: `ELF start failed: Nomem`。原因是 session process ledger（40 slots×8 pages+2）
  只剩不足以再 admission 一个进程；不是 probe bug、也不是 shim 功能失败。改 `--direct`
  （只起 cosmic-comp，仍起 dbus-daemon + cyxia-nm-shim）后 probe 正常加载并 PASS。
  因此**未在本 e2e 验证 applet UI**；applet wired 行本来就没有 connect/disconnect。
- `nmshim-session-v3`（direct，首版 probe）没有留够 poll 观察窗口：state 的 down≈<250ms
  内被立即 reconnect，shim 250ms poll 未看到变化，listener 0 事件 → FAIL。增加
  down 后 900ms / up 后 700ms dwell（`nmshim-probe-build-v2`）后 v4/v5 观察到完整
  信号序列。说明 poll 型 StateChanged 对“状态存在短于 250ms 的瞬间”会漏，是设计限制。
- 未 QEMU 验证 WiFi/VPN/UI；未改这些。

## 补记（lane5）：full-session Nomem 已查明并修复

上节 §3 的 "session process ledger 空位不足" 解释不准确：`ai system` 显示
process ledger 14 granted / free_pages=208，**真正缺的是 executable arena**：
`AI_DOMAIN name=elf grant_units=64248` of 65536（free 1288 pages），旧 probe 需
1352 pages。把 probe `[profile.release]` 设 opt-level=s/lto/panic=abort/strip 后
（build-v3，2,542,032 B，1135 pages incl stack），full cosmic-session（无 --direct）
`nmshim-session-v7` strict validate + QEMU **PASS**。wired UI popup 也截图验证：
`nmshim-ui-v2/popup.ppm` 显示 cyxia-wired / IPv4 10.0.2.15 / Connected；点击 wired
行无变化、无 shim 调用（无 connect/disconnect 入口）。详见
`v0303-cosmic-nmshim-full-session-20261223.md`。
