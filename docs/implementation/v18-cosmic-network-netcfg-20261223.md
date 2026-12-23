# v0.30.3 lane1：NetworkConfigV1 static / clear QEMU 实机闭环

日期 2026-12-23；`work-cosmic-network-ipv4-followups-20261223` @ `75e0aa37` + 未提交；未 commit。

## 本轮新增

- `tools/os_cosmic_netcfg_probe.py`（118 行）：QEMU harness。先 `validate_build`（可
  `--accept-source-drift` 以记录历史 image 的 source drift），要求 build 含
  `v0303-cosmic-net-config/state/internet`。after_observation 里 `posix exec netstate-probe`
  （无 authority → config 写 EACCES），再 `posix exec netcfg-probe`（trusted
  ConfigAuthority::NmShim）。
  `assess()` 的 12 条 PASS 条件：static-ok/dhcp-ok/invalid-einval/clear-ok/socket-enetunreach/
  recover-ok，无 authority 的 `NETSTATE_PROBE config-write rc=-1 errno=13`，以及
  after-static（ipv4=10.0.2.16 prefix=24 gateway=10.0.2.2 source=static dhcp=none）/
  after-dhcp（10.0.2.15 … source=dhcp dhcp=assigned）/ after-invalid（保持 dhcp assigned）/
  after-clear（ipv4=none prefix=none gateway=none source=none dhcp=none）。缺任一条即 FAIL；
  `network_function_verified=false`（只是 config-apply 诊断，不是互联网验收）。
- `tools/test_os_cosmic_netcfg_probe.py`（6 host tests）：完整链 PASS；删任一 stage → FAIL；
  static source 却非 10.0.2.16 / dhcp source 却非 assigned → FAIL；缺 EACCES → FAIL；
  串口交错噪声 (`STORAGE_BUDGET … AI_DIRECT\r\n`) 只在中间插字、删除后能还原，其它文本不动。
- `normalized_serial()`：只剥掉内核并发的 `STORAGE_BUDGET …\r\n` 日志记录（实机里它插在 state
  行中间，把 `gateway` 等拆开）。原 serial.raw 不改；其余字节不删，PASS 条件不放宽。

## 构建

- sysroot：W2 `artifacts/cosmic-network-v1/network-catalog-v12`（含 netcfg-probe.elf
  41,616 B sha `95ed6258…`，netstate-probe.elf 40,784 B sha `aa91d91a…`；catalog 257 entries；
  上一轮 versioned `catalog_limit`=260 for `v0303-cosmic-net-config` 已 commit）。
- 新 image `artifacts/cosmic-network-v1/os-network-netcfg-v3`：release `--graphics --ported`，
  features = `os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,
  v0303-cosmic-net-config,v0303-cosmic-net-dhcp,v0303-cosmic-net-internet,v0303-cosmic-net-state`
  （同 previous full）；`os_x86.validate_build` **PASS**；
  manifest sha `4fd29e67…a2432f`，kernel sha `fdaadbfa…`，boot sha `0da930f6…1f89f7`，
  source sha `2f1b4883…31cc4`。build 脚本：`artifacts/.../run-os-build-netcfg-v3.sh`。
- 构建史：`os-network-netcfg-v1`（20:44 前）QEMU PASS 但用了 `--accept-source-drift`
  （其他 lane 后来改了 8 文件 + 新增 resolv 3 文件）；源码静默后重建 `v2` 并通过 strict validate，
  但其 QEMU 因 `STORAGE_BUDGET` 串口交错让行式 regex 假 FAIL（probe 真值 OK）；加
  normalized_serial 后重建 **v3** 并 strict validate PASS。

## QEMU（`--net user`，普通 startup，first frame 45s）

`python3 tools/os_cosmic_netcfg_probe.py --build artifacts/.../os-network-netcfg-v3
  --output artifacts/.../netcfg-session-v3 --net user` → **exit 0 / status PASS（12/12 checks）**。
serial sha `b54b3a11…f2e25`（45,182 B），image sha `0da930f6…`；`build_validation.mode=
os_x86.validate_build`（strict）。

实机串口（关键行；`\n` 是 print_line 转义）：
- baseline：`CYXIA_NET v1 … ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp dhcp=assigned`
- static-write `rc=70 errno=0` → `static-ok` → `ipv4=10.0.2.16 prefix=24 gateway=10.0.2.2 source=static dhcp=none`
- dhcp-write `rc=26 errno=0` → `dhcp-ok` → `ipv4=10.0.2.15 … source=dhcp dhcp=assigned`
- invalid-write（缺 gateway）`rc=-1 errno=22` → `invalid-einval`；after-invalid 状态不变（仍 dhcp assigned）
- clear-write `rc=26 errno=0` → `clear-ok` → `ipv4=none prefix=none gateway=none source=none dhcp=none`
- `socket rc=-1 errno=101` → `socket-enetunreach`
- recover-write `rc=26 errno=0` → `recover-ok` → `ipv4=10.0.2.15 … source=dhcp dhcp=assigned`
- 无 authority `NETSTATE_PROBE config-open-wronly rc=4 errno=0`（可 open）→
  `config-write rc=-1 errno=13` → EACCES（合法 `mode=none` 行被拒，store 未变）。

**10.0.2.16 真值**：static 生效期间 state 确实是 10.0.2.16/24 gateway 10.0.2.2 source=static；
写回 dhcp 后 QEMU slirp DHCP 立刻给出 10.0.2.15，state 显示 10.0.2.15（没有同时保留 static）。
这是逐步观测到的“会被 DHCP 重写”，未把它当作永久地址。
**ENETUNREACH**：此时 `socket(AF_INET, SOCK_STREAM)` 返回 -1 errno=101（Service::socket 在
link Disconnected 时先返回 Netunreach，不是 connect 的 errno）；harness 记 socket-enetunreach。

## 证据

`artifacts/cosmic-network-v1/netcfg-session-v3/{result.json (sha 88fb5319…), netcfg-result.json
(sha b64be8c5…), serial.raw, commands.json}`；`netcfg-result.json` 含 12 个 checks、probe_lines、
build_validation。v1/v2 session 也保留在同目录（v1 带 drift 记录，v2 是串口交错导致 harness
旧 regex FAIL 的记录，不是 guest 失败）。
