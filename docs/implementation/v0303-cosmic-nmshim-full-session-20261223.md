# nm-shim full-session probe + wired UI 证据（lane 5）

2026-12-23；W3 `work-cosmic-network-ipv4-followups-20261223` @ `75e0aa37` + 未提交。
**full cosmic-session 的 nmshim-probe QEMU e2e 现在 PASS**；wired UI 可见但**不可操作**。

## 1. `ELF start failed: Nomem` 根因（不是 session process slot）

在 full session gate 后，用 raw serial socket 发 `ai system`（`nmshim-full-diag-v6/`）：

- before: `AI_DOMAIN name=process requests=14 approved=14 granted=14 grant_units=112`
  （322-page session ledger 的 `free_pages=208`；14 个进程 ×8）；`AI_DOMAIN name=elf
  requests=14 committed=14 grant_units=64248` out of 65536 → **executable arena free
  = 1288 pages**。
- 尝试 `posix exec nmshim-probe`：serial `ELF start failed: Nomem`；
  after `AI_DOMAIN name=elf requests=15 proposals=15 approved=15 denied=0
  capacity=0 failed=1 last_errno=12`；`name=process committed=15 granted=15
  released=1`。即 process admission 批准并发出 grant，失败在随后的 ELF 装载
  （可执行内存 contiguous arena 不足）：probe `pages=1352`（LOAD 840 + stack 512）
  > 1288 free。
- 因此上一轮“session process ledger 满”的解释不准确：不用改 slot；需要把 probe
  降到 ≤1288 pages 或释放可执行内存。`posix list` 也显示 14 行、free_pages=208，
  没有 40-slot 用满。

修复（纯测试/构建调优，不改 session/kernel 能力）：`user/nmshim-probe/Cargo.toml`
加 `[profile.release] opt-level="s", lto=true, codegen-units=1, panic="abort",
strip="symbols"`。probe ELF `4,408,272 → 2,542,032 B`，load pages `840 → 623`，
含 stack 的总 pages `1352 → 1135`（< 1288）。`nmshim-probe-build-v3` sha
`1c3daf8a6574f1e155385e73114c8310b8f3a64e2294d3233de136037611c389`。
catalog 层次 `network-catalog-v13 = copy(v12) + 新 probe`（nm-shim 仍 a90bc3ce…）；
image `os-network-nmshim-v4`，**strict `os_x86.validate_build` PASS**：
boot.bin `091683d448f41fece3e26df3a03cb8db3f23df76e87a8d3483dc98372d0dcaa0`，
kernel.elf `624f53b7b3e48ccf1a39f110099baa06b8e3598cb08b5813ec652532c8f19d81`，
manifest `f516cd735b61e6c9aae1726e5be4d8febb10c160bd5ac4c25073ef7c3c7ccf74`。

## 2. full-session QEMU PASS

`git cyx-run python3 tools/os_cosmic_nmshim_probe.py --build
artifacts/.../os-network-nmshim-v4 --output artifacts/.../nmshim-session-v7
--net user`（无 `--direct`）→ **exit 0**；`result.json` PASS，normal_session=true，
gate 45.003s；`nmshim-result.json` PASS，validation.mode=`os_x86.validate_build`，
probe exit 0；serial sha `056c4554…8f5a9`；serial 有 `ELF pid=15 … pages=1135`。
关键结果与 direct 时一致：Settings ListConnections=1 wired；GetConnectionByUuid→
Settings/1；disconnect_by_uuid→down source=none/state30；connect_by_uuid→
10.0.2.15/24 gw 10.0.2.2 dhcp=assigned + Device.State=100；再次 disconnect→down；
Device StateChanged 100↔30 三次、AC state 4↔2 三次，`done result=OK`。

## 3. wired UI（full session，截图，非伪造）

`artifacts/cosmic-network-v1/nmshim-ui-v2/`：QEMU QMP 把指针移到 top panel
x=969,y=18 点击 network applet（复现：`python3 tools/os_cosmic_nmshim_ui_probe.py --build … --output … --net user --click-wired`）（旧 `os_cosmic_network_probe` 的实测 x），
`popup.ppm` 呈现（人读）：
`cyxia-wired` / `IPv4 address: 10.0.2.15` / `Connected`；下方只有 Airplane mode/
Wi-Fi toggle、Visible wireless networks、Network settings…。这是 boot 后
`source=dhcp dhcp=assigned` 的真实快照（由 nm-shim 的 Settings.Connection 与
ActiveConnections 投影驱动，不是截图造字）。
`nmshim-ui-v3/`：再点击 wired 行（790,80）→ `after-wired-click.ppm` 与
`popup.ppm` 除光标外无变化（bbox (789,0,990,109) 仅光标/边界），serial 无
`ActivateConnection`/`DeactivateConnection` 调用。结合既有源码审查（app.rs:1676-
1755 wired 行无 on_press、无 connect/disconnect 文案）：**wired 行是只读信息行，
applet 没有 connect/disconnect 入口**。不伪造按钮；UI 入口仍为 0。可操作的只有
Wi-Fi toggle（shim 是 software-only radio、无设备→不改连接）与不可用 settings。

## 4. 复现/注意

- full session 下旧 1352-page probe 失败；必须用尺寸优化 rebuild 后的 v3 probe。
- `ai system` 用原始 serial socket 发（Console.pump 会把 `start failed:` 当 guest
  failure 抛错，之后无法再走 console.command；诊断脚本因此要手动 drain）。
- QEMU 验证未改内核/会话配额；未 commit；UI 是 1024x768 scanout 的截图证据，
  文本为人工读取，没做 OCR；Wi-Fi/VPN 未验证。
