# CyxiaOS Wi-Fi 控制最小切片（lane 6）

基线：`work/cosmic-network-write-v1` @ `345b8dbc`。本 lane 只读调研；未改
nm-shim、UDP/TLS/VPN 或共享其它 lane 文件。以下代码为待落地 patch。

## 1. QEMU/设备结论

- **固定 QEMU 没有可启用的 802.11 设备模型。** 固定源码
  `/Users/robin/cyxia-native/qemu-exact-20261106` 的 HEAD 为
  `f8ed81651e61d9c2166df6121ce2af0f44f06b3e`（`tools/verify_qemu_attestation.py:8`），
  `git grep -ilE '802\.11|mac80211|wlan|wireless' <commit> -- hw/net include/net include/hw/net`
  返回 0 个文件；该仓 patch 只涉及 CPU/PMU 文件（`tools/qemu/cyxia-per-vcpu-pmu.patch:24-...`）。
- 本机 QEMU 10.2.2 的 `qemu-system-x86_64 -device help` / `qemu-system-aarch64 -device help`
  对 `wifi|wireless|802.11` 命中均为 0；`-netdev help` 也没有 Wi-Fi 后端。可用 NIC 仍只是
  e1000/ne2k/rtl8139/virtio-net。
- `tools/os_x86.py:238-247` 只接受 `nic none|user`，`user` 接 `virtio-net-pci`；没有
  802.11 NIC 选项。**不能用现有 QEMU 参数“加一块 Wi‑Fi 卡”**：要么实现新的 QEMU
  802.11 设备/协议模型，要么换真实 802.11 硬件和对应驱动。此结论不否定未来硬件端口。
- 本基线没有 802.11 driver/control ABI 或实现：`git grep` 在 `crates/net-transport`、
  `crates/posix`、`kernel/src/desktop/network` 等无 Wi-Fi/WLAN 代码；`F07_原生网络与认证隔离.md`
  全文也没有 Wi‑Fi/802.11 条款或验收 ID。它是新的 F07/F04 设计缺口，不是一个 feature 开关。

## 2. 候选能力门（可应用代码）

在 `crates/net-transport` 增加 opt-in `wifi-control` feature 与独立模块
`wifi_control.rs`（不参与默认构建，不接 D-Bus/NM，也不宣称连接能力）：

- `WifiAvailability::{Absent, Unavailable, Ready}` 只表示**能力**，不是连接状态。
  - `Absent`：真实设备清单成功返回零个无线设备；不能因 driver/probe 缺失而返回它。
  - `Unavailable`：当前没有可用控制提供者（本镜像没编 802.11、初始化失败或权限被拒）；
    硬件是否存在未知。**本基线正确值是 `Unavailable`，不是伪造 `Absent`。**
  - `Ready`：真实控制提供者和至少一个无线设备存在；不保证扫描有结果、已关联或可上网。
- `WifiControl { fn availability() }`：本轮只冻结门，刻意没有 scan/connect/disconnect/forget。
  在 802.11 控制 ABI、扫描结果格式、凭据生命周期未冻结前加动作，只会制造“成功”假面。
- `NoWifiBackend` 是当前唯一的 in-tree 实现，一律返回 `Unavailable`；测试同时断言它不等于
  `Absent`/`Ready`，以及“成功但为空的 inventory”只能到 `Absent`、永不到 `Ready`。
- 这避免了把“无 backend”或“未实现”编码成“未找到网络”/“Wi‑Fi 已关闭”。

## 3. nm-shim 空设备 / NotSupported 是否足够

- 对现有 applet，**足够作为展示层真值**：shim 目前没有 `DeviceType=2` 设备，也不暴露
  `org.freedesktop.NetworkManager.Device.Wireless`；nmrs 由此得 `wifi.present=false`，
  applet 不列出 AP/known Wi-Fi。不要凭空创建空 `Device.Wireless` 或空 AP 数组，列表面板很容易
  把它误读为“扫描成功且周围没有网络”。
- 对真实动作，shim 的显式 `NotSupported`（lane8 的 `UnavailableControl` 也映射到它）是正确
  的 fail-closed；不能在无后端时返回成功。但空设备本身不是可复用的能力询问 API，nmrs 的
  `disconnect`/`forget` 在无 Wi-Fi 设备时会短路成 `Ok(())`，不能把这当成控制成功的证据。
  未来 UI/服务若需区分“无硬件”“无控制能力”“未就绪”，必须走上面的 `WifiAvailability`
  （以及后续服务 API），不能从空 D-Bus 对象或 NM 的 Ok 推断。
- applet 的 Wi-Fi 功能（scan/assoc/WPA2-PSK/EAP、密钥、SecretAgent）仍需要完整的 NM shim
  扩展；本次不修改它，避免与 lane8 冲突。

## 4. 真正连接前还缺的内核/服务工作

1. 802.11 设备发现、队列/帧模型与真实硬件驱动；QEMU 则需先有新的上游设备模型。
2. 受版本化和能力校验的 Wi‑Fi 控制接口（不占用未登记 syscall 号，不把 netlink/sysfs
   偷渡进当前模型）：scan、连接/断开/忘记、状态/错误/事件与有界结果缓冲。
3. 802.11 管理/密钥路径：Auth/Assoc、WPA2‑PSK/SAE、EAPOL/4‑way、密钥安装/撤销、射频开关；
   这属于新 F07 子合同，当前没有验收 ID。
4. profile/密钥生命周期、SecretAgent/权限与不泄露 PSK；以及地址、路由、DNS、通用 UDP/TLS
   的独立切片。即使 Wi‑Fi 关联成功，也不自动等于应用网络可用。

## 5. 验证

- 已跑：待应用模块独立 `rustc --edition=2021 --test wifi_control.rs` → **2 passed**。
- 未跑：未在完整 worktree 上应用/编译；本会话对 `/Volumes` 的写入被 sandbox
  `Operation not permitted` 拒绝。应用后应跑
  `git cyx-run cargo test --locked --offline -p cyxia-net-transport --features wifi-control --lib wifi_control`。
- 未改源、未造 UI、未宣称 Wi‑Fi 可用；`full_os_verified`/Wi‑Fi 运行门未改变。
