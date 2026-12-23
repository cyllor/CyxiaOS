# nm-shim 动作面评估与最小可变更实现（第 5 阶段）

日期：2026-12-23（Asia/Shanghai）。分支 `work/cosmic-network-v2-20261223` @ `ed8212ce`（未 commit）。
输入：applet 406d1b7、nmrs 3.5.5、`ports/cosmic/native-network-applet-v1/nm-shim/`。
证据口径：源码 + host 单测；**没有 guest/QEMU 运行，没有 D-Bus 端到端**。

## 0. 结论

1. applet 的 NM 写动作有 7 个用户触发点（Wi-Fi toggle、airplane toggle、WiFi connect、
   WiFi disconnect、forget/reconnect、VPN activate、VPN deactivate）加 1 个启动期的
   secret agent 注册。它们的 nmrs → D-Bus → 现 shim 结果见 §2。
2. **本轮新增的唯一“可变更动作”是两个易失、进程内的软件偏好位**：
   `WirelessEnabled` / `WwanEnabled`。这是 NM 的“软件 radio 开关”语义，**不是连接动作**：
   不增加任何 Device，`wifi.present/wwan.present` 仍为 false，`Connectivity` 仍为 0。
   它的实际可达效果只是让 applet 的 Wi-Fi 开关不再报错、值能保持到 shim 重启。
3. **没有任何真实连接/断开被实现**：没有 Wi-Fi 设备、没有 wired connect 入口、没有
   data-plane 写接口。所有连接方法仍 `org.freedesktop.DBus.Error.NotSupported`；
   nmrs 自己的短路（见 §2 的 `Ok(())` 空操作 / `NoWifiDevice` 错误）不算 shim 成功。
4. **airplane mode 不是可用功能**：本轮后 nmrs 的 `set_airplane_mode()` 会返回 `Ok(())`
   （见 §2.2 的路径），但 `snapshot().airplane_mode` 仍为 false：nmrs 用“present radio”
   计算它，而 DeviceType 集合里没有 WIFI(2)/MODEM(8)。applet 刷新后开关会弹回。
   不得把它当作飞行模式功能。
5. 真实 wired 连接/DHCP/配置写入需要内核新权限面（§3），本 lane 未实施。

## 1. 当前可观察状态（所有动作的前提）

shim 从 `/proc/cyxia/network` 的 `CYXIA_NET v1` 读状态；`--net user` 的 QEMU 实测
（v7）为 `stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2`。
于是 shim 的 D-Bus 面只出现：

- `NM.GetDevices` → `['/org/freedesktop/NetworkManager/Devices/1']`（DeviceType=1 Ethernet），
  1 条 ActiveConnection（`State=2`，Id `cyxia-wired`，Uuid 常量
  `c42b2b2e-6d47-4a8e-9b75-0a0b0c0d0e0f`），IP4Config AddressData 10.0.2.15/24。
- `Settings.ListConnections` → `[]`（无 saved profile）；`AccessPoints` 面不存在
  （没有 WIFI 设备，nmrs 不读 `Device.Wireless.*`）。
- 无 Wi-Fi、无 WWAN、无 Bluetooth 设备；`Connectivity=0(Unknown)`；无 secret store。
- **Wired 行没有 Disconnect/Connect 按钮**（`app.rs:1676-1755` 的 Wired view 只有文字和
  图标，未绑定 `on_press`）。`Message::Disconnect` 只由 Wi-Fi 行绑定（`app.rs:1802`）。

因此“当前状态下的 UI 可达动作”只有：Wi-Fi toggle、airplane toggle、弹窗打开
（snapshot）、Network settings（外部 cosmic-settings，不属 NM），以及 secret agent 注册。
connect/disconnect/forget/VPN 路径**存在但当前无 UI 入口**（没有 AP/known wifi/VPN/profiles）。

## 2. 动作矩阵（applet → nmrs → D-Bus → shim 结果）

“本轮前”指 ed8212ce 上的 shim（全只读）；“本轮后”指本次改动后的 shim。
所有失败路径 applet 都只 `tracing::error!/warn!`（`app.rs:1415-1417` 等），**没有一条
会让 applet panic 或卡死**（已逐条对照源码）。是否“可达”指用当前 wired-only 状态。

### 2.1 Wi-Fi toggle（可达）—— 本轮唯一变成“成功”的动作

- applet：`WiFiEnable(bool)`（`app.rs:1467`；toggler 在 `app.rs:1858`）
  → `NetworkManager::set_wireless_enabled(enable)`（nmrs `api/network_manager.rs:1096`
  → `core/airplane.rs:146-148`）。
- D-Bus：`org.freedesktop.DBus.Properties.Set`，
  path `/org/freedesktop/NetworkManager`，iface `org.freedesktop.NetworkManager`，
  property **`WirelessEnabled` (`b`)**。
- **本轮前**：setter → `org.freedesktop.DBus.Error.NotSupported` →
  `Message::Error("set_wireless_enabled: …")`（只 log；applet 已乐观改本地
  `wifi_enabled`，但下次 snapshot 会回退）。
- **本轮后**：setter 接受，存入 **进程内 `AtomicBool`**，返回 `Ok(())`；zbus 自动发
  `PropertiesChanged(WirelessEnabled)`；applet 的 `network_events` 收
  `NetworkEvent::WirelessEnabledChanged` → 重新 `snapshot()`（`app.rs:1443-1452`）
  → 看到新值 → `Message::Refresh`。
- 不变量：`DeviceType` 集合仍只有 `{1}`（无 2/8）；`wifi.present=false`；
  `Connectivity=0`；`active_connections` 不变。仅 `snapshot.wifi.enabled` 变。
- 显式标签：每次变化在 stderr 打
  `cyxia-nm-shim: software Wi-Fi preference WirelessEnabled=… (no Wi-Fi radio; no connection
  is created or destroyed; volatile)`；不写文件，shim 重启归 false。

### 2.2 Airplane toggle（可达）—— 不是可用功能

- applet：`ToggleAirplaneMode(bool)`（`app.rs:1148`；toggler `app.rs:1843`）
  → `set_airplane_mode(enabled)`（nmrs `api/network_manager.rs:1140`
  → `core/airplane.rs:280`）。
- nmrs 内部并行的 3 支（`airplane.rs:280-311`）：
  1. `fetch_present_device_types`: `GetDevices` + 每 device `Device.DeviceType`;
  2. `Set WirelessEnabled`（=`!enabled`，`airplane.rs:146-148`）
  3. `Set WwanEnabled`（=`!enabled`）
  4. Bluetooth 支：`tokio::process::Command::new("rfkill") block|unblock bluetooth`（镜像中
     无 `rfkill` 二进制 → Err 被 log）+ `org.bluez` `/` `GetManagedObjects`（无 owner →
     ServiceUnknown → `BluezUnavailable`）。`finalize_airplane_toggle_results`
     把 `BluezUnavailable` 视为非致命（`airplane.rs:329-339`）。
- **本轮前**：第 2 支 `Set WirelessEnabled` 得 NotSupported → 聚合返回 `Err` →
  applet `tracing::warn!("set_airplane_mode partial failure: …")` + `Message::Refresh`。
- **本轮后**：第 2/3 支成功（都只是软件偏好位），Bluetooth 被容忍 → nmrs **返回
  `Ok(())`** → applet `Message::Refresh`。但 `snapshot().airplane_mode` 仍为
  **false**，因为 nmrs 的 `AirplaneModeState::is_airplane_mode()` 要求至少一个
  present radio（`api/models/radio.rs:100-112`），而我们的 only-Wired 类型的 present
  全 false。刷新后 toggle 弹回 off。**所以不能报 “airplane mode works”。**
- 副作用：toggle 打开时会顺手把 `WirelessEnabled` 置 false（以及 WwanEnabled=false）。
  这只改软件偏好，不碰数据面。

### 2.3 WiFi Connect（当前不可达）

- applet：AP 行 / known 行 `on_press(Message::Connect(..))`（`app.rs:2026`；密码路径
  `2113/2128`）→ `connect_access_point_task`（`app.rs:531-560`）→
  `nm.connect_to_bssid(ssid, Some(bssid), interface, security)`（nmrs
  `api/network_manager.rs:634` → `core/connection.rs:721`）。
- nmrs 实际顺序（`connection.rs:721-758`）：validate → `NMProxy` →
  `Settings.ListConnections`（我们回 `[]`）→ `decide_saved_connection(None,..)` = fresh →
  `resolve_wifi_device` → `find_wifi_device`（`GetDevices` + 每 device
  `Device.DeviceType`/`Managed`）→ **`Err(NoWifiDevice)`**，文本
  `no Wi-Fi device found`。**不调用任何写方法**（到不了 scan/AP/
  AddAndActivateConnection）。
- 本轮前/后相同。applet 得到 `ConnectionAttemptFinished{success:false,error}`。
- 当前 `access_points=[]`、`known_access_points=[]`，UI 没有可点的行 → **不可达**。

### 2.4 WiFi Disconnect（当前不可达；nmrs 直接 Ok 空操作）

- applet：只有 Wi-Fi 行 `on_press(Message::Disconnect(..))`（`app.rs:1802`）→ handler
  `1381` → `nm.disconnect(interface)`（nmrs `api/network_manager.rs:1426`
  → `core/connection.rs:1161`）。interface 由 known_access_points 推导，这里恒 None。
- nmrs：`resolve_wifi_device(None)` → `Err(NoWifiDevice)`，而 `disconnect` 专门把
  `NoWifiDevice` 当 **`return Ok(())`**（`connection.rs:1168-1172`，“No WiFi device found”）。
  **没有调用 `Device.Disconnect`，没有写 D-Bus。** applet 收到 Ok → `Message::Refresh`。
- 本轮前/后相同。Wired 行没有断开入口，所以 wired 无法从 UI 断开。

### 2.5 ResetFailedKnownSsid → forget（当前不可达；nmrs 直接 Ok 空操作）

- applet `app.rs:1245` → `nm.forget(ssid)`（nmrs `api/network_manager.rs:1636` →
  `forget_by_name_and_type(conn, ssid, Some(WIFI),..)`）。随后同时也发起
  `connect_access_point_task`（同 §2.3）。
- nmrs：`NM.GetDevices` → 每 device `Device.DeviceType`（唯一 wired=1，被 filter 跳过）
  → `Settings.ListConnections` = [] → `deleted_count=0` → **`Ok(())`**
  （`connection.rs:446-481`）。不调用 `Delete`、不写。
- 本轮前/后相同。需要 known/active SSID，当前无 → 不可达。

### 2.6 VPN Activate（当前不可达）

- applet `Message::ActivateVpn`（`app.rs:1299`）→ `connect_vpn`（`app.rs:915-933`）→
  `nm.connect_by_uuid(uuid, ConnectByUuidConfig::default())`（nmrs
  `api/network_manager.rs:703` → `connection.rs:127`）。
- nmrs 第一件事 `settings_proxy` → `Settings.GetConnectionByUuid(uuid)` → shim 的 stub →
  `org.freedesktop.DBus.Error.NotSupported`；nmrs `get_connection_path_by_uuid` 把**任何**
  错误映射为 **`SavedConnectionNotFound(uuid)`**（文本 `saved connection '<uuid>' not found`）。
- 本轮前/后相同。`known_vpns=[]`（无 saved profiles）→ 无 UI 入口。

### 2.7 VPN Deactivate（当前不可达）

- applet `Message::DeactivateVpn`（`app.rs:1310`）→ `nm.disconnect_by_uuid(uuid)`
  （`api/network_manager.rs:713` → `connection.rs:160`）。
- nmrs：`NM.ActiveConnections` → 对每个 AC 读 `Uuid` property（我们的 wired AC 的 Uuid =
  `CONNECTION_UUID`，与 VPN uuid 不等）→ 继续 → `Settings.GetConnectionByUuid(uuid)` →
  NotSupported → `SavedConnectionNotFound`。**只有 uuid 恰好等于 wired 的常量 uuid 时才会
  走到 `NM.DeactivateConnection`；而那个常量不出现在任何 UI 列表里。**
- 本轮前/后相同。

### 2.8 启动期 secret agent 注册（每次启动都执行）

- applet init `app.rs:1096-1104` → nmrs `SecretAgent::builder()…register()`：
  `Connection::system()` + 本地 object server `/org/freedesktop/NetworkManager/SecretAgent`
  → `AgentManager.RegisterWithCapabilities(identifier, 1)`。
- shim 的 `AgentManager` stub → `org.freedesktop.DBus.Error.NotSupported` →
  `NmAgentEvent::Failed` → applet 只 `tracing::error!`（`app.rs:1551-1553`）。**非致命**。
- 本轮前/后相同。（未实现 secret store，也没有 GetSecrets 回调。）

### 2.9 其它 NM 成员（applet 当前不调用，但接口存在）

| member | 当前应答 | 说明 |
|---|---|---|
| `NM.ActivateConnection` / `AddAndActivateConnection` / `DeactivateConnection` | NotSupported | nmrs 的 VPN 路径会走到这里，但到之前已 §2.6/2.7 失败；in-applet 不可达 |
| `NM.CheckConnectivity` | NotSupported | applet 不调用它（只读 `Connectivity` 属性） |
| `Device.Disconnect` | NotSupported | 本 applet **不会**到（`disconnect()` 先被 NoWifiDevice 短路，见 §2.4）；wired 无 UI |
| `Device` 的 `Managed` / `Autoconnect` setter | NotSupported | applet 不设 |
| `Settings.GetConnectionByUuid` / `ReloadConnections` | NotSupported | 前者被 nmrs 转成 SavedConnectionNotFound（§2.6/2.7） |
| 其他未声明方法 | zbus `UnknownMethod` | 不是 NotSupported |

## 3. 真实连接/DHCP/配置写入：缺什么（最小 design，未实施）

### 3.1 已验证的阻塞（源码）

1. **x86 用户态没有 AF_INET 权限。** `linux.rs:708-711` 只在
   `#[cfg(feature = "openssh-server")]` 下把 socket 系列分发给 `inet_syscall`；
   当前 OS 用 `v0303-cosmic-net-state`，**comment 明确说“不加 socket authority”**
   （`kernel/Cargo.toml:62-70`）；`SYSTEM_CAPACITY … ip_sockets=0`（`runtime/os.rs:192-198`）。
   开 `openssh-server` 会同时带 sshd 的 2222 权限，超出“只读状态”所需（此前设计已否）。
2. **没有任何运行时可写的网络控制面。** `/proc/cyxia/network` v1 是
   `0444`、write→EACCES、unlink/rename→EROFS（`kernel/src/desktop/user/netstatus.rs` 注释
   与 `SnapshotV1`）；它只有 `SnapshotV1` 读字段，没有 setter。`NetworkProfile` /
   `CYXIA_NET_PROFILE_FILE` 只存在于 aarch64 `v0303-app-net` 的**构建期** 64B profile，
   也不是运行时接口。xf86 没有 netconfig syscall。
3. **栈的能力受限于切片**：F07 原生栈 + `TcpSet`(16 槽) + 静态地址，或可编入
   `v0303-cosmic-net-dhcp`（x86 已存在，feature-gated）；没有通用 UDP/DNS/TLS/IPv6；
   没有 Wi-Fi/802.11、wpa_supplicant/iwd、rfkill 设备，也没有 VPN。
   `v0303-app-net`（aarch64/SVC 0x46）是每 run fixture 授权的诊断切片，
   **不是** x86 可复用的生产接口。
4. **没有持久/c 配置存储、secret store、polkit、system bus**；saved connection 为空。
5. CPU 上下文：状态读用 CPU0 发布的 seqlock 镜像；真正的写入要在 CPU0/worker 与
   `Service` 的 `BUSY` 互斥，不能从任意 AP 直接调（`runtime.rs` 的 `acquire()`）。
6. 默认 NIC 是 `-nic none`；`--net user` 只是访问测试的 ops 选项（`tools/os_x86.py`
   `--net`）。无 Wi-Fi 设备，**Wi-Fi connect 无法诚实实现**。

### 3.2 若要最小 “wired connect/disconnect + DHCP” 需要的东西（提案）

- **Kernel 新窄接口（唯一新权威）**：一个版本化、受能力校验的控制通道，只允许
  “请求把当前唯一 wired 端口 up/down；可选 DHCP 重新获取”。不是把 AF_INET 给用户态。
  - 入口候选：新 syscall（触发 F04 号面登记）或 `/proc/cyxia/network` 的 v2 写端
    （要独立版本与 capability，不是 v1 的 0444 回退）；必须 owner/role 限定。
  - 内部：走 CPU0/worker 排队执行 `Service` 的 bring-up/down 与 DHCP 状态机；不能在 AP
    直接调 `status()`（`runtime.rs:30-41` 的 BUSY 门）。DHCP 已有
    `v0303-cosmic-net-dhcp`（`net-transport/dhcpv4`），但当前仅 x86 state 的 boot-time
    路径，需暴露 start/renew/stop。
  - 状态机：需要 NM Device 的 transitional 状态（40 Prepare / 70 IP_CONFIG / 80 IP_CHECK
    / 100 Activated / 30 Disconnected / 120 Failed）；现在 `state.rs` 只输出
    `ipv4/prefix/gateway/source/dhcp`（source=dhcp + dhcp_state 已有）。
  - 输出：**events**（而不是只轮询）——写成功后要发 `PropertiesChanged` /
    `Device.StateChanged` / `ActiveConnections`。目前 shim 一次也不发；applet 的
    network_events 订阅了这些，但没收到过（现在靠弹窗 snapshot）。
- **Shim 层**（本 lane，待权限就绪后）：`NM.ActivateConnection` / `Device.Disconnect` 调
  上述控制通道；维护一个合成的 wired saved profile（`Settings.Connection.GetSettings`
  的最小 `a{sa{sv}}`：connection.type=802-3-ethernet 等）以便 nmrs 的分类及设置；
  支持 `AddAndActivateConnection` 或只支持 `ActivateConnection`；实现 active state 过渡
  与 signal。必须明确失败/回滚语义，不能把请求当成功直到状态真到 100。
- **凭据/配置**：wired static/DHCP 不需要秘密；Wi-Fi 需要 wpa_supplicant/802.11 和
  SecretService（无）→ 明确不做。
- **工作量边界**：上述 kernel 面是新 ABI + 权限，需要 F04 版本化接口登记与安全复核；
  不是本 lane 可实施，也不该在这个无授权切片里做。

## 4. 本轮实现与验证

- `ports/cosmic/native-network-applet-v1/nm-shim/src/main.rs`（source-track 已把源从
  artifacts 移入 repo，见 git status/untracked）：
  - `RadioPrefs`（两个 `AtomicBool`）+ `Source::new`，带显式 stderr 软件偏好日志；
  - `WirelessEnabled`/`WwanEnabled` 的 getter 读偏好，setter 存偏好并返回 `Ok`；
    `WirelessHardwareEnabled`/`WwanHardwareEnabled` 保持 false、只读；
  - 其它 setter/方法保持 `org.freedesktop.DBus.Error.NotSupported`；
  - 新 3 个 host 测试：偏好是 per-Source 易失、且不新增设备/连接；共享 Source 的
    handle 看到同一偏好；连接动作仍然 NotSupported。
- `cargo check --offline` OK；`cargo test --offline` **15 passed**（原 12 + 新 3）。
  没有改 Cargo.toml/Cargo.lock；没有 commit/push。
- 已重建静态 ELF：`nm-shim-build-v2`（sha `ca0d7cb9…44b1`，3,112,144 B，含本轮 mutable 偏好改动）；
  `network-catalog-v6` / `os-network-dhcp-v1` 使用该新 ELF。旧 v1 ELF 与 v4/v5 catalog 仅作历史。

## 5. 第 8 阶段（lane 8）：真实配置/连接动作的接线层（接口提案）

接口规范全文：`nm-shim-control-api.md`。本轮只做 shim 侧边界与接线（kernel 未改、
lane1/lane2 未提交任何东西）：

- 新 `nm-shim/src/control.rs`：`ControlClient` trait（`activate_connection` /
  `add_and_activate_connection` / `deactivate_connection` / `disconnect_device`）、
  `ActivationRequest` / `AddActivationRequest` / `ActivationReply`、`ControlError`
  六类、默认 `UnavailableControl`。
- `nm-shim/src/main.rs`：上面四个 D-Bus 方法从硬编码 NotSupported 改为调
  `Source.control`；默认 `UnavailableControl` → 仍 `NotSupported`。成功只用控制面
  返回的 path；**绝不用 reply 改 /proc 派生的 Device.State / ActiveConnections /
  ActiveConnection.State / IP**（有 wired-down + mock accepted 的测试锁住）。错误映射：
  Unavailable→NotSupported, Denied→AccessDenied, NotFound→UnknownObject,
  Invalid→InvalidArgs, Busy/Failed→Failed。
- Settings 的 `ListConnections`/`GetConnectionByUuid` 仍空/NotSupported：等 lane1 的
  config store；没有它 nmrs `connect_by_uuid` 仍先 `SavedConnectionNotFound`。
- lane2 的 activation state machine、`CYXIA_NET v2` 状态字段、shim 的信号发射都还没有；
  即使控制面 admitted，nmrs 也要等 `StateChanged`（默认 30s 超时）。见 control-api §4.1。
- 未改 kernel/Cargo.*；host `cargo check` OK，`cargo test` **21 passed**
  （原 15 + control.rs 1 + control_tests 5）。没 commit/push。
- **lane1 对齐（在途 `CYXIA_NETCFG v1`）**：写文档时 lane1 已出现
  `kernel/src/desktop/network/config.rs` + `/proc/cyxia/network/config`。它是“单一
  desired-config 提案”（dhcp 或 static，`ConfigAuthority::NmShim` 才可写，generation），
  没有 profile store/uuid、没有可写的 down/clear。对应映射与缺口见
  `nm-shim-control-api.md` §2.1b；本 lane 未写该文件、未把该提案当 activated。

## 6. 第 7 阶段（lane 8）：ControlClient 真正接到 `/proc/cyxia/network-config`

- `nm-shim/src/control.rs` 新增 `NetcfgControl`（ControlClient 实装）：
  `ActivateConnection`/ethernet `AddAndActivateConnection` → 写
  `CYXIA_NETCFG v1 mode=dhcp\n`；`DeactivateConnection`/`Device.Disconnect` → 写
  `CYXIA_NETCFG v1 mode=none\n`（clear）；`Source::new()` 默认改用它。
  device 只接受 Device/1 或 `/`，specific 只接受 `/`；AddAndActivate 只接受
  connection.type=802-3-ethernet 且 ipv4.method 缺省/auto（Wi-Fi/manual → Invalid）。
  打开只带 write（无 O_CREAT/O_TRUNC/O_APPEND），一次写完整行；NotFound→Unavailable、
  EACCES→Denied、EINVAL→Invalid。
- 为 clear 做的小改：`kernel/src/desktop/network/config.rs` 新 `parse_write_v1` 接受
  精确 `mode=none\n`（Ok(None) 且 generation+1），`runtime.rs` 的 `apply_pending_config`
  在 config=None 的新 generation 上调 `service.disconnect(now_ms)`。仅此二文件小改；
  status v1 schema 不变（down = source=none ipv4=none）。
- accepted 仍不是 activated：snapshot 仍由 `/proc/cyxia/network` 决定（测试锁住）；
  没有 Settings.Connection / GetConnectionByUuid / 信号发射 / UI 入口 → applet 仍
  触达不到；成功后 nmrs 等 StateChanged 30s 超时。host `cargo test` 28 passed。

## 7. 第 8 阶段（lane 4 续）：Settings.Connection + StateChanged/poll

- 新增 Settings.Connection wired profile（/Settings/1，uuid=CONNECTION_UUID，
  802-3-ethernet、ipv4 auto）+ GetSettings/Unsaved/Filename/Flags；
  ListConnections/GetConnectionByUuid 现在可用；ActiveConnection.Connection 指向它。
- Source 新增 volatile activating hint：控制面 accepted 后 AC.State=1，
  /proc connected→2，dhcp failed→4；pending 不列入 NM.ActiveConnections（applet Wired
  行无 state 会显 connected）。devices 在 state1/2 给 [Device]。
- 新 250ms poll loop 发 Device.StateChanged/PropertiesChanged、AC.StateChanged、
  NM.ActiveConnections PropertiesChanged、DeviceAdded/Removed；全部由 /proc observe。
  host cargo test 34 passed。
- UI 仍不可达（applet wired 无按钮；saved ethernet 不显示）；nmrs 直接
  connect_by_uuid/connect_wired 可完成 1→2 等待。无 fake。
