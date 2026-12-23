# cosmic-network-v1：最小 NetworkManager D-Bus shim 设计提案

- 状态：**PROPOSED**。只读调研 + 可编译原型；**未接入 build、未 commit、未做总线级运行验证、未在 QEMU 拉过 applet**。
- lane：network-nm-shim（8 路并行之一）。日期：2026-12-23。
- 第 5 阶段（2026-12-23）：原型源码从 gitignored 的 artifacts 树移入受版本控制的 `ports/cosmic/native-network-applet-v1/nm-shim/`；本设计文件同步移入 `ports/cosmic/native-network-applet-v1/nm-shim-design.md`。
- 第 5 阶段增补（见 §10）：`WirelessEnabled` / `WwanEnabled` 两个进程内易失软件偏好位可写；仍无任何真实连接动作。动作矩阵与真实连接缺件：`nm-shim-actions.md`。
- W = `/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-cosmic-network-applet-v1`
- 原型代码：`ports/cosmic/native-network-applet-v1/nm-shim/`（`src/main.rs`、`Cargo.toml`、`Cargo.lock`、`fixtures/`、`README.md`）
- 目标：给上游 `cosmic-applet-network`（406d1b7，nmrs 3.5.5）一个**只读/最小**的
  `org.freedesktop.NetworkManager` 兼容服务，只覆盖 `NetworkManager::snapshot()` 与
  `network_events()` 真正用到的 D-Bus 子集；除 §10 的两个软件偏好位外，动作一律 `NotSupported`。

## 0. 结论（TL;DR）

1. **快照的严格最小面比先前估算更小。** nmrs 3.5.5 `snapshot()` 在「无设备」时只硬依赖
   `org.freedesktop.NetworkManager` 的 6 个成员（`GetDevices` + 4 个 radio 属性 +
   `ActiveConnections`）和 `org.freedesktop.NetworkManager.Settings` 的 1 个成员
   （`ListConnections`）→ **2 对象 / 2 接口 / 7 成员**就能让 `snapshot()` 返回 `Ok`。
   把 snapshot 会读但读失败可容忍的属性、以及 `network_events()` 用到的信号算进去，推荐基线是
   **2 对象 / 2 接口 / 16 成员**，再加 `/org/freedesktop/NetworkManager/AgentManager` 的 2 个
   `NotSupported` 方法。补「真实有线状态」再加 **3 对象 / 3 接口 / 19 成员**
   （`Device`、`Connection.Active`、`IP4Config`）→ 累计 **5 对象 / 5 接口 / 35 成员**。
   完整清单见 §3。
2. **applet 启动还做两件事**：`nmrs::network_events()`（必须让 Settings 服务及其信号可订阅，
   否则事件流一开始就死）和 `SecretAgent::register()`（向
   `.../AgentManager.RegisterWithCapabilities` 发一次调用）。失败都只走 `tracing::error!`，
   不会 panic（`app.rs:1415-1417`）。shim 对 `RegisterWithCapabilities` 回 `NotSupported` 即可。
3. **总线接入**：nmrs 用 `zbus::Connection::system()`；zbus 5.16/5.19 的
   `Address::system()` 会尊重 `DBUS_SYSTEM_BUS_ADDRESS`（已读源码）。因此**不需要新总线**
   也能让 nmrs 连到 session bus：给 applet 进程设置 `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus`。
   但 applet profile 的 `session-bus.conf` 是 32 连接上限，并把 32 写进了
   `cosmic-applets-v1.json` 契约（还有 `kernel/build/os.rs:311` 字面量）；加 shim 和 nmrs 的
   连接需同步抬高这个数（建议先做一次运行期 `ListNames` 普查再定）。**推荐 A（复用 session bus
   + 把上限从 32 抬到 ≥40），B（第二 dbus-daemon）作为隔离备选**；两方案比较见 §5。
4. **语言/落点**：Rust + zbus 5.19.0（与 applet 锁里的 zbus 版本一致），tokio 1.53。
   原型已在本机（host，非目标机）`cargo check` 通过、**12 个单测全过**（第 5 阶段前数字；当前 15 个见 §10）；包含
   introspection 断言，确认信号名 `StateChanged` 与属性类型。**没有**共享库可依赖的
   Python D-Bus 栈，Python 原型不现实。
5. **数据源**：与 network-backend-state lane 已对齐：读内核只读文件
   `/proc/cyxia/network` 的 `CYXIA_NET v1` 单行（`stack=absent|ready`、`device`、`ipv4`、
   `prefix`、`gateway`）。**文件缺失/格式坏 = `stack=absent` = 0 设备**，绝不报 wired connected。
   有 `device` 但无 `ipv4/prefix` → 一个 `State=30`（disconnected）的 wired 设备；有
   `ipv4+prefix` → `State=100` + ActiveConnection + IP4Config。`Connectivity` 恒 0（Unknown）。
   映射见 §4。
6. **未做/不能宣称**：没有运行期 D-Bus 端到端、没有 QEMU 里的 applet 运行、没有接入任何
   recipe/feature/manifest、没改 kernel/ports/tools 的别人的文件。未决项见 §8。

## 1. 证据基线（版本 / 路径 / 行号）

（下列行号以 2026-12-23 上午 W 工作树为准；其它 lane 在并行编辑 kernel/ports/tools，行号可能漂移，按 grep 到的值复核。）

| 物件 | 值 |
|---|---|
| applet 源 | `W/artifacts/cosmic-network-v1/cosmic-sources/cosmic-applets-406d1b7`（HEAD 406d1b7） |
| nmrs | crates.io 官方 `nmrs 3.5.5`，`.crate` SHA-256 `d85b4f3e82a7d5d97bd6db2e37e650f8334f2996bd9c81c7a4b350d4a35be671`，与 applet `Cargo.lock:4457-4460` 一致 |
| nmrs 源码 | 本地解包到 `/tmp/nmrs-probe/nmrs-3.5.5/`（本机一次性调研，不在 W 内；可用同一 crates.io 包复现） |
| zbus | applet 锁 `Cargo.lock:8130-8132` → 5.19.0；nmrs 依赖要求 `^5.16.0`；本机缓存源码 `.../cosmic-comp-cache/registry/src/.../zbus-5.19.0` |
| zbus 地址规则 | `zbus-5.19.0/src/address/mod.rs:89-99`：`Address::system()` 读 `DBUS_SYSTEM_BUS_ADDRESS`，否则回退 `/var/run/dbus/system_bus_socket`；`connection/mod.rs:1222` 的 `Connection::system()` 经此 |
| nmrs 用系统总线 | `src/api/network_manager.rs:183-189`：`NetworkManager::new()` → `Connection::system().await?`；`src/agent/builder.rs:221` 另开一条 system 连接 |
| session bus 配置 | 32 上限在 `ports/cosmic/native-workspace-applets-v1/session-bus.conf:28,30`（`max_completed_connections`, `max_connections_per_user`）；`ports/dbus/session.conf:28,30` 是旧 16 |
| 32 已进契约 | `tools/cosmic_applet_object_profile_v1.py:14`（`session_bus_connections=32`）；`tools/assemble_cosmic_workspace_applets_v1.py:168`；`kernel/build/os.rs:311`（字面量 `"session_bus_connections": 32`）；契约还带 `session_bus_sha256` 哈希 |
| bus 策略 | session.conf `policy user="0"`：`allow own="*"`, `allow send_destination="*"`, `allow receive_sender="*"`（uid 0） |
| 环境事实 | 见 `ENV.md` 与三路调研 §2：COSMIC 只有 session bus，无 system bus / NM / polkit / SecretService；x86 COSMIC 无网络状态面（backend-state-design.md 已再证） |

**读取顺序要点**（决定哪些成员是硬性的）：
`nmrs snapshot()`（`src/api/network_manager.rs:467-497`）依次调用
`wifi_state → wwan_state → bluetooth_radio_state → airplane_mode_state → connectivity_report →
list_active_connections → list_access_points → list_saved_connections → list_wifi_devices →
list_wired_devices`。每一步用 `?`；其中无线设备相关循环只对 `DeviceType == 2(WIFI)` 继续，因此
**没有 Wi-Fi 设备时**不会读 `Device.Wireless.*` / `AccessPoint.*` / `Device.Wireless` 的 AP 列表。

Bluetooth 分支不发 NM 调用：nmrs 用 `zbus::fdo::ObjectManagerProxy` 去 `org.bluez` 根路径
`GetManagedObjects`（`src/core/airplane.rs:395-448`）；无 org.bluez → `Err` → 被吞成
`present=false`（`airplane.rs:90-103`）。另读 `/sys/class/rfkill`，读不到 → 全 false
（`src/core/rfkill.rs:25-31`）。两者在 CyxiaOS 都安全。

## 2. `snapshot()` 的真实调用链（nmrs 3.5.5 源码）

1. `wifi_state`: `fetch_present_device_types` → `NM.GetDevices` → 对每个 device 读 `Device.DeviceType`
   （`airplane.rs:380-390`）；读 `WirelessEnabled`、`WirelessHardwareEnabled`（:41-42）。
2. `wwan_state`: 同上，读 `WwanEnabled`、`WwanHardwareEnabled`（:68-69）。
3. `bluetooth_radio_state`: `org.bluez` ObjectManager（可失败）→ present=false。
4. `airplane_mode_state`: 再来一遍 `GetDevices` + 3 个 radio 状态（`airplane.rs:132-147`）。
5. `connectivity_report`: `Connectivity`(u, `.unwrap_or(0)`)、`ConnectivityCheckEnabled`(b,
   `.unwrap_or(false)`)、`ConnectivityCheckUri`(s, `.ok()`)（`core/connectivity.rs:43-56`）。
   只有 `Connectivity==2(Portal)` 才会继续读 `PrimaryConnection` / IP4Config 的
   `CaptivePortal|WebPortalUrl`（:60-125）。shim 恒 0 → 永远不触发。
6. `list_active_connections`: `NM.ActiveConnections`(ao，`CacheProperties::No` 直读；
   `core/active_connection.rs:53-56`)。对每个 AC：`Id`,`Uuid`,`State`,`Devices`,`SpecificObject`
   (`?`)；`Connection`(失败容忍)；`Ip4Config`/`Ip6Config`（容忍）；再按 DeviceType 分类；
   有线还要 `Device.Wired.Speed`（`.ok()`）。
7. `list_access_points`: `GetDevices`，逐个 `Device.DeviceType`；非 WIFI 就跳过
   （`core/scan.rs:96-150`）。
8. `list_saved_connections`: `Settings.ListConnections`（`?`，
   `core/saved_connection.rs:731-748`）。空列表 → 不再发任何 `GetSettings`。
9. `list_wifi_devices`: `GetDevices` → `Device.DeviceType`；非 WIFI 跳过（`core/wifi_device.rs:20-25`）。
10. `list_wired_devices`: 调 `list_devices`（`core/device.rs:29-185`）：每个 device 读
    `Interface` / `DeviceType` / `State`（`?` 必需）以及 `HwAddress`、`PermHwAddress`、`Managed`、
    `Autoconnect`、`Driver`、`ActiveConnection`、`Device.Wired.Speed`（全部 `.ok()`/fallback 容忍）；
    `DeviceType==1` 时 `is_wired` 为真（`types/device_type_registry.rs:310-312`）。
11. 纯本地模型：`snapshot.applet_summary()`；无 D-Bus。

**启动时除 snapshot 外的调用（`app.rs:1081-1105` 的 `Task::batch`）**：

- `network_events_task`（`app.rs:576-611`）→ `nm.network_events()`
  （`monitoring/events.rs:49-...`）：订阅 NM 的 `DeviceAdded`, `DeviceRemoved`, `StateChanged`,
  `PropertiesChanged{ActiveConnections,WirelessEnabled,WirelessHardwareEnabled,Connectivity}`，
  bus 的 `NameOwnerChanged`；`settings::settings_events` 需要
  `Settings.NewConnection`, `Settings.ConnectionRemoved`, `Settings.Connections` 变化信号 +
  `ListConnections`（`monitoring/settings.rs:26-95`）；对每个 device 订阅 `Device.StateChanged`，
  对 WiFi 设备才订阅 `Device.Wireless.AccessPointAdded/Removed`。
  这些订阅只需要 bus 的 AddMatch，**不发 NM 请求**；但 `ListConnections` 失败会让事件流结束。
- `secret_agent_task`（`app.rs:938-..`）：`Connection::system()` + 本地 object server
  `/org/freedesktop/NetworkManager/SecretAgent`，然后
  `AgentManager.RegisterWithCapabilities(identifier, 1)`。失败 → `NmAgentEvent::Failed`
  → 只 `tracing::error!`（`app.rs:1551-1553`）。
- 任何 `Message::Error` 只 `tracing::error!("error: {error:?}")`（`app.rs:1415-1417`）；无 panic。
- **刷新**：`Message::TogglePopup` 会调 `snapshot_task()`（`app.rs:1120-1135`），
  `Message::Refresh` 也调（`app.rs:1556-1558`）。所以 v1（暂不推信号）在打开弹窗时会重新读状态。

## 3. 接口清单表

记号：`HARD` = 该调用失败会让 `snapshot()` 返回 `Err`；`soft` = 读但失败被吞/有 fallback；
`sig` = 仅为 `network_events()` 订阅声明（shim 当前不发射）。类型为 D-Bus signature。

### 3.1 T0：无设备快照的严格最小（2 对象 / 2 接口 / 7 成员）

| 对象 path | 接口 | 成员 (signature) | 需要 | nmrs 使用处 |
|---|---|---|---|---|
| `/org/freedesktop/NetworkManager` | `org.freedesktop.NetworkManager` | method `GetDevices` → `ao` | HARD | `device.rs:30-31`, `airplane.rs:381`, `scan.rs:98,121`, `wifi_device.rs:21` |
| 同上 | 同上 | prop `WirelessEnabled` `b` | HARD | `airplane.rs:41` |
| 同上 | 同上 | prop `WirelessHardwareEnabled` `b` | HARD | `airplane.rs:42` |
| 同上 | 同上 | prop `WwanEnabled` `b` | HARD | `airplane.rs:68` |
| 同上 | 同上 | prop `WwanHardwareEnabled` `b` | HARD | `airplane.rs:69` |
| 同上 | 同上 | prop `ActiveConnections` `ao` | HARD | `active_connection.rs:56` |
| `/org/freedesktop/NetworkManager/Settings` | `org.freedesktop.NetworkManager.Settings` | method `ListConnections` → `ao` | HARD | `saved_connection.rs:742-743` |

`GetDevices` 返回 `[]`；`ActiveConnections` 返回 `[]`；`ListConnections` 返回 `[]`。
此状态下 nmrs 得出：`wifi.present=false, wwan.present=false, bluetooth.present=false`
（类型集合为空），`airplane_mode=false`（无 present radio，`radio.rs:100-112`），
`connectivity=Unknown`，`active_connections=[]`，无 AP、无 saved、无 wifi/wired 设备。
（`present` 靠 DeviceType 集合，不靠 radio 布尔；shim 把 4 个 radio 布尔都报 `false` 表示
「没有可用的 radio」，不是「有 radio 被关」。见 §4。）

### 3.2 T1：推荐基线（把 snapshot 会读 / 事件要用的都补上 = 2 对象 / 2 接口 / 16 成员）

在 T0 之上加：

| 对象 | 接口 | 成员 | 需要 | nmrs 使用处 |
|---|---|---|---|---|
| NM | NetworkManager | prop `Connectivity` `u` | soft（`.unwrap_or(0)`） | `connectivity.rs:46` |
| NM | NetworkManager | prop `ConnectivityCheckEnabled` `b` | soft | `connectivity.rs:48` |
| NM | NetworkManager | prop `ConnectivityCheckUri` `s` | soft | `connectivity.rs:50` |
| NM | NetworkManager | signal `DeviceAdded` `o` | sig | `monitoring/events.rs:158` |
| NM | NetworkManager | signal `DeviceRemoved` `o` | sig | `events.rs:170` |
| NM | NetworkManager | signal `StateChanged` `u` | sig | `events.rs:172` |
| Settings | Settings | prop `Connections` `ao` | sig（+ 可读） | `monitoring/settings.rs:73` |
| Settings | Settings | signal `NewConnection` `o` | sig | `monitoring/settings.rs:59` |
| Settings | Settings | signal `ConnectionRemoved` `o` | sig | `monitoring/settings.rs:67` |

信号方面还要有下面这四个 NM 属性的 `PropertiesChanged`（由 zbus 的 property 机制自动产生；
`monitoring/events.rs:178-206` 订阅）：`ActiveConnections`, `WirelessEnabled`,
`WirelessHardwareEnabled`, `Connectivity`。

推荐再加 **AgentManager stub**（不是 snapshot 必需，是启动路径必被调）：

| 对象 | 接口 | 成员 | 应答 |
|---|---|---|---|
| `/org/freedesktop/NetworkManager/AgentManager` | `org.freedesktop.NetworkManager.AgentManager` | method `RegisterWithCapabilities(s,u)` | `org.freedesktop.DBus.Error.NotSupported` |
| 同上 | 同上 | method `Unregister()` | 同上 |

不实现 AgentManager 也可以：nmrs 得到 `UnknownObject` 同样只 log；显式 NotSupported 更符合“明确拒绝”。

### 3.3 T2：真实有线状态扩展（+3 对象 / +3 接口 / +19 成员）

| 对象 path | 接口 | 成员 (signature) | 需要 | 说明/读取处 |
|---|---|---|---|---|
| `/org/freedesktop/NetworkManager/Devices/1` | `org.freedesktop.NetworkManager.Device` | prop `Interface` `s` | HARD | `device.rs:47`, `:258`（同时作为 applet 展示的 interface） |
| 同上 | 同上 | prop `DeviceType` `u` | HARD | =1（Ethernet），`device.rs:55`, `scan.rs:111`, `wifi_device.rs:26` |
| 同上 | 同上 | prop `State` `u` | HARD | `device.rs:84` |
| 同上 | 同上 | prop `ActiveConnection` `o` | soft（但决定是否读 IP） | `device.rs:150`；连上→AC path，否则 `/` |
| 同上 | 同上 | prop `Managed` `b` | soft | `device.rs:86` |
| 同上 | 同上 | prop `Autoconnect` `b` | soft | `device.rs:96` |
| 同上 | 同上 | method `Disconnect()` | action stub | 支持 UI disconnect 的明确拒绝 |
| 同上 | 同上 | signal `StateChanged(u,u,u)` | sig | `monitoring/events.rs:239-243` |
| `/org/freedesktop/NetworkManager/ActiveConnection/1` | `org.freedesktop.NetworkManager.Connection.Active` | prop `Id` `s` | HARD | `active_connection.rs:133` |
| 同上 | 同上 | prop `Uuid` `s` | HARD | `:134` |
| 同上 | 同上 | prop `State` `u` | HARD | `:135`；2=Activated |
| 同上 | 同上 | prop `Devices` `ao` | HARD | `:136`；`[device path]` |
| 同上 | 同上 | prop `SpecificObject` `o` | HARD | `:137`；用 `/` |
| 同上 | 同上 | prop `Connection` `o` | soft | `:138`；用 `/`（见下） |
| 同上 | 同上 | prop `Ip4Config` `o` | soft | `utils.rs:335`；连上→IP4 path，否则 `/` |
| 同上 | 同上 | prop `Ip6Config` `o` | soft | `utils.rs:343`；恒 `/`（无 IPv6 状态） |
| 同上 | 同上 | signal `StateChanged(u,u)` | sig | `active_connection` 事件流 |
| `/org/freedesktop/NetworkManager/IP4Config/1` | `org.freedesktop.NetworkManager.IP4Config` | prop `AddressData` `aa{sv}` | soft（决定 IP 显示） | `utils.rs:288-307`；第 0 项 `{address: s, prefix: u32}` |
| 同上 | 同上 | prop `Gateway` `s` | 未被 nmrs 读 | 仅如实附带 |

**被省掉但 nmrs 容忍的**（读失败→fallback，不影响 `snapshot()` 成功）：
`Device.HwAddress`, `PermHwAddress`, `Driver`, `StateReason`；`Device.Wired.Speed` 及整个
`org.freedesktop.NetworkManager.Device.Wired` 接口（backend 没有速率，`speed_mbps=None` →
applet `speed=0`，不显示速度行，见 `app.rs:1693-1695`）；`Device.Wireless.*`, `AccessPoint.*`
（无 Wi-Fi）；`Settings.Connection.*` / `GetSettings`（没有 saved profile，`ListConnections=[]`）。

**为什么 `ActiveConnection.Connection="/"`**：nmrs `active_connection.rs:138-141` 只在 path != "/"
时调 `Settings.Connection.GetSettings` 读 `connection.type`。`Connection="/"` ⇒ `connection_type=None`
⇒ 分类按 `DeviceType=1` 走 `ActiveConnectionKind::Wired`（`active_connection.rs:366-380`）→
`ActiveConnection::Wired`，正是 applet `app.rs:639-645` 要的分支。这样 v1 不需要伪造一个有完整
`a{sa{sv}}` 的 saved profile（那会触发 nmrs `decode_saved` 的一堆字段校验）。

### 3.4 写/动作 member：统一 `NotSupported`（第 5 阶段例外见 §10）

返回 **`org.freedesktop.DBus.Error.NotSupported`**（zbus `fdo::Error::NotSupported`），
message 带成员名。原型里显式提供（第 5 阶段起 `WirelessEnabled` / `WwanEnabled` 两个
setter 改为接受**进程内易失软件偏好**，见 §10；下表其余仍 NotSupported）：

| 接口 | member | 触发它的 applet 动作 |
|---|---|---|
| NetworkManager | `ActivateConnection(o,o,o)`, `AddAndActivateConnection(a{sa{sv}},o,o)`, `DeactivateConnection(o)`, `CheckConnectivity()` | VPN/连接、去激活等 |
| NetworkManager | prop setter `WirelessEnabled`, `WwanEnabled` | 第 5 阶段起改：可写软件偏好（§10）；`WiFiEnable`、`ToggleAirplaneMode`（`app.rs:1467`, `1148`） |
| Device | `Disconnect()`, prop setters `Managed`, `Autoconnect` | 断开/设备控制 |
| Settings | `GetConnectionByUuid(s)`, `ReloadConnections()` | VPN → `connect_by_uuid`、forget 等 |
| AgentManager | `RegisterWithCapabilities(s,u)`, `Unregister()` | 启动时 secret agent 注册（会被 log） |

没列出的、nmrs 未来可能调到的方法会落到 zbus 默认的
`org.freedesktop.DBus.Error.UnknownMethod`（仍是明确错误，不是 `NotSupported`）。
另外 `Properties.Set` 对无 setter 的属性会得到 zbus 的只读错误。

### 3.5 计数

| 层 | 对象 | 接口 | 成员 |
|---|---|---|---|
| T0 严格最小（无设备 snapshot 返回 Ok） | 2 | 2 | 7 |
| T1 推荐基线（+soft 属性 + 3 NM 信号 + Settings 信号） | 2 | 2 | 16 |
| + AgentManager stub | +1 | +1 | +2 |
| T2 有线扩展（Device 8 + ActiveConnection 9 + IP4Config 2） | +3 | +3 | +19 |
| T2 合计（不含 AgentManager） | 5 | 5 | 35 |

（与前期估算「≈5 对象/30 成员」吻合；`Device.Wired.Speed` 可选，未计入。）

### 3.6 明确不实现（绝不伪造）

Wi-Fi / `Device.Wireless` / 扫描 / AP、VPN / WireGuard、saved connections、Secret Service、
polkit、连通性探测（`CheckConnectivity`）、`Connectivity=Full`、IPv6、DNS、路由、速率、
MAC 地址、`AutoConnect` 行为、任何写配置。全部要么不存在、要么报错，要么恒为
`Connectivity=Unknown`。

## 4. 数据源与最小状态机

与 network-backend-state lane 的 `backend-state-design.md` 已对齐（消息已互认）：
唯一数据源是内核拟新增的只读文件 `/proc/cyxia/network`（CYXIA_NET v1 单行 ASCII），
shim 以普通用户态读它；**不新增任何内核接口需求**。v1 单设备（`x86 init_transport` 单 NIC）。
shim 只读取：`stack`、`device`、`ipv4`、`prefix`、`gateway`（其它字段忽略）。

| `/proc/cyxia/network` | NM 投影 |
|---|---|
| 文件缺失 / 读失败 / 头不是 `CYXIA_NET v1` / token 畸形 | 等价 `stack=absent`：`GetDevices()=[]`, `ActiveConnections=[]`, `ListConnections=[]`（→ 0 设备，全部 present=false，airplane_mode=false，Connectivity=0） |
| `stack=ready, device=absent` | 同上（有栈、无 NIC，仍无设备；不编造） |
| `stack=ready, device=<name>, ipv4=none|prefix=none` | 1 个 Device `/…/Devices/1`: `Interface=<name>`, `DeviceType=1`, `State=30`; `ActiveConnection="/"`; `ActiveConnections=[]` |
| `stack=ready, device=<name>, ipv4=<a.b.c.d>, prefix=0..32` | 同上但 `State=100`; `ActiveConnections=[AC]`; AC: `State=2`, `Devices=[device]`, `Id="cyxia-wired"`, `Uuid=<常量>`, `SpecificObject="/"`, `Connection="/"`, `Ip4Config=/…/IP4Config/1`, `Ip6Config="/"`; IP4Config `AddressData=[{address:ipv4,prefix:prefix}]`, `Gateway=gateway`（无则 `""`） |

其它恒定值：`WirelessEnabled=false`, `WirelessHardwareEnabled=false`, `WwanEnabled=false`,
`WwanHardwareEnabled=false`, `Connectivity=0(Unknown)`, `ConnectivityCheckEnabled=false`,
`ConnectivityCheckUri=""`, `Device.Managed=true`, `Device.Autoconnect=false`；不提供
`HwAddress/PermHwAddress/Driver/Speed`。

实现细节（原型已做）：每个属性/方法 getter 都**重新读一次**状态文件（每次读给出新快照），
因此重新 `snapshot()` 能看到最新状态，不用重启 shim。**不推信号**：applet 在打开弹窗
（`TogglePopup`）时会重新 `snapshot()`，所以状态变化最迟在弹窗打开时可见；`network_events`
的流 v1 只建立订阅、永不触发（也没有事件会造成刷新）。若要“状态实时”，后续加
state 文件变化检测 + `PropertiesChanged`/`Device.StateChanged`，不在首版。
`Connectivity` 恒 0（不探测互联网）；`source/dhcp_state/计数` 不进 NM 合成。

## 5. bus 接入评估

### 5.1 可行机制（已读源码验证）

- **zbus 的 `Connection::system()` 尊重 `DBUS_SYSTEM_BUS_ADDRESS`**（§1 表）——所以
  `nmrs` 无需改动即可连 session bus 或任何自定 unix socket。applet 自己的 secret agent
  也用 `Connection::system()`（`nmrs/agent/builder.rs:221`），因此它也会连同一地址。
- 只需要：①该地址上有人拥有 **`org.freedesktop.NetworkManager`** 这个 well-known name；
  ②该总线的 policy 允许 uid0 抢名和收发。
- session bus（applet profile）策略：`policy user="0" allow own="*" send="*" receive="*"`；
  **没有** service dirs / activation（`session.conf` 注释和 v17 文档都说）。shim 必须
  **预先启动**并把名字抢到（不能靠激活）。
- 若在 session bus 上已有别的 `org.freedesktop.NetworkManager` owner → shim 启动失败
  （zbus `name()` 请求冲突）；这是想要的 fail-loud 行为。

### 5.2 方案 A：复用 session bus（推荐，需抬上限）

- 做法：给 applet（或其父进程）设 `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus`；
  shim 同地址启动、own name。
- 成本：**不做新进程/新 socket/新配置**（shim 本身仍是一个进程，单独计）；改 session bus
  的 limit 及 `cosmic-applets-v1.json` 契约。
- 需要改（属于集成 lane / 他人文件，**本 lane 未改**）：
  1. `ports/cosmic/native-workspace-applets-v1/session-bus.conf` 的
     `max_completed_connections`, `max_connections_per_user`：32 → 建议 ≥40
     （`ports/dbus/session.conf` 的 16 是旧配置，按实际用的那份改）；
  2. `tools/cosmic_applet_object_profile_v1.py:14` 的 `FIELDS['session_bus_connections']`
     与 `tools/assemble_cosmic_workspace_applets_v1.py:168` 的 `session_bus_connections=32`；
  3. `kernel/build/os.rs:311` 的 `"session_bus_connections": 32` 字面量；
  4. 随之更新匹配断言/测试（如 `tests/host/test_cosmic_core_catalog.py:92` 等）与
     `rootfs/usr/share/cyxia/cosmic-applets-v1.json` 的 `session_bus_sha256`（由装配重算）；
  5. env：`kernel/src/desktop/user.rs:1590-1596` 的 `session_environment` 数组缺
     `DBUS_SYSTEM_BUS_ADDRESS`；cosmic-panel 等走 `settings_environment`（:1627-1652）。
     实际 applet 由谁 spawn、env 在哪入口注入**需核**（applet 通常继承 cosmic-panel 的 env；
     现有 per-image env 表在 `user.rs` 的 `envp:` 分支 :1820-1845）。最省事是把
     `DBUS_SYSTEM_BUS_ADDRESS` 加进 session/cosmic-panel 的 env（同 uid0 的会话内全局）。
- **连接预算**（nmrs 3.5.5 源码数出来的）：每个 applet 进程额外：
  - 常驻 2 条 `Connection::system()`：`network_events` 的事件流（`NetworkManager` conn 被
    clone 进长期 task）、`secret_agent`（`agent/builder.rs:221`）；
  - 瞬时 1 条：每次 `snapshot_task()` 的 `NetworkManager::new()`（snapshot 完即 drop，
    `app.rs:562-574`）；每次用户动作的 `NmrsManager::new()` 也会各开 1 条（可重叠）；
  - shim 自己 1 条；若 libcosmic 本身也连 session bus，另有（**未核实**）。
  - ⇒ 至少 **+3 常驻 +1 瞬时**（shim 1 + nmrs 常驻 2 + snapshot 1）。旧上限 32 的已用数目
    **本 lane 未实测**（没找到现成运行期 census）；必须先做一次运行期
    `org.freedesktop.DBus.ListNames` 计数，再决定 32→40/48，不要凭猜。
- 安全：与今天同一边界——同 uid0 会话；session bus 已允许 uid0 `own="*"`。没有提权；
  任何同 uid0 进程本来就能抢这个名字。可接受。
- 顺序：shim 必须先于 applet（至少先于 applet 的首次 `snapshot()`）把 name 抢到。顺序错了：
  snapshot 报错（被 log，UI 停在默认 disconnected 图标；打开弹窗会重试），
  但 `network_events` 的任务会永久结束（之后不再有事件；仍可手动刷新）→ 所以顺序重要。

### 5.3 方案 B：第二个专用 dbus-daemon（隔离备选）

- 新建一份 config（例如 `/run/user/0/nm-bus` 为 `unix:path=`；`<type>session</type>`；EXTERNAL；
  uid0 policy；`max_completed_connections/max_connections_per_user` e.g. 8；无 activation/service dir）。
  复用已构建的静态 `dbus-daemon` 二进制（`ports/dbus`）；不需新程序。
- 好处：不占 session bus 的 32 配额；不与 session 客户抢名；语义上更“system bus”。
- 代价：+1 **常驻进程**（进程槽/内存最紧——见 v17 文档的 process bound 表）；+1 socket +
  +1 配置资产 + 新 catalog/manifest 项 + 启动顺序；env 仍需 `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/nm-bus`
  进 applet；还要新的启动入口与 runtime 验证。集成面比 A 大。
- 若 A 的 32→40 因契约冻结而不能改，则选 B。

### 5.4 方案 C：不抬 limit、直接复用旧 32 上限

在尚未测量 current usage 前不可取。如果实测确有 4+ 空余（并在最坏情况下有瞬时 1），可以
不改 limit；否则会到上限导致新 client 连接失败。**先测再定**。

**推荐**：A（先做 census → 抬 limit + 同步契约 → env 注入 → 先起 shim 再起 applet）。
B 留作被契约冻结时的退路。没有其它更小改动路径（在 process bound 紧张的情况下）。

## 6. 语言 / 落点 / 原型

- **Rust + zbus 5.19.0 + tokio 1.53.2**：版本与 applet 锁一致，没有新 crate 家族；
  nmrs 依赖 zbus `^5.16`（锁到 5.19）。`zbus::interface` 自动提供
  Introspectable / Peer / Properties(Get/GetAll/Set)，正好覆盖 nmrs proxy 的 lazy cache
  （`CacheProperties::Lazily` → 首次属性读会发 `GetAll`）。`Connection` 使用
  `zbus::connection::Builder::system()`（它用 `Address::system()` 读 env）。
  Python 方案被否：目标镜像里没有 Python + D-Bus 绑定；不必引入新解释器。
- 位置：`ports/cosmic/native-network-applet-v1/nm-shim/`（**受版本控制的 port 子目录，非 workspace**）。
  - `Cargo.toml` 带 `[workspace]` 隔离（否则会误挂在 CyxiaOS 根 workspace）。
  - `Cargo.lock` 从 applet 406d1b7 的 `Cargo.lock` 复制并追加本包条目：离线 registry 里
    `pin-project-lite 0.2.17` 已被 yank，没有 lock 时 cargo 会拒绝解析。**这是原型的手段，
    正式集成需决定新 crates 入锁的流程**。
  - 未改 `Cargo.toml`/锁/任何 kernel/ports/tools 文件；未接入 build。
- 原型规模：`src/main.rs` 817 行（含注释与测试）：1 个状态解析器 + 6 个 zbus interface
  + main。`fixtures/` 三行样例（absent / wired-down / wired-up，和 backend-state 的 schema 相同）。
- **已在本机（host）做过的验证**：
  - `cargo check --offline` → OK（zbus 5.19.0 / tokio 1.53.2）。
  - `cargo test --offline` → **12 passed**：解析器 7 条 + 映射 4 条 + introspection 断言 1 条；
    断言了 `GetDevices`、`StateChanged`(Device/Active 均有, 通过 `#[zbus(signal, name="StateChanged")]`
    避免与 `State` 属性自动生成的 `state_changed` 冲突)、属性类型 `aa{sv}`、`WirelessEnabled`
    access=readwrite 等。
  - 用 `cargo test -- --nocapture` 打印过 zbus 生成的完整 XML 并人工核对（接口名/成员名/signature
    与 §3 一致）。
  - 验证用 `CARGO_HOME` 是用符号链接指向 `.../cosmic-comp-cache/registry` 的临时目录、
    `CARGO_TARGET_DIR=/tmp/nm-shim-target`；只在 host，**不是** CyxiaOS 构建、未用 `git cyx-run`。
- **没做**：`cargo build --release`、静态 musl 构建、QEMU 运行、dbus-daemon 级端到端
  （host 没有 dbus-daemon）。也未跑 applet 的链接。

## 7. 实施步骤与端到端验证计划（**尚未执行**；交给集成 lane）

推荐顺序：

1. **决策**：选 bus 方案 A/B/C；先在现有 COSMIC session 里跑一次 `ListNames` 数活跃连接
   （本 lane 未测），据此定 32→N。
2. **契约同步**（若 A）：改 session.conf 的两个 limit + 三处 `session_bus_connections` 常量/
   字面量 + 相关测试 + `session_bus_sha256` 重算（§5.2 的 1-4）。
3. **构建/装配**：为 `cyxia-nm-shim` 加静态 musl 构建 recipe，并把 ELF 放进镜像；确认
   zbus 5.19/tokio 依赖进锁的流程（本 lane 的 Cargo.lock 只是原型手段）、复核进程/内存预算。
4. **启动与 env**：把它挂进会话启动清单（先于 panel/applet），注入
   `DBUS_SYSTEM_BUS_ADDRESS`；确认 shim 拿到 name 后 applet 才首次 snapshot。
5. **guest smoke**：gdbus/dbus-send 打 §7.1 的调用；再拉 applet 看日志/图标/弹窗。
6. **状态变化**：backend-state 上线后换 fixture 验证 down→up 的显示刷新；
   最后记录运行期连接数收据。

### 7.1 具体检查

0. 先决条件：bus 方案选定、limit 与契约同步、shim 在镜像里可启动、env 已注入。
1. 在 guest 的会话 bus 起 shim（先于 panel/applet）：
   `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus cyxia-nm-shim`
   （或指定 `--state-file fixtures/state-absent.txt` 做无内核接口的预演）。
2. `gdbus` / dbus-send 冒烟（用 `--address unix:path=/run/user/0/bus` 或 env）：
   - `Properties.GetAll org.freedesktop.NetworkManager` 有 8 属性；
   - `GetDevices` → `[]`（无设备）；`Settings.ListConnections` → `[]`；
   - 有 wired-up fixture：`GetDevices` → `['/org/.../Devices/1']`、`ActiveConnections` 1 项、
     `Device.State=100`、`IP4Config.AddressData` 含 `{address,prefix}`；
   - （第 5 阶段前）`Properties.Set WirelessEnabled true` → `org.freedesktop.DBus.Error.NotSupported`；第 5 阶段起改为进程内易失偏好，见 §10；
   - `AgentManager.RegisterWithCapabilities("x",1)` → NotSupported。
3. 正式接入后，拉起 applet：日志无 `snapshot:`/`nmrs init:` 报错，图标为
   `network-wired-disconnected-symbolic`（无设备）或 wired（有状态），弹窗可开；
   点 Wi-Fi/飞行模式开关 → （第 5 阶段前）只有 NotSupported 被 log，app 不崩、UI 回到 snapshot 的值；第 5 阶段见 §10；
   `network_events` 不打印 “network events:” 错误（说明事件流建立成功）。
4. 状态变化（backend-state 上线后）：fixture 从 down → up，重开弹窗应看到 wired 图标与 IP。
5. 计数：运行期 `ListNames` 确认总连接数在抬后的 limit 以下（并记录到报告）。

## 8. 未决项 / 风险

1. **bus 选择与 32→N 的契约改动**：请 lead/集成 lane 决定；32 写死在
   `session-bus.conf`、两份工具常量、`kernel/build/os.rs:311`；需要一起改并重算 sha。未做运行期
   connection census。可选 B（第二 daemon，但 +1 进程）或 C（实测有空间就不改）。
2. **进程/内存预算**：shim 自己是一个新进程（+ 它的 zbus/tokio 内存）。v17 文档的进程/内存
   上限表已经紧；本 lane 未核能否容纳。若不能，可能需要把 shim 塞进已有进程（未设计）。
3. **env 注入点**：`DBUS_SYSTEM_BUS_ADDRESS` 要传给真正运行 applet 的进程；需要按实际
   spawn 链（kernel per-image env / cosmic-session / cosmic-panel 的继承）核实。当前
   `session_environment` 没有该变量。最省事是会话级全局设置（影响所有 `Connection::system()`
   的消费者，但当前本来就没有 system bus，只会从“连不上”变成连到同一条 session bus）。
4. **启动顺序**：shim 必须在 applet 首次 snapshot 前 own name。否则 snapshot 只是 log 错误
   （弹窗重试可恢复），但 event 流会永久结束；且 nmrs `Connection::system()` 是立即失败不是等。
5. **无信号/不实时**：v1 不发射 DeviceAdded/StateChanged/PropertiesChanged；
   状态改变只在下次 snapshot 可见（applet 的弹窗打开会重新 snapshot）。`network_events`
   订阅成功但永远 quiet。若要实时需要 state 轮询 + 发射，属后置。
6. **语义映射**：`DeviceType=1(Ethernet)` 是把 `virtio-net` 这个 backend 设备当作 Ethernet 呈现
   （nmrs 只把 wired 类列入 wired 快显；`device_type_registry.rs:310`）。`device` 的值会直接
   作为 `Interface`/applet 显示名（backend 已同意 `virtio-net|absent`，无空格）。没有 MAC /
   速率 / IPv6 / DNS / 路由。`Connection="/"`（无 Settings.Connection）、`ListConnections=[]`。
   `Connectivity=0` 是“不知道”，不是“可上网”。
7. **无线/Modem 布尔** 一律 false：因为 CyxiaOS 无 radio；nmrs 用 DeviceType 集合算 present，
   所以 airplane_mode 为 false。若将来有 Wi-Fi，这套最小面需按 nmrs 的 WIFI 分支扩展
   （`Device.Wireless`, `AccessPoint` 等），不在本设计。
8. **不实现的动作**：未列出的方法返回 zbus 默认 `UnknownMethod`（不是 NotSupported）；是否
   要给所有 NM 方法显式 stub，待集成 lane 按 applet 可达路径进一步收敛。
9. **契约登记**：backend-state 的 `/proc/cyxia/network` 本身还 G1 NOT_READY（其文档 §7）；
   shim 只是在用户态读它；两者都需 F04 版本化接口面登记后才可对外可见。
10. **未验证**：host 无 dbus-daemon，没有做任何真实 D-Bus 往返；也没在 QEMU 里跑过 applet
    （本 lane 的权限/时间/磁盘都只够 host `cargo check`+单测，见 §6）。

## 9. 第二阶段：静态 x86_64 musl ELF 构建结果（2026-12-23）

- driver：`tools/build_cosmic_network_shim_v1.py`；host 测试
  `tools/test_build_cosmic_network_shim_v1.py`（6 tests OK）。
- 命令：`git cyx-run python3 tools/build_cosmic_network_shim_v1.py --output
  artifacts/cosmic-network-v1/nm-shim-build-v1`（driver 内 `os.umask(0o022)`）。
  用 `tools_and_sysroot` 的 pinned musl 工具链 + `base.cargo_environment` 的
  静态 flags；recipe 只含 5 个 musl/CRT 输入（无 applet 的 Mesa/Wayland 静态库）。
- 产物：`nm-shim-build-v1/cyxia-nm-shim.elf`，**3,110,896 B**，sha256
  `1f55ea9ff4c69b858166806ec5fa2277c7ae49f71efa4ecf97838781aad79e00`，mode 0755。
  ELF64 LE x86-64 **ET_EXEC**，9 个 program header，entry 0x1078000；
  **无 PT_INTERP / 无 PT_DYNAMIC / 无 DT_NEEDED**（static；`file` 也报 statically linked）。
  构建 92.8 s，rustc 1.95.0；cargo `--release --locked --offline --target
  x86_64-unknown-linux-musl`（job 4，opt-level 2，LTO off，panic abort，debug 0）。
  clean cache 中 zbus 5.19.0 / tokio 1.53.2 直接解析；未改 lock。
- 收据：`nm-shim-build-v1/build-report.json`（含 source tree sha、5 个 native-input hash、
  toolchain、command、cargo env、ELF inspection、cargo.log sha、catalog_entry）、
  `catalog-entry.json`、`README.md`。`target/`（231,189,121 B）已在发布最终 ELF 后删除，
  输出目录 3.3 MB。catalog entry 逻辑名 `cyxia-nm-shim.elf`（catalog 根，类似
  `cosmic-applet-network.elf`），**尚未装进任何 catalog，也未改 kernel/manifest**。
- 仍未做：guest 执行、D-Bus 端到端、QEMU/applet 接入、§5 的 bus/env/limit 决策。

## 10. 第 5 阶段：动作面评估与最小可变更实现（2026-12-23）

全文动作矩阵与证据见 `nm-shim-actions.md`。要点：

- applet 的 NM 写动作：Wi-Fi toggle、airplane toggle、WiFi connect / disconnect、
  forget+reconnect、VPN activate / deactivate、启动期 secret-agent 注册。
  逐项 nmrs 调用链与 shim 结果（含“本轮前 / 本轮后”）在 actions 文档 §2。
- 本轮只把 **`WirelessEnabled` / `WwanEnabled` 两个 NM 软件 radio 偏好位**做成可写：
  进程内 `AtomicBool`、易失、非持久；setter 成功返回 `Ok(())`，zbus 自动发
  `PropertiesChanged`，applet 的 `WirelessEnabledChanged` 事件会触发重新 snapshot。
  **不新增 Device / WIFI/MODEM 类型**，所以 nmrs 仍 `wifi.present=false`，
  `Connectivity=0`；不是连接动作、不产生数据面变化。
- 其余仍 `org.freedesktop.DBus.Error.NotSupported`（ActivateConnection /
  AddAndActivateConnection / DeactivateConnection / CheckConnectivity /
  Device.Disconnect / 以及 Managed/Autoconnect 等 setter）。
- nmrs 自己有两条“成功空操作”要区分：无 Wi-Fi 设备时 `disconnect()` 与
  `forget()` 直接 `Ok(())`，没有写 D-Bus；`connect_to_bssid` 得
  `NoWifiDevice`（`no Wi-Fi device found`）；`connect_by_uuid` / 非匹配的
  `disconnect_by_uuid` 得 `SavedConnectionNotFound`。这些不是 shim 的成功。
- **airplane mode 仍不是可用功能**：本轮后 `set_airplane_mode()` 会返回 `Ok(())`
  （wireless+wwan 软件位成功、BlueZ 缺失被 nmrs 当非致命），但 snapshot 的
  `airplane_mode` 仍是 false（`is_airplane_mode()` 需要至少一个 present radio；
  这里 DeviceType 集合只有 1=Ethernet）。applet 刷新后开关弹回。
- **真实连接/DHCP/配置写未实施**：x86 AF_INET 门只在 `openssh-server`
  feature 下（`kernel/src/desktop/user/linux.rs:708-711`，state feature 注释说
  no socket authority）；`/proc/cyxia/network` v1 0444 只读；
  `v0303-app-net` SVC 0x46 是 aarch64 每-run fixture 诊断切片不可复用；
  没有 Wi-Fi/802.11、DNS/UDP/TLS/IPv6、配置存储、secret/polkit/system bus。
  缺件的边界与“wired up/down + DHCP 的最小提案”在 `nm-shim-actions.md` §3。
- 验证：host `cargo check --offline` OK；`cargo test --offline` **15 passed**
  （原 12 + 新 3：偏好 per-Source/易失/不新增设备、共享 handle、连接动作仍 NotSupported）。
  未改 Cargo.toml/Cargo.lock，未 commit。
- **未重建静态 ELF**：`nm-shim-build-v1` 与 catalog-v4/v5 内的 ELF 还是旧只读源码，
  不含本轮 preference 改动；需要下一轮重编/重装配。

## 11. 第 8 阶段（lane 8）：配置/连接动作的控制面接线

详见 `nm-shim-control-api.md`（接口提案 + lane1/lane2 需要的具体 operations）。
本轮在 shim 侧新增 `src/control.rs`（`ControlClient` trait + `ControlError` +
`UnavailableControl`）并把 `NM.ActivateConnection` / `NM.AddAndActivateConnection` /
`NM.DeactivateConnection` / `Device.Disconnect` 接到 `Source.control`。默认仍
`UnavailableControl` → `org.freedesktop.DBus.Error.NotSupported`；没有 transport、
没有 config store、没有 activation state machine、没有新信号。成功 reply 只意味着
控制面 admitted；snapshot 状态仍只读 `/proc/cyxia/network`（有 wired-down 测试）。
host `cargo check` OK、`cargo test` 21 passed。未改 kernel/Cargo.*；未 commit。

## 12. 第 7 阶段（lane 8）：NetcfgControl 接入 `/proc/cyxia/network-config`

`control.rs` 的 `NetcfgControl` 充当 ControlClient：wired `ActivateConnection` /
ethernet `AddAndActivateConnection` 写 `CYXIA_NETCFG v1 mode=dhcp\n`；Deactivate /
Device.Disconnect 写 `CYXIA_NETCFG v1 mode=none\n`。`Source::new()` 默认用它
（路径 `/proc/cyxia/network-config`，仅 CyxiaOS 的 ConfigAuthority::NmShim Runner
可写）。为 clear 做了小改：`kernel/src/desktop/network/config.rs` 新 `parse_write_v1`
接受 canonical `mode=none\n`，且 `kernel/src/desktop/network/runtime.rs` 的
`apply_pending_config` 在新 generation 的 None proposal 上调 `service.disconnect`。
仅 proposal：snapshot/state 仍来自 `/proc/cyxia/network`，accepted 不派生 connected；
没有 Settings profile/对象、信号发射或 UI 入口。host `cargo test` 28 passed。
详见 `nm-shim-control-api.md` §7。

## 13. 第 8 阶段（lane 4 续）：wired Settings.Connection + 轮询/StateChanged

新增 `/Settings/1` 的 `Settings.Connection`（uuid CONNECTION_UUID，802-3-ethernet,
ipv4 auto），Settings ListConnections/GetConnectionByUuid 返回它，ActiveConnection.Connection
=它。Source.activation 易失 hint：accepted→AC.State 1；/proc connected→2；dhcp failed→4；
pending 不列入 ActiveConnections（applet 的 Wired 行没 state，会错显 connected）。
250ms poll loop 比照 /proc state 发 Device.StateChanged（3 参数）/ AC.StateChanged（2 参数）
+ 对应 PropertiesChanged、ActiveConnections changed、DeviceAdded/Removed。host test 34 passed。
UI 无 wired connect/disconnect 按钮；仍不可达；WiFi/VPN 仍无。详见 control-api §8。
