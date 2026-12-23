# nm-shim ↔ 控制面接口提案 (v1, lane 8)

日期：2026-12-23。分支 `work/cosmic-network-write-v1` @ `345b8dbc`（未 commit）。
范围：**设计 + shim 侧 trait/接线**。不假设 lane1（config store / 写授权）或 lane2
（connect state machine）已提交任何东西；kernel 未改；没有真实控制通道。

> **第 7 阶段更新（2026-12-23，当前）**：`ControlClient` 已由 `NetcfgControl` 实现——
> 默认 `Source::new()` 向 `/proc/cyxia/network-config` 写 `CYXIA_NETCFG v1 mode=dhcp\n`
> / `mode=none\n`。为此 lane1 的 `config.rs` 增加了 canonical clear 写文法，lane2 的
> `apply_pending_config` 在 clear generation 上调用 `service.disconnect`（小改，见 §7）。
> 下文的“未实现/未接线”是第 6 阶段的记录；当前实装见 §7。

## 0. 结论

- shim 只做 D-Bus **投影**。所有“连接动作”现在经一个 trait `ControlClient`
  （`nm-shim/src/control.rs`）转发，shim 自己**不做任何连接**。
- 默认实现 `UnavailableControl` 四方法全部返回 `ControlError::Unavailable`，D-Bus
  映射为 `org.freedesktop.DBus.Error.NotSupported`。所以在任何真实 transport 出现前，
  `ActivateConnection` / `AddAndActivateConnection` / `DeactivateConnection` /
  `Device.Disconnect` 与上一阶段一样是**明确的 NotSupported**，只是现在已接到可替换的
  client 边界（host 测试用 mock 证明调用与错误映射）。
- lane1 需要提供：profile store（列/按 uuid 查/取 settings/增/删）+ 写授权。
- lane2 需要提供：激活请求状态机（admission、pending→…→terminal、取消、DHCP/升级
  顺序）以及让 shim 能看到的状态（`/proc/cyxia/network` v2 或状态查询）。
- **收到 request 的 “accepted” 绝不等于 connected**：连接/IP/设备状态仍只来自
  `/proc/cyxia/network`。本 lane 的测试专门锁住这一点。
- 没做/未决：transport（文件或 0x50 服务）、profile store、state 状态字段、D-Bus 事件。
  没有这些，即便控制面返回成功，nmrs 的 `wait_for_connection_activation` 也收不到
  `StateChanged`，会等到自己的连接超时（默认 30s）。见 §4.3。

## 1. 所有权边界

| 所有者 | 拥有 | 不拥有 |
|---|---|---|
| lane1 config store / 写授权 | profile 记录（id/uuid/settings blob）、持久或易失策略、创建/更新/删除的授权 | D-Bus 对象、连接结果、IP |
| lane2 connect state machine | 激活请求 id、状态机（pending/activating/activated/failed/cancelled）、取消、DHCP/接口 up 的顺序 | D-Bus 对象、profile |
| shim（本 lane） | D-Bus 方法/属性投影、请求参数透传、错误映射、只从 `/proc/cyxia/network` 展示状态 | 任何网络操作、任何配置写入 |
| kernel / F07 数据面 | 真正的状态与操作 | — |

## 2. shim 需要的操作（规范）

下面的 Rust 签名就是 `src/control.rs` 的 **ControlClient** trait；transport 尚未实现
（见 §4）。所有请求里的字符串都是调用方给的 D-Bus object path，**原样透传**，不解析、
不重写。

```rust
pub trait ControlClient: Send + Sync {
    fn activate_connection(&self, r: &ActivationRequest) -> Result<ActivationReply, ControlError>;
    fn add_and_activate_connection(&self, r: &AddActivationRequest) -> Result<ActivationReply, ControlError>;
    fn deactivate_connection(&self, active_connection: &str) -> Result<(), ControlError>;
    fn disconnect_device(&self, device: &str) -> Result<(), ControlError>;
}

pub struct ActivationRequest { pub connection: String, pub device: String, pub specific_object: String }
pub struct AddActivationRequest { pub settings: HashMap<String, HashMap<String, OwnedValue>>,
                                  pub device: String, pub specific_object: String }
pub struct ActivationReply { pub active_connection: String, pub connection: Option<String> }

pub enum ControlError { Unavailable(String), Denied(String), NotFound(String),
                        Invalid(String), Busy(String), Failed(String) }
```

D-Bus 侧的对应（`src/main.rs`，本轮已接）：

| D-Bus 方法 | 传给 ControlClient | 成功返回 |
|---|---|---|
| `NM.ActivateConnection(o,o,o)` | `activate_connection(ActivationRequest)`（三个 path 原样） | 返回 `reply.active_connection` 的 object path |
| `NM.AddAndActivateConnection(a{sa{sv}},o,o)` | `add_and_activate_connection(AddActivationRequest{settings,…})` | `(reply.connection, reply.active_connection)`；`connection=None` → Failed |
| `NM.DeactivateConnection(o)` | `deactivate_connection(path)` | `()` |
| `Device.Disconnect()` | `disconnect_device("/org/freedesktop/NetworkManager/Devices/1")` | `()` |

**错误映射（稳定）**：`Unavailable→NotSupported`、`Denied→AccessDenied`、
`NotFound→UnknownObject`、`Invalid→InvalidArgs`、`Busy→Failed("busy: …")`、
`Failed→Failed`。返回 path 先校验成合法 object path，否则 `Failed`。
（`CheckConnectivity` 不在本 trait 里，仍 NotSupported。）

### 2.1 lane1 需要的 config-store 结果

shim 的 Settings 面要提供（当前 `ListConnections=[]`，以下为接 lane1 后的目标）：

| 操作 | 语义 |
|---|---|
| `profiles() -> Vec<ProfileId>` | 稳定 id 列表，对应 `Settings.Connection` D-Bus path |
| `profile_by_uuid(uuid) -> Option<ProfileId>` | 取代现在的 Settings.GetConnectionByUuid stub（nmrs `connect_by_uuid` 第一跳） |
| `profile(id) -> ProfileRecord` | `settings: a{sa{sv}}`，供 `Settings.Connection.GetSettings` 返回 |
| `create_profile(settings) -> ProfileId` | `AddAndActivateConnection` 的 profile 创建；授权由 lane1 判 |
| `update_profile(id, settings)` / `delete_profile(id)` | 未来 `Update`/`Delete`；applet 目前只 `forget` 不走这里 |
| `authorize(op, caller) -> Allow/Deny/Unknown` | 写授权；详见 §2.3 |

约定：
- id 必须是稳定整数并能映射到
  `/org/freedesktop/NetworkManager/Settings/<id>`；它同时就是
  `ActivateConnection(connection=…)` 里 `connection` 路径的 id。
- `ProfileRecord.settings` 必须是 nmrs `decode_saved`（3.5.5）能解码的完整
  `a{sa{sv}}`（至少 `connection{id,type,…,uuid}`；有线用 `type="802-3-ethernet"`）。
- 现在 shim 不创建/不持有任何 profile。**在 lane1 之前：`ListConnections=[]`、
  `GetConnectionByUuid` 仍 NotSupported**，所以 nmrs 的 `connect_by_uuid` 仍先失败
  （`SavedConnectionNotFound`）。这是当前的诚实状态。
- profile 是 “配置”，不是 “已连接”；`create_profile` 成功不能改变 Device.State/IP。

### 2.1b 与 lane1 在途 `CYXIA_NETCFG v1` 的对齐（写此文档时读到的未提交提案）

在 2026-12-23 18:47 的同一 worktree 里 lane1 新出现了
`kernel/src/desktop/network/config.rs`（untracked，仍 WIP）和
`/proc/cyxia/network/config` 路径的片段。它和上面的抽象 profile store 不完全一样，
必须先对齐：

- 它是**单一 desired-config 提案**，不是 profile 列表：
  `ConfigAuthority{None,NmShim}`（`may_write`）、
  `NetworkConfigV1{Dhcp, Static(NetConfig)}`、
  `ConfigSnapshotV1{generation, config: Option<…>}`、
  `parse_v1/encode_v1/snapshot_v1/write_v1`。存储是 RAM 固定 atomics，不持久。
- 路径 `/proc/cyxia/network/config`（`kernel/src/desktop/user/netstatus.rs:88`；
  feature `v0303-cosmic-net-config` 在途）。可读写，但写着只认 kernel
  `ConfigAuthority`，不是文件权限；`user.rs:1902-1903` 只把
  `ConfigAuthority::NmShim` 赋给以 `cyxia-nm-shim` 启动的 Runner。
- 写文法是**恰好一行**：`CYXIA_NETCFG v1 mode=dhcp\n` 或
  `CYXIA_NETCFG v1 mode=static ipv4=a.b.c.d prefix=N gateway=a.b.c.d\n`
  （`parse_v1`；`mode=none` 只在空 store 的读表示出现，**不能写**）。
- lane1 的注释说：改 F07 栈的 lane 应 poll `snapshot_v1()` 的比较 generation 并自行
  执行 checked transition。**所以写 config 文件只是“请求/提案”，不是连接结果**。
- 与 shim 的映射（提案，未实现）：
  - `ActivateConnection(我们的唯一 wired profile)` → 写 `mode=dhcp`（或由 settings
    推出的 static）→ 返回 admission；要等 lane2 消费 generation 才可能到 Activated。
  - `AddAndActivateConnection(ethernet settings)` → 同（需先校验 settings；Wi-Fi
    没有 Device.Wireless，直接 Invalid/NotSupported）。
  - `DeactivateConnection` / `Device.Disconnect` → **当前 CYXIA_NETCFG v1 没有 down/clear
    写操作**（`mode=none` 不可写）。需要 lane1 增加显式 down/clear，或由 lane2 的
    cancel/teardown API 承担。
  - profile 身份：lane1 当前没有 profile/uuid；要服务 nmrs 的 Settings.Connection
    （`GetSettings`、`GetConnectionByUuid`）还需要 lane1 扩展或 shim 自己的合成
    wired profile。未做。
- 本 lane **没有**写 `/proc/cyxia/network/config`，没有把 `ConfigProposalControl` 接到
  `main()`；目前只有 `UnavailableControl`。在 lane2 没把 proposal 变成真实状态并发布
  `StateChanged` 之前，不能把“写成功”当作 activated（见 §4.1）。

### 2.2 lane2 需要的 connect 状态机结果

| 操作 | 语义 |
|---|---|
| `request_activation(profile_id, device, specific_object) -> RequestId` | admission：排队/立刻拒绝；**accepted ≠ activated** |
| `request_add_and_activate(settings, device, specific_object) -> (ProfileId, RequestId)` | lane1 建 profile + lane2 激活的合同，建议原子/可回滚（见 §3） |
| `request_deactivation(request_id_or_active_id)` | 取消 pending 或拆 active；幂等 |
| `request_disconnect_device(device)` | 同上（Device.Disconnect 入口） |
| `activation_status(RequestId)` | `Pending | Activating | Activated | Failed(reason) | Cancelled`（或见 §2.4 的状态字段） |

约定：
- 返回是 **admission**。真正的 “activated” 只在真实网络达到后出现；绝不由
  `request_activation()==Ok` 推导。
- 需要 bounded：请求被拒时立刻给 `Busy/Failed/Invalid`；不能无限等待或把 zbus worker
  占住。shim 没有为控制调用设置额外超时（由 transport/lane2 决定）。
- lane2 需要给 shim 与 nmrs 一个可观察状态。当前 shim 只能从
  `/proc/cyxia/network` 的 `ipv4+prefix` 判 connected。要表达过渡态，建议 lane2 定义
  **`CYXIA_NET v2`**（新版本，不是改 v1 语义）在行尾追加：
  `device_state=30|40|70|100|120 active_state=1|2|4 activation=<id> reason=<u32>`；
  或提供一个独立 `activation_status` 查询。方案由 lane2 定，**当前不存在**。
- 过渡态至少要能表达：Device 30 disconnected / 40 prepare / 70 ip-config /
  100 activated / 120 failed；ActiveConnection 1 activating / 2 activated / 4 deactivated。

### 2.3 写授权（与 lane1 的接缝）

- 目前 session bus 是 uid0-only（同用户），任何同 uid0 客户端都能叫 shim 的 D-Bus 方法。
  建议 **phase 1 的 D-Bus 层沿用现状（同 uid0 信任）**，由 **lane1/kernel** 持有真正的
  写权威：kernel 只接受 shim 持有的 capability/fd/租约，不把该能力暴露在总线上；
  shim 不向 D-Bus 泄露它。
- 如果 lane1 要求更细粒度：shim 可在 `zbus` method 的
  `#[zbus(header)] hdr` 取 sender unique name，再经 org.freedesktop.DBus
  `GetConnectionUnixProcessID` 或启动时预置的 applet 名字做 allowlist，然后才调用
  `ControlClient`（把 caller 传给授权）。**这需要 lead/lane1 确定**；本轮未加。
- shim 的 trait 参数里没有 token；如果需要，`ControlClient` 的构造/transport 持有它，
  不要放进 D-Bus 参数。

## 3. AddAndActivateConnection 的原子性问题（给 lane1/lane2 的问题）

nmrs 的 “新建 Wi-Fi/wired profile 并立刻连接” 会调
`AddAndActivateConnection(settings, device, specific_object)`。它同时涉及：
1. lane1 `create_profile(settings)` → ProfileId；
2. lane2 `request_activation(ProfileId, device, specific_object)` → RequestId。

shim 现在把这件事整体交给 `ControlClient::add_and_activate_connection`（因为一个
trait 方法便于 mock / 由未来的 adapter 做原子性）。需要 lane1/lane2 决定：
- 若 `create_profile` 成功但 activation 被拒（NoWifiDevice/Busy/…），回滚删除 profile
  还是保留？建议：**拒绝/排队失败 → 删除刚建的 profile；已 admitted 的失败按 NM 惯例
  保留 profile（可重试）**，并在 reply/错误里区分；
- `ActivationReply.connection` 必须回 Settings.Connection path（AddAndActivate 的
  D-Bus 双返回值），不能缺（缺 → shim Failed）。
- 目前 applet 的 Wi-Fi 路径根本到不了这里（无 AP、无 Device.Wireless，
  nmrs 在 scan/AP 前已 NoWifiDevice）；wired 也没有 UI 入口。这个原子性问题主要是
  为将来 lane1/2 接入后的 Wi-Fi/wired 链路准备的，不宣称现在可用。

## 4. Transport（未实现；由 lane1/lane2 选）

本 lane **没有** transport；生产 `Source::new()` 永远 `UnavailableControl`。
transport 必须满足：
- 只有 shim（持有 kernel 发的 capability/fd/租约）能调用；不能是一个全局可写文件；
- 请求/回复有界（元字节级），失败可判定；admission 后立即返回，不阻塞连接过程；
- 有版本号、经 F04 版本化接口登记；F07 要求正式应用网络经受保护发现与 `0x50`
  服务子协议承载（`docs/design/v0.30.3/分册/F07_原生网络与认证隔离.md`
  “正式形态必须…0x50…Schema/权限矩阵冻结前 Proposed/关闭”），不能偷偷加新 syscall 号。
- 候选（请 lane1/2 选一个，**未实现**）：
  - `CYXIA_NETCTL v1` 虚拟文件（如 `/proc/cyxia/netctl`，0600，owner-only）：
    单行 request / 读 reply。可复用现有 netstatus 虚拟对象机制；
  - 0x50 服务子协议（discovery + op）或 kernel 特定 capability。
- 若走文件：建议新文件
  `kernel/src/desktop/user/netctl.rs`（用户面对象）+ `kernel/src/desktop/network/control.rs`
  （op 实现）。lane2 状态机建议新 `kernel/src/desktop/network/activation.rs`，并接进
  `runtime.rs` 的 `poll_turn` 驱动；lane1 config 建议新
  `kernel/src/desktop/network/config.rs` + 它自选的持久存储。**这些文件都不存在，均非本 lane 改**。
- shim 侧届时新增 `src/control_transport.rs` 实现 `ControlClient`；`main.rs` 的
  `Source::with_control()` 已经是不改 D-Bus 面的接入口。

### 4.1 状态事件（lane2 → shim → applet）

- 只把 `ActiveConnection.State`/`Device.State` 从 `/proc` 读出来还不够：nmrs
  `wait_for_connection_activation` 先读一次 state，若还是 1/2 之后就在
  `StateChanged` 信号上等待（`core/state_wait.rs:157-220`，默认连接超时）。当前 shim
  **不发** Device.StateChanged / ActiveConnection.StateChanged / PropertiesChanged
  （除 software preference 的自动 PropertiesChanged）。
- 需要 lane2 的 state + shim 的轮询/推送：例如 shim tokio task 每 250ms 读 `/proc/cyxia/network`
  v2，对比 diff 后 emit 上面几个信号。**本轮没有实现**；没有它，即使 control 成功，
  nmrs 也会等到 timeout。这是 “接线完成但不可用” 的明确前置。
- `Notify` 的 state 必须来自真实内核状态（同一 `SnapshotV1`/v2 源），不能由 accepted 生成。

## 5. 本轮 shim 侧实现（已做）

- 新增 `ports/cosmic/native-network-applet-v1/nm-shim/src/control.rs`：
  `ControlError`、`ActivationRequest`、`AddActivationRequest`、`ActivationReply`、
  `ControlClient`、`UnavailableControl` + 1 个 host test。
- `src/main.rs`：
  - `Source` 增加 `Arc<dyn ControlClient>`；`Source::new()` 用 `UnavailableControl`；
    `Source::with_control()` 为测试/mock seam；
  - 四个 D-Bus 方法按上表调用控制面；成功后只回控制面给出的 path，
    **不改** `/proc` 派生的 `Device.State`/`ActiveConnections`/`ActiveConnection.State`/IP；
  - `map_control_error` + object path 校验；stderr 记录请求 path/段数（不打印 secret settings）；
  - 新增 `control_tests` 5 个：默认全 NotSupported、mock 收到原始 path 并回传 reply、
    error 分类映射、**accepted 不伪造状态**（wired-down 下仍是 state30/无 active）、
    Denied → AccessDenied。
- 未改 kernel；未改 Cargo.toml/Cargo.lock；未新增依赖。

## 6. 未决 / 给 lead 的问题（按优先级）

1. transport 谁做、做哪种（`/proc/cyxia/netctl` 文件 vs 0x50 服务），以及谁持有写 capability。
2. lane1 何时有 profile store / GetConnectionByUuid 实现；没有它 `connect_by_uuid` 仍
   `SavedConnectionNotFound`，applet 的 VPN 路径永远到不了 ActivateConnection。
3. lane2 的激活状态如何暴露（`CYXIA_NET v2` 字段 vs 独立查询）；谁实现 shim 的
   轮询/信号；没有它成功会等 30s 超时。
4. AddAndActivate 的原子性/回滚语义（§3）。
5. D-Bus caller 写授权：同 uid0 可信任现状，还是加 applet allowlist（§2.3）。
6. 何时有 UI 入口：applet wired 行无 connect/disconnect 按钮（`app.rs:1676-1755`），
   Wi-Fi 无 AP/设备 → 即使接线正确，当前 UI 也触达不到这些方法。
7. 真实状态仍无 Wi-Fi/VPN；不得因 control 接线而宣称 Wi-Fi 可用。


## 7. 第 7 阶段：NetcfgControl 接入 `/proc/cyxia/network-config`（当前）

### 7.1 实装

- `nm-shim/src/control.rs` 新增 `NetcfgControl`（实现 `ControlClient`）：
  - 构造：`NetcfgControl::new(path, device, active_connection, connection)`；
  - `activate_connection`：device 只接受
    `/org/freedesktop/NetworkManager/Devices/1` 或 `/`（auto），
    `specific_object` 只接受 `/`，connection 须是 Settings.Connection path → 写
    `CYXIA_NETCFG v1 mode=dhcp\n`；
  - `add_and_activate_connection`：`settings.connection.type == "802-3-ethernet"`；
    若 `ipv4.method` 存在则必须 `"auto"`；否则 Invalid（Wi-Fi/manual 明确拒绝）；
    写 `mode=dhcp` 并回 `(connection path, active path)`；
  - `deactivate_connection`：仅接受我们的 `ActiveConnection/1` path → 写
    `CYXIA_NETCFG v1 mode=none\n`；
  - `disconnect_device`：device 同上 → 写 clear line。
  - 打开用 `OpenOptions::write(true)`（**不带** O_CREAT/O_TRUNC/O_APPEND：lane1 的
    virtual object 对这些 flags 返回 EACCES）；一次 `write` 写完整 canonical 行。
    错误映射：NotFound→Unavailable（config path 不存在/config feature 未建）、
    PermissionDenied→Denied（不是 ConfigAuthority::NmShim）、InvalidInput→Invalid
    （kernel parser 拒）、其它→Failed。
  - 成功仅是 “proposal accepted, generation bumped”；**不**改 Device.State /
    ActiveConnections / IP4Config。测试用 wired-down + 真 temp 文件断言 accepted 后仍
    state=30、无 active、无 IP。
- `Source::new()` 现在构造 NetcfgControl：
  `NETCFG_CONTROL_PATH="/proc/cyxia/network-config"`，`DEVICE_PATH`，`ACTIVE_PATH`，
  `WIRED_CONNECTION_PATH="/org/freedesktop/NetworkManager/Settings/1"`。
  `Source::with_control(...)` 仍为测试/mock seam（`UnavailableControl` 也可显式注入）。
- `WIRED_CONNECTION_PATH` 是占位：**没有 Settings.Connection 对象/配置 store**。当前
  `Settings.ListConnections=[]`、`GetConnectionByUuid` 仍 NotSupported；`AddAndActivate`
  回这个 path 只是为了让 D-Bus 签名完整（nmrs `connect_wired` 用 `let (_, active)` 丢弃它）。

### 7.2 小改 kernel（本 lane 做，报告）

- `kernel/src/desktop/network/config.rs`：新增 `parse_write_v1(request)`——
  精确的 `CYXIA_NETCFG v1 mode=none\n` 返回 `Ok(None)`（clear），其它走原 `parse_v1`。
  `Store::write` 改用 `parse_write_v1` 并 `cell.publish(config)`（None 也会 generation+1）。
  `mode=static`/`mode=dhcp` unchanged。新增 1 个 host test。
- `kernel/src/desktop/network/runtime.rs` `apply_pending_config`：在 `proposal.config`
  为 None（且 generation 非 0、新 generation）时调用 `service.disconnect(now_ms)`；
  这是 clear → lane2 down 的桥。没有新增字段/syscall/schema；status v1 不变（down 为
  `source=none, ipv4=none …`）。lane2 的既有 `apply_config`/`disconnect`/generation 逻辑
  未改语义。
- 未改 `netstatus.rs`、`user/linux.rs`、`user.rs`、`service.rs`、`state.rs`；仍没有
  D-Bus StateChanged/PropertiesChanged 发射或轮询任务。

### 7.3 可达性/仍未做

- applet 的 Wired 行没有 connect/disconnect 按钮（`app.rs:1676-1755`），Wi-Fi 无 AP；
  `known_vpns` 空。因此即使 control 已接，当前 applet UI 仍无法触发
  Activate/Deactivate（与 §2.9 的 UI 缺口一致）。
- 没有 Settings profile 是硬缺口：`connect_by_uuid` 先 `GetConnectionByUuid` →
  仍 NotSupported；`connect_wired`（nmrs API）会先 `ListConnections` 再 AddAndActivate，
  但 applet 不调用它。系统级 other clients 可用 `ActivateConnection` 直接拿 path 测试。
- `AddAndActivateConnection` 成功时返回的 connection path 没有对象在服务（§7.1）。
- 成功后 nmrs 的 `wait_for_connection_activation` 要 StateChanged（或 state 已 2）；
  shim 仍不发任何 state 信号（只有 properties 的自动 PropertiesChanged）。所以从 down
  发起激活，nmrs 要等 30s 超时，除非另加轮询/信号（下一阶段）。
- 未做 QEMU/guest 验证（本阶段 host only）；未 build 镜像。

## 8. 第 8 阶段：Settings.Connection wired profile + 轮询/StateChanged

- 新增 `WiredConnectionIface`，object path
  `/org/freedesktop/NetworkManager/Settings/1`（= `WIRED_CONNECTION_PATH`）：
  `GetSettings` → 合成 wired 802-3-ethernet settings：`connection{id=cyxia-wired,
  uuid=CONNECTION_UUID, type="802-3-ethernet", autoconnect=true}`、`802-3-ethernet{}`、
  `ipv4.method="auto"`、`ipv6.method="auto"`。属性 `Unsaved=false`, `Filename=""`,
  `Flags=0`；`Update/UpdateUnsaved/Delete` 仍 NotSupported；声明 `Updated/Removed`。
  这是**固定合成本地 profile**（非持久，不是 connected 声明）；nmrs decode_saved 的必需
  connection.uuid/id/type 都在。
- `Settings.ListConnections` / `Connections` 现在返回 `[WIRED_CONNECTION_PATH]`；
  `GetConnectionByUuid(CONNECTION_UUID)` → 该 path（未知 uuid → UnknownObject）。
  `ReloadConnections` 仍 NotSupported。`ActiveConnection.Connection` 也改为该 path，
  nmrs 用 GetSettings 得到 connection.type=802-3-ethernet → 仍分类 Wired。
- **activating hint**：`Source.activation: AtomicBool`。ControlClient accepted activation
  后置 true；/proc 报 connected 或 dhcp=failed、或收到 clear 并成功时清 false（清 hint
  由 poll tick 的 `settle_activation` 做）。`ActiveConnection.State`：仅当
  `/proc` ipv4+prefix → 2；否则 pending 或 `dhcp=pending` → 1；否则 4。
  `ActiveConnection.Devices` 在 state 1/2 给 [Device]；`Ip4Config` 仍只在 2 时非 "/"。
  **`NM.ActiveConnections` 列表仍只在 connected（2）时含 AC**：applet 的 Wired
  `ActiveConnectionInfo` 没有 state 字段会无条件显示 "connected" 文案，所以 pending 时
  不能列入 ActiveConnections。ActivateConnection 返回的 AC path 单独以 state=1 可读，
  nmrs wait 用该 path 读 state 并等信号。
- **polling/信号**：main build 后 spawn `state_signal_loop`（tokio interval 250ms）。
  `observe(Source)` 只看 /proc state + pending hint：`device_present`、`device_state`
  (connected?100:30)、`active_state`、`active_connections`。差异发：
  `NM.DeviceAdded/DeviceRemoved`；`Device.StateChanged(new,old,1)` + State 的
  PropertiesChanged；`Connection.Active.StateChanged(new, reason=1)` + State 的
  PropertiesChanged；`NM.ActiveConnections` PropertiesChanged（zbus 自动 helper）。
  所有数值来自 observe；不发 connected 否则。
- host tests **34 passed**（新增 wired_profile_tests 6：profile/uuid、GetSettings 字段、
  pending=1 不列入 ActiveConnections、dhcp pending/failed、30→100 diff、4→1→2 + settle）。
- UI 可达性：applet Wired 行仍无 on_press/no connect/disconnect（app.rs:1676-1755），
  ethernet saved profile 不进 known_wifi/known_vpns → UI 仍不可达。直接 nmrs API
  `connect_by_uuid(CONNECTION_UUID)` / `connect_wired` 现在可走 ActivateConnection 并
  等 StateChanged（pending=1→connected=2）。Wi-Fi/VPN 未动，绝无 fake。
- Still gaps: no WiFi/VPN; AddAndActivate reply 的 connection path 现在真有对象；
  polling 依赖 host clock; 未 QEMU。

## 9. 第 9 阶段：QEMU e2e 已验证（2026-12-23）

`os-network-nmshim-v2`（shim ELF `a90bc3ce…` + probe `01a0c02f…`）在 QEMU `--net user
--direct` 中跑 `tools/os_cosmic_nmshim_probe.py`：**PASS**（`nmshim-session-v5`，
exit 0，probe exit 0，normal_session=false 即未起 cosmic-session，但 dbus-daemon +
cyxia-nm-shim 已起）。实时证据：Settings ListConnections=1/GetConnectionByUuid→
`/Settings/1`；nmrs `disconnect_by_uuid` → down (`ipv4=none source=none`)；
nmrs `connect_by_uuid` OK 32ms → `10.0.2.15/24 gw 10.0.2.2 source=dhcp dhcp=assigned`
+ Device.State=100；再 `disconnect_by_uuid` → down + Device.State=30。独立 zbus 订阅
收到 Device.StateChanged `30←100`, `100←30`, `30←100` 与 ActiveConnection.StateChanged
state 4, 2, 4（没有观测到 1）。注意 connect 32ms 内已 state=2，因此不是“nmrs 阻塞在
wait 中被 signal 唤醒”的证明；只证明信号确实送达订阅者。`StateChanged=1` 未记录。
全 cosmic-session 模式因 session process ledger 无空位，nmshim-probe 启动报
`ELF start failed: Nomem`（不是功能失败）；`--direct` 才可加载。applet UI 仍未验证
（wired 行无 connect/disconnect）。详见
`docs/implementation/v0303-cosmic-nmshim-e2e-20261223.md` §2–3。
