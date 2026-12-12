# V0.30.3 应用网络 Slice 1 实施台账（候选，G1-pending）

**候选实现已完成全分支独立代码评审和 AArch64 stock QEMU 功能验收，固定 12 项全部通过。** G0 为 REVIEW_PENDING，G1 为 NOT_READY，G4 为 NOT_RUN。

- 计划：`docs/superpowers/plans/2026-12-07-v0303-app-net-slice1.md`
- 规格：`docs/design/v0.30.3/01_功能设计/F07_原生网络与认证隔离.md`（§2.4/§2.4.1/§2.4.2，REF-A53-QEMU-4）；`docs/design/v0.30.3/04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md` §10.2/§10.3/LA-T14
- 分支：`work/v0303-app-net-slice1-01`（自 `f5c88d21`），跟踪 `github/work/v0303-app-net-slice1-01`

## 1. 交付物与提交

| 任务 | 提交 | 内容 |
|---|---|---|
| 计划/预检 | `65096296` `d2f87c99` `7ca6892e` | 实施计划、预检裁定 P1–P3、P7 |
| T1 | `27eea5ed` | `cyxia-net-transport::tcp_set`：有界 16 槽 `TcpSet`（调用方持有缓冲），静态/DHCPv4 地址源 |
| T2 | `93e86615` | `cyxia-kernel-core::security::network::profile`：`NetworkProfile` 64B 候选线格式（魔数 `CYXNP01C`） |
| T3 | `696befdb` | `cyxia-posix::inet`：owner 作用域 AF_INET/SOCK_STREAM 语义，不支持项真实失败 |
| T6 | `f10f089b` `b7cece5e` | `tools/net_profile.py` 宿主配置工具；`tools/shell.py --net {none,user}` 启动器 NIC 选项（MAC 修正见 P15） |
| T5 | `fc36b851` | `user/net`（`cyxia-net-user`）：SVC 0x46 客户端库 + `netconfig` EL0 程序 |
| T4 | `34f2d081` | 内核 opt-in `v0303-app-net`：`production/net_app*.rs`、`sec_n_broker/app_guest.rs`、构建期 profile 暂存、证据字 200..207 |
| T7 | `964e6c13` | `tools/verify_app_net.py` stock QEMU 功能验收 |
| T8 | `c3424f20` | 原实施台账及 P8–P26 裁定 |
| 合并前复核 | `35ebaba1` | 修复 TCP 生命周期与配额，验证 EL0 被动打开，固定验收分母 |

## 2. §10.2（LA64-NET-v1）契约映射

| 契约 | 状态 | 依据 |
|---|---|---|
| 1 TCP 全动作（socket/bind/listen/connect/accept/send/recv/shutdown/close） | ✅ 候选 | 断言 2 覆盖主动连接和半关闭。断言 12 覆盖显式绑定、监听、两次接受、反向传输、双方 EOF 和关闭 |
| 2 通用 UDP / 应用 DNS 解析 | NOT_BUILT → Slice 2 | `SOCK_DGRAM` 真实失败 `EPROTONOSUPPORT`；未启用 smoltcp `socket-udp` |
| 3 复用原生栈、分别计账 | ✅ 候选 | 同一 smoltcp/VirtIO 驱动，独立 `TcpSet` 实例与独立证据字块 200..207 |
| 4 应用 TLS / Web PKI | NOT_BUILT → Slice 2 | EL1 保持 soft-float，未引入 rustls/ring/NEON |
| 5 不绕过原生认证 | ✅ | 原生 SEC-N 认证端点、身份与认证规则未改；app-net 镜像不运行 Echo 端点（网卡一次性认领，P20），两者不共存于同一 boot |
| 6 不支持项真实失败 | ✅ | `AF_INET6`→`EAFNOSUPPORT`(97)、`SOCK_DGRAM`→`EPROTONOSUPPORT`(93)（T7 断言 5） |

## 3. 协议子集差异登记（候选差异，单列）

- F07 冻结子集：Ethernet/ARP/IPv4（无分片无选项）/TCP，MTU 1500，软件校验和。
- 本切片按用户 2026-12-07 明确要求加入 **DHCPv4 客户端**：仅 UDP 67/68，经 smoltcp `socket-dhcpv4` 独立分发；**未启用通用 UDP socket**。
- 登记为**设计差异候选**：SecurityProfile 冻结 pending、G1 未冻结。DHCP 获得的 DNS 服务器只记录（`Dhcp::dns_servers`），不使用（应用 DNS 解析属 Slice 2）。
- feature 闭包：`dhcpv4` 只由 `v0303-app-net` 启用。`cargo tree -e features -i smoltcp` 显示 `v020-production-diagnostic` 和 `v020-production-resident-net` 配置中 dhcp 特性数为 0，原生 SEC-N 认证端点的协议子集不变。默认构建 `cargo tree -p cyxia-kernel --target aarch64-unknown-none-softfloat -i cyxia-net-transport` → "did not match any packages"。

## 4. 实际分配与取值

- **SVC 号：0x46**（裁定 P17）。0x43 已用于 SEC-N broker，0x44 已用于 signer mailbox（`sec_n_broker/signer.rs`）和 domain tasks，0x45 已用于 prototype-memory 客户端和 domain tasks。
- **broker wire**（候选，P18）：原生寄存器 ABI（`user/shared/calls.rs` 约定），x8=op、x0=fd、x1/x2=参数、x3=载荷长度（≤8192）、x4=保留且必须为 0；返回 x0=非负值或 `-errno`。
  - op 编号：1 socket、2 bind、3 listen、4 connect、5 accept、6 send、7 recv、8 shutdown、9 close、10 getconfig，另有 0x20 LOG 和 0x21 EXIT。
  - 批量字节经 4 页 broker 页传递：载荷在偏移 0，内核暂存命令在偏移 12288。
  - 严格解码：未知 op、保留字非零、fd 超过 32 位或长度超限时返回 EINVAL，且不创建任何对象。
- **能力**（P23）：沿用 `BootIdentity::FIXTURE` 同一权威下的每次运行夹具标志，授权运行的 owner 为 1。未授权运行除 LOG/EXIT 外一律返回 EPERM，不创建任何对象，并计入字 204。本切片没有新增权威，也不是生产部署声明。
- **证据字 200..207**（P21，≥184 的首个空闲 8 字块，已逐 cfg 核对）：

  | 字 | 含义 |
  |---|---|
  | 200 | 已启动 |
  | 201 | profile 被拒 |
  | 202 | active 峰值 |
  | 203 | egress 拒绝 |
  | 204 | 未授权拒绝 |
  | 205 | 显式关闭或 owner 退出时交还给传输层的占用槽次数。物理槽在 TCP 退役后释放 |
  | 206 | dhcp_state（0 不适用、1 pending、2 assigned、3 failed） |
  | 207 | 配额拒绝 |

  DHCP 重试耗尽以 `dhcp_state==3` 表示：Failed 状态只能由有界期限到期进入。另外，W11 字 138..142 记为设备=1、Echo 相关字=0（P24）。
- **NetworkProfile**：候选，G1-pending，魔数 `CYXNP01C`，64B，含 `address_mode`（0 static，1 dhcp）。
  - 构建期只做尺寸校验，来源为环境变量 `CYXIA_NET_PROFILE_FILE`（绝对路径，恰好 64B）。
  - 运行期由 `NetworkProfile::parse` 校验魔数、保留字、边界和 egress。
  - 解析失败则不启动工作者，boot 继续，并记入字 201。
- `TcpSet` 有 16 个物理槽，每槽预留 Rx/Tx 各 16 KiB，实际提供给 TCP 的每方向缓冲长度取 `conn_buffer_bytes`。`active_limit` 范围为 1..16，`pending_limit` 为 0..4，`InetSockets` 最多容纳 32 个描述符。关闭中的传输继续占相应额度，TIME_WAIT 保留物理槽和端口。`source_limit` 是 F07 D12 来源表上界（1..32），本应用诊断镜像占用 0 个 D12 表项。
- **DHCP 预算**：
  - 获取期限 `DHCP_ACQUIRE_DEADLINE_MS=60_000`，从启动或丢失已分配租约时起算。反复收到无效租约共用同一期限，到期后移除 DHCP socket 并进入 Failed。
  - 租约上限 `DHCP_MAX_LEASE_SECS=300`。
  - RetryConfig：discover 10 s；request 5 s，重试 3 次；renew 60–120 s。
  - 不可用租约（未通过 `NetConfig::checked`）不会应用，客户端随即复位。
  - Deconfigured 时中止所有流，此后新连接返回 `ENETUNREACH`（101，posix 新增，P22）。
- **轮询**：CPU0 在业务 CPU 停止后单线程轮询，IRQ 保持屏蔽。所有循环都有界：
  - 每命令最多 60 000 次 SVC，每次 EAGAIN 节流 1 ms；
  - DHCP 等待最多 75 000 个 1 ms 回合；
  - 收尾 500 个回合。

## 5. stock QEMU 功能证据（Task 7）

独立评审核对了最初的 11 项证据（`run-20261207T133948`）。下表来自修订后的 `35ebaba1`，使用 QEMU 10.2.2、`virt-10.2`、4×Cortex-A53 和 1024 MiB 内存。复跑命令为 `python3 tools/verify_app_net.py`。本机原始串口、证据页、QEMU 参数、构建输入及 ELF 保存在 `artifacts/v0303-app-net-slice1/run-20261207T135924-vi75ml9p/`。版本库中的报告记录各场景的 SHA-256、来宾退出码判据、证据字和宿主收发字节。[本次验收报告](v0303-app-net-slice1-acceptance.json)

| # | 断言 | 结果 |
|---|---|---|
| 1 | `netconfig show` 与构建时装入的静态 profile 一致 | PASS |
| 2 | 宿主对端 TCP echo，shutdown_write 后对端读尽，close | PASS |
| 3 | 未授权 SVC 0x46 被拒，计数（字 204=2），无对象 | PASS |
| 4 | 超 active 配额有界拒绝（字 207=1，峰值=2），既有流继续 | PASS |
| 5 | AF_INET6 / SOCK_DGRAM 真实失败码 | PASS |
| 6 | 尺寸错误的 profile 导致构建失败 | PASS |
| 7 | 非 egress 目标被 EACCES 拒绝并计数（字 203=1） | PASS |
| 8 | 魔数损坏：boot 继续、工作者不启动、字 201=1 | PASS |
| 9 | DHCP：先 pending，再 assigned（10.0.2.15/24，网关 10.0.2.2），随后 echo 通过 | PASS |
| 10 | 无 DHCP 服务器：约 60.7 s 后 failed，connect 返回 101，boot 完成 | PASS |
| 11 | 静态模式的来宾命令按预期退出，设备复位完成 | PASS |
| 12 | EL0 显式 bind/listen 同一端口，两次 accept，宿主与来宾完成收发、半关闭和 EOF | PASS |

静态测试启用 `v0303-app-net-passive-probe`。QEMU 只在宿主回环地址分配临时转发端口。来宾确认空队列返回 `EAGAIN` 后通知宿主，两次连接各发送 37 B 和 83 B 随机内容。来宾读到 EOF 才反转并回传字节，第二次在回传前关闭监听描述符。宿主逐字节核对两次响应并读到 EOF。此轮每方向 TCP 缓冲为 64 B，字 205 为 6。

## 6. NOT_RUN / NOT_BUILT 登记

- 时延、PMU、IRQ-off 实测：NOT_RUN，需要 pinned QEMU（`tools/qemu/` 补丁）。
- LA-T14 完整组：NOT_RUN。
- G1 冻结、SecurityProfile 冻结：NOT_RUN（本切片为候选差异）。
- §10.3 完成条件（curl/git/nginx）：NOT_RUN。
- 真实网络 DHCP 服务器互操作：NOT_RUN（只验证了 QEMU user-net 内置服务器，以及无服务器的负向场景）。
- 通用 UDP、应用 DNS、应用 TLS：NOT_BUILT（Slice 2）。

## 7. 裁定

预检裁定 P1–P7 记录在计划文件中（提交 `d2f87c99`、`7ca6892e`）。实施期裁定 P8–P26 原文见下，每条的格式为“裁定 — 理由 — 若错的代价”。

- Task 1: Ruling P8: TcpSet::new gains `link: Link { mac, random_seed }` (after port) — plan's NetConfig/AddressSource carry no MAC or seed, smoltcp Interface needs both — if wrong: one argument reshuffle in T4.
- Task 1: Ruling P9: storage is `&'a mut [SocketStorage<'a>]` checked `len == N + 1` at runtime (else Error::Configuration) — `[T; N + 1]` with generic N needs unstable generic_const_exprs — if wrong: none on stable.
- Task 1: Ruling P10: DHCP constants DHCP_ACQUIRE_DEADLINE_MS=60_000 (deadline from start or from each Deconfigured; Failed removes the dhcp socket, never revives), DHCP_MAX_LEASE_SECS=300, RetryConfig discover 10s / request 5s×3 / renew 60–120s; unusable lease (fails NetConfig::checked) is never applied and the client is reset; Deconfigured aborts every stream bound to the lost address — fail-closed per Global Constraints — if wrong: tune constants only.
- Task 1: Ruling P11: added Error::Busy (claim of an occupied slot) and graceful close (FIN, slot freed when socket reaches Closed/TimeWait) instead of immediate RST — close must not drop queued bytes; "精确一次回收" holds via Use::Draining — if wrong: slots free later than an RST close would.
- Task 2: Ruling P12: parse also rejects config_epoch=0, active/source/buffer=0 (Capacity) and half-zero egress (ip xor port zero → Invalid); added egress_allows() exact-match helper for T4 — fail-closed completion of the plan's 'ip 非法' rule — if wrong: relax checks only.
- Task 3: Ruling P13: InetSockets surface adds bind(port) before listen (POSIX order; backend listen takes the bound port), accept→Mfile without consuming the backend conn when the table is full, connect on Connected→Isconn, unknown socket type→Inval, MAX_INET_ENDPOINTS=32 clamp, slot generations retire (never wrap) — completes the plan's semantics — if wrong: surface tweaks in T4 only.
- Task 6: Ruling P14: shell.py gets a pure nic_args(net) helper (tested without starting QEMU) and adds virtio-mmio.force-legacy=false once when a NIC is attached (repo's virtio-net launch convention); net_profile.py adds optional --epoch/--active/--pending/--sources/--buffer (default = reference) — plan fixed only the reference CLI — if wrong: none (defaults unchanged).
- Task 4: Ruling P15: launcher NIC_MAC changed to 52:54:00:12:34:56 — BatchedNet::initialize_native rejects any MAC but net_device::NATIVE_MAC, so the Task 6 value 02:00:00:00:00:01 could never attach — test_net_profile nic test RED→GREEN, commit b7cece5e — if wrong: none (other tools already use this MAC for native boots).
- Task 5: Ruling P16: Task 5 lands before the Task 4 commit — the app-net kernel embeds the guest ELF with include_bytes, so the guest must build first for Task 4's compile check — if wrong: none (ordering only).
- Task 5: Ruling P17: broker SVC is 0x46, not 0x44 — 0x44 is the signer mailbox terminal (sec_n_broker/signer.rs) and a domain-task SVC, 0x45 the prototype-memory client/domain tasks; 0x46 has no use in kernel/src, user or crates — if wrong: renumber one constant on each side.
- Task 5: Ruling P18: wire is the native register ABI (user/shared/calls.rs: x8=op, x0..x4 args, x0 = i64 status/-errno) with bulk bytes through the 4-page broker page (payload @0, ≤8192; command block @12288); added OP_LOG/OP_EXIT and a kernel-staged Command so the kernel can run the one guest image per scenario — plan named only ops 1..10 — if wrong: guest/kernel wire tweak only.
- Task 5: Ruling P19: one EL0 image `netconfig` carries show/set plus the T7 fixture probes (echo/domain/egress/quota/unauthorized) selected by the staged command — the loader seals one image into the single GUEST address space; two images would need a second pinned space — if wrong: split the probes into a second bin with its own address space.
- Task 4: Ruling P20: the app-net image replaces net::serve (production/net.rs not compiled under v0303-app-net) and GUEST_ELF embeds netconfig instead of local-echo — net_device::with_device is one-shot (CLAIMED), so Echo and app-net cannot share a boot; the Echo relay helpers in sec_n_broker get a feature-gated allow(dead_code) — if wrong: a combined image needs a shared device owner (next slice).
- Task 4: Ruling P21: evidence words 200..207 = [started, profile_rejected, active_peak, egress_denials, unauthorized, reclaims, dhcp_state(0 n/a/1 pending/2 assigned/3 failed), quota_denials]; DHCP retry exhaustion is dhcp_state==3 (Failed is only reached by the bounded deadline) — plan listed "DHCP 重试耗尽计数" as its own word — if wrong: split one word.
- Task 4: Ruling P22: added posix Errno::Netunreach=101 (no-address connect/listen) — the plan's "NoAddress 对应错误码" had no posix value — test network_unreachable_uses_the_linux_errno RED→GREEN — if wrong: remap one variant.
- Task 4: Ruling P23: the capability is the per-run fixture flag under BootIdentity::FIXTURE's epoch (owner 1 authorized; the unauthorized run gets EPERM for every op except LOG/EXIT, creates nothing, counted in word 204) — no new authority, as P2 requires — if wrong: bind to a signed task identity in a later slice.
- Task 4: Ruling P24: the app-net run also accounts device custody (terminal_custody → V0303_APP_NET_RESET_CUSTODY) and writes W11 words 138..142 as device=1, Echo words 0 — keeps net.rs's reset/custody discipline and the W11 seal honest — if wrong: none.
- Task 7: Ruling P25: acceptance profiles use --active 2 (quota probe opens 2 streams, the 3rd is refused) instead of the reference 16 — keeps the over-quota proof bounded against one host peer; the 1..=16 profile bound itself is unit-tested in Task 2 — if wrong: rerun with --active 16 (17 host connections).
- Task 7: Ruling P26: assertion 10's isolated netdev is `-netdev socket,id=n0,listen=127.0.0.1:<free port>` with no peer (no DHCP server on the wire) — the plan named "-netdev socket 无对端" — if wrong: none.

## 8. 合并前独立评审

一名未改写代码的评审代理通读了 `f5c88d21..c3424f20` 的 12 个提交、39 个文件。另两名评审分别核对了传输与资源生命周期，以及配置、构建和 EL0 接口。首位评审复核了后续修订和四次启动的原始证据，在本候选切片范围内未发现仍阻塞合并的 P1/P2。

| 原问题 | 修订与复核 |
|---|---|
| 显式绑定后无法监听，主动连接可能丢失所绑定的源端口 | `listen_bound` 使用已绑定的描述符，原有 `listen(fd, port)` 便利接口继续可用。端口预留阻止冲突，握手完成才报告连接成功。宿主回归和 QEMU 断言 12 覆盖实际路径。 |
| 配置的缓冲长度、关闭中连接和待发送复位的监听槽未按实际状态计费 | TCP 收发队列按配置限长，待发送数据、FIN 和 RST 保留额度。TIME_WAIT 保留物理槽和四元组。宿主测试在发送受阻时关闭监听器，验证配额拒绝和恢复后的两次接受。 |
| 失效租约可反复延长 DHCP 获取期限，TCP 复位可被读取为正常 EOF | 重试共享获取期限，只有失去已分配的租约才启动新期限。接收路径区分 `EAGAIN`、有序 FIN 和 `ECONNRESET`。设备轮询出错仍可执行关闭。 |
| 自定义 Cargo 目录可能选到旧 ELF，跳过场景也可得到整组 PASS | 验收从 Cargo 读取输出目录并绑定实际 guest ELF 和 profile，检查每个内核包含相应字节。判定器逐场景核对命令退出、宿主对端和证据页，12 个编号各需出现一次。跳过无 DHCP 服务器场景时为 PARTIAL，退出码 2。 |

在空 Cargo 目标目录中重新构建并运行了全部 QEMU 场景。四个相关 Rust 包的宿主回归共通过 1,371 项，0 项失败，1 项按仓库设置忽略（导出冷启动测试输入）。Python 配置及判定器测试通过 12 项。默认 AArch64 内核完成 `cargo check`。普通诊断和 resident-net 两种配置均只启用 TCP，应用网络配置另启用 DHCPv4 专用支持。

```sh
cargo test --locked -p cyxia-kernel-core -p cyxia-posix -p cyxia-net-transport -p cyxia-net-user --features cyxia-posix/inet-sockets,cyxia-net-transport/dhcpv4
python3 -m unittest discover -s tools -p test_net_profile.py
python3 -m unittest discover -s tools -p test_verify_app_net.py
python3 tools/verify_app_net.py
```
