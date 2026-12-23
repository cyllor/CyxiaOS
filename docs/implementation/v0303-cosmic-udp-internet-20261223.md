# Lane 3（第 6 阶段）— UDP 外网 DNS egress 最小路径

工作树 `work-cosmic-network-write-v1`，HEAD `345b8dbc` + 未提交改动。**未 commit/push，QEMU NOT_RUN**。
上轮 loopback 报告：`udp-loopback-lane3-report.md`。本轮只扩展受信 UDP 外网 egress。

## 1. 授权与目标策略

- `NativeNetAuthority::InternetDatagram`（`kernel/src/desktop/network/service.rs:26`）是新的
  DNS-only internet datagram 权限；只有 trusted immutable-image 入口名 `net-web-probe`
  可在 `user.rs` 获得这些权限。lead 协调后 lane2 增加 `InternetClient` 超集并在
  `user.rs:1894` 把 `net-web-probe` 映射为 `InternetClient`；UDP 路径对两者等价接受。
- `Service::send_to` 把 authority 投影为 `DatagramScope`：
  - `LoopbackDatagram` → `LoopbackOnly`（仅 `127.0.0.1`，不变）
  - `InternetDatagram | InternetClient` → `InternetDns`
  - 其他（None / LoopbackProbe / SshServer）→ 无 scope → `EACCES`。
- `DatagramScope::InternetDns` 目标校验（`crates/net-transport/src/tcp_set.rs:949`）：
  **仅 port 53**，且目标 IP 必须是 **DHCP lease 提供的 DNS server**（`TcpSet::dns_servers()`）
  或固定的 **QEMU resolver `10.0.2.3`**（`QEMU_DNS_SERVER`，:933，用于 static `--net user`）。
  `0.0.0.0`、广播/组播、非 53 端口、8.8.8.8 等其他地址一律 `EACCES`。不把此 authority
  放宽成任意 UDP 外网。
- `Service::datagram_socket` 接受 `LoopbackDatagram | InternetDatagram | InternetClient`；
  `socket`（TCP）仍只接受原有角色 + lane2 的 `InternetClient`；普通进程 authority=None
  → EACCES。link down → `ENETUNREACH`；link up 但尚未 `acquired`（DHCP 无租约）时
  `udp_send_to` 的 `Error::NoAddress` 映射 `ENETUNREACH`。
- `LoopbackDatagram` 仍只到 127.0.0.1；其它 schema/authority 不扩大。

## 2. source port 绑定 / 隐式分配

- `Service::bind` 允许 InternetDatagram/InternetClient(DGRAM) **仅 port==0**：
  `InetSockets` 在 49152.. 选临时端口并原子占用；禁止固定源端口（避免占用 53/68 等）。
  `InetSockets` 原有 TCP/UDP `port_in_use` 与 entry bound 冲突检查照旧。
- `InetSockets::send_to`（`crates/posix/src/inet.rs:390`）对尚未 bind 的 SOCK_DGRAM
  **自动 bind `0.0.0.0:0` 到临时端口**后再发。DNS 客户端可 `socket(DGRAM)` 后直接
  sendto；显式 `bind(0)` 也支持。host 测试 `datagram_send_to_auto_binds_an_ephemeral_port`。
- 重试/poll：`InetSockets` 的 `poll_nonconsuming/wake_mask/so_error` 已覆盖 datagram
  并把 `TcpSet::udp_readiness` 接到既有 epoll readiness；UDP 响应通过同一 SocketSet
  poll。发送的 `EAGAIN` 用现有 `socket_wait`（Retry）路径；未新增专门定时器。
  如 DNS 采用多次 send/recv，需要 caller 自己的超时循环（dns.rs 已定义策略，不在此处）。

## 3. Feature 接通（不只在 openssh-server 后）

- `kernel/Cargo.toml:87`:
  `v0303-cosmic-net-internet = ["v0303-cosmic-net-state", "ported", "cyxia-net-transport/udp"]`
  - 不含 `openssh-server`，不强制 `v0303-cosmic-net-dhcp` / `v0303-cosmic-net-config`；
    三者可同时启用（已分别编译通过）。
  - 为什么加 `ported`：x86 的 `mod inet` 和 `user/linux.rs` 由现有 `ported` cfg 门控，
    而 AF_INET syscall handler（linux_inet.rs）依赖其 `socket_wait`/`queue_signal`；不加
    `ported` 则 F0303x 模块根本没有编译，internet feature 无法提供 syscall。
- 将以下原有 `feature="openssh-server"` 条件改为
  `any(feature="openssh-server", feature="v0303-cosmic-net-internet")` 的**最小集合**：
  `user.rs`（linux_inet mod、network_authority 字段/初始化/reset/信赖赋值、inet::turn）、
  `user/inet.rs`（全部 inet hooks）、`user/linux.rs`（read/write/inet syscall 三处）、
  `user/process_lifecycle.rs`（fork/exec authority 清理）、`network/backend.rs`（UDP 字段/
  方法）、`network/runtime.rs`（UDP 静态 buffers 和初始化）。未改 SSH 专属行为之外的
  逻辑；internet feature 不会创建 SshServer/其他权限。
- `kernel/src/runtime/os.rs:252`：x86 主循环仅 dhcp/config 时的 `poll_turn` 加入
  internet；`:195` 的 `ip_sockets=SLOTS` 也报告该 feature（只是容量，权限仍由
  `NativeNetAuthority` gate）；state-only（无 internet）仍 ip_sockets=0。
- `tools/os_x86.py:47` 加入 `NETWORK_INTERNET_FEATURE` 到 `OS_FEATURES`，可被
  `os_x86.py --feature v0303-cosmic-net-internet` 接受。未改 build_features.json/
  design manifest（需其他 lane/lead 按需同步）。
- 与 lane1/lane2 同改的共享文件按“重读→只批最小 hunk→重编译”处理；未回退 config/DNS/
  WebPKI 改动。

## 4. 已运行验证（全 PASS；无 QEMU）

- `cargo test -p cyxia-net-transport --features udp --test udp_contract` → **3 passed**。
  新 `loopback_authority_cannot_reach_external_and_internet_scope_is_dns_only`：
  LoopbackOnly 拒绝 10.0.2.3/8.8.8.8，InternetDns 允许 10.0.2.3:53，拒绝 port54/8.8.8.8/
  0.0.0.0，None scope 拒绝。
- `cargo test -p cyxia-net-transport --features udp --lib` → **54 passed**。
- `cargo test -p cyxia-net-transport --features udp,dhcpv4 --lib dhcp_resolver_list_extends_internet_datagram_scope`
  → **1 passed**：DHCP dns list (10.0.2.4) 加入允许，port54/LoopbackOnly 拒绝。
- `cargo test -p cyxia-posix --lib --features inet-sockets` → **403 passed**（含 14 个 inet
  test 与新的隐式 ephemeral bind test）。
- `python3 -m unittest test_os_x86`（tools 下）→ **21 tests OK**。
- x86 kernel check（`--target x86_64-unknown-none --no-default-features`，CYXIA_SYSROOT 指向
  既有 sysroot，CARGO_TARGET_DIR 在 VirtualHost）：
  - `os-runtime,v0303-cosmic-net-internet` PASS
  - `os-runtime,v0303-cosmic-net-internet,v0303-cosmic-net-dhcp` PASS
  - `os-runtime,v0303-cosmic-net-internet,v0303-cosmic-net-dhcp,v0303-cosmic-net-config` PASS
  - `os-runtime,v0303-cosmic-net-state` PASS
  - `os-runtime,ported,openssh-server` PASS
- `git diff --check` clean。此基础上 lane2 InternetClient 合并后再次跑过上述检查。

## 5. QEMU 验证点（NOT_RUN；无镜像构建/无 probe ELF）

在 opt-in x86 镜像 `os-runtime + v0303-cosmic-net-internet`（可加 dhcp）里，由 trusted
image 名 `net-web-probe` 获 `InternetClient`（或明确测试 `InternetDatagram`）。脚本：

1. 正向：`socket(AF_INET,SOCK_DGRAM,0)` →（可选 bind(0.0.0.0:0)）→ `sendto(10.0.2.3,53,...)`
   应成功，UDP 源端口为自动 49152..；串口记录唯一试验 DNS query 和响应；`poll` 能报
   POLLIN 并 recvfrom 得到源 10.0.2.3:53 的 UDP 包（DNS 解析器另验，不在本 lane）。
   DHCP profile 下，若 lease 的 `dns_servers()` 给出其它 resolver，同样允许该地址:53。
2. 负向普通进程：authority=None 调 `socket(AF_INET,SOCK_DGRAM,0)` → **-EACCES 13**。
3. 负向范围：`LoopbackDatagram` sendto 10.0.2.3:53 → EACCES；InternetDatagram/InternetClient
   sendto 8.8.8.8:53、10.0.2.3:54、广播、multicast → EACCES。
4. 负向状态：link disconnect 后 datagram_socket → **-ENETUNREACH 101**；link up 而 DHCP
   未取得地址时 sendto → -ENETUNREACH 101。以上为执行时判据；当前 NOT_RUN。

## 6. 未决/限制

- 未 QEMU/未 build image；`net-web-probe` 的 ELF fixture 仍不存在（只是 trusted name）。
- 仅 DNS 端口 53 + DHCP/QEMU resolver 白名单；无普通外网 UDP、无 DNS over TCP、
  无 UDP connect/sendmsg/recvmsg/multicast/IPv6/raw。
- 未把这些 feature 变化同步到 docs design manifest/build_features.json；未新增独立
  文档契约。
- `InetSockets` recv_from 对 DGRAM 不按 remote filter（UDP socket 未 connect）；上层 DNS
  ID/question 校验负责筛选应答（dns.rs 已有）；发送目标本身被严格限制。
- `InternetClient` 为 lane2 的 TCP+UDP 超集，是唯一同时有 TCP/UDP 的文件；我们的 UDP
  只检查 authority → `InternetDns`，TCP 仍由 lane2 的既有规则控制。
