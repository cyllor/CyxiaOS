# Lane 3 — UDP AF_INET/SOCK_DGRAM 最小 datapath（候选，host + 编译验证）

日期：2026-12-23。工作树 `work-cosmic-network-write-v1`，起点 `345b8dbc`。未 commit/push。
本报告只讨论 lane 3；工作树中同时存在 lane1 config/auth、DNS、nm-shim 等未提交改动，未回退它们。

## 1. 最小可行切片（已落）

选择 **显式授权、仅 loopback 的诊断 datagram**，不接 DNS/TLS：

- smoltcp 增加 opt-in `udp` feature → `smoltcp/socket-udp`。基础 `smoltcp`/`tls` 闭包不含 UDP。
  只在现有 `openssh-server`（x86 AF_INET syscall 已有编译门）Cargo feature 内追加
  `cyxia-net-transport/udp`；不用该 feature 的 state-only image 不编译 UDP syscall、不增加
  `ip_sockets`（仍为 `SLOTS=16`）。
- 授权：新增 `NativeNetAuthority::LoopbackDatagram`。只由可信 immutable-image 入口名
  **`udp-loopback-probe`** 获得（`kernel/src/desktop/user.rs:1893`）。
  `Service::datagram_socket` 仅接受该 authority 与 owner!=0；普通进程 authority=None
  → `EACCES`。`Service::socket`（TCP）显式拒绝 LoopbackDatagram；`connect` 的
  LoopbackProbe 规则未放宽。LoopbackDatagram 只允许 bind/发送到 `127.0.0.1`。
  `fork` 不继承 LoopbackDatagram 的新 socket 创建权（沿用 lifecycle 的 None 重置），
  OFD 继承仍按 owner 授权语义。
- 地址/端口/队列边界：
  - 地址只有 127.0.0.1；`send_to` 拒绝非 loopback、广播/组播（无多播）、port 0；link down
    时 `datagram_socket` 返回 `ENETUNREACH`。
  - 端口走 `InetSockets` 的所有权/代际/bind 冲突表，port 0 → 49152.. 临时端口；UDP/TCP
    的绑定端口在 `TcpSet::port_in_use` 中互斥。
  - 全系统固定 `UDP_SLOTS=2`、每 socket RX/TX 各 2048 B 且 metadata ring 各 8 项、
    单 datagram 最多 1200 B；RX buffer 不够返回 `Error::Capacity`（errno NOBUFS）。
  - `TcpSet` 仍是唯一 smoltcp Interface/SocketSet 所有者；UDP 与 TCP、DHCP 共用一份
    Interface、有界每 turn 8 frame 预算，不另起网络栈。
- 只实现 socket(SOCK_DGRAM) / bind / sendto / recvfrom / getsockname / getsockopt 的
  SO_TYPE、SO_PROTOCOL，以及既有 epoll 的 readiness hook；不做 UDP connect、sendmsg/
  recvmsg、多播、IPv6、DNS、TLS、DHCP 之外的 UDP 用途。

## 2. 改动

### crates/net-transport
- `Cargo.toml`: 新 `udp = ["smoltcp", "smoltcp/socket-udp"]`；新 test `udp_contract`
  required-features=`udp`。`smoltcp` 基线依赖行未加 socket-udp。
- `src/tcp_set.rs`:
  - `:40` `UDP_SLOTS=2`（无 feature 时 0）；`:44` `UDP_MAX_DATAGRAM=1200`；
    `UDP_BUFFER_SIZE=2048`、`UDP_METADATA_SLOTS=8`、re-export `UdpPacketMetadata`。
  - `:159` 新 `udp: [Option<SocketHandle>; UDP_SLOTS]` + `udp_capacity`；
    constructor 接受 storage `N+1..=N+1+UDP_SLOTS`（无 udp 时仍是 N+1）。
  - `:790` `add_udp_socket` 接收 caller-owned metadata/payload；`:822` `udp_bind`;
    `:839` `udp_send_to`; `:879` `udp_recv_from`; `:899` `udp_readiness`;
    `:922` `udp_close`（close/reset 后保留固定 SocketSet 槽可复用）。
  - `port_in_use` 同时检查 live UDP endpoint。
- 新增 `tests/udp_contract.rs`（133 行，2 tests）：loopback sendto→recvfrom 真正回读
  4 字节并验证源地址/端口；未 bind send → Closed；重复 bind → Socket；>1200 → Capacity；
  recv 空 → WouldBlock；2 槽耗尽 → Capacity；关闭后 → Closed/Closed endpoint；非 loopback
  地址/组播/port 0 → Configuration / NoAddress；无 acquire 状态时不发外网。

### crates/posix
- `src/inet.rs`: `InetBackend` 新增 `datagram_bind` / `datagram_send_to` /
  `datagram_recv_from`（默认 Opnotsupp，不影响其他 backend）；
  `Phase::Datagram(ConnId)`；`Entry.kind` 保存 SOCK_STREAM/SOCK_DGRAM；
  `socket(SOCK_DGRAM)` 现在是合法类型（SOCK_RAW 仍 EPROTONOSUPPORT）；
  `bind_addr` → backend `datagram_bind` 并进入 Datagram phase；`:390` `send_to`；
  `:406` `recv_from`；`socket_kind`；name/poll/so_error/wake_mask/datagram close/
  reclaim/失败清理均覆盖新 phase。
- `src/inet/tests.rs`: 改原 DGRAM→EPROTONOSUPPORT 断言为 admitted；新增 datagram
  bind/send_to/recv_from/owner-BADF/close 生命周期测试（Mock backend）。

### kernel x86（候选 openSSH feature 闭包内）
- `Cargo.toml`: 仅 `openssh-server` 的 feature 列表追加 `cyxia-net-transport/udp`。
  不是新 x86 feature，不是默认构建、也不是 state-only profile。
- `src/desktop/network/service.rs`: `NativeNetAuthority::LoopbackDatagram`;
  `datagram_socket`、`send_to`、`recv_from`、`socket_kind`；`bind` 允许
  LoopbackDatagram 的 127.0.0.1；`socket` 只允许原 LoopbackProbe/SshServer 的 stream。
  未改 lane1 的 `ConfigAuthority`/config 存储/apply 逻辑。
- `src/desktop/network/backend.rs`: UDP ID 空间 `0x4000_0000+idx`；udp_used/udp_wakes；
  datagram_bind/sendto/recvfrom、poll_nonconsuming/so_error/wake_mask/close 的 UDP 分支；
  disconnect reset 同时 udp_close 并清 used（不消耗 TCP charge）。
- `src/desktop/network/runtime.rs`: 静态 UDP RX/TX/meta buffers（2 × 2048B ×2 + 8
  metadata ×2 方向 ×2 槽）；`STORAGE` 由 `SLOTS+1` 扩大为 `SLOTS+1+UDP_SLOTS`；
  `Service::new` 前 `add_udp_socket` 两次；新增 runtime wrapper
  `datagram_socket/send_to/recv_from/socket_kind`。
- `src/desktop/user/linux_inet.rs`: `socket(AF_INET,SOCK_DGRAM,0|17)` → datagram_socket；
  `sendto`/`recvfrom` 对 DGRAM 走 Service send_to/recv_from（地址由 inet_address 解析，
  recvfrom 回填源地址）；SO_TYPE/SO_PROTOCOL 返回真实 2/17；1024→1200 B datagram 上限。
- `src/desktop/user.rs`: 可信入口名 `udp-loopback-probe` → LoopbackDatagram。
  此名称的 ELF/launch fixture **尚不存在**，是下面 QEMU 验证点的前置工作。

## 3. 已运行验证

- `cargo test --locked --offline -p cyxia-net-transport --features udp --test udp_contract`
  → 2 passed。
- `cargo test --locked --offline -p cyxia-net-transport --features udp --lib` → 51 passed。
- `cargo test --locked --offline -p cyxia-posix --lib --features inet-sockets` → 402 passed。
- `cargo check --locked --offline -p cyxia-kernel --target x86_64-unknown-none
  --no-default-features --features os-runtime,ported,openssh-server`（CYXIA_SYSROOT 指向
  既有 x86 sysroot）→ pass，仅有现存的 cfg/uncalled 警告。
- `cargo check ... --features os-runtime,v0303-cosmic-net-state`（无 openssh-server）→ pass，
  证明默认/state-only 闭包不被 UDP socket-udp 扩张。
- 使用 target dir：`/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/network-write-udp-target`
  （避免 MacData 磁盘压力）。未跑全 workspace、未 QEMU、未 build/kernel image。

## 4. 明确 QEMU 验证点（尚未执行）

用既有 x86 `os-runtime,ported,openssh-server,...` 镜像（保持 `--net user` 或 none 均可，
loopback 不依赖 NIC）启动，在串口脚本中：

1. **授权正向**：构造/登记一个可信 immutable-image 入口名为 `udp-loopback-probe` 的
   `AF_INET/SOCK_DGRAM` fixture，使 Runner 得到 `LoopbackDatagram`。它执行：
   `socket(AF_INET,SOCK_DGRAM,0)`→`bind(127.0.0.1,P)`→`sendto(127.0.0.1,P,"udp4")`→
   `recvfrom` 应读到同 4 字节及源 `127.0.0.1:P`；`poll`/epoll 在 sendto 后可报 POLLIN；
   `getsockopt(SO_TYPE)`=2。期望串口打印 `UDP_LOOPBACK_OK n=4 from=127.0.0.1:P`。
2. **无权限负向**：同一 syscall-enabled 构建中，普通用户进程（authority=None）调用
   `socket(AF_INET,SOCK_DGRAM,0)` 必须返回 **-EACCES (13)**；不得得到 fd，不得是
   EPROTONOSUPPORT。若先走配置把 link 置 Disconnected，即使受信入口也应
   `datagram_socket` 返回 **-ENETUNREACH (101)**。
3. **范围负向**：LoopbackDatagram 的 socket 调 TCP `socket(AF_INET,SOCK_STREAM,0)` 应
   -EACCES；UDP `sendto` 到 10.0.2.2/非 loopback 应 -EACCES；`bind` 非 127.0.0.1 应
   -EACCES；若 bind 127.0.0.1 后发往 10.0.2.2 也会被 `send_to` gate 拒绝。
4. 若无可信 fixture，可在 state-only（无 openssh-server、`linux_inet` 不编译）镜像中验证：普通 generic
   `Call::Socket` 仍拒绝非 AF_UNIX（AF_INET/SOCK_DGRAM 返回 **ENOSYS 38**，而非本轮新路径
   的 EACCES）；这证明 state-only/默认闭包没有获得 UDP syscall，但不是正向 datapath 验证。

当前 **无上述 fixture/映像构建**，此 QEMU 项标 NOT_RUN；host contract 与两个 x86 编译门
已验证，不能冒充运行通过。

## 5. 未决/缺口

- 仅 loopback；`10.0.2.2`/DNS、公网 UDP、DHCP 使用 UDP 的分发不是本切片（DHCP已有 path未动）。
- 只在 `openssh-server` 候选 feature 闭包编译 UDP syscall；没有新增独立 x86 app-net
  feature，未改 `build_features.json`/docs manifest（其他 lane 同时改了这些）；也未改
  `ip_sockets` 计量（仍 16）。
- 无 udp_connect / sendmsg / recvmsg / shutdown 的 datagram 语义；无 multicast、IPv6、
  raw；无 UDP 错误队列/端口耗尽回压指标；UDP 不进入 `Status.active`（仍只 TCP charge）。
  发送等待用既有 `socket_wait` 的 Retry 路径，未做专门 waiter。
- `udp-loopback-probe` ELF/可信入口尚无；因此 QEMU 正向与 -EACCES 验证尚未执行。
- `fragmentation/MTU`：单 datagram 上限 1200 字节，不启用 IPv4 fragmentation。
