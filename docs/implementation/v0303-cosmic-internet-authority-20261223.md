# x86 trusted client AF_INET/TCP：InternetClient authority（lane 2）

日期 2026-12-23；W=`work-cosmic-network-write-v1`@`345b8dbc`+第6阶段未提交改动；未 commit。
本 lane 未改 config.rs / netstatus.rs / linux.rs / user/netstatus；未新增 syscall 号码。

## 0. 接缝（共享树现状，必须先说明）

- lane3 已在同一工作树加入 `v0303-cosmic-net-internet = ["v0303-cosmic-net-state","ported","cyxia-net-transport/udp"]`、`NativeNetAuthority::InternetDatagram`、`net-web-probe -> InternetDatagram`，并把 `linux.rs`（3 处）、`linux_inet.rs` 模块、`inet.rs`、`process_lifecycle.rs`、`runtime/os.rs`、`runtime.rs`、`backend.rs` 的 openssh gate 扩成 `any(openssh-server, v0303-cosmic-net-internet)`。这些没有回退；lane3 的 UDP/DNS scope 仍有限。
- 本 lane 新增 **`InternetClient` 超集**（`service.rs:30`），把 `net-web-probe` 全量切到它（`user.rs:1894`）；`InternetDatagram` 保留，UDP gate 同时接受两者（见下）。lead 已同意这个约定（lane3 需知悉）。

## 1. 本 lane 改动

- `kernel/src/desktop/network/service.rs`
  - `NativeNetAuthority::InternetClient`（:30）。
  - `socket()` 允许 InternetClient 创建 **SOCK_STREAM**（:512-525；owner!=0 + allow-list，无 argv/uid/file mode 参数）。
  - `connect()`：InternetClient 允许任意 IPv4 + port!=0（:636-654；仅 kind==SOCK_STREAM）；LoopbackProbe 仍限 127.0.0.1，SshServer 仍不允许 connect，其余仍拒绝。
  - `bind()`：InternetClient 的 STREAM 通用 bind（地址合法性仍由 `InetSockets`/TcpSet 验证）；其 DGRAM 仅 port==0 的原 lane3 DNS 策略；InternetDatagram 规则未变（:608-630）。`listen()` (any authorized) / `accept_for` 继承 authority 未新增特殊门。
  - 共享 predicate `datagram_scope()`（:43-50）：`InternetDatagram | InternetClient -> DatagramScope::InternetDns`；`LoopbackDatagram -> LoopbackOnly`，其他 None。`send_to` 用同一 predicate；`datagram_socket()` allow-list 同时接受 InternetClient（:543-560）。所以 net-web-probe 的 DNS/UDP 仍只可按原策略（port 53、DHCP resolver 或 10.0.2.3），不会因换成 InternetClient 被拒，也没有泛用 UDP。
  - `NativeNetAuthority` 旧三个角色（LoopbackProbe/SshServer/LoopbackDatagram）行为不改；`None` 仍 deny。`InternetDatagram` 不获得 SOCK_STREAM。
- `kernel/src/desktop/user.rs:1894`：仅 trusted immutable-image 名 `net-web-probe` 授予 `InternetClient`（与 sshd/loopback 相同的 `name` match 入口）；其他名字/uid0/argv 仍 None。
- `kernel/src/desktop/user/process_lifecycle.rs:334-340`：exec 时 InternetClient 一律丢，防止它通过 `/bin/sshd`/`/bin/openssh-probe` 的旧继承路径继续持有；fork 仍按既有 wildcard 丢（仅 LoopbackProbe 继承），所以授权仍只属该 trusted image 的 launch。
- `kernel/Cargo.toml:84-87`：只更新 feature 注释（仍 state+ported+udp；**不强制 dhcp**，由 build 显式组合）。`tools/os_x86.py:45-47` 注释同步；feature list 已含 internet。未改其它组合/能力限制。

## 2. 权限矩阵（本 lane 语义）

| authority | SOCK_STREAM | bind/listen | connect | SOCK_DGRAM |
|---|---|---|---|---|
| None | deny | deny | deny | deny |
| LoopbackProbe | yes | 127.0.0.1 任意端口 | 127.0.0.1 | deny |
| SshServer | yes | 仅 2222（physical/loopback 规则） | deny | deny |
| LoopbackDatagram | deny | 127.0.0.1 | deny | 仅 loopback |
| InternetDatagram | deny | DGRAM port 0 | deny | 仅 DNS scope |
| InternetClient | yes | STREAM 通用；DGRAM port 0 | 任意 IPv4/port>0，STREAM | 仅 DNS scope |
| 旧访问不变 |

(InternetClient 的通用 TCP 覆盖 bind/listen/accept；accept 继承同 authority。IPv6/raw/UDP connect/sendmsg 等仍未实现 / 仍被原有 ABI 拒绝。)

## 3. 验证

- host：`cargo test --locked -p cyxia-net-transport --features smoltcp,dhcpv4,udp --test openssh_network` → **37 passed**；同 features `--lib` → **64 passed**。
  新 host tests（service.rs）：None/InternetDatagram 不能开 stream；InternetClient 可建 socket 并发起非 loopback connect（EAGAIN 表示已开始 SYN）；LoopbackProbe 仍拒非 loopback；InternetClient 可 bind(0.0.0.0:0)+listen、bind 显式本地地址/端口；`datagram_scope(InternetClient)==InternetDns` 且 InternetDatagram 等价、LoopbackProbe/SshServer 为 None。
- x86 `cargo check`（target/x86-os-check 复用 cache，CYXIA_SYSROOT=network-catalog-v6）成功：
  - 全组合 `os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config,v0303-cosmic-net-internet,openssh-server` → exit 0。
  - 上项去 openssh-server → exit 0；仅 internet（自动带 state+ported+udp）组合 → exit 0（早前）。
  - **lane8 复验（2026-12-23）**：以 `network-catalog-v7` 为 sysroot 的 internet-only 组合会在 `kernel/build/os.rs:499` 报 `ported image catalog exceeds existing budget`（无 applet feature 时 budget 48 MiB）；上面 exit 0 的旧记录不能与 v7 sysroot 同时成立。见 `v18-cosmic-normal-internet-verify-20261223.md`。
- 未改 `linux.rs`/`linux_inet.rs`：lane3 的 any(...) gate 已使 internet-only 时 AF_INET syscall 到 `inet_syscall`；`linux_inet.rs` 内 service authority 决定的 TCP/UDP 行为如矩阵。
- 未运行 QEMU/镜像；`net-web-probe` ELF 由 lane6 提供（本 lane 未建）。

## 4. 未决 / 注意

- `docs/design/v0.30.3/contracts/build_features.json` 与 04 文档目前没有 `v0303-cosmic-net-internet`（lane3/lead 需补）；本 lane 只改上述代码。
- `net-web-probe` 的 ELF/feature/os_x86 目录接线由 lane6；本 lane 只提供 authority。
- `ip_sockets` 容量报告由 lane3 的 gate 纳入 internet（未扩大任何本机限制/对象数）；本 lane 未动 SLOTS/预算。
- exec 丢 InternetClient 是为忠实“仅 trusted image 名”；若 lane6 的 probe 需要 exec 自身/子程序，请 lead 明确，否则按此 fail-closed。fork 子进程也不继承 InternetClient（同既有规则）。
