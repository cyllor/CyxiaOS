# V0.30.3 正常上网验收缺口：`curl https://example.com` 视角（lane 1）
日期：2026-12-23。基线：`work/cosmic-network-write-v1` @ `345b8dbc` + 第 6 阶段未提交改动。
只读源码/报告核对；未改源码、未 commit。P0 = 缺它则目标命令不能成功；P1 = 能通后正常用户
配置/使用所必需；P2 = 最小有线 IPv4 验收不要求。
## P0：目标 1 次 HTTPS 获取前必须先补

1. **普通用户进程没有 AF_INET TCP 入口。** `linux.rs:721-723` 只有在
   `openssh-server` 下才调用 `inet_syscall`；该模块也仅在
   `openssh-server` 下编译（`kernel/src/desktop/user.rs:42-44`）。即使打开它，
   `Service::socket` 也只接受 `LoopbackProbe|SshServer`（`desktop/network/service.rs:426-431`），
   权限仅授给 `/bin/sshd`、`/bin/openssh-probe` 等受信入口
   （`kernel/src/desktop/user.rs:1888-1894`、`user/process_lifecycle.rs:329-335`）；
   普通 `curl` 得到拒绝。`DESKTOP_FEATURES` 不含 network/openssh，须显式 extras
   （`tools/os_x86.py:29-56`）；`net-state` 明说无 socket authority（`kernel/Cargo.toml:61-69`）。
   → 需冻结最小的受信客户端网络权限/authority 与通用 AF_INET socket 暴露。
2. **只有 loopback UDP，且 DNS 没有生产 adapter/消费者。** `datagram_socket` 仅许
   `LoopbackDatagram`（`service.rs:455-460`），`send_to` 拒绝除 `127.0.0.1` 之外的地址
   （`:479-492`）；`udp` 只能在 `openssh-server` 下进入 Linux syscall 分支，授权只给
   `udp-loopback-probe`（`user.rs:1893`）。`dns.rs:177-181,679` 只有
   `DatagramTransport` 与 `resolve()` 库，唯一实现是测试 `FakeTransport`（`:1330`）；
   kernel/user 无 `getaddrinfo`、`/etc/resolv.conf` 或 DNS 调用者。DHCP 会记最多 3 个
   DNS server（`tcp_set/dhcp.rs:37-40,78-83`），但 `dns_servers()` 全仓无消费者；
   `SnapshotV1` 无 DNS（`network/state.rs:43-56`），`NetworkConfigV1` 也只有
   ipv4/prefix/gateway（`network/config.rs:55-58`）。
   → 需授 DNS/UDP 出站（最小给 DHCP 返回的 DNS），消费 `dns_servers()`，接
   `resolve()`→用户态 resolver/getaddrinfo；当前不能解析 `example.com`。
3. **HTTPS 的 Web PKI 只在 host 测过，guest 没有信任根/可信时间/通用 TLS 入口。**
   既有 `tls.rs:143-158` 是指纹固定验证，忽略 `ServerName`/`UnixTime`，不能作 Web PKI；
   x86 kernel 的 `openssh-server` 只加 smoltcp/udp（`kernel/Cargo.toml:13,271`），
   仅 `user/local-echo/Cargo.toml:17` 启用 `tls`；WebPKI 的 rustls `std` 依赖是
   dev-dependency（`crates/net-transport/Cargo.toml:51-54`）。仓库无 CA bundle/PEM/CRT
   资产，`Cargo.lock` 只有 rustls/rustls-webpki 而无 roots/native-certs/pemfile；
   `linux.rs:1707-1713` 的 realtime 来自未认证 RTC（`platform/pc/clock.rs:25-50`），
   `network.pki_time_entropy` 仍 `STILL_UNBOUND`
   （`verification/browser/profile_binding_candidates.json:67`）。
   → 需为选定的宿主提供 **CA 来源/冻结 digest、可信时间策略、熵实现、guest TLS 连接**。
4. **正常镜像没有能发起请求的 HTTP/browser 程序。** 最近一轮正常镜像
   `work-cosmic-network-applet-v1/artifacts/cosmic-network-v1/os-network-dhcp-v1/build-manifest.json`
   的 254 个 `external_inputs` 无 curl/wget/chromium/firefox，也无
   `/etc/resolv.conf`、CA 证书；`cosmic-app-library.elf` 是应用启动器，不是浏览器。
   源码树同样无 curl/wget 资产。→ 最小验收先加入一个固定版本、含 CA 的 `curl`
   （或明确选定浏览器），并把它纳入 catalog/许可/ELF 身份验证。
5. **没有一条经过 QEMU 验证的端到端正常上网配置。** 第 6 阶段明确只做 host/cargo check，
   无新的 QEMU/镜像验证（`v17-cosmic-network-applet-20261223.md:424-467`）；
   `v0303-cosmic-net-state/dhcp/config/udp` 都是显式 opt-in，普通桌面 feature 不自动带
   （`tools/os_x86.py:29-47`）。→ 需要冻结“正常上网”验收 feature/profile，而不是把
   host 单测、nmrs snapshot 或 DHCP pending/assigned 当作 HTTPS 成功。

## P1：能通一条 URL 之后的正常使用闭环

- **UI 控制/状态尚未接线。** nm-shim 的生产 `Source::new` 固定用
  `UnavailableControl`（`nm-shim/src/main.rs:205-212`），四个控制方法全返回
  `ControlError::Unavailable`（`control.rs:120-155`），applet 的激活/断开路径只得到
  NotSupported；`NetworkConfigV1` 仅 desired-state 存储（`config.rs:1-17,328-343`），
  shim 不写 `/proc/cyxia/network-config`，也没有 down/clear 写文法
  （`nm-shim-control-api.md:116-129`）。shim 仍无网络状态变更信号（main.rs:25）。
  → 先实现受信控制 transport、连接状态事件和 UI 的静态/DHCP 选择；否则用户只能靠
  自动 DHCP 命令，不能从“网络设置”修复/切换连接。
- `NetworkConfigV1` 是 RAM-only、无持久化（`config.rs:15-17`）且 `Static` 无 DNS 字段；
  reboot 后的凭据/配置和 static 网络需要持久化与 DNS 表达。
- 若验收要求“打开网页”而不是 CLI：还缺一个在正常 COSMIC 目录安装的浏览器，
  以及它的证书库/代理/渲染资源；可先用 `curl` 证明网络层，但不得用其替代浏览器验收。

## P2：不是本轮“最小 IPv4 直连 HTTPS”P0

- **IPv6**（`AF_INET6` 未实现，F07 的当前范围是 IPv4/TCP）、ICMP/echo、IPv4 分片与
  PMTU / 路径 MTU 处理、proxy/PAC、HTTP/3、captive portal、多个 NIC/多路由。
  当前 F07 明确拒绝分片/选项、不提供 ICMP（`F07:50`）；它们可能影响真实公网可访问性，
  但不该阻塞固定的 QEMU user-NAT IPv4 基线。
- **Wi‑Fi/VPN/飞行模式**：802.11 driver/control ABI 与 QEMU 设备模型都不存在，
  VPN 只有解析/报文候选（`v17...:446-457`）；正常有线 DHCP 不需要它们，后置。
- Captive portal 自动打开、多网络切换、按应用代理、DoH/DoT、IPv6-only 站点的
  完整兼容性；这些是产品完善项，不是该 URL 的 P0。

## 最优先 8 路建议（一句话）

把 8 路合并成一条可验收的纵向链：**2 路做“受信测试客户端”AF_INET TCP/UDP
授权+最小 socket API，3 路做 DHCP DNS→UDP adapter→resolver，2 路做 guest WebPKI
（固定 CA/可信时间/熵），1 路做固定 curl/CA 入 catalog 与 QEMU 真 HTTPS 端到端**；
UI 控制/写配置与浏览器可以并行但作为 P1，不要先做 IPv6/ICMP/PMTU/Wi‑Fi/VPN。

## 实施结果（8 路并行，未 commit）

- Lane 2：`NativeNetAuthority::InternetClient`（受信 immutable image `net-web-probe`）
  可做 AF_INET/SOCK_STREAM bind/connect/listen（任意 IPv4/port>0）；`InternetDatagram`
  仍只 DNS UDP。exec/fork 不继承 authority。
- Lane 3：`DatagramScope::InternetDns` 仅允许 port 53 到 DHCP DNS server 或 10.0.2.3；
  source port 自动 ephemeral；`unknown/loopback-only` 等其它 scope 仍拒绝。
  `v0303-cosmic-net-internet` = state + ported + net-transport/udp（不强制 dhcp）。
- Lane 4：`crates/net-transport/src/dns_udp.rs` 的 DHCP DNS 选择 + `TcpSetDnsTransport`
  + `resolve_a_name(_at)`（4 host tests）；DNS 压缩/重试沿用 dns.rs。
- Lane 5：`crates/net-transport/src/webpki.rs` + pinned CA trust store（113 roots）
  + `TrustedTime` fail-closed + rustls clientconfig（8 host tests）；仅 host。
- Lane 6：`user/ported/net_web_probe.c` + `tools/os_cosmic_netweb_probe.py`；
  trusted image `net-web-probe`，state→TCP connect(10.0.2.2:18080)→HTTP GET→recv；
  `kernel/build/os.rs` names + shell whitelist 已接。
- Lane 7：nm-shim `NetcfgControl` 真写 `/proc/cyxia/network-config`；DHCP 激活写
  mode=dhcp，Deactivate/Disconnect 写 mode=none（kernel 新接受 clear 并调用
  service.disconnect）；28 shim tests。settings profile/StateChanged 仍缺。
- Lane 8：`/proc/cyxia/network-dns`（CYXIA_NETDNS v1 count=N server=...）只读真值；
  Connectivity 仍 Unknown（不以 DNS/TCP 成功冒充 Full）。
- 设计合同补 `v0303-cosmic-net-internet` 并 `verify_v0303_consolidated --refresh` rc0。

### 已跑通过的 QEMU 端到端（本轮关键）

`os-network-internet-v1`（features 含 state+dhcp+config+internet；sysroot network-catalog-v7）
manifest sha `30aac4b6…fa4b`，kernel `6d841216…84c9`，boot `967384d5…807b`；
`os_cosmic_netweb_probe.py --net user` → **PASS**：guest state
`CYXIA_NET v1 ... ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp`；
`NETWEB_PROBE tcp-connected elapsed_ms=7`、`tcp-sent=86`、`tcp-received=176`、
`http-status=200`、`done result=OK`；host fixture 真收到
`GET / HTTP/1.1`（1 条）。结果目录 `artifacts/cosmic-network-v1/netweb-session-v2/`。
第一次运行没传 `--net user` 时 state 是 loopback/absent，已修 harness sys.argv 顺序 bug。
**QEMU 只证明了 HTTP over IPv4/TCP/DHCP 纵切，未证明 HTTPS、任意 DNS 名义解析或
通用 UDP/互联网可达性。**

### 2026-12-23 lane1 DNS 续补：QEMU 已验证 example.com A 解析

新 `os-network-internet-v2`（sysroot network-catalog-v7 更新为 DNS-enabled net-web-probe，ELF
sha `63f7619d…285f`；manifest sha `74ce22f0…5688`，kernel `c3f72f0c…02d`，boot
`08442a24…c7bb0`）`os_cosmic_netweb_probe.py --net user` → **PASS**（`netweb-session-v3/`）：
`CYXIA_NETDNS v1 count=1 server=10.0.2.3` → query `example.com` A 到 `10.0.2.3:53`
→ `dns-answer name=example.com a=104.20.23.154 bytes=61 cnames=0` → 随后 TCP
`http-status=200` + host 真收到 `GET / HTTP/1.1`；`done result=OK`。
详见 `docs/implementation/v18-cosmic-network-dns-qemu-20261223.md`。旧 `netweb-session-v2`
只绑定旧 manifest；新 harness 的 PASS 现在额外要求真实 IN/A + host request，不得把旧
HTTP-only 结果当作 DNS 证据。仍未验证：HTTPS、任意域名、IPv6、搜索域/DNS 轮转重试。

### 2026-12-23 lane2 续补：QEMU 真公网 IPv4 HTTP:80 已可读

`os-network-internet-v3`（sysroot `network-catalog-v9-netweb-public`；public-http 版
net-web-probe ELF sha `6e040c05…a8411`；manifest sha `7afb41d9…0f5f`，boot
`5839abff…c345`）`--mode public-http --net user` → **PASS**：
DNS `example.com → 104.20.23.154`，随后真的连 `104.20.23.154:80`
`GET / HTTP/1.1` / `Host: example.com` → `HTTP/1.1 200 OK`，12 条响应头
（Server: cloudflare 等），host fixture 未参与（host_requests=[]）。
见 `docs/implementation/v18-cosmic-public-http-20261223.md`。
原 host-fixture 路径保留（默认编译 / 7 host tests）。仍未验证 HTTPS/TLS、任意域名、IPv6。

### 2026-12-23 续补 8 路结果

- lane1：`net-web-probe` DNS 默认开启，读 `/proc/cyxia/network-dns` 选 server，QEMU
  DNS A + HTTP PASS（`netweb-session-v3`，`os-network-internet-v2`，例：example.com → 104.20.23.154）。
- lane2：`Service::resolve_a` / `resolve_a_at` 接入 dns_udp，临时 UDP slot + clock floor；
  40 openssh_network tests。仍只 kernel 内部 API（无 getaddrinfo/syscall）。
- lane3：`user/net-tls-probe`（rustls 0.23.45/ring）+ host TLS fixture、`os_cosmic_nettls_probe.py`；
  **`os-network-tls-v2` QEMU HTTPS PASS**（`nettls-session-v2`）：113 roots、WallClock、
  TLS1.3、ALPN http/1.1、SNI www.example.test、host GET、HTTP 200；4 host tests。
  仅固定 test CA/直连 IP，不是公网 CA/任意域名验收。
- lane4：nm-shim wired Settings.Connection/GetConnectionByUuid、StateChanged 轮询；
  34 tests。applet 仍无 wired connect 按钮；未 QEMU。
- lane5：socket API audit（API 已有，补 InternetClient getname/poll/shutdown/close 回归）；38 openssh tests。
- lane6：`InternetClient` 通用 IPv4 UDP（InternetGeneral；否则仍 InternetDns:53）；4 udp_contract。
  IPv6 未做（AF_INET6 仍 EAFNOSUPPORT），作为未来独立 feature。
- lane7：`/proc/cyxia/network-dns` QEMU 实证（`os-network-dns-v1`，`netstate-session-dns-v2`）：
  `CYXIA_NETDNS v1 count=1 server=10.0.2.3`、0444、write EACCES、unlink EROFS。
- lane8：verify 文档 `v18-cosmic-normal-internet-verify-20261223.md`；3 个最终镜像均
  `os_x86.validate_build` PASS（ours: internet-v2 / tls-v2 / dns-v1），`verify_v0303_consolidated`
  自检 rc0、fmt/diff check rc0。
- 仍未做：公网 CA HTTPS、无 DNS 缓存/AAAA/TCP fallback、UI StateChanged QEMU、持久配置、
  IPv6/ICMP/PMTU。所有代码仍未 commit。

### 2026-12-23 IPv4-only 续补 8 路（公网实测）

- **公网 HTTPS PASS**：`os-network-https-v1`（manifest `763aadb6…`，boot `2b169a68…`，strict
  validate PASS）→ DNS `10.0.2.3` 解 example.com A `172.66.147.243` → TCP 443 →
  TLS1.3/ALPN http/1.1 → `WebPkiServerVerifier` 验证 4 层证书链/hostname → HTTP 200。
  113 roots、WallClock；`nethttps-session-v1` PASS。test-CA 回归 `nettls-session-v3` PASS。
- **公网 HTTP PASS**：`os-network-internet-v3`（manifest `7afb41d9…`，boot `5839abff…`）
  → A `104.20.23.154` → TCP 80 → HTTP 200 + 12 headers，`netweb-public-session-v1` PASS。
- **nm-shim QEMU（同源 strict）PASS**：`os-network-nmshim-v3`（manifest `9c9de8cd…`，
  boot `89d92fa3…`）→ wired GetConnectionByUuid → disconnect (source=none, state30) →
  connect_by_uuid → DHCP assigned/state100 → disconnect → state30；Device/ActiveConnection
  StateChanged 各 3 次收到。`--direct`，applet UI 未验。
- **DNS failover**：Service::resolve_a 按 DHCP 列表依次 failover（最多 3 server/12 次尝试），
  timeout/Transport/畸形/SERVFAIL 换 server，NXDOMAIN 立即返回；44 openssh_network tests。
- **DHCP 续租**：QEMU 360s 采 11 个 netstate 样本，lease 超过 300s 仍 assigned（renew 成功）；
  host 测试 renewal DNS 更新、NAK→Pending→Failed、到期待机→Pending→Failed。续租后
  `/proc/cyxia/network-dns` 在 QEMU 仍 NOT_RUN（旧 image 的 probe 未打印 DNS）。
- **持久化**：只交设计（RAM-only + storage checkpoint/虚拟 inode/启动顺序等阻塞），未实现。
- **config static/clear QEMU**：新增 `netcfg-probe`/`network-catalog-v10`/catalog limit 260
  源码；build/QEMU NOT_RUN（被并发 source/lease 打断），需要后续。
- 仍未做：任意域名（只 example.com）、DNS cache/AAAA(IPv6 不做)/TCP fallback、UI wired
  button，持久化，ICMP/PMTU，state=1 QEMU 观察。所有改动仍未 commit。
