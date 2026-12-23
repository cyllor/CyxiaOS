# V0.30.3 COSMIC VPN 路径：缺口与最小可测原型（lane 7）

日期 2026-12-23；工作树 `work-cosmic-network-write-v1` @ `345b8dbc`；只读研究 + 候选原型（未接线）。
读入：工作树无 AGENTS.md；F07 无 VPN/隧道条款（grep 0）；W1 `work-cosmic-network-applet-v1/artifacts/cosmic-network-v1/wifi-vpn-gap.md` §2。

## 0. 判定

- VPN 现在**不能真做**（0 可交付）。候选选 **WireGuard over UDP**：协议面和报文格式小于 OpenVPN；WG 自带 Noise，不依赖 lane5 的 TLS/CA，但依赖 lane3 的 UDP。OpenVPN 还要客户端 TLS、控制通道重传/重协商、CA/证书，明显更大。
- 基线缺：**通用 UDP、TUN、路由、DNS、CA/客户端 TLS、秘密存储、VPN 进程授权**。Wi‑Fi/802.11 属别的 lane，不在本路径。
- 本轮只落**纯数据面原型**：新 crate `crates/net-vpn`（`cyxia-net-vpn`，无依赖、no_std、无 unsafe）——WireGuard v1 报文 codec + 32B 密钥 canonical base64 + `wg-quick` 文本子集（单 IPv4 peer）。**不接线、不授能力、不做加密**。

## 1. 各依赖的基线状态（行号取 345b8dbc）

| 依赖 | 现状 | 证据 |
|---|---|---|
| 通用 UDP | **无**。smoltcp 只开 `medium-ethernet/proto-ipv4/socket-tcp`；SOCK_DGRAM 判 `EPROTONOSUPPORT` | `crates/net-transport/Cargo.toml:32`；`kernel/src/desktop/user/linux_inet.rs:74` |
| TUN / L3 网卡 | **无** `/dev/net/tun`/TUNSETIFF/tun（grep kernel/src、crates 0 匹配） | — |
| 路由 | 只有单个 TcpSet 的 default IPv4 gateway；无接口/路由表、无 netlink | `crates/net-transport/src/tcp_set.rs:656-660` |
| DNS | 无 resolver；DHCP 只记 ≤3 个 server（`dns_servers()` 无调用者） | `crates/net-transport/src/tcp_set/dhcp.rs:38` |
| CA / 客户端 TLS | 仅 SEC‑N 钉扎 Ed25519 双向 TLS，无 WebPKI 信任库/SNI/客户端验证 | `crates/net-transport/src/tls.rs:1-7`；lane5 并发未提交工作只见 host 测试 `crates/net-transport/tests/webpki_host.rs` |
| 密钥/秘密存储 | 无 secret service、无持久密钥库；nm-shim 无 secret store | `ports/cosmic/native-network-applet-v1/nm-shim-design.md`（saved profile / Secret 未实现） |
| 进程授权 | `NativeNetAuthority {None, LoopbackProbe, SshServer}`，只给两镜像名；x86 cosmic net-state **无 socket authority** | `kernel/src/desktop/network/service.rs:15-18`；`kernel/src/desktop/user.rs:1882`；`kernel/Cargo.toml:63-64` |
| saved VPN profile | nm-shim `Settings.ListConnections=[]`；无 `vpn`/`wireguard` Settings.Connection；applet 只能 activate/deactivate 已有 VPN | `nm-shim-design.md` §3.6；W1 gap §2 |

WireGuard 还缺的 crypto：X25519、ChaCha20‑Poly1305 在 `vendor/ring` 有；**BLAKE2s / HKDF-BLAKE2s 全树没有**（`grep -i blake2 Cargo.lock vendor/ring` = 0），也没有协议状态机/replay/cookie。`Cargo.lock` 无 boringtun/wireguard-go。ring 的这些原语还被关在 `tls` feature 内（`crates/net-transport/Cargo.toml:8`）。

## 2. 本轮可独立测试的小 slice（candidate，未接入任何构建）

- `crates/net-vpn/src/wireguard.rs`：WireGuard v1 四种报文布局（initiation 148、response 92、cookie 64、transport 16B header+tag），类型 word 与精确长度、LE 字段、min/max、截断/扩展拒绝；`Key` 32B、canonical base64（44 字符带 `=`，拒绝非 canonical）、Debug 不泄漏。**只是 framing；无 Noise/加密/密钥交换**。
- `crates/net-vpn/src/profile.rs`：`wg-quick` 子集解析（1 个 `[Interface]` + 1 个 `[Peer]`；私钥、单 IPv4 Address、可选 DNS、peer 公钥、可选 PSK、IPv4 Endpoint、单 AllowedIPs、keepalive；≤4096B；未知键/重复/多 peer/IPv6/hostname 都拒绝）。它是数据模型，没有写入/消费路径。
- 验证：`cargo test --offline` → **15 passed, 0 failed**；`cargo clippy --offline --all-targets -- -D warnings` 干净。Cargo 改动仅 workspace members 加 `crates/net-vpn`（工作树因 sandbox 不可写，文件由本 lane workspace 交付，见交付说明）。
- 明确未证明：不能握手、不能发送、不能连 WG peer、不读配置、不持有秘密、不是 backend 验收。

## 3. 与 lane3 / lane5 / 其它 lane 的边界

- **lane3**（UDP/DNS）：拥有 `SOCK_DGRAM` ABI、socket 授权、`udp` feature、`udp_contract`、`dns.rs`。lane7 只把 WG 的 UDP 当调用方；不新增 UDP/解析代码。当前未提交改动里已看到 `udp` feature 与 `dns.rs`（并发工作树），本 lane 未触碰。
- **lane5**（TLS）：拥有 WebPKI 信任、TLS 客户端/handshake。lane7 不碰 TLS；**WireGuard 也不需要它**。OpenVPN 才要 lane5 + OpenVPN 协议，因此不作为首候选。
- **lane1**（配置写 / nm-shim）：拥有 profile 写入与 NM 对象；lane7 不碰。以后需要它把 `vpn`/`wireguard` saved connection 映射为 `saved_vpns` 并接 `ActivateConnection`。
- lane7 保留：WG codec、WG crypto 状态机、TUN/L3、allowed-IP 路由、VPN DNS 的应用、密钥存储接入、VPN 授权。

## 4. 可拆工作包与验收点

- **W0（本轮，done）** codec+profile 纯模型：15 host tests；拒绝未知/截断/超界。
- **W1** 等 lane3 UDP：guest 内 `SOCK_DGRAM` 对 127.0.0.1 回环 echo，再走 VirtIO；WG 只调用 bind/sendto/recvfrom。验收：真实网络 UDP 往返 + 配额拒绝。
- **W2** WG crypto/手态：先 BLAKE2s+KDF(HKDF-BLAKE2s) 已知向量，再做 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 握手状态机、replay window、MAC1/MAC2/cookie；验收：boringtun/wireguard-go 互操作已知向量，非法消息 fail-closed。**需先决定 BLAKE2s 自研或加审核依赖**。
- **W3** 隧道路由：新 L3 接口（TUN 等价）、AllowedIPs 路由、DNS 下发；验收：QEMU slirp 上对真实 WG peer 完成 handshake+ping；只有隧道匹配流量进入 WG，其他保持不可达。
- **W4** 密钥/profile：只读 profile 来源 + sealed key storage（不在 rootfs 明文），零化；验收：无权限进程读不到密钥，删除/拒绝行为可用。
- **W5** 授权：新 VPN 专用 `NativeNetAuthority`/feature（不把 UID0 当授权），只给受信 VPN helper；验收：未授权 EL0 的 UDP/隧道请求 EPERM 并计数。
- **W6** applet 可见性：Settings.Connection saved `vpn`/`wireguard` -> `saved_vpns`，Activate/Deactivate/SecretAgent VPN hints 只在 W3–W5 都真实后才返回成功；之前维持 `NotSupported`，不伪造连接。

## 5. 未决

- VPN 客户端代码来源与 crypto 依赖未定（自写 BLAKE2s 需独立审核；不能以“近似 Noise”替代）。
- TUN 是内核内 L3 对象还是 Linux ABI 设备未决；路由表/策略未设计。
- 无 IPv6（WireGuard allowed IPs 先限 IPv4）；endpoint hostname 要等 DNS（lane3），首切片用 IPv4 字面量。
- VPN 授权/服务运行在 UID0 还是专有 role 未定；profile 所有者、密钥轮换、DNS 归属（VPN vs DHCP）未定。
- 工作树被其它 lane 并发修改；本 lane 的源码/文档在工作区交付，需 lead 复制进 worktree 后再合。
