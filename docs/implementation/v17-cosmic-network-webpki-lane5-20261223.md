# 应用 TLS / Web PKI：评估与 host-only 验证原型（lane 5）

日期：2026-12-23（Asia/Shanghai）
工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-cosmic-network-write-v1`
分支：`work/cosmic-network-write-v1`，起点 `345b8dbc`（未 commit）。
**状态：设计评估 + host-only 证书验证原型。未接入任何 guest，未跑 x86/QEMU 网络，
不是 Web PKI 功能验收，不声称可用。**

## 0. 结论

- 现有 `net-transport` 的 `tls` 是**固定指纹 SEC-N 身份认证**：`ServerCertVerifier`
  忽略 `ServerName` 与 `UnixTime`，只比较 Ed25519 SPKI 指纹（`crates/net-transport/src/tls.rs:143-163`）。
  它不能、也未被当成 Web PKI 使用（F07:81 明确二者是不同能力）。
- 当前 x86 COSMIC guest **没有**把 `net-transport/tls` 编进去：没有任何 Cargo
  feature 启用 `cyxia-net-transport/tls`；`sec-n-native` 明确只拉 `smoltcp`，
  `kernel/Cargo.toml:258-264` 说明 `tls` 只用于 EL0 guest/host tests。
- x86 用户态**没有通用 AF_INET TCP 连接**：Socket 系统调用只接受 domain=1
  (AF_UNIX)，非 openssh 的 AF_INET 分支不存在（`kernel/src/desktop/user/linux.rs:1127-1134`）；
  `linux_inet.rs` 仅在 `openssh-server` 下编译（`kernel/src/desktop/user.rs:42-45`），
  且网络 authority 只授给 `/bin/sshd`/`/bin/openssh-probe` 受信入口
  (`kernel/src/desktop/user/process_lifecycle.rs:330-338`)。
  `v0303-cosmic-net-state` 只初始化 native stack + `/proc/cyxia/network` 只读状态，
  注释明确 “no AF_INET/socket syscall dispatching and adds no socket authority”
  (`kernel/Cargo.toml:60-69`)；aarch64 `v0303-app-net` 的 SVC 0x46 TCP bridge
  不在 x86 `OS_FEATURES` 中（`tools/os_x86.py:41-42`）。
- **没有 CA 根库**：仓库无 ca-certificates/CA bundle 资产，`Cargo.lock` 也没有
  `webpki-roots`/`rustls-native-certs`/`rustls-pemfile` 等；`RootCertStore` 当前只出现在
  rustls 内部。信任根来源、版本、更新策略均未绑定。
- **时钟**：x86 用户态确有 `clock_gettime(CLOCK_REALTIME)`：`kernel/src/desktop/user/linux.rs:1681-1688`
  走 MC146818 RTC（`kernel/src/platform/pc/clock.rs:25-58`），1 秒分辨率；但 RTC 不是
  受认证时间（无 NTP、无防回拨、无可信时间合同），且 futex/clock_nanosleep 的
  CLOCK_REALTIME 明确不支持（`kernel/src/desktop/user/threads.rs:645-647`、
  `kernel/src/desktop/user/event.rs:18-20`）。Web PKI 的 notBefore/notAfter 需要
  **先做出“什么是可信时间”的设计裁定**；不能用单调时钟冒充。
- **熵**：x86 `getrandom` 系统调用存在（`kernel/src/desktop/user/linux.rs:1718-1735`，
  `entropy::read`，支持 GRND_NONBLOCK）；QEMU argv 有 `virtio-rng-pci`
  （`tools/os_x86.py:269`）、boot 有 entropy init（`kernel/src/runtime/os.rs:155`）。
  EL0/aarch64 的 SEC-N 用 `getrandom::register_custom_getrandom!` 的 broker
  （`user/local-echo/src/guest_start.rs:53-58`），x86 用户态没有等价注册；
  “ring 在 x86 用户态真的取到熵”未测。
- 设计绑定 `network.pki_time_entropy` 仍是 **STILL_UNBOUND**
  （`docs/design/v0.30.3/verification/browser/profile_binding_candidates.json:67`）。

因此本 lane 只落 **host-only 的 rustls WebPkiServerVerifier 验证证明**；不把它接入
guest，不引入任何新 guest 权限，也不修改 UDP / WiFi / VPN / nm-shim。

## 1. F07 要求的落点（原文）

- F07:81：普通应用 TLS 在获准用户态库内执行，使用该运行时的 CA 数据、可信时钟
  及真实随机源；Web PKI 不是原生固定指纹认证的放宽替代，而是新的应用能力。
- F07:97：需冻结 TCP、实际 DNS 路径、连接非阻塞/取消、证书链与主机名检查、时钟
  错误、代理和应用当前支持的地址族；HTTP/3 和 UDP 依赖另验。
- 浏览器 profile 绑定候选 `network.pki_time_entropy`：固定 CA/信任配置、证书链/
  主机名规则、熵和时间来源及失效行为；不复用原生固定认证身份作为 Web PKI。

这些条件目前**逐条都不满足**（除了 host 侧原型的验证逻辑）。

## 2. 逐项条件核对

| 条件 | 现状 | 结论 |
|---|---|---|
| CA bundle 来源/固定 | 仓库无 CA 资产；无 webpki-roots 等依赖；无更新/吊销策略 | **缺失**。需 F07/F09 设计 owner 选源并冻结 digest；不许改旧收据冒充 |
| 可信时钟 | RTC CLOCK_REALTIME 可读，但 1s、不受认证、无 NTP；无“可信时间”合同 | **未绑定**。需裁定 RTC 是否够用，或 fail-closed（`TimeProvider::current_time() → None`） |
| 熵 | x86 `getrandom` syscall + virtio-rng + entropy init；x86 用户态 ring 绑定未测 | 可构建，**未验证** |
| TCP connect bridge | x86 仅 AF_UNIX Socket；AF_INET 只在 openssh-server 编译且 authority 限 sshd；net-state 明确无 socket authority | **缺失**，缺数据面 |
| DNS | 无 `/proc/cyxia/network` DNS 字段（state.rs 的 v1 行无 dns）；无通用 UDP/DNS 解析 | **缺失**（lane3 在并行） |
| 证书链/主机名 | rustls `WebPkiServerVerifier` 提供；host-only 原型已验证 | host 可用；guest 不可达 |
| 有效期/时钟错误 | 由 `UnixTime` 参数决定；host 原型验证 expired/not-yet-valid | host 可用；guest 无可信时间 |
| 吊销 | rustls 支持 caller 提供 CRL；无 CRL/OCSP 获取、无 HTTP/时间/数据面 | **不可做**；需明示“首期不检查”或离线 CRL 冻结裁定 |
| 超时/取消 | rustls 无自带定时；需要 socket 层非阻塞 connect + deadline + cancel | **依赖缺失的 socket bridge**；不能复用 SEC-N 的 3s/1s Echo 预算当 Web PKI |
| 0-RTT/会话恢复 | 新 ClientConfig 可 `Resumption::disabled()` / `enable_early_data=false` | 可在客户端配置层禁止 |
| 代理/HTTP3/UDP | 未实现 | 明确不在本 lane |

## 3. 最小可落设计（候选，需 owner 裁定；本 lane 未实施）

1. **T0（已完成，host-only）**：rustls-webpki 验证器 + 显式 test root + 显式传入的
   `UnixTime` + DNS SAN 检查；证明 chain/name/time 三条。测试见
   `crates/net-transport/tests/webpki_host.rs`。
2. **T1（合同，需 F07/F09/F13 + Network Service owner）**：新增
   `ApplicationTlsProfileV1`（或同名合同），冻结：
   - CA bundle 字节/来源/版本/digest（建议一份受审 CA 快照，进 catalog 且纳入
     manifest；不是运行时从网络抓）；
   - 时间来源语义（RTC 可信度/最大误差/回拨/失败时 fail-closed）；`TimeProvider`
     返回 None 时不得完成握手；
   - 主机名规则（DNS SAN、IDNA、IP SAN 是否允许）、链长与每证书 DER 上限；
   - 有效期、吊销策略（首期不做也要明文写）、超时/取消上限；
   - 禁用 0-RTT、会话恢复；TLS1.3 only、密码套件、签名算法单独登记。
3. **T2（缺数据面，不可做）**：x86 通用 AF_INET `SOCK_STREAM` connect/accept、
   非阻塞 poll/epoll、close、半关闭、取消；权限/端口/目标策略（LA64-NET-v1）。
   必须由 OS/网络设计 owner 设计 syscall/授权账；本 lane 不碰 UDP/WiFi/VPN。
4. **T3（缺数据面）**：实际 DNS 解析（不能以 hosts 映射冒充）。
5. **T4（缺数据面）**：用冻结 CA + 真实时钟 + 真实 TCP 的 endpoint 验收
   （curl/git/nginx 的 F07 §10.3 条件）— **NOT_RUN**。

不能做的原因：没有 T2/T3 就没有“连到对端”这条路径；没有 CA/time 信任裁定，
证书验证只能是 host 级的性质证明，不是运行能力。`network.pki_time_entropy` 不因此
改成已绑定。

## 4. 本 lane 的 host-only 原型与测试

- 新测试：`crates/net-transport/tests/webpki_host.rs`（`#![cfg(feature = "tls")]`）。
- 新 fixture（仅测试，不是信任锚）：
  `crates/net-transport/tests/fixtures/webpki-host-{root,leaf,leaf-key,other-root}.der`。
  用 Python cryptography 生成的 P-256 自签 test CA（valid 2024-01-01…2035-01-01）与
  leaf（CN/SAN `www.example.test`,`example.test`，2024-01-01…2031-01-01，serverAuth）。
- 使用 `rustls::client::WebPkiServerVerifier` + `RootCertStore` + `rustls::crypto::ring`；
  显式 UnixTime：valid at 2026-07-01、before-valid 2023-12-31、after-valid 2031-01-02。
- 第一轮验证的五项（host：前四项纯内存；第五项是 127.0.0.1 上 host loopback 真握手；第二轮扩到 8 项，见 §6）：
  1. 受信 root + 匹配 DNS 名 → Ok（两个 SAN 名各验一次）；
  2. `other.example.test` / 后缀欺骗名 → Err；
  3. 过期（2031-01-02）与尚未生效（2023-12-31）→ Err；
  4. 只信任另一根（`webpki-host-other-root.der`）→ Err。
  5. 用上述 root store 构建 `ClientConfig`，与 `ServerConfig` 在 host 127.0.0.1 随机端口完成
     TLS 握手并收发 `ping`/`pong`（rustls StreamOwned）；证明 WebPkiServerVerifier 真的
     参与了一次握手的证书校验与签名校验。
- `crates/net-transport/Cargo.toml` 的 `[dev-dependencies]` 仅为这个 host test 增加
  `rustls` 的 `std` feature（启用 buffered handshake API）。**未改** normal
  dependency/guest feature（仍为 default-features=false + ring；aarch64 no_std check 不变）。
- 运行：见下文“验证记录”。

**NOT_RUN / NOT_VERIFIED**：没有 guest 实际 TLS 连接、没有真实网络、没有 DNS、
没有 CA bundle、没有可信时间、没有 x86 TLS 构建、没有动态/证书数据面；也**没有**
实现/声称 HTTPS 客户端可用。crates/net-transport 的 `tls` 仍是 pinned SEC-N 能力。

## 5. 验证记录（本 lane 实跑）

```
cargo test --locked --offline -p cyxia-net-transport --features tls --test webpki_host
  4 passed; 0 failed
```

见下方追加的实际输出；`--features tls` 才能编译（未接入任何 OS feature）。

```
$ git cyx-run cargo test --locked --offline -p cyxia-net-transport --features tls --test webpki_host
running 5 tests
test webpki_verifier_rejects_an_untrusted_trust_store ... ok
test webpki_verifier_accepts_trusted_leaf_with_matching_dns_name ... ok
test webpki_verifier_rejects_expired_and_not_yet_valid_leaf ... ok
test webpki_verifier_rejects_hostname_mismatch ... ok
test tls_client_handshake_verifies_webpki_chain_and_carries_application_data ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ git cyx-run cargo test --locked --offline -p cyxia-net-transport --features tls --test tls_local_security
test result: ok. 11 passed; 0 failed; ...        # 既有 SEC-N pinned 测试未回归
```

注：本 lane 工作期间其它 lane 在并行改 `kernel/src/desktop/network/**`；
`cargo test -p cyxia-net-transport --features tls`（全套 tests）在 18:50 快照因
`tests/openssh_network.rs` 引用 `Status { generation, last_error, link }` 新字段而编译
失败（`kernel/src/desktop/network/service.rs:180`，其它 lane 的 in-flight 改动）。
本 lane 的两个 targeted test 均通过；全套未通过不是我改的源，也未被本 lane 修改。

## 6. guest-capable 最小 trust module（第二轮，2026-12-23 晚）

在既有 host 原型之上新增（仍是 **未接入 guest**、未改 SEC-N `Pin`）：

- `crates/net-transport/src/webpki.rs`（`#[cfg(feature = "tls")] pub mod webpki;`）：
  - **CA trust store**：`assets/webpki-roots.pem` = curl.se `cacert.pem`
    (certificate data from Mozilla as of Thu Dec 3 04:12:02 2026 GMT;
    conversion mk-ca-bundle.pl 1.35; 113 roots; 189475 B; SHA-256
    `e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12`)。
    同目录 `webpki-roots.json` 记 provenance/sha/证书数/许可，
    `webpki-roots-LICENSE.txt` 为 MPL-2.0 原文；不是逐根审核，信任源是否被接受仍
    由 F07/F09/F13 owner 决定。
  - `roots_digest_is_pinned()` 用 ring SHA-256 对比硬编码 digest；
    `pinned_root_store()` PEM→`RootCertStore`（digest mismatch/0 roots 返回 Err）；
    `server_verifier(roots)` 建 `WebPkiServerVerifier`；
    `provider()` 是 `rustls::crypto::ring::default_provider()`。
  - `client_config(roots, TrustedTime)`：**TLS1.3 only**，`Resumption::disabled()`，
    `enable_early_data=false`，`with_root_certificates + with_no_client_auth`；
    caller 自己设置 `alpn_protocols` 并把 `server_name(host)` 传给
    `ClientConnection::new`（SNI + 证书 DNS SAN 校验由 rustls-webpki 完成）。
  - `TrustedTime { unavailable(), wall_clock(secs), caller_supplied(secs), source(), is_available() }`
    实现 `rustls::time_provider::TimeProvider`；**unavailable → current_time None →
    验证 fail-closed**。模块不读系统时间、不读单调时钟；x86 caller 若用
    `clock_gettime(CLOCK_REALTIME)`（MC146818 RTC）必须写 `wall_clock(...)` 并记录
    time source。无 NTP：RTC 不可信/缺失时必须走 unavailable，不得回退单调时钟。
- host 测试扩到 **8 passed**（新增：pinned bundle digest/parse；TrustedTime 来源/
  unavailable；`webpki::client_config` 真握手并 ALPN 协商 `http/1.1`）。
  仍是 host 127.0.0.1 loopback；`--features tls`。
- 未改 `crates/net-transport/src/tls.rs` 的 SEC-N `Pin`，未动 UDP/WiFi/VPN/nm-shim。

### 需要 owner 做的 guest integration 清单（本 lane 未做）

1. feature：kernel 新增（提案）`v0303-cosmic-webpki = ["v0303-cosmic-net-state",
   "dep:cyxia-net-transport", "cyxia-net-transport/tls"]`（会引入 rustls/ring/
   rustls-webpki 及 getrandom；**不要**为此打开 `openssh-server` socket authority），
   再同步 `tools/os_x86.py:OS_FEATURES`、`tools/test_os_x86.py`、
   `docs/design/v0.30.3/contracts/build_features.json` + 04 表格（v0303- 行）。
   未改这些文件，需 owner 裁定/评审。
2. deps：rustls 0.23.45 / ring 0.17.14 / rustls-webpki（已由 tls feature 带入，无新 crate）；
   x86 用户侧还需把 net-transport（或该 module）纳入用户二进制依赖；当前没有 x86
   user binary 依赖它。
3. 数据面仍缺：x86 通用 AF_INET `SOCK_STREAM` connect/poll/cancel + DNS；
   现状态仅 /proc/cyxia/network 只读 + DHCPv4 状态；这与上一节一致，不因 trust
   module 已经存在而变成可上网。
4. 熵：ring provider 的 secure_random 走 getrandom；x86 syscall 已存在
   （linux.rs:1718; virtio-rng; boot entropy init），但 guest 用户侧 custom
   getrandom 适配未接（EL0 的适配在 user/local-echo 的 getrandom 注册）。
5. CA bundle 需在影像/资产收据中登记 digest/licence；若 owner 不接受 curl.se 源，
   替换 assets 三文件并改 `ROOTS_SHA256` 即可，其余代码不变。
6. 仍 NOT_RUN：x86 guest 内 TLS 握手、HTTPS、DNS、吊销、超时/取消、真实时钟。

交叉目标 no_std 检查：`cargo check -p cyxia-net-transport --features tls --target x86_64-unknown-none`
在本机停在 ring 的 C 构建（cc 报 `assert.h` 找不到；同 aarch64 一样是环境 target
sysroot 缺失），未拿到白/黑结论；host 上的同 crate lib（`#![no_std]`）编译通过。
