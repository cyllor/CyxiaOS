# v0.30.3 正常上网续补：DNS failover / resolv.conf / 用户侧入口（lane5）

日期 2026-12-23；`work/cosmic-network-write-v1` @ `345b8dbc` + 未提交改动；未 commit。
范围：只改 `kernel/src/desktop/network/service.rs` 的 resolver（及下方文档）；未改 syscall、
TLS/WebPKI/nm-shim、`/proc/cyxia/network` v1 schema 或 QoS/权限表。

## 1. `Service::resolve_a` 顺序 failover（已实现、host 已测）

- `Service::resolve_a` 现在取 `status().dns.servers()` 的全部 DHCP server（≤3，顺序保持）；
  为空才用既有 `QEMU_DNS_SERVER` 10.0.2.3 / 静态 `--net user` fallback。新增可测核心
  `Service::resolve_a_servers(name, servers, now_ms, retry, next_id)`（service.rs:1113）。
- 每 server 使用 caller 的 `RetryPolicy`（attempts 1..=4、timeout_ms/次）；总预算
  `MAX_DNS_FAILOVER_ATTEMPTS = 3 servers × dns::MAX_ATTEMPTS(4) = 12`（service.rs:56）。
  `servers` 超过 3 个时也只试前 3 个，因此 worst-case 有界且不会随输入无限放大。
- 定义在 `dns_failover_continues`（:139）：`Ok(Answer)` 与 `DnsError::Rcode(3)`（NXDOMAIN）
  立即返回；超时、Transport、畸形回应、其他 RCODE 继续下一 server；`Policy`/`NoResolver`/
  `Entropy` 立即错；全部失败返回**最后一个 server 的原始 DnsError**（不抹成笼统超时）。
- ID：`resolve_a` 一次性取 12 个 `crate::entropy::fill` 种子（原 4 个不够 failover 用），
  每次 attempt 使用一个新 16-bit id（失败型 `DnsError::Entropy` 不变）。
- `resolve_a_at` 仍是单 server 的测试入口；每次失败都走原 `udp_reset`/slot 释放和
  `clock_floor` 前进，下一 server 重新取同一 bounded slot，失败不破坏 Service 状态。
- host tests（`tests/openssh_network` 内，`--features smoltcp,dhcpv4,udp`）从 40→44：
  SERVFAIL→下一 server 继续（:617）；第一个 server Transport 错误→下一 loopback server
  成功（:653）；5 个 server 输入只试 3 个、clock_floor=30（:714）；NXDOMAIN 不 failover
  （:737）。`cargo test -p cyxia-net-transport --features smoltcp,dhcpv4,udp
  --test openssh_network` → 44 passed。kernel check（full+internet+openssh、state-only）PASS。

## 2. `/etc/resolv.conf` 发现评估（未落地，原因）

- QEMU 当前 DHCP list 为 `10.0.2.3`；`/proc/cyxia/network-dns` 已是现行只读真值。host
  `test_net_web_probe.py` 的 `DNSHandler` 只有 127.0.0.1 fixture，不能当 guest 证据。
- 静态 rootfs 文件：可行路径是把 `rootfs/etc/resolv.conf` 放进 `network-catalog-v*/rootfs`。
  但当前最新 `network-catalog-v9` 已是 256/256 catalog entries（v8 255/256；v7 在别的
  worktree），再插入一个文件会触发 `kernel/build/os.rs` 的 `catalog_limit`（full-os 256）
  断言；需要放宽上限/更新 origin inputs、raw_bytes 并重建镜像、重跑 QEMU（本 lane 未做）。
- 语义稳定性：固定 `nameserver 10.0.2.3` 只在 QEMU `--net user` slirp 成立；真实 DHCP
  可能给 1–3 个不同 DNS，静态文件会陈旧；没有用户侧可写/更新 `/etc` 的已登记路径。
  安全上也不应把非 QEMU 的普通网络硬指到 10.0.2.3。故不建议把它写进生产 rootfs。
- “只读生成文件”设计 feasible 但本次未做：可仿 `netstatus` 的 `/proc/cyxia/network-dns`
  虚拟文件，在 `kernel/src/desktop/user/netstatus.rs` 由 `dns_snapshot_v1()` 生成
  `nameserver …\n`（多 server 顺序、空 list 不发假 server），并在 `user/linux.rs` 的
  stat/open 两处及 `is_protected_netstatus_path` 增加 `/etc/resolv.conf` 保护；这会改
  VFS 的 `/etc` 目录语义与更多 host 测试，超出本轮静默窗口，留作下一 lane。
  当前建议继续用 `/proc/cyxia/network-dns` 作为发现来源，不修改 v1 schema。

## 3. 用户侧 resolver 入口：设计 + 可实现的桩

不新增未登记 syscall。现有可用的只有已登记 Linux ABI 的
`socket(AF_INET, SOCK_DGRAM)`/`bind`/`sendto`/`recvfrom`/`poll`（仅
`InternetClient` 信任名，如 net-web-probe）与只读 `/proc/cyxia/network-dns`。
建议的 libc 形状（下一代 `getaddrinfo`/工具可包含，本 lane 只写接口设计，未冒充已完成）：

```c
/* cyxia_resolv.h — userspace helper, not a syscall. Caller needs InternetClient. */
int cyxia_resolv_servers(char out[3][16], unsigned *count); /* parse CYXIA_NETDNS v1 */
int cyxia_resolve_a(const char *name, unsigned attempts, unsigned timeout_ms,
                    struct in_addr *out, unsigned max);      /* A, ordered server failover */
```

实现约定：`cyxia_resolv_servers` 只读 `/proc/cyxia/network-dns`；`cyxia_resolve_a` 用同一
C 源内的 query 编码/压缩回落解析（可复用 `user/ported/net_web_probe.c` 的
`dns_build_query`/`dns_skip_name`/`dns_first_a` 思路），对 server 顺序逐个限时重试、
总尝试与 timeout 有界；普通进程永远得不到 socket authority。可先以 net-web-probe 的
host C harness 做 loopback 假 DNS 测试，**不能把 host 成功声称为 guest/QEMU 成功**。
未完成：尚未把此 helper 落成 `.c/.h` 文件或接入 net-web-probe（当前 probe 仍自带 DNS），
也未新增任何用户 syscall——这是本 lane 明确留下的剩余项。
