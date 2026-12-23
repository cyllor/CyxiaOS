# v0.30.3 IPv4 续补 lane3：用户侧 DNS resolver 助手 + QEMU-only `/etc/resolv.conf`

日期 2026-12-23；worktree `work-cosmic-network-ipv4-followups-20261223` @ `75e0aa37` + 未提交；未 commit。
未改 TLS/WebPKI/nm-shim；未新增 syscall。

## 1. 用户侧 C 助手（已实现）

- `user/ported/cyxia_resolv.h` + `.c`
  - `int cyxia_resolv_servers(struct in_addr out[3])`：只读 `/proc/cyxia/network-dns`，解析
    `CYXIA_NETDNS v1 count=… server=…` 的 DHCP 顺序（≤3）。返回 count，非法/读失败 -1/errno。
  - `int cyxia_resolve_a(const char *name, unsigned attempts, unsigned timeout_ms, struct in_addr *out)`：
    仅 Linux ABI `socket(AF_INET, SOCK_DGRAM|CLOEXEC|NONBLOCK)`、`sendto`、`poll`、`recvfrom`；
    不新增 syscall，不使用 getaddrinfo/glibc 解析。按 server 顺序 failover，每 server attempts
    (1..4) 次、每次 timeout_ms；验证回复 id/QR/rcode、源地址=server 且源端口=53；解压并跳过
    owner/CNAME（最多 8 个指针，目标 >=12 且指向前方），返回第一条 IN/A。成功 0，失败 -1 并设 errno
    （ENOENT=无 server、ETIMEDOUT=无 A、EINVAL=name/参数）。
  - 支持为 host fixture 覆盖 `CYXIA_RESOLV_DNS_PATH` / `CYXIA_RESOLV_DNS_PORT`；guest 默认
    `/proc/cyxia/network-dns` / 53。不支持 AAAA、EDNS、TCP fallback、search suffix、缓存、CNAME 链完整跟随。
  - 权限：仍需既有可信 `InternetClient` 权威（普通进程 `EACCES`，桩没有绕过任何 gate）。
- `user/ported/resolv_probe.c` + 接线：`kernel/build/os.rs` 在 v0303-cosmic-net-internet 下
  `names.push("resolv-probe")`；`kernel/src/desktop/user.rs` `"resolv-probe" => InternetClient`；
  `crates/shell/src/lib.rs` 白名单。探针打印 `CYXIA_RESOLV_PROBE servers/server/answer/
  resolv-conf/getaddrinfo-fail/done`，并调用同一 helper（非伪结果）。
- `tools/os_cosmic_resolv_probe.py` + `tools/test_cyxia_resolv.py`（host，5 tests：真实 loopback
  UDP DNS + 压缩 CNAME→A、无 server、192.0.2.1→127.0.0.1 failover、接线静态检查、assess 负例）。
  `cd tools && python3 -m unittest test_cyxia_resolv` → 5 OK（host only）。

## 2. `/etc/resolv.conf`：选静态 QEMU-only，不进生产根

- 只在 QEMU-only catalog clone `network-catalog-v13-resolv-qemu`（从 v12 clone，v12 未动）加：
  - `rootfs/etc/resolv.conf`（sha256 `d73633f8…03bc1`，91 B）：
    `# CyxiaOS QEMU-only (slirp) resolver. Not a production rootfs setting.` + `nameserver 10.0.2.3`
  - `resolv-probe.elf`（sha256 `21ee12a1…ed345`，85,512 B）
  - origin `inputs`/`additions` 同步；258→**260 / max 260 entries**，raw_bytes 250,205,814→**250,291,417**
    （受 v0303-cosmic-net-config 的 260 上限；再加一条需改 catalog_limit/origin 并重验）。
- 决策：固定 10.0.2.3 只在 QEMU `--net user` slirp 成立，真实 DHCP 可给其它 DNS 或变更，且无
  用户侧更新 `/etc` 的已登记路径；故**绝不放生产 rootfs**，仅作为 QEMU evidence 的只读静态文件，
  生产继续读 `/proc/cyxia/network-dns` / 用 helper。动态虚拟 `/etc/resolv.conf`（netstatus VFS 生成）
  需改 user VFS，本轮未做。
- 新 image `os-network-resolv-v1`（同 internet-v2 feature set + v0303-cosmic-net-config/dhcp；
  sysroot v13 clone）：features 含 `v0303-cosmic-net-state,dhcp,config,internet,full-os`；
  manifest sha `46d65062…08ae`，kernel `6c8ad402…1c729`，boot `637cf9d3…c63cc`；`os_x86.validate_build` PASS；
  external_inputs 260 含 `resolv-probe.elf` 与 `rootfs/etc/resolv.conf`。
  Artifacts: `artifacts/cosmic-network-v1/{os-network-resolv-v1,network-catalog-v13-resolv-qemu,
  resolv-probe-build,resolv-session-v1}`（同时镜像到 W2 artifacts）。

## 3. QEMU 结果（真实串口，部分成功；不冒充 getaddrinfo）

`python3 tools/os_cosmic_resolv_probe.py --build …/os-network-resolv-v1 --output …/resolv-session-v1
--observe-seconds 60 --net user` → 实跑 qemu exit 0；serial sha `6d22de46…9336`。

- `CYXIA_RESOLV_PROBE servers=1`；`server=10.0.2.3`；
  `answer name=example.com a=104.20.23.154`（helper 成功，真实 DHCP DNS / UDP A）；
  `resolv-conf=nameserver 10.0.2.3`（文件可见）；`done result=OK`。
- **但** `getaddrinfo-fail errno=-11` (EAI_AGAIN)。根因线索：musl `__res_msend_rc` 用
  `recvmsg`/`sendmsg` 收 DNS；本树 `kernel/src/desktop/user/linux_inet.rs:340` 仍返回
  `Errno::Opnotsupp` for `Call::Sendmsg|Recvmsg`（仅做了 AF_INET sendto/recvfrom）。未改 ABI。
  因此 harness 的总体 `status=FAIL`（其门槛含 getaddrinfo）；`network_function_verified=false`，
  **不能宣称 libc getaddrinfo 已通**。用户可用入口是 `cyxia_resolve_a` helper（不是 `/etc` 自动解析）。
- QEMU scope：仅 helper A + QEMU-only resolv.conf 可见性；未验证任意域/AAAA/HTTPS/生产 rootfs。
- 未跑项标 **NOT_RUN**：dynamic virtual resolv.conf、libc getaddrinfo 成功路径、非 QEMU 镜像。
