# v0.30.3 lane1 续补：QEMU DHCP DNS → UDP → example.com A 纵切

日期 2026-12-23；`work-cosmic-network-write-v1` @ `345b8dbc` + 未提交 stage6/7；未 commit。
本次只改 `net-web-probe` 客户端 + QEMU harness/host tests + catalog v7 的 ELF；未改 TLS/WebPKI/nm-shim、
未改 authority/kernel 网络策略。

## 实现

- `user/ported/net_web_probe.c`
  - `NETWEB_ENABLE_DNS` 默认改为 **1**。state-ok 后先读 `/proc/cyxia/network-dns`，输出
    `dns-state-read=<n> line=CYXIA_NETDNS v1 count=… server=…` 与 `dns-server=<first server>`；
    只使用 DHCP 列表的第一个 server，不回落硬编码 10.0.2.3。`count<=0`/无 server/非法地址 →
    `dns-no-server`/`dns-server-invalid` → `done result=FAIL stage=dns`；DNS 失败不继续假装 TCP 成功。
  - 发 `example.com` IN/A UDP 查询（id 来自 clock，校验 id/QR/RCODE，qd=1）；解析器支持压缩名
    （验证指针目标 < len）、跳过 CNAME 并继续取 A，输出 `dns-answer name=… a=… bytes=… cnames=N`。
    现有公开 DNS 直接返回 A；host test 覆盖 CNAME(压缩指针)+A 的组合。
  - `dns-query server=<first>:53 name=example.com id=… bytes=29`；
    `dns-answer name=example.com a=104.20.23.154 bytes=61 cnames=0`（QEMU 实测）。
  - 失败全部保留真值键：`dns-recv-fail errno=110`、`dns-send-fail`、`dns-no-a` 等；
    `done result=FAIL stage=dns`。
- `tools/os_cosmic_netweb_probe.py`
  - 新解析 dns-state/ dns-server / dns-query / dns-answer；PASS 条件新增：count>0、first server
    等于 selected server 等于 query server、query name=example.com、query port=53（QEMU 验收默认）、
    真实 IN/A 且非 0.0.0.0，**并仍要求 HTTP 2xx + `done result=OK` + host_requests 里有真实 GET /**。
  - 构建需同时含 `v0303-cosmic-net-internet` 和 `v0303-cosmic-net-dhcp`；`--net user` 自动补/拒绝旁路。
  - 结果新增 `dns_verified`、`dns`（state_count/state_first_server/selected_server/query_name/
    query_server/query_port/answer_name/a/cnames）。
- `tools/test_net_web_probe.py`：5 tests OK。新增本地 UDP DNS fixture（压缩 CNAME→A），
  断言 exactly one query（qname `example.com`）、`cnames=1`、dns_verified；负例：无 DNS 证据即 FAIL；
  `not_ready` 不发起 DNS/TCP。pinned SDK 编译也仍通过。

## 新 ELF / catalog v7 / 新镜像

- ELF：51,000 B（`NETWEB_ENABLE_DNS=1`），sha256 `63f7619dc7f222f25160654c1fac10b5be96419704e184cb5cbc1c5999b1285f`；
  source sha `153b3a1c8df55f9b2de3bf83b5d63520409d8a8dd0fec7b2efefb6072c758269`。
- 已覆盖 `…/work-cosmic-network-applet-v1/artifacts/cosmic-network-v1/network-catalog-v7/net-web-probe.elf`
  （原 b350bd2f…）；同步该目录 `cosmic-network-applet-origin.json` 的 inputs/additions 与
  raw_bytes 243,392,910 → 243,393,142（255 inputs 不变）。旧 receipt 备份在 `/tmp/…before-dns.json`。
- 新镜像 `artifacts/cosmic-network-v1/os-network-internet-v2`：同 v1 features
  （`os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,
  v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config,v0303-cosmic-net-internet`），
  sysroot network-catalog-v7；manifest sha `74ce22f0fa5f4f1fab3131e44aa80c16253aa5cbe03023197e371d41ef075688`，
  kernel `c3f72f0c…3fa02d`，boot `08442a24106cfbe200be3b93cf6b5df656113d6542e83afdaa9e0dadf15c7bb0`。
  （构建前两次因其他 lane 同时在改 source，`source changed during compilation` abort，已丢弃
  未绑定的 v2 目录后于 19:43–44 在源码静默窗口重建成功；`cargo` 无失败。未 commit。）

## QEMU 结果（本次，真实 DNS）

`python3 tools/os_cosmic_netweb_probe.py --build …/os-network-internet-v2
  --output …/netweb-session-v3 --observe-seconds 60 --net user` → **PASS，qemu exit 0**。

- state：`CYXIA_NET v1 … ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp`（first frame 45s）。
- DNS state：`CYXIA_NETDNS v1 count=1 server=10.0.2.3`；
  **query `server=10.0.2.3:53 name=example.com id=60185 bytes=29`**；
  **answer `name=example.com a=104.20.23.154 bytes=61 cnames=0`**。
- 随后 TCP `tcp-connected elapsed_ms=1007`、`tcp-sent=86`、`tcp-received=176`、
  `http-status=200`、`http-line=HTTP/1.1 200 OK`、`done result=OK`；host fixture 记到 `GET / HTTP/1.1`。
- evidence：`artifacts/cosmic-network-v1/netweb-session-v3/{result.json,netweb-result.json,serial.raw}`；
  result sha `8a3d4e5c…6b62`、netweb-result sha `6564e6d9…5776`、serial sha
  `c038438b…d498e`（43,293 B），image/boot sha 见上。`network_function_verified=true`。
- 结论范围：**DHCP 提供 DNS → `/proc/cyxia/network-dns` → UDP/53 DNS A → 主机 HTTP fixture** 已打通。
  未证明任意域、HTTPS、IPv6、搜索域/轮转/超时重试；`/proc/cyxia/network` 的 state 是既有 lane 产物。
  旧 `netweb-session-v2` 的 HTTP-only PASS 仅绑定旧 manifest；新 harness 会因缺 DNS 证据拒绝其为 PASS。

## 未决

- 无 QEMU DNS 失败（首次即用 10.0.2.3 成功），未触发 slirp DNS 排查分支。
- host harness 需要 `--http-port 18080` 对编译期默认端口；改端口需 `-DNETWEB_HTTP_PORT` 重编。
- docs/hermes 目录/文件不存在；已落本文件并回写 v18 gap 文档。未 commit。
