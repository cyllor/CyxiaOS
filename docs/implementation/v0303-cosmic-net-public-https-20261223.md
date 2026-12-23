# 公网 HTTPS：guest `https://example.com/` 纵切（lane1 续）

2026-12-23（晚）；`work-cosmic-network-write-v1` @ `345b8dbc` + 未提交改动。
**状态：PASS（QEMU，validated）。** 未 commit；未改 IPv6。

## 1. 最终证据（源码冻结后 build）

- image `artifacts/cosmic-network-v1/os-network-https-v1/`：
  - 构建成功，**`os_x86.validate_build` 通过**；boot sha256
    `2b169a685c7a1175d86237a84290947ce0670e8fc6b81bbb3001a525374466d9`，
    kernel.elf sha256 `58b4a48edab034db0cf5203d2f7dd81f5d048b50c5e260017a710408e358a354`
    (315,096,296 B)。
  - features 同 HTTP PASS：`--graphics --ported` + cosmic-app-library-v1, full-os,
    cosmic-network-applet-v1, v0303-cosmic-net-state, dhcp, config, internet；
    sysroot `network-catalog-v11`。
- **公网** `artifacts/cosmic-network-v1/nethttps-session-v1/nethttps-result.json` →
  `status: PASS`（`manifest_validation: os_x86.validate_build`）。GUI 串口：
  ```
  NETTLS_PROBE pinned-roots count=113 sha256=e356a521…0ff2f12
  NETTLS_PROBE time-source=WallClock unix=1798028849
  NETHTTPS_PROBE dns-source path=/proc/cyxia/network-dns server=10.0.2.3
  NETHTTPS_PROBE dns-answer name=example.com qtype=A count=2 cname-hops=0 a=172.66.147.243
  NETHTTPS_PROBE tcp-connected ip=172.66.147.243 port=443
  NETHTTPS_PROBE tls-handshake-ok protocol=Some(TLSv1_3) alpn=Some("http/1.1")
  NETHTTPS_PROBE cert-chain length=4 leaf-sha256=56986996…0c5220
  NETHTTPS_PROBE cert-verified hostname=example.com verifier=WebPkiServerVerifier
  NETHTTPS_PROBE tls-received bytes=932
  NETHTTPS_PROBE http-line=HTTP/1.1 200 OK
  NETHTTPS_PROBE done result=OK
  ```
  host `host_precheck`: host IPv4 `example.com` → 104.20.23.154 / 172.66.147.243，
  host TLS1.3 ALPN http/1.1 HTTP 200（独立于 guest 的 egress 对照）。
- **test-CA 回归**（同一 image、双模式 probe）：
  `artifacts/cosmic-network-v1/nettls-session-v3/nettls-result.json` → `status: PASS`,
  `manifest_validation: os_x86.validate_build`；旧 `NETTLS_PROBE` 串口行/判据不变
  (TLS1_3, ALPN http/1.1, HTTP 200)。
- host tests：`cd tools && python3 -m unittest -v test_net_tls_probe` → **6 tests OK**
  （4 旧 + 2 公网 assess/wiring）。

## 2. 实现（双模式，`posix exec` 不能传参）

- 启动后先用 400ms `TcpStream::connect_timeout(10.0.2.2:18443)` 探测 test-CA server；
  成功→旧 `NETTLS_PROBE` test-CA 路径原样；失败→新 `NETHTTPS_PROBE` 公网路径。
- 公网路径：读 `/proc/cyxia/network-dns` 解 `CYXIA_NETDNS v1 … server=` → 取首个合法
  IPv4（打印 `dns-source`）；`UdpSocket::bind(0.0.0.0:0)` nonblocking +
  `cyxia_net_transport::dns::resolve` 发 `example.com` A 查询到 server:53
  (`RetryPolicy{attempts:2,timeout_ms:1500}`；本地 recv 用 monotonic + 5ms sleep 轮询；
  query id 来自 time subsec_nanos ^ pid)；只取第一条 IPv4（无 AAAA/IPv6）；
  `TcpStream::connect_timeout(ip:443,20s)`。
- TLS：`webpki::pinned_root_store()`（113 roots，digest 校验）→
  `webpki::client_config(roots, TrustedTime::wall_clock(now))`（TLS1.3-only，
  resumption/early-data off）→ `server_name("example.com")` → ALPN http/1.1 →
  `GET / HTTP/1.1 / Host: example.com / User-Agent: cyxia-net-tls-probe /
  Accept: */* / Connection: close`；打印 `tls-handshake-ok`、从
  `peer_certificates()` 得 `cert-chain length=4` + leaf SHA-256 (ring) +
  `cert-verified … verifier=WebPkiServerVerifier`；打印 `http-line` 并只接受
  `HTTP/1.1 200`。任何失败 `NETHTTPS_PROBE done result=FAIL stage=… error=…` exit 2；
  不绕过验证/不伪造成功。TrustedTime 来自 guest clock (SystemTime::now →
  clock_gettime(CLOCK_REALTIME)/RTC)，打印 `WallClock unix=` 记录 source。
- 改动文件：`user/net-tls-probe/src/main.rs`（双模式+DNS+证书 fingerprint）、
  `Cargo.toml`/`Cargo.lock`（加 direct ring 0.17.14）；新
  `tools/os_cosmic_nethttps_probe.py`（host_precheck + assess + QEMU hook）；
  `tools/test_net_tls_probe.py` 追加 2 测试（6 OK）。未改 `os_cosmic_nettls_probe.py`
  语义、UDP/DNS/nm-shim/WiFi/VPN 代码、SEC-N Pin、design gate。
- 工件：`artifacts/.../net-tls-probe-build-v2/` ELF 2,244,296 B sha
  `1afa1f74…ba918e`; `artifacts/.../network-catalog-v11/`（v10 clone含 netcfg-probe，
  替换 net-tls-probe.elf，origin inputs/additions/raw_bytes 更新；entries 257 ≤
  kernel 对 net-config 的 260 limit）；`nethttps-session-v1/`。

## 3. 边界（仍然）

- 仅 IPv4/A 记录、IP 直连、无 IPv6 无 IPv6 回退；ALPN 只 offer `http/1.1`。
- 未做 revocation/OCSP、代理、HTTP2/3、超时取消。connect 20s；read_to_end 无 socket
  层超时，由 harness 90s 兜底；host 不 close 会 FAIL 而非假 PASS。
- 证书根为 pinned Mozilla 2026-12-03 extract；`network.pki_time_entropy` 设计 gate 未改。
- 构建曾被并发源改动打断两次；最终冻结后成功。早先失败目录已删除/替换为最终 image。
