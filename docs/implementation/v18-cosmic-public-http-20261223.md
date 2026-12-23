# v0.30.3 lane2 续补：QEMU 公网 IPv4 HTTP（example.com:80）

日期 2026-12-23；`work-cosmic-network-write-v1` @ `345b8dbc` + 未提交 stage6/7。未 commit。
复用 lane1 的 DHCP DNS A 解析；未改 TLS/WebPKI/nm-shim/authority。

## 改动

- `user/ported/net_web_probe.c`
  - 新增 `NETWEB_PUBLIC_HTTP`（默认 0）与 `NETWEB_PUBLIC_PORT`（默认 80）。开启时不再连 host fixture：
    用刚解析出的 A 记录 IPv4:80，`GET / HTTP/1.1`、`Host: example.com`、`Connection: close`。
  - `tcp_http_to(peer_host, peer_port, host_field, mode)` 共用连接/发送/接收/状态逻辑；host-fixture
    仍走 `NETWEB_HTTP_HOST:NETWEB_HTTP_PORT` + `Host: 10.0.2.2:18080`，保留原 PASS 路径。
  - 输出新增 `http-request method=GET path=/ host=… peer=…:… mode=…`、`http-target name=… addr=… port=80`；
    逐条 `http-header=` 与 `http-headers=N`（HEAD 区完整，额外读 body 前即停），并仍输出 `http-line`/`http-status`。
- `tools/os_cosmic_netweb_probe.py`
  - 新增 `--mode host-fixture|public-http`（默认 host-fixture）、`--public-port`（默认 80）。
  - public-http PASS 必须：DNS 真 A；`http-request` host=example.com 且 peer=A:80 mode=public-http；
    `tcp-connect` peer=A:80；HTTP 2xx/3xx 且 http-line 状态一致；`http-header` 行数与 `http-headers` 一致且 >0；
    done OK。**不要求 host_requests**（该列表为 []）。
  - host-fixture 模式仍要求 host_requests 真实 GET 和以上 DNS/HTTP 证据。
- `tools/test_net_web_probe.py`：7 tests OK。新增 public-http host loopback e2e（DNS 返回 127.0.0.1；
  断言 Host/peer/头输出），以及 peer 不匹配、缺 header 的 FAIL 负例。
- 新 ELF：`artifacts/cosmic-network-v1/net-web-probe-build/net-web-probe.elf`（`-DNETWEB_PUBLIC_HTTP=1`），
  50,936 B，sha `6e040c05…a8411`；source sha `c894942c…af81`。旧 DNS host-fixture ELF 备份为
  `net-web-probe-host-fixture-dns.elf`。

## catalog / image

- 另克隆 `artifacts/cosmic-network-v1/network-catalog-v9-netweb-public`（基于 v9；不改 v7/v9/v10），
  只替换 `net-web-probe.elf` 并同步 origin inputs/raw_bytes（245,603,014→245,603,182；256 inputs）。
- `artifacts/cosmic-network-v1/os-network-internet-v3`（同 internet-v2 features，
  sysroot=上述 clone；`os_x86.validate_build` OK）：
  manifest sha `7afb41d9856ecaed3bd8e33f8bc007f125fc331b5a489ddfb221194151c20f5f`；
  kernel sha `faf5bec1b680c81217253a6e69c43ef1fe596fd3f8e84c45b93669c6c18b3585`；
  boot sha `5839abfff383b5e5caa8e1fb4831edfde6f9d8c423964cf84437384ff456c345`。
  20:29 在源码静默窗口 build 成功（EXIT 0）。

## QEMU（PASS）

`python3 tools/os_cosmic_netweb_probe.py --build …/os-network-internet-v3
 --output …/netweb-public-session-v1 --observe-seconds 60 --mode public-http --net user`
→ **PASS，qemu_exit_code=0，first_frame_seconds=45**，host_requests=[]（public 模式）。

- state `CYXIA_NET v1 … ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp`
- `CYXIA_NETDNS v1 count=1 server=10.0.2.3` → `dns-answer name=example.com a=104.20.23.154 bytes=61 cnames=0`
- `http-target name=example.com addr=104.20.23.154 port=80`
- `http-request method=GET path=/ host=example.com peer=104.20.23.154:80 mode=public-http`
- `tcp-connect peer=104.20.23.154:80` → `tcp-connected elapsed_ms=1005` → `tcp-sent bytes=83`
  → `tcp-received bytes=932` → **`http-status=200` / `http-line=HTTP/1.1 200 OK`**
- 12 条真实响应头（Date、Content-Type、Transfer-Encoding、Connection: close、Server: cloudflare、
  Last-Modified、Allow、Accept-Ranges、Age、cf-cache-status、CF-RAY、alt-svc），`http-headers=12` → `done result=OK`。
- evidence: `artifacts/cosmic-network-v1/netweb-public-session-v1/`；摘要
  `artifacts/cosmic-network-v1/netweb-public-http-evidence.json`。
  result sha `329bc036…e4691`；netweb-result sha `a2f37976…4c1246`；serial sha
  `5d68387f…ceeb2`（43,784 B）。
- 范围：**公网 IPv4（非 host fixture）example.com 的 HTTP/80 已可读**；3xx 被 harness 接受但本次为 200。
  未验证 HTTPS/TLS、任意域、IPv6；未改证书或 DNS 传输。
- 源码最后改动 20:08；20:28 后仅 build/QEMU/文档，未再改 source。旧 host-fixture 路径仍由默认编译与 tests 覆盖。
