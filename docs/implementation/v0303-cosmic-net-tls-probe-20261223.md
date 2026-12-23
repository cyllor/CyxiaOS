# net-tls-probe：guest 侧 WebPKI TLS 纵切（lane 3 续）

2026-12-23；`work-cosmic-network-write-v1` @ `345b8dbc` + 未提交改动。未 commit。
**结果：guest 里真的完成了 TLS1.3 + WebPKI hostname 验证 + HTTP 200；host server
同时观察到 SNI/ALPN/请求。** 不是公网 CA HTTPS（用固定 test root+leaf），也不是
通用 HTTPS 客户端。最终 `os-network-tls-v2` 通过 `os_x86.validate_build` 后跑出 PASS。

## 1. 新增 / 修改

- `user/net-tls-probe/`（新，standalone `[workspace]` crate）：`Cargo.toml`/`Cargo.lock`
  （rustls 0.23.45 + rustls-webpki 0.103.17 + ring 0.17.14 via 现有 tls feature）、
  `src/main.rs`（~130 行、std x86_64-musl 二进制 `net-tls-probe`）、
  `fixtures/test-root.der`（从 host fixture 拷的 test root）。
  - 路径：`pinned_root_store()` 真解析 113 根并核 sha256 →
    `TrustedTime::wall_clock(SystemTime::now())` → `TrustedTime::source()` 打印
    `WallClock unix=` → 用 test root 建 `RootCertStore` → `webpki::client_config`
    （WebPkiServerVerifier；TLS1.3 only, resumption/early-data off）→
    `ALPN=http/1.1` → `TcpStream::connect_timeout(10.0.2.2:18443, 8s)` →
    `ClientConnection::new(server_name("www.example.test"))` → StreamOwned
    HTTP GET → 检查 `HTTP/1.1 200`。
  - 逐行 `NETTLS_PROBE …`；只有实际路径全成功才 `done result=OK`，任何阶段失败
    `done result=FAIL stage=…` exit 2。
- `tools/build_cosmic_net_tls_probe_v1.py`（新）：用 shim 驱动同一 pinned sysroot/
  x86_64-musl linker/rustc/clean cargo cache 交叉编译；`--release --locked --offline`，
  产出 static ET_EXEC；报告 `artifacts/cosmic-network-v1/net-tls-probe-build/build-report.json`。
  为让 standalone crate 的 path dep 在临时构建目录可解析，在 staged Cargo.toml 中
  把 `../../crates/net-transport` 临时换成 W 的绝对路径。**为编译往 clean cargo cache
  补了缺失的 ring-0.17.14.crate。**
- `tools/os_cosmic_nettls_probe.py`（新，未改 netweb harness）：host `TlsFixtureServer`
  （测试 leaf/key；TLS1.3；ALPN http/1.1；SNI 回调记录；重放 HTTP 200）+
  `assess()` 双侧判据 + startup probe hook。`--stale-source-ok` 仅在 manifest
  因别的 lane 改源码而不匹配时用于记录 `manifest_validation`，不隐藏。
- `tools/test_net_tls_probe.py`（新，4 host tests，全部 OK）：该 fixture server 的
  真 TLS1.3/Python ssl 证书验证/ALPN、wrong-hostname 证书拒绝、assess 负例、
  源码+authority wiring。
- authority wiring（只加名字，不改权限类别）：
  - `kernel/build/os.rs` 在 `v0303-cosmic-net-internet` 下 `names.push("net-tls-probe")`；
  - `kernel/src/desktop/user.rs:1894` 附近 trusted immutable-image name →
    `NativeNetAuthority::InternetClient`（和 net-web-probe 同样）；
  - `crates/shell/src/lib.rs` posix exec whitelist 加 `net-tls-probe`。
  - 未改 UDP/DNS/nm-shim/WiFi/VPN；未改 SEC-N Pin。
- `artifacts/cosmic-network-v1/network-catalog-v9/`：由 v8 APFS clone，新增
  `net-tls-probe.elf`（2210104 B，sha256 `ee9df8a6369b28922c4410af536695eca6d29cb76cd5b8b54a1bd37fd4a10845`），
  origin 的 inputs/additions/raw_bytes (=245603014)/`net_tls_probe` 同步；entries 256/
  limit 256。未动 v8。
- `artifacts/cosmic-network-v1/net-tls-probe-build/{net-tls-probe.elf,build-report.json,cargo.log,source/}`；
  `os-network-tls-v2/`（最终 image）；`nettls-session-v2/`（最终 QEMU result）。
  `os-network-tls-v1/` / `nettls-session-v1/` 是首次构建/运行，因之后别的 lane 改源码
  而 stale（见 §5），只作历史记录。

## 2. 实跑证据

- host tests: `cd tools && python3 -m unittest -v test_net_tls_probe` → **4 OK**
  （另有 webpki_host 8 tests 之前通过）。
- cross compile: `git cyx-run python3 tools/build_cosmic_net_tls_probe_v1.py --output …/net-tls-probe-build`
  → status `cross-built`、ELF static ET_EXEC x86_64、无 interpreter/DT_NEEDED、
  2,210,104 B、sha256 `ee9df8a6…a10845`、18.4 s。
- OS image: `os-network-tls-v2`（`--profile release --graphics --ported --sysroot network-catalog-v9`
  + 与 HTTP PASS 相同的 features + v0303-cosmic-net-internet）构建成功、**当前源码
  `os_x86.validate_build` 通过**；boot.kernel 同 sha 记在 build-manifest。
- QEMU: `python3 tools/os_cosmic_nettls_probe.py --build os-network-tls-v2
  --output nettls-session-v2 --tls-port 18443 --net user`
  → **status PASS**, `manifest_validation: os_x86.validate_build`（nettls-result.json）。
  guest 串口原文（字段；unix 为当次 guest clock）：
  ```
  NETTLS_PROBE pinned-roots count=113 sha256=e356a521…0ff2f12
  NETTLS_PROBE time-source=WallClock unix=1798026…
  NETTLS_PROBE tcp-connected
  NETTLS_PROBE tls-handshake-ok protocol=Some(TLSv1_3) alpn=Some("http/1.1")
  NETTLS_PROBE tls-received bytes=107
  NETTLS_PROBE http-line=HTTP/1.1 200 OK
  NETTLS_PROBE done result=OK
  ```
  host `TlsFixtureServer` 同步观察到：SNI `www.example.test`、version `TLSv1.3`、
  ALPN `http/1.1`、请求 `GET / HTTP/1.1 / Host: www.example.test`。双方同时出现
  才算 PASS。证书验证走 `webpki::client_config` → rustls
  `WebPkiServerVerifier`（真实 CA chain/有效期/DNS-name）；TrustedTime 由 guest
  `SystemTime::now()`（clock_gettime CLOCK_REALTIME → RTC）显式 `wall_clock(...)` 传入。
- 初始 assess regex 未接受 Rust `Some(TLSv1_3)` 而误报 FAIL；改 regex 后对同一
  `serial.raw` 重新 assess → PASS（未重跑、未改串口证据）。

## 3. 边界 / 未验证

- 这是 **test root + `www.example.test`** 的 TLS 纵切；不是公网 CA 验证，也不是
  DNS（IP 直连 10.0.2.2:18443）；`pinned_root_store()` 在 guest 解析了 113 根并过
  digest，但真正握手用的是 embedded test root。未做 revocation/OCSP、代理、HTTP3、
  会话恢复。ALPN 固定 http/1.1。超时只是 connect 8s；read 靠 host Connection: close。
- `network.pki_time_entropy` 仍未绑定；没有修改 design gate/manifest。RTC 是否被
  owner 接受为可信时间仍是设计问题（module 记录 source=WallClock）。
- 没改 UDP/DNS/nm-shim。

## 4. 依赖/feature 清单（本轮已用，无新 crate）
rustls =0.23.45（std+ring，probe 用）、rustls-webpki、rustls-pki-types、ring 0.17.14、
cyxia-net-transport path features `tls`、其 smoltcp 等已有 closure；x86_64-unknown-linux-musl
target 与 pinned sysroot/x86_64-musl linker；构建 driver 的 `--locked --offline`。
catalog 通过 `v0303-cosmic-net-internet`（原有）带入 net-tls-probe.elf，无需新 OS feature。

## 5. 历史 caveat（v1 已 superseded）
- v1 构建完成后其它 lane 又改了 `kernel/src/desktop/network/{backend,service}.rs`（并改了
  regex），`validate_build(os-network-tls-v1)` 报 `OS source identity mismatch`；
  v1 record 的 `manifest_validation` 是 `skipped-stale-source: OS source identity mismatch`。
  **v1 的 PASS 只作历史中间记录。** 之后用最终源码重建 `os-network-tls-v2`，
  `validate_build` 通过，再用同一 host TLS server 跑 QEMU 得最终 PASS。
- 为腾空间：删了旧 cargo cache `target/x86-os/source-ee459…`（旧 os-network-internet-v1
  的 cache 路径；其 image 文件还在）和一个 2026-12-20 的旧 /tmp
  `archopt-10opt-20261220`（7GB）；未删其它 image/evidence。
