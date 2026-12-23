# V0.30.3 正常上网（HTTP over IPv4/DHCP）lane8：回归 / 合同 / CI / 证据

日期：2026-12-23（Asia/Shanghai）。基线：`work/cosmic-network-write-v1` @ `345b8dbc`
+ 第 6/7 阶段未提交改动。
只读回归 + docs-only 本文件；**未改核心源码、未 commit**。
审计时其他 lane 仍在写（19:30 `user/ported/net_web_probe.c` 又被改），以下为
**~19:35 快照**；source 再变后必须重跑，本文件不宣称当前源码已被旧镜像验证。
（后续 DNS/HTTPS/network-dns 三镜像验证见文末 **第 2 轮**。）

## 已通过（本次重跑）

| 检查 | 结果 |
|---|---|
| `git diff --check` | rc0 |
| `cargo fmt --all -- --check` | rc0 |
| `python3 tools/verify_v0303_consolidated.py --self-test` | rc0；documents 20、machine_inputs 25、local_links 793、browser_cases 124、rt_obligations 278、negative_controls 16；G0 REVIEW_PENDING / G1 NOT_READY / G2–G5 NOT_RUN |
| `cd tools && python3 -m unittest test_os_x86 test_net_web_probe test_build_cosmic_network_shim_v1 test_cosmic_network_applet_v1 test_assemble_cosmic_network_applet_v1 test_os_cosmic_network_probe` | **68 tests OK**（skipped=1） |
| `cargo test -p cyxia-net-transport --features udp,tls --lib` | **102 passed** |
| `... --features udp,tls --test udp_contract --test webpki_host` | **4 + 8 passed** |
| `... --features smoltcp,dhcpv4,udp --lib` | **64 passed** |
| `... --features smoltcp,dhcpv4,udp --test openssh_network` | **37 passed** |
| `cargo test -p cyxia-posix --lib --features inet-sockets` | **403 passed** |
| nm-shim: `CARGO_HOME=/tmp/nm-shim-cargo CARGO_TARGET_DIR=/tmp/nm-shim-target cargo test --offline` | **34 passed** |

上述 Rust tests 使用 `CARGO_TARGET_DIR=…/work-cosmic-network-applet-v1/target`
的既有 host debug cache；未新起 rebuild。

## x86 feature combo cargo check（复用既有 cache，非新 build）

入口用 `os_x86.select_features`，`CYXIA_SYSROOT=…/work-cosmic-network-applet-v1/artifacts/cosmic-network-v1/network-catalog-v7`
（255 inputs / 243,392,910 B）。`CARGO_TARGET_DIR` 沿用 internet image 的
`target/x86-os/source-ee4596…`（只作 check 复用，未写 manifest，不是身份声明）。

- **full + openssh**（`os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config,v0303-cosmic-net-internet,openssh-server`）→ **rc0**。
- **同上去 openssh-server → rc0**（第一次遇 shared-cache 并发 `work product index … No such file or directory` 的 transient，立即重试 rc0）。
- **internet-only**（`os-runtime,ported,v0303-cosmic-net-internet`，自动带 state）→ **rc101**：`kernel/build/os.rs:499: ported image catalog exceeds existing budget`。该组合无 applet features → budget 48 MiB，而 v7 catalog 243 MiB。**不是编译错误**；要验证该组合须用小 sysroot（或用带 applet 的完整组合）。`v0303-cosmic-internet-authority-20261223.md` 里“internet-only cargo check exit 0”的旧记录与 v7 sysroot 不能同时成立。
- check warnings：cyxia-kernel 47 warnings（`unexpected cfg "dhcpv4"` 5 处 in `desktop/network/service.rs`、dead_code 等）；非 fail，记录为基线噪声。

## 当前 QEMU 证据（本次 lane 未重跑）

- `artifacts/cosmic-network-v1/os-network-internet-v1/build-manifest.json`
  sha256 **`30aac4b6cb63609cb3314d471cdacd33d8c1fc7a10d1d8a02a986c644856fa4b`**
  （BUILT_NOT_RUN）；kernel `6d841216…`、boot **`967384d5d44066d4d07ec1c35115f08692327edad2e43dc21329134c8b9c807b`**；
  features `os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config,v0303-cosmic-net-internet`；
  sysroot = `network-catalog-v7`（origin sha `5b0ad18e…`）。
- `netweb-session-v2/result.json`: **status PASS**，image=967384d5…，serial
  `6012b78e78779606eb715dd767c6224bf8352e2d5806cc9c17c6a4fb20cfc047`，first_frame 45s；
  result sha `d095c688…`，`netweb-result.json` sha `6822ff54…`。
  `applet_diagnostic`: `state-ok stack=ready ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=dhcp`
  → `tcp-connected elapsed_ms=7` → `tcp-sent=86` / `tcp-received=176` →
  `http-status=200` / `HTTP/1.1 200 OK` → `done result=OK`；host 收到
  `GET / HTTP/1.1`（1 条）。`net_web_probe` ELF 50,768 B sha
  `b350bd2f…` == catalog-v7 receipt `net_web_probe.sha256`。
- `netweb-session-v1` 是失败（缺 `--net user`），不要引用。

## 未运行 / 未验证

- **HTTPS / guest WebPKI / root CA / trusted time** 未 QEMU；**任意 DNS**（只有 DNS-only UDP scope host 测）、
  通用 UDP、Wi-Fi/VPN/IPv6、UI 控制未做 guest 验证。
- 本 lane 未重跑 QEMU / OS build。stage6/7 后源码又有并行改动，旧 `netweb-session-v2` 只绑定
  上面 30aac4b6 manifest 的镜像，不覆盖当前工作树。
- 审计中并发 lane 在 19:30 改了 `user/ported/net_web_probe.c`（`153b3a1c…`，17,432 B）、
  ELF 变 `63f7619d…` 51,000 B，19:34 `net-web-probe-build/build-report.json` 已刷新
  （source/elf 与现状一致，elf_bytes 51,000）；但 `network-catalog-v7` 仍引用旧
  `b350bd2f…`（50,768 B）。随后又出现 `network-catalog-v9`（256 inputs / 245,603,014 B）
  与尚未完成的 `os-network-internet-v2`（只有 boot.bin/kernel.elf/build.log，无
  build-manifest）→ 属并发新 work，本 lane 未验证；引用 `internet-v1` 证据时必须说明它
  绑定 catalog-v7 + 旧 probe。

## 合同 / CI / gitignore

- `docs/design/v0.30.3/contracts/build_features.json` 与 `04_实施阶段与开放事项.md` 已经包含
  `v0303-cosmic-net-config`、`v0303-cosmic-net-internet`；manifest/SHA256SUMS 已 refresh，
  `verify_v0303_consolidated --self-test` rc0。`.github/workflows` 未枚举这些 feature → 无需 CI 改。
- 新增 docs / source 是 untracked（不在 .gitignore，需 lead 一并 commit）。
  `.gitignore` 的 `/artifacts/`（L4）与 `target/`（L2）让全部证据/构建产物不入 git；
  docs 必须写 hash 而不是只给路径。
- catalog-v7 的 origin receipt 有 `net_web_probe` 字段（path/sha256/bytes/feature/source）+
  `netstate_probe` / `nm_shim`；但 `tools/assemble_cosmic_network_applet_v1.py` 里没有这 3 个
  手动追加项的引用 → catalog-v7 **不能由 assembler 独立复现**（存量债，需另开 lane 入资产清单）。
- 另：repo 根有 0 字节 untracked 文件 `\|echo`（18:56，疑似 shell 失误），建议 lead 清理。

## 第 2 轮（2026-12-23 20:10）：三个最终镜像：DNS/HTTP、HTTPS、/proc/cyxia/network-dns

当前 source digest `d85c8d98…` 与三份 manifest 的 `source_sha256` / `producer_sources` 一致
（source 静默窗口）；本轮重跑 `os_x86.validate_build` 三份均 **PASS**。没有更新的 OS 镜像
（最后修改：dns 19:39、tls 19:43、internet 19:44；internet-v1/tls-v1 与 netweb-v1/v2、
nettls-v1、netstate-dns-v1 是历史）。前文 “v9 / internet-v2 未验证” 的注记已由本轮覆盖。

| image | manifest sha256 | boot.bin | kernel.elf | sysroot |
|---|---|---|---|---|
| os-network-internet-v2 | 74ce22f0…5688 | 08442a24…7bb0 | c3f72f0c…a02d | catalog-v7 |
| os-network-tls-v2 | f9424148…13b1 | b8fdc972…0cbb | 71497402…1b2b | catalog-v9 |
| os-network-dns-v1 | b71c8815…9c16 | 32a780fb…e9c0 | 1565e45d…e52e | catalog-v8 |

- **netweb-session-v3 PASS**（internet-v2，DNS A + HTTP）：result `8a3d4e5c…6c62`、
  netweb-result `6564e6d9…5776`、serial `c038438b…498e`；
  `CYXIA_NETDNS v1 count=1 server=10.0.2.3` → `dns-answer name=example.com a=104.20.23.154`
  → tcp-connected 1007ms → `HTTP/1.1 200 OK` → host `GET / HTTP/1.1`。
  net-web-probe ELF 63f7619d…（51,000 B，DNS 默认开）；catalog-v7 raw 243,393,142 / 255 inputs。
- **nettls-session-v2 PASS**（tls-v2，HTTPS）：result `b5a2ffb4…5e48`、nettls-result
  `f00fb17a…5e55`、serial `98f11854…790e`；TLS1.3 + ALPN http/1.1 + SNI www.example.test；
  113 pinned roots sha `e356a521…f12`；WallClock；HTTP 200；host 见到 GET。**仅固定 test CA + 直连 IP**。
- **netstate-session-dns-v2 PASS**（dns-v1）：result `847222a9…339a`、netstate-result
  `8ffa63f8…8705`、serial `52f16c9c…6a40`；`/proc/cyxia/network-dns` 0444 uid0 size 40
  (`CYXIA_NETDNS v1 count=1 server=10.0.2.3`)，write EACCES 13 / unlink EROFS 30。
- 新 catalog：v8 origin `f7daa584…`（255/243,392,910）；v9 origin `940fdb9e…`
  （256 inputs / 245,603,014，+ net_tls_probe）。v9 receipt 含 `net_tls_probe` field。
- **receipt 不一致（应修）**：catalog-v7 的 inputs/additions 已是 DNS 新 probe
  `63f7619d…`/51,000，但 `net_web_probe` 元数据 field 仍是旧 `b350bd2f…`/50,768
  （v8/v9 的该 field 与其 inputs 一致，都是旧 probe）。不影响 inputs 校验。
- 本轮重跑：git diff --check rc0；cargo fmt --all -- --check rc0；
  verify_v0303_consolidated --self-test rc0（documents 20 / machine_inputs 25 / links 793 /
  negative 16；G0 REVIEW_PENDING / G1 NOT_READY）；Python 8 模块 **77 tests OK**（skipped=1）；
  cargo: udp,tls --lib 102；udp_contract 4；webpki_host 8；smoltcp,dhcpv4,udp --lib 64；
  openssh_network **40**；posix inet-sockets 403；nm-shim 34。
  x86 cargo check：full+openssh rc0；full-no-openssh rc0（用 tls-v2 的 cache namespace）；
  internet-only 仍 rc101（kernel/build/os.rs:499 budget 48 MiB vs v7+ catalog）。
- 合同：build_features.json 45 条声明与 kernel/Cargo.toml 逐项 match；新 kernel features
  net-config / net-internet 已登记（04 表也有）；**未发现未登记 kernel feature 或 gate 常量改动**。
  注意 `openssh-server` 本轮加了 `cyxia-net-transport/udp`（该 feature 不在现有
  build_features 合同内；无 gate 破坏，但文档未记）；crates/net-transport 的
  `wifi-control`/`udp` features 也超出合同范围（合同只覆盖 kernel / kernel-core）。
  另：lane1 DNS doc `result sha 8a3d4e5c…6b62` 后缀应为 `…6c62`。
- 仍未做：公网 CA HTTPS / 任意域名（QEMU 仅 example.com + 固定 test CA）、AAAA/DNS cache/
  TCP fallback、IPv6/ICMP/PMTU、UI StateChanged QEMU、配置持久化（config RAM-only）。
