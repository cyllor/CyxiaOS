# lane6：net-web-probe 受信客户端 + build/启动集成（草案）

> **2026-12-23 晚续补**：`NETWEB_ENABLE_DNS` 现默认 1；客户端读 `/proc/cyxia/network-dns`
> 的第一个 server 做 `example.com` A 查询（支持压缩/CNAME）。新 ELF sha `63f7619d…285f`
> 已在 network-catalog-v7 / `os-network-internet-v2` 上 QEMU PASS，见
> `docs/implementation/v18-cosmic-network-dns-qemu-20261223.md`。下文关于“默认关闭 / 未 QEMU / 未实机”
> 的陈述是早期 HTTP-only lane6 的历史状态，以续补文档为准。

2026-12-23；`work-cosmic-network-write-v1` @ `345b8dbc` + 第6阶段未提交改动。未 commit。
lane2 的 authority：`v0303-cosmic-net-internet`（state+ported+udp；`NativeNetAuthority::InternetClient`，
仅 `user.rs:1894` 的可信 immutable-image 名 `net-web-probe`）。本刀不碰 TLS/WebPKI/nm-shim。

## 新增 / 修改

- `user/ported/net_web_probe.c`（新）：最小 Linux-personality HTTP 客户端，输出 `NETWEB_PROBE …`。
- `tools/os_cosmic_netweb_probe.py`（新，QEMU harness 草案）：启动 localhost HTTP fixture，
  `posix exec net-web-probe`，串口+宿主请求双侧判据。
- `tools/test_net_web_probe.py`（新，5 host tests）：source wiring、引脚 SDK 编译、本机 loopback 真实
  C 程序成功/失败路径、`assess()` 负例。
- `kernel/build/os.rs`：`if feature("v0303-cosmic-net-internet") { names.push("net-web-probe"); }`
  （只进 names，不 required，和 netstate-probe 同形；catalog 缺失会跳过，harness 会拒绝）。
- `crates/shell/src/lib.rs`：posix exec 白名单加 `"net-web-probe" => "net-web-probe"`。
  shell crate 没有 feature 系统；不新造 shell feature。**真正可用性仍由 image 是否带 feature**：
  无 `v0303-cosmic-net-internet` 的 build 不会嵌入 net-web-probe.elf，白名单只是名字映射，不授权。
- `tools/os_x86.py` 无需新增：lane3/lane2 已加入 `NETWORK_INTERNET_FEATURE` 与 `OS_FEATURES`
  （`select_features` 接受），本刀只验证（test_net_web_probe 断言）。
- 构建产物：`artifacts/cosmic-network-v1/net-web-probe-build/{net-web-probe.elf,build.log}`：
  source sha `904ec56a…f11780`，ELF 50,768 B sha `b350bd2f…7376fd`，静态 ET_EXEC x86-64
  （`file`），command 见 §build。ELF 与 netstate-probe 一样为 load base 0x1000000 的 musl 静态 ELF。

## 协议（stdout，一行一个 `NETWEB_PROBE …`）

1. 读 `/proc/cyxia/network`：`state-fstat` / `state-read=<n> line=<escaped>`；
   `state-ok stack=ready ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static`。
   `stack!=ready` / ipv4 none/0.0.0.0 → `state-not-ready` → `done result=FAIL stage=state`，exit 2。
2. 可选 DNS：默认 **关闭**；编译 `-DNETWEB_ENABLE_DNS=1` 才发一条手写 A 查询到 `10.0.2.3:53`
   （`example.com`，id 匹配，只接受 IN/A；跳名支持最多 8 次压缩指针，不支持 CNAME 跟随）。
   输出 `dns-query` / `dns-answer name=… a=…` 或 `dns-*-fail`；DNS 失败**不**影响 TCP 结果。
3. TCP：AF_INET `SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC`；`wait_ready()` 每阶段用
   `poll` 限时 `NETWEB_TIMEOUT_MS`（默认 8000ms），`connect` 后 `getsockopt(SO_ERROR)`；超时→
   `tcp-connect-fail errno=110`；`socket` EACCES→`tcp-socket-fail errno=13`→`done result=FAIL stage=socket`。
   `tcp-connected` → `tcp-sent bytes=87`（固定 `GET / HTTP/1.1`，`Host: 10.0.2.2:<port>`）→
   `tcp-received bytes=…` → `http-status=200` → `http-line=HTTP/1.1 200 OK` → `done result=OK`。
   失败一律 `done result=FAIL stage=<state|socket|address|connect|send|recv|http>` 且 exit≠0。
4. 默认 `NETWEB_HTTP_HOST=10.0.2.2`，`NETWEB_HTTP_PORT=18080`；
   `NETWEB_STATE_PATH`/`HTTP_HOST`/`HTTP_PORT`/`TIMEOUT_MS` 均可 `-D` 编译期覆盖（仅 host 测试用）。

## 构建 / catalog 步骤（照 netstate-probe 的命名）

```sh
cd W
SDK=/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/sysroot/x86_64-musl
$SDK/bin/x86_64-linux-musl-cc -O2 -Wall -Wextra -Werror \
  user/ported/net_web_probe.c -o artifacts/cosmic-network-v1/net-web-probe-build/net-web-probe.elf
# 把同一 ELF 放到 catalog 根（不是 rootfs）：<catalog>/net-web-probe.elf
# 若用 cosmic-network-applet-origin.json 的同一 add 口径，补 additions/inputs 及 raw_bytes +50768。
# 然后 os_x86 build（--graphics --ported，extras 含 v0303-cosmic-net-state 和 v0303-cosmic-net-internet）
#   kernel/build/os.rs 只在该 feature 下 push name；catalog_inputs 自动把新 ELF 纳入 build-manifest.external_inputs。
# 无新 rootfs/desktop/图标；README/许可也不新增（probe 是内部 ELF，不是桌面应用）。
```
- feature 组合示例（完整桌面）：`os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,v0303-cosmic-net-state,v0303-cosmic-net-internet`（可另加 dhcp/config）。
  只用 `v0303-cosmic-net-internet` 的 Cargo 也会带 state+ported+udp（feature 定义），但 os_x86 的 manifest
  `features` 校验需你显式包含已选的 extras；实际命令用 `--graphics --ported --feature …`。
- 该 feature 的可信授权在 lane2：`user.rs:1894` 的 `net-web-probe => InternetClient`；
  `Service::socket/connect` 允 TCP；fork/exec 丢 authority 是 lane2 设计（本 probe 不 exec 自己）。
- `--net user` 必须；DNS 用 slirp 10.0.2.3；网关 10.0.2.2 映射 host loopback。

## QEMU 判据（草案，未运行）

```sh
cd W/tools && python3 -m unittest -v test_net_web_probe     # 5 OK（本刀已跑）
python3 tools/os_cosmic_netweb_probe.py --build BUILD --output new-capture --net user --http-port 18080
```
- host fixture 只在 `127.0.0.1:18080` 接受并记录真实 GET（200 固定 body）。
- **PASS 需全真**：serial `NETWEB_PROBE state-ok stack=ready … gateway=10.0.2.2`；`tcp-connected`；
  `http-status` ∈ [200,400)；`NETWEB_PROBE done result=OK`；host 侧 `observed` 至少一条 `GET /`。
  缺任一项（或 host 未见请求）→ `FAIL`；`tcp-socket-fail errno=13` 单独标 authority denied，
  不得记 PASS。`network_function_verified` 仅在上列全过为 true。
- 反例：不挂 listener → `stage=connect`；无 InternetClient build → `stage=socket errno=13`；
  无 state / ipv4 none → `stage=state`；`state` 失败时不得继续打 TCP 成功。
- host 实跑（host compiler + loopback）已覆盖成功 + 非 ready；SDK 编译已过；**未 build 新镜像 / 未 QEMU**。

## 未决 / blocker

- 真实镜像尚未重建：旧 build-manifest 不含 net-web-probe；需先执行上列 catalog/f copy + build。
  磁盘仅约 0.7 GiB free（9 成满），本刀未复制 233 MiB catalog，也未试 kernel 重建/QEMU。
- `docs/design/v0.30.3/contracts/build_features.json` 与 04 文档目前仍缺 `v0303-cosmic-net-internet`
  （lane2 报告也记录）；不改设计合同（避免与其它 lane 冲突），合并前需同步/重算 SHA。
- QEMU 真实 HTTP host 端口/服务未定；本刀固定 18080，若要用别的端口须用 `-DNETWEB_HTTP_PORT=…`
  重编 ELF 并给 harness `--http-port`。DNS 仅编译可用，未实机；没写 CNAME/TTL/TLS。
