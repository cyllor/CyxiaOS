# x86 有线 connect/disconnect 与最小 apply（lane 2）

日期 2026-12-23；W=`work-cosmic-network-write-v1` @ `345b8dbc`。未 commit。未改 `network/config.rs`、`user/netstatus.rs`、`user/linux.rs`、`user/*`、`crates/posix`。

## 0. 结论

- `TcpSet` 没有公开的“原地改地址 / 启停 DHCP”入口（`apply`、`unapply`、`start_dhcp` 均私有）；**不重建 Service/缓冲**，而是在 CPU0 下：清空 user 端点 → 清 Backend 计账 → TcpSet abort/停 DHCP/清地址 → 同一组静态 RX/TX/STORAGE 上重新配置 source。这样保留 `InetSockets` 的代际，旧 raw handle 不会 alias 新 socket。
- 已实现 `disconnect`/`apply` + config generation 消费。**down 的 v1 行是 `stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=none dhcp=none ...`**（不新增字段，现有 probe 拒绝 unknown field）；不是 `stack=absent`，也不是 connected。
- **阻断点**：`CYXIA_NETCFG v1` 只有 static/dhcp，没有 down/clear 写文法；目前没有用户态 control transport 调 `disconnect` 或写 config（shim ControlClient=Unavailable）。未跑 QEMU。

## 1. TcpSet 可行性 / 最小安全方案

- 不能对 smoltcp Interface 做半路 IP 增删而不处理 socket/slot/queued 数据；也没有 `TcpSet::set_source` 公共 API。
- 不选“drop 整个 Service 再 new”：`InetSockets::generations` 会重置；用户进程仍持有的旧 raw handle 可能再次命中新 generation（owner 相同）→ 串到新连接。也避免重分配 pinned RX/TX/STORAGE。
- 新增 `TcpSet::disconnect(now_ms)`：停 DHCP 并 `sockets.remove(handle)`；`abort_all` 所有 16 TCP 槽（无 graceful FIN/TIME_WAIT 保留）；最多 3 个 bounded poll turn 仅在旧地址尚存时补发 RST，遇无帧提前停；清 IPv4/路由/acquired/DNS、所有 `Use::Free`、重置 ephemeral port。排队数据丢弃；监听/半开/已建立都被 abort；不再接受连接。
- 新增 `TcpSet::reconnect(source, now_ms)`：先检查 `failed`/时钟，再 `NetConfig::checked`（static），拒绝 Loopback；若校验失败**未动旧配置**。通过后 disconnect + “static apply / start_dhcp(now)”；任一错误后无地址，`failed` 保持，后续 apply 返回 `Closed`，不自称已连接。
- `Backend::reset_after_disconnect` 清 charges/listeners/observations/wakes/errors/established/terminal/peer_fin/read_shutdown（保留 turns/frames）；其他 lane 已加的 UDP 槽也在此关闭。

## 2. Service 状态机

- `state.rs` 新增 `LinkState { Up, Disconnected }`（`state.rs:25`）。`Status` 新增 `link`、`generation`、`last_error: Option<Errno>`（`service.rs:49-58`），并保存显式 `source`（不再每次 status 猜测）。
- `Service::disconnect(now)`（`service.rs:666`）：已 down 则幂等返回旧 generation；否则 `invalidate_endpoints` 逐个经 `InetSockets.close` 释放（bump generation，旧 raw handle→BADF），清空 32 项 authorization，调 `Backend::reset_after_disconnect` 与 `set.disconnect`，`source=None`，`link=Disconnected`，`generation += 1`，清 last_error。down 时 `socket()`→`ENETUNREACH`、不占槽、不增 denied（`service.rs:259` 附近）；`datagram_socket()` 同理。
- `Service::apply(source, now)`（`service.rs:715`）：**先校验**（非法 static→`EINVAL`，state/generation 不变、仅记 `last_error`；Loopback 拒绝）；若 Up 先 `break_link`（断全部端点并 `gen+=1`），再 `TcpSet::reconnect`。成功：source kind/link=Up/last_error=None/gen+=1；失败：保持 Down、`last_error=errno`，**不回滚旧配置**（旧地址不复活）。所以 Up→apply 成功 gen 增 2，Down→apply 成功增 1，失败观察的是“回滚”即不回滚。
- `Status::snapshot_v1()` 不改 schema：down 为 `stack=ready ... ipv4=none ... source=none dhcp=none endpoints=0 ...`。消费者可据此（nm-shim Device.State=30，无 ActiveConnection）识别断开；没有 `connected` 字段，`stack=ready` 只表示服务存在。`LinkState/generation/last_error` 仅在 kernel `Status`，不写入 v1 文件（避免破坏固定 FIELDS 校验的 probe 与 netstatus 测试）。
- 并发/所有权：所有状态变更只经 `runtime::with`（CPU0 + BUSY 互斥）；`network::disconnect()` / `apply_config()` 是 kernel-internal、非 syscall、无新 ABI；写配置权威仍是 lane1 的 `ConfigAuthority::NmShim`。读 snapshot 的任意 CPU seqlock 路径不变。

## 3. config 消费（lane1 `CYXIA_NETCFG v1`）

- `runtime.rs:298-326`：`poll_turn` 内在 CPU0 读 `config::snapshot_v1()`；`HANDLED_CONFIG_GENERATION` 只在 generation 变化时尝试一次（先记录再 apply，失败不会每 turn 重试；新写才重试）。`apply_pending_config` 调用 `Service::apply_config`：`Static(net)` → apply static；`Dhcp` → apply DHCP（仅当本 build 有 `v0303-cosmic-net-dhcp` 对应的 transport dhcpv4，否则 `Opnotsupp`）。返回值是 link-state generation；`with()` 随后照常 publish snapshot。
- `Service::apply_config`（`service.rs:749`）只做映射/检查，不解析字符串；`NetworkConfigV1` 校验已在 lane1 parse 完成，static 这里再 `NetConfig::checked` 一次。
- 为使仅 `v0303-cosmic-net-config` 的 build 也 tick，`kernel/src/runtime/os.rs:249` 的 `poll_turn` 门从 dhcp 扩成 any(dhcp, config)（**唯一改动的非 network 文件，1 个 cfg**）。
- 仍无 down 提案：要用户路径触发 disconnect，lane1 需加 down/clear 写或 lane8 加 transport/调用；当前只能 kernel 调 `network::disconnect()`。

## 4. 测试 / 验证

- 新增 host 测试（`service.rs` 5、`tcp_set/tests.rs` 4）：down 后新 socket=ENETUNREACH/旧 handle=BADF/幂等；static→static 重配后 socket 恢复；非法 static 不改 state/gen；sticky failed 后 apply 失败保持 Down+last_error=Pipe；`apply_config` 映射；真实 ESTABLISHED 流 abort 后对端 Closed、`acquired=None`、槽 Free；DHCP assigned→disconnect→static 后晚到 lease 不复活；static→DHCP 为 pending 无地址。
- 通过：`cargo test --locked -p cyxia-net-transport --features smoltcp,dhcpv4 --test openssh_network` → **30 passed**；同 features `--lib tcp_set` → **24 passed**；x86 `cargo check`（features `…,v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config`，`target/x86-os-check`，`CYXIA_SYSROOT=network-catalog-v6`）→ **exit 0**；state-only 同法 → exit 0。`--features …,udp` 本轮被另一 lane 的 dns.rs WIP 挡住，未作为失败计入。
- QEMU 方案（未跑）：build 含 state+dhcp+config；`--net user --nm-shim`；先以 netstate-probe 读 baseline `dhcp=assigned`，由授权 shim 写 `CYXIA_NETCFG v1 mode=static ipv4=10.0.2.16 prefix=24 gateway=10.0.2.2\n`，等一个 OS loop 再读应 `source=static` 新地址；再写 `mode=dhcp` 应 `dhcp=pending→assigned`；down 需要新增 down 入口后才能从 guest 验收。

## 5. 未决 / NOT_RUN

- 未 QEMU、未 build 镜像、未跑 aarch64/openssh-server 组合 check。
- `apply` 无自动回滚到旧配置（设计选择：宁可 down，不复活旧地址）；失败后要重新 write/apply。
- `TcpSet::reconnect` 后 OpenSSH 专属 UDP 槽已被关闭且不会自动重建（该 closure 无 UDP 重配需求；新功能需自行加回）。
- UI/control 尚未接线：applet wired 无 connect/disconnect 入口；nm-shim 仍 UnavailableControl；写 config 只是 proposal，不是 accepted/connected。
