# F02-07：明确有限生命周期配置与保留回执容量

日期：2026-12-14。审核基线：`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`。

**本提交完成审核建议的第一步：声明并机械绑定现有有限服务周期，提供真实 owner 容量观测。长期持续循环及已确认历史退休仍为 OPEN。** 没有通过扩大数组、提高 ID 上限、删除旧回执或重置计数来宣称缺口关闭。

此页保留第一阶段 revision 1 的证据范围。后续 revision 2 已将受保护 same-root thread 接收方的确认历史退休接入原 owner，详见 [已确认线程历史退休](f02-07-confirmed-history-20261214.md)；长期循环与 child actor 代际复用仍未关闭。

## 实现

`VerifiedNativeOwnerRuntime::lifecycle_limits()` 返回现有试验格式的明确实现上限。它与已签名运行时种类关联，不重新解释 CYXOWNR1/CYXGRP01 的保留字节，也不是新的可消费额度或新的全系统 Profile 批准。

| 限制 | 实际含义 | 归还条件 |
| --- | --- | --- |
| `child_identities_per_group_boot = 32` | 该 native Group 在同一启动代际中的累计 child 身份区间；不是全系统并发线程上限 | 当前实现不复用旧身份，退出不归还此区间 |
| `constructor_receipts_per_owner = 128` | 原 D02 owner 的累计 request/digest/结果保管行 | 当前实现没有历史退休协议，终态也不自动释放 |
| `reuse_retired_identity = false` | 旧代际或旧身份不能因物理槽空闲重新获得执行权 | 必须另行设计、实现并验证复用证明 |
| `evict_terminal_receipt = false` | 历史请求仍返回原终态；不得因接近容量而覆盖它 | 必须有受保护的接收方确认及迟到回放协议 |

原 native `CHILD_LIFETIMES` 直接消费上述 Profile 常量；D02 的数组长度与公开限制使用同一个 `MAX_RETAINED_RECEIPTS`。两层不是平行的身份或预算 owner。具体可服务次数仍可能更小：已有保留回执、失败构造、其他资源和实际签名组 ID 的可用区间均可先阻止新请求。

`Owner::receipt_capacity()` 在原 owner 门下进行固定 128 行只读扫描，返回 retained、available、queued、unknown、live、retired、rejected。七类状态满足：

```text
retained = queued + unknown + live + retired + rejected
available + retained = 128
```

这里的 `available` 仅为历史行空间，不能替代全局线程、组线程、待创建、创建速率、VM 或实际 CPU 准入。unknown 保留原占用；真实停止证明失败时 live 不变。读取不会推进时钟、消耗或退还令牌、删除历史、改变执行权。

这是受保护的内核读取接口。现有 D02 SnapshotReply v3 字段和用户 ABI 未被重解释；尚未将该新结构作为用户可读遥测协议发布。

## 验证

新 `v0303_lifecycle_capacity` 直接运行生产 D02 owner，构造和停止证明为明确的主机 seam。启用 native-owner feature 时 6 项通过，并与已有 D02 owner 3 项回归共同通过；默认 feature 配置下适用的 4 项也通过。

- 连续 32 个创建/退出：每次 live 回到 0，retired 从 1 增至 32，旧请求回放不新增构造或历史行。
- 在纯 D02 owner 上执行 128 个创建/退出：live 为 0，但 retained 为 128，新的第 129 个请求返回 Exhausted；最早请求仍返回原 Created 身份。
- Unknown、停止证明拒绝、错误代际退出均不释放空间；同 request_id 不同 digest 被拒绝。
- 授权前拒绝不占历史；已接受构造的 NoEffect 终态占一行，重复请求不额外占行。
- 连续读取不改变排队请求、令牌或原时钟顺序。

**128/129 项是独立 D02 层实验，不是原生 Group 第 129 次创建的实验。** 原生更早的 32 身份边界仍然存在。

合法 runtime-parallel 签名 catalog 的 AArch64 release typecheck 通过。未执行本项原生长时间 create/exit、身份重用或历史退休；这些结果是 NOT_RUN。初次 host 命令因未启用 native-owner feature 导致导入失败，随后为相关测试增加正确 feature 条件，原日志保留；此编译失败不计为行为 RED。

复现：

```sh
cargo test --locked --offline -p cyxia-kernel-core \
  --features v0303-native-owner-trial \
  --test v0303_lifecycle_capacity --test v0301_d02_owner
cargo test --locked --offline -p cyxia-kernel-core \
  --test v0303_lifecycle_capacity
```

源码和日志摘要见 `evidence/f02-07-20261214/manifest.json`。

## 下一阶段关闭条件

真正持续服务需要同一事务内证明旧 Context、VM、FD/OFD、scheduler、D02 和所有在途消息的退休，明确结果接收方确认、已确认历史的低水位及迟到回放拒绝。然后才能引入身份代际复用和有限历史回收。不能先清除 D02 行再依赖调用方不重试；不能把超时、父进程退出或空闲物理槽当作退休证明。本项不增加上述未经证明的权限。
