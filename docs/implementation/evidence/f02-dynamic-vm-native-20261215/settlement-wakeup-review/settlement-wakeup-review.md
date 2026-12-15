# Settlement 通知与 CPU0 休眠：只读下一步审核

## 结论

**不能只把 `settlement_poll_needed()` 改成 `pending()` 或 `occupied()`。** 现有通知是 `SEV`，CPU0 等待为 `WFI`；当前在业务开放时持续安排 2 ms wake，正是覆盖“空检查之后，worker 才发布 retained settlement”的保障。移除这层 timer 而不补通知协议，会延长可发生的发现间隔，并可能影响 RT。

审核源码已核对为提交 `df740b640fef34e184c1f2d1827ae240d24a27bb` 的原字节；逐文件 SHA-256 保存在 [settlement-wakeup-review.json](settlement-wakeup-review.json)。本轮未修改源码、未运行 host 测试、未运行 Guest。此结论是后续方案的静态安全检查，不是原始 19f6 失败根因的新断言。

## 当前机制与缺口

| 环节 | 源码事实 | 对缩小 polling 条件的含义 |
|---|---|---|
| worker 发布 | [`settlement::submit`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business/settlement.rs#L182) 在 gate 一次尝试失败后，向本 CPU mailbox 发布完整请求，随后只调用 `signal_scheduler_event()`。 | 未来请求可以在 CPU0 最后一次空检查之后才出现。 |
| 共享发布 | [`Mailbox::publish`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business/settlement/mailbox.rs#L64) 完成 payload 写入后 Release 发布 `PENDING`。 | 数据发布有序，但 Release 本身不使睡眠 CPU 执行。 |
| 通知 | [`signal_scheduler_event`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business.rs#L799) 只有 `dsb ishst; sev`；`release_scheduler` 与 `complete` 也用它。 | 没有现成的 worker→CPU0 settlement SGI。源码已明确 foreground timer 覆盖 WFI。 |
| CPU0 等待 | [`run_tasks`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_resident.rs#L3270) 检查后安排 2 ms wake，随后进入 [`wait_until`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_resident.rs#L3510) 的 timer + WFI。 | 把条件缩为当前 pending/occupied 会失去未来发布的定时保障。 |
| worker 等回执 | [`worker`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business.rs#L1885) 保留 `pending_permit`，只尝试 `take(slot)`，没拿到则 `poll_later()`。 | worker 的 2 ms 私有 timer 不能唤醒 CPU0，也不重复 submit 来补发通知。 |
| CPU0 基础 timer | `run_tasks` 的初始 wake 是下个 100 ms 对齐边界；console/control/file 只能在相应条件满足时缩短它。 | 存在没有其他提前事件的合法路径，发现可延至接近剩余 100 ms；这不是实测，也不是无限挂死断言。 |
| 1 ms rearm | [`smp` timer IRQ 分支](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/smp.rs#L532) 在首次 IRQ 后才 rearm；[`resident::timer_period_ticks`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/resident.rs#L115) 为 1 ms。`wait_until` 先覆盖 compare，返回后又 disable timer。 | 该 rearm 不会在首次较远 deadline 前自动产生 1 ms tick，不能补上竞态。 |

可发生的静态顺序：CPU0 见空 → 选择较远 wake → worker 因另一个 CPU 持有 scheduler gate 而将记录 Release 为 `PENDING` → `SEV` → CPU0 执行 WFI。即使 gate owner 随后释放再发 SEV，也没有能打断当前 WFI 的 settlement IRQ。记录仍有完整 custody，但原先的空闲发现时间保障已改变。

## SGI/event 是否已经足够

不够。底层 GIC 有 `send_sgi` 与硬件 target 注册设施，但当前 signed-native [`smp` IRQ 分支](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/smp.rs#L512) 没有 settlement SGI 接收路径；不支持的 active IRQ 会到 `fatal`。SGI13/14/15 已分别服务 VM stop、TLB 和 terminal stop，不可随意复用其语义。

另一个平台模块存在 [`SGI0 domain mailbox`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/platform/virt/domain_platform/ipi.rs#L79)，但当前 producer 和 signed-native IRQ 分支未接入，且其 `request_ipi` 只允许 CPU0 发送，不能直接当作现有 worker→CPU0 通知。

**即使新增发送 SGI，也不能只在现有 WFI 前加一次空检查。** 当前 runtime wait 在 WFI 前先 unmask IRQ；如果通知 IRQ 此时已被处理并 EOI，随后仍可能执行 WFI。必须证明 check→sleep 的完整握手，例如保持可验证的通知序号/等待者状态，并使用与 IRQ 消费次序一致的睡眠协议。改为 WFE 也需要独立证明 event 清除、发布和 timer/terminal IRQ 的次序，不能作为一行替换承诺安全。

## 最小安全切入点

最小功能边界是 **`Release(PENDING)` 发布端 + CPU0 空闲进入端 + bounded IRQ 收取端**，而不是先改 polling bool：

1. `settlement::submit` 完成原 mailbox 发布之后，提供 CPU0 可观察的可靠唤醒。不要把 `COMPLETE` 的 worker 回执通知方向误改成 CPU0 通知；worker 的既有轮询路径应保持。
2. 在 `Budget::idle_until / wait_until` 的最后空检查与休眠之间建立握手，覆盖 worker 尚在执行、WRITING 尚未完成、刚发布以及通知在 WFI 前已消费的所有次序。
3. 为当前 native profile 接入已注册物理 CPU0 target 的有界通知处理；IRQ 只确认/记录唤醒，不获取 Scheduler gate、不执行 apply、不发布结算回执、不授予新预算。重复或合并 IRQ 必须幂等。
4. 只有可靠通知条件已成立，才允许空队列使用较远 deadline；有 `PENDING`、gate Busy 或不能证明通知可用时，继续原有限重试保障。通知不可用的退路必须在允许长 idle 前成立，不能等 CPU0 已睡下后才在 worker 侧设置一个它不会读到的标志。

这些是待实现、待验证的协议要求。现有代码不能满足其第一至第三点，因此本轮不建议单独缩小谓词。

## 必须保持并验证的不变量

- **Custody 与一次应用：** `PENDING → CLAIMED → APPLIED → COMPLETE → EMPTY` 的原身份/sequence 不变。`APPLIED`、`COMPLETE` 都属于 occupied，但都不是 pending；失败 Recovery 结算留下的 APPLIED 不能重新 apply，原 permit 只能在所属 worker Acquire 取走 COMPLETE 后释放。
- **独立付费：** 继续使用 `settle_pending_business` 的 100,000 ns CPU / 2,000,000 ns wall Recovery grant；apply 之后必须先成功结算同一 grant，才能 Release COMPLETE。不改变 remaining credit、对齐窗、原角色/console 优先次序或 kernel Coordination 2 ms 额度。
- **时序范围：** 现有 2 ms 是空闲时的 retry wake 上限，不是无条件端到端结算 WCET；CPU0 前台角色回合、Recovery 可用额度和窗末条件本来就会影响服务时刻。新方案不能额外延长这条已存在的发现/重试路径。
- **RT 时间：** [`settlement::apply`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business/settlement.rs#L113) 在实际应用时读取 `now_ns()` 作为 finished time，RT 路径把它传给 [`realtime::settle_dispatch`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/kernel/src/arch/aarch64/production/signed_business/realtime.rs#L226)。晚发现会影响 deadline/periodic completion 判定，不能称“仅减少空轮询、RT 不变”。不得用更早的请求时间替代 finished time 来掩盖延迟。
- **中断兼容：** 验证通知在 CPU0 EL1 foreground、WFI、paid EL0 role、terminal stop 与 TLB/stop IRQ 重叠时都保留原完成/停止语义；硬件 target 不可假定为逻辑 bit 0；通知状态和新静态表照常计入元数据。
- **合并与关闭：** 多 worker 同时发布、通知合并、duplicate/stale IRQ、epoch close、最后一条被消费与下一条发布并发，都不能清除较新的通知或提前放开 scheduler priority。
- **实际预算：** 新通知开销仍须进入原 CPU0 计量；事件化可能减少空醒，也可能产生突发通知，不能从当前静态分析保证它一定通过 2 ms 门。

针对未来实现，最有价值的最小验证集是上述发布/睡眠交错、pending gate Busy、多个 producer、APPLIED 失败保管和 RT 接近截止的组合，并加入移除通知/移除最后检查/提前清标志的有效负控。当前 [`test_signed_scheduler_settlement.py`](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/tests/host/test_signed_scheduler_settlement.py#L24) 主要验证真实 mailbox/账本 custody；其 [host wake seam](https://github.com/cyllor/CyxiaOS/blob/df740b640fef34e184c1f2d1827ae240d24a27bb/tests/host/native_scheduler_settlement_harness.rs.in#L35) 只把 `signal_scheduler_event` 替换为原子计数，不能证明原生 WFI/SGI 时序。后续必须有绑定固定源码的原生唤醒与 deadline 证据；本轮未执行这些验证。
