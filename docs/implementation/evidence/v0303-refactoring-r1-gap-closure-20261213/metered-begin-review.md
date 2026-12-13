# 原 VirtIO block begin 计量接入：独立只读复核

日期：2026-12-13。复核者：`r1_gap_inventory`。实现者：`dynamic_file_owner`。

## 结论与边界

**限定通过：已冻结的 9 个源码/测试文件中，未发现仍未处理的受理、发布、拒绝或请求保管阻断。** 实际零区扫描 READ、普通 READ/WRITE 和 FLUSH 都已接入原执行预算回调；回调拒绝继续使用原 block owner 的保管与终态路径。复核期间发现的三处问题已在最终源码中修正。此结论基于源码独立审查、实施者提供的实际测试日志及其 SHA-256 复核；复核者没有改生产源码、重新运行测试或重新运行 Guest。

这不是新的 Guest 验收结论，也不证明新分段的目标机最长耗时已经满足预算。固定提交 `31cfb9aeff675dcb30400105551a9ad4def25192` 的 SDK、dynamic-epoll、runtime-epoll 三次真实执行仍保留为 FAIL。前两次的 Coordination 拒绝与第三次的 Recovery 单次超额必须分别保留，不能用本次 host 通过改写。

基线提交仍为上述 `31cfb9ae`；审查对象为其后的未提交冻结差异。实现者冻结清单为 `/workspace/scratch/2d452d904f50/validation/dynamic-file/metered-begin-source-freeze.json`。复核者重新计算了清单中 9 个文件及 6 份日志的 SHA-256，全部匹配；完整绝对路径和哈希见同目录下 `metered-begin-review-evidence.json`。冻结文件的后续语义变化不在此结论内。

## 原失败与本改动的关系

`runtime-epoll-final` 的旧捕获将未计量段定位到 `read_zero_batch` 中首个 2048 字节 READ 的 `device.begin`：入口 CPU 284,011,116 ns，出口 CPU 289,546,051 ns，相差 5,534,935 ns。随后原 Recovery 结算记录 8,522,078 ns，超过 8,000,000 ns 的原 grant。这个定位没有把耗时进一步归于某一个 MMIO、缓存维护或容量读取指令。

本改动在原 begin 的完整容量快照和私有请求准备之间增加既有回调，使该调用不再只有外层前后两个结算机会。它没有改变 Coordination/Recovery 预算、operation margin、250 ms 请求超时、队列容量或 DMA 范围，也没有增加另一份资源账本。新门会增加结算次数，实际目标运行的影响需要另行验证。

旧捕获使用新增 decoder 仍可读取。实施者的 `/workspace/scratch/2d452d904f50/validation/dynamic-file/metered-begin-legacy-capture.json` 绑定原 `runtime-epoll-final/guest/failure-block-budget-observation.bin`，复核者确认原 raw SHA-256 未变化。完整三次首拒绝分析仍在 `startup-first-failure-review.md` 与 `startup-first-failure-decoded.json`；本次未修改它们。

## 已发现并修正的问题

| 发现 | 为什么必须处理 | 最终源码确认 |
| --- | --- | --- |
| 初稿只把普通 `transfer` 接入新入口，实际发生超额的 `read_zero_batch` 仍走旧 `begin` | 已定位的首个零区扫描 READ 会继续缺少内部计量 | `scratch_blk.rs` 的零区扫描、普通传输、FLUSH 三条入口均调用 `begin_with_checkpoint`，分别保留 Driver 与 Checkpoint 错误类型 |
| 新回调可以等待，原 queue/status/used-head 检查不能充当跨等待的授权 | 恢复后直接准备或提交会沿用旧检查结果 | queue 内的第 3、4、5 个正常门恢复后调用 `recheck_submission`，重新验证原绑定、状态和返回头 |
| 第 5 个门后自动 drain 的年龄判断最初仍使用门前 `now` | 等待跨过原 MAX_DELAY_NS 后可能继续沿用旧的未到期判断 | 仅重新读取 `publication_now` 以判断是否发布；`pending.started`、`slot.started`、原 token/generation 和批次策略不续期 |

## 关键语义复核

| 关系 | 审查结果与源码依据 |
| --- | --- |
| 旧入口兼容 | `BatchedBlockIo::begin` / `begin_recorded` 与旧 queue `enqueue_parts` 共用新内部实现，但 `METERED=false` 保留原 `require_capacity`、旧检查及发布时间分支。无实际回调、无新增观察门，原公开返回类型不变。 |
| 容量快照与错误优先级 | `require_capacity_with_checkpoint(CapacityCheck::Begin)` 复用原完整 generation/lo/hi/generation 快照及最多 8 次尝试；回调位于完整快照之后。已经发现的状态/容量故障先作为 Driver 错误返回，后续预算拒绝不能覆盖它。快照仍只证明采样时刻的状态；完成时的原容量、generation、状态及响应校验继续存在。 |
| 受理前拒绝 | 前四个正常门位于新请求的 DMA 私有写入之前。拒绝可封住 owner，但不会凭空生成新 token、pending 或可复用脏槽；更早已存在的请求保持原状态。 |
| 私有准备后的拒绝 | header、状态字节、描述符及 DMA 同步完成后，先建立原 Private slot、token/generation、private 队列项和 `pending`，再调用 `record(token)`，最后才执行第 5 个门。即使 public begin 没有把 token 返回给调用者，原 owner 仍能在 `terminal_custody` 中枚举请求；不能 ACK、回收或复用为 Free。 |
| 已发布请求 | 新请求之前的 `flush_due` 可以发布旧 Private 批次。随后拒绝只停止后续工作，不回滚旧发布，也不制造完成证明；原 Published token、start 和 DMA 保管仍在。 |
| 原子发布 | `queue.drain` 中 Private→Published、avail 元素、avail.idx release、notify 和既有发布簿记保持原顺序，内部没有新 checkpoint。新门不把半次发布切成可取消事务。 |
| 拒绝的终态 | `PollError::Checkpoint` 由原 block owner 执行软件 `fence_for_recovery`，保留 Private/Published/Complete 与 pending。scratch 的 `drive_metered` 继续封存原 terminal custody，并保留 Checkpoint 原错误；没有把预算拒绝转成设备 reset、ACK、成功完成或取消确认。Driver 错误继续原设备故障/cleanup 路径。 |
| 超时与批次年龄 | 原 request start 在准备前捕获；原 queue slot start 在 Private 建立时捕获。回调更新发布年龄判断，不更新这些 start，不扩大固定请求超时，不重新分配 token/generation。 |
| 观察数据 | 仅追加 DiagnosticStage 36–40；原编号不移动，原 256 字节观察槽不扩容。begin 标记只在 begin-before 相位有效，poll ordinal 为 0；decoder 限定版本、阶段及相位组合，保持 `authoritative=false`。标记不是 published/completed 或预算成功证明。 |

主要实现文件均位于 `/workspace/scratch/2d452d904f50/CyxiaOS/`：

- `crates/driver-virtio/src/block/batched.rs`：`begin_with_checkpoint`、`begin_recorded_with_checkpoint`、`begin_inner`、既有 `fence_for_recovery` / `terminal_custody` / `acknowledge`。
- `crates/driver-virtio/src/queue.rs`：`enqueue_parts_with_checkpoint`、`recheck_submission`、原 `flush_due` / `drain` / `release`。
- `kernel/src/arch/aarch64/scratch_blk.rs`：`read_zero_batch`、`transfer`、`issue_flush`、原 `drive_metered` / `retain_for_recovery`。
- `kernel/src/platform/virt/virtio_platform.rs`、`crates/driver-virtio/src/lib.rs`、`tools/v0303_linux_process_fixture.py`：仅此范围的 stage 观察与解码。

## 已核对的行为证据

所有下列日志均位于 `/workspace/scratch/2d452d904f50/validation/dynamic-file/`。复核者直接读取日志及相关测试源码，不把实施者的文字说明代替测试结果。

| 日志 | 实际观察到的结果 | 覆盖边界 |
| --- | --- | --- |
| `metered-begin-red.log` | 旧 begin 路径的 5 个行为用例均失败 | RED 为实际缺少内部回调、拒绝/保管行为不满足预期；早期编译错误没有被计作行为 RED |
| `metered-begin-observation-red.log` | begin 标记用例失败，新 stage 解码被拒绝 | 观察接线缺失的独立负向证据 |
| `metered-begin-green-expanded.log` | 10 个 begin 用例通过 | READ/WRITE/FLUSH；前四门拒绝、第 5 个门后未返回 token、已 Published 保管、旧 Private 先发布、record 先于门及发布、门后状态/used-head 变化、原 deadline、发布年龄、最多 8 次容量重试、已知故障优先 |
| `metered-begin-driver-regression.log` | 196 个 unit、8 个 PCI、3 个 RNG integration 用例通过 | 原驱动相关回归，日志中没有失败；实施者记录为 all-features 命令 |
| `metered-begin-scratch-host-initial.log` | 20 个 Python 包装用例通过，各实际源码 Rust harness 结果通过 | 普通 READ/WRITE/FLUSH 各 part 的 5 个门、零区扫描 8 个 request 的 5 个门、原 drain/poll/ACK/scan 行为、observer 与 decoder 约束 |

真实 driver 测试负责验证 DMA/queue custody；scratch 的明确 seam 只证明生产调用者确实传入回调并正确传递错误，不能据此代替真实硬件完成或耗时证据。新用例没有减少原容量、请求数、timeout 或验收阈值；旧 drain/poll 用例的 callback ordinal 按新增 begin 门调整，仍在原目标边界拒绝。

## 交接要求

本范围没有剩余静态阻断。parent 继续负责更新精确源码 CDCF 绑定、目标链接与 metadata 校验，并用新绑定生成独立 Guest 证据。新的结果必须保持与旧 `31cfb9ae` 三次 FAIL 分开。

不能由本次证据推出：前两次 Coordination 拒绝已修复、每个新 begin 分段已经有目标机最坏耗时界、SDK metadata 独立超额已经解除、dynamic-epoll 实际 worker/FILE/epoll oracle 已执行。相关状态应以各自新的正式结果为准。
