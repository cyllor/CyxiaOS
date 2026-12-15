# F02-07：已确认线程历史退休

日期：2026-12-14；实现基线：`01b462a`。本项是 F02-07 第二阶段的一个独立步骤。

后续 arena 接收方接线、revision 3、完整费用与原生 NOT_REACHED 边界见 [arena 的已确认历史退休](f02-07-arena-history-20261214.md)。本页保留线程步骤发布时的证据与范围。

**已将有界、显式确认的历史退休接入原 D02 owner 和实际 native same-root thread recycler。32 个 boot-local child 身份上限保持；原生 child actor 代际复用、arena 历史确认和长期运行验收仍为 OPEN。**

第一阶段 `892f37bf` 声明的是 revision 1 的有限服务周期。此处将只读实现 Profile 更新为 revision 2，机械区分自动驱逐与已确认线程回执退休；不改变 CYXOWNR1/CYXGRP01 签名 wire、预留字段或授权内容。

## 原 owner 内的协议

`Owner::retire_acknowledged` 每次最多处理一条完整的 `Request` 和预期终态。调用者必须是持有现有保护门的结果接收方，证明已接收该结果、不再提交新的较小或相等 request ID，并证明该请求的资源与在途义务均已退休。单独的 `Owner::exited` 仅清线程占用位，不能替代资源退休或结果确认。

方法先核对原 caller、request ID、package、group、digest 和终态。Queued、Unknown 或仍 occupied 的行不能退休。回执与摘要容量验证、接收方证明全部成功后，才在同一 owner 临界区内发布摘要并删除这一行；任何拒绝保留原行、时钟、令牌和摘要。已确认的最近一次完全相同确认可以重复提交；变更 request/digest/result 的确认被拒绝。

摘要包括两种不同事实：

| 摘要 | 保护的事实 | 不代表什么 |
| --- | --- | --- |
| caller 的单调 `closed_through` frontier | 不再接纳该 caller 身份下较小或相等的**新**请求；已删除的迟到旧请求返回 Stale | 不表示该范围内所有旧请求已经完成或已确认 |
| 每个已退休 actor ID 的最高 generation | 新 effect 返回旧或相等 generation 时保留为 Unknown，不接受为新的 Created | 不授权 native actor 代际切换，不证明新 VM/Context 已准入 |

`submit` **先检查原行的完整 request/digest**，再检查 frontier。现存的旧 Queued、Unknown、live Created 和未确认终态行是原始保管例外：相同请求继续返回原状态，内容冲突继续返回 Denied。它们仍占用原 128 行，不因后续请求的确认而清除。低于 frontier 但不存在原行的请求才被拒绝为 Stale。这样可以确认后续已经结束的独立结果，同时保留更早未知效应和迟到完成所需的原票据。

caller frontier 绑定完整 `Identity`，作用域是此 D02 owner 的 boot/executor incarnation。已有原行仍可完成；同数值 caller ID 的新 incarnation 接纳目前没有迁移协议，保持拒绝。actor generation 摘要跨 caller 生效，且较旧回执的晚到确认不能降低其最高值。删除行不重置 constructor sequence，不退还窗口内创建令牌。

## 实际 native 调用者

接线位于 `runtime_recycle_thread_slot`，不是一个没有生产调用点的候选 API。

现有 `runtime_child_retirement_complete` 标记只在原 Context/root 已断开、scheduler 已移除且 D02 已记录 exit 后发布。recycler 在下一次原生 clone 调用开始时核对该标记，以及旧线程的 terminal receipt、FD/OFD、wait、pipe operation、wake result、clear_tid、robust list、retained continuation、exit 状态、独立 root 和所有 constructor/exec/launch 义务。只接受已结束的 same-root thread；fork/process 不借用这条确认路径。

这里的接收方是分配 clone request ID 的受保护内核调用者。旧 clone 返回和线程退休已完成，开始下一次调用才消费旧结果；没有引入 EL0 自报确认或新的 syscall。原 `linux_process::Process::allocate_vm_request_id` 单调分配 ID，exec 不重置该字段。

端点 replay lane 的检查分为无副作用 preflight 和原 reset。确认 D02 前先验证 preflight；进入原 scheduler/D02 gate 后核对 scheduler 中旧 actor 确实不存在，并用完整旧 Child/ChildReceipt 构造原 Request。确认成功后才 reset 子线程端点 lane、清本地旧 receipt 和复用 saved-context 存储。父端点 frontier 保留。门忙或确认失败时，本地旧身份、回执和 replay lane 都保留。

确认重试也先重新检查 scheduler；不能用上次确认结果跳过本次物理 Context 复用检查。上述步骤之间没有新的等待、用户返回、执行权或资源 owner。

## 容量与内存

| 项目 | 固定界 | 当前作用域 |
| --- | ---: | --- |
| child 身份区间 | 32 | 与第一阶段相同；每次成功复用物理线程槽仍分配新的 boot-local TID |
| 完整 D02 回执 | 128 行 | 所有未确认/未知/在途行继续保留；确认协议允许个别已确认行回收 |
| caller frontier | 16 项 | 原 D02 owner 中固定数组；未实现 caller incarnation 换代或驱逐 |
| 已退休 actor generation 摘要 | 64 个不同 actor ID | 同 ID 可更新最高 generation；不覆盖其他 ID |
| 新摘要元数据 | 3,456 bytes | 64-bit ABI：16×120 + 64×24；计入现有 KernelMetadata charge |
| D02 Owner 总大小 | 24,608 bytes | 保持已有 64 KiB 编译期上界；无运行时分配 |

任一摘要满时返回 Exhausted，完整终态行继续保留；不能以容量压力删除它。完整行的 `receipt_capacity` 和摘要的 `history_capacity` 分别计量。二者都不是全局线程、CPU、VM 或创建速率的新额度。每次确认只删除一行，扫描上界来自现有 128 行及固定 16/64 项摘要；没有按历史长度增长的循环。

Profile revision 2 保持 `reuse_retired_identity=false`、`evict_terminal_receipt=false`，新增明确的 `retire_acknowledged_thread_receipt` 和摘要容量。实际已验证 runtime 只有在允许至少两个线程/Context 且不是 arena group 时才返回线程确认能力；其他路径的历史仍按原规则保管。

## 验证

行为 RED 使用旧实际 native recycler 与生产 D02 owner：成功回收物理槽之后，旧 D02 行仍为 1，新增确认合同期望为 0。该初始 harness 的七个用例中一项通过、六项失败，证明新增合同与旧行为的差别；不将人为构造的 marker/Unknown 矛盾状态称为旧生产路径可达故障。最初另有 harness panic strategy 配置失败，原日志保留，该编译失败不计行为 RED。

最终验证：

- 生产 D02 历史协议 12 个用例通过；既有容量 6、D02 owner 3、内部 D02 5 个用例通过。
- 512 次 NoEffect 确认循环和 512 次同 actor ID、递增 generation 的 owner 层确认循环均保持有界行数；这些是实际 D02 的宿主构造/退休证明 seam，不能解释为 native child 代际复用。
- 覆盖旧 Queued/Unknown/Created 原请求例外、优先 digest 冲突、已删旧请求拒绝、跨 caller 的 actor generation 拒绝、caller incarnation 拒绝、停止/确认拒绝、时钟、幂等确认、16/64 摘要耗尽保管和不退还令牌。
- 9 个 Python 方法通过，执行 8 个实际 native recipient 用例及原 endpoint/clone/lifecycle/wake 回归。实际调用者测试验证 31 次线程槽回收后仍在第 32 个身份处停止，未扩展原 namespace。
- 删除真实确认调用、删除完整退休标记检查两个负向变异均被检出。scheduler/物理资源事实与时钟是明确的 host seam，native 判断与原 D02 owner 为生产代码。
- 全部新摘要计入实际 KernelMetadata charge；新文件/变更文件都在已有 source-binding 依赖集中，绑定 JSON 由集成方刷新。

原生 AArch64 release typecheck：**三组全部 PASS**，分别为 `v0303-group-parallel-trial`、`v0303-group-parallel-trial,v0303-dynamic-channel-trial` 和 `v0303-group-arena-trial`。工具链 Rust 1.95.0，目标 `aarch64-unknown-none-softfloat`，使用显式 PUBLIC catalog 输入并保持 `CYXIA_CONTROL_PLANE=off`。本项新 guest create/exit、并发退出竞争和长期循环均为 **NOT_RUN**。没有把宿主模拟的资源退休证明提升为 QEMU 或实体平台证据，也没有修改启动预算或判定条件。

## 后续独立步骤

native `Identity.generation` 当前同时参与 boot/D01 epoch、`is_live_epoch`、frame/owner_context、scheduler 与 sandbox 校验。arena `ProcessKey/ContextKey` 的内部 generation 不能直接写回 actor。真正 child 身份复用需在这些原 owner 之间定义并接通独立的 actor incarnation，同时保留真实资源退休、所有旧请求和迟到回调的判定。

arena 的 D02 exit 发生在 root/finalizer 退休之前，不能在该点直接确认历史。其后续协议应在完整退休和父 wait/监督者确认之后接入 `runtime_release_zombies`，保留 descendants、失败构造和原 request/result 的接收方关联。NoEffect 失败构造的 native 接收方确认也仍未新增；本项 D02 方法支持有证明的 Rejected 终态，但未据此声称这些生产调用者已经接通。

以上仍为 OPEN；本项只关闭“有原 owner、原调用者、真实状态判断和有界回放保护的已确认线程历史退休”这个实施步骤。


## 源码与证据对应

原生 typecheck 的干净源码 checkpoint 为 `42e72162a6fb109bb218d71acde30d6f8bcccd04`。最终 amendment 只补文档和证据；11 个变更源码/测试文件均与 checkpoint 逐字节匹配。源码 checkpoint bundle、命令、工具链、各 catalog 输入哈希、编译日志、实际测试源码、RED/GREEN 和失败日志保存在 `evidence/f02-07-history-20261214/`。`manifest.json` 将源文件与每个证据文件绑定；`native-checks.json.gz` 记录三个独立 compile-only 结果。

## 发布分支完整计量与组合复核

本项组合在已发布压缩提交 `f80627368a0b336817b6319f3d8ff9411b5dc592` 之后。原实现只把新增 3,456 B 摘要加入费用，集成复核发现旧 D02 Owner 的 21,152 B 从未整体纳入该聚合；因此不能用前述早期三组 typecheck 证明完整收费正确。当前直接对生产 `d02::Owner` 取 `size_of`，完整 24,608 B 只收费一次。真实 storage harness 也提取实际 Owner、Row、Group、Work、Request 和相关字段；删除整个 Owner 收费的 mutation 必须失败，不以零大小占位。

完整收费最初使 arena 达到 528,611 B，原 512 KiB 门真实失败。独立 `f8062736` 保留全部容量并节省 16,384 B 后，当前组合 512,227 B，余量 12,061 B；真实 AArch64 arena 编译和格式检查通过。所有原失败日志仍保留，诊断用故意错误的数组常量未进入生产代码。

组合核心协议共 21 个 Rust 用例通过；79 个不同 Python 方法分三份记录验证（71 + 6 + 2），包含实际线程确认、原生命周期、完整元数据、arena行表示、完整root退休、付费退出/发布及绑定链。两次命令中的测试模块名拼写错误产生 loader ImportError，原日志保留；它们不计为生产行为失败，也没有被计入79个通过方法。新增实际确认和原非arena退休回归已接入 native-owner CI；该门的80个Python模块路径均已核对。

组合源码 checkpoint 为 `5935f8aa12c5f19a39233f77f9b005f29378e533`，最终补充仅修改说明和证据。`evidence/f02-07-history-20261214/integration/validation.json` 记录精确源散列、各次结果和错误类型，附checkpoint bundle与压缩原日志。此处没有新Guest运行，不改变原生长期循环、actor代际复用和arena接收方确认仍OPEN的判定。
