# F02-03 后续：为 group 终态发布保留独立供给

## 本次交付边界

本项补齐已发表 F02-03 的一个明确剩余接缝：非 arena native-thread / dynamic-parallel 的物理退休已由 CPU0 Recovery 支付，但 `parallel::retirement_complete` 仍在原 worker 上执行 `runtime_legacy_publish_retirement` 和 `finish_linux_retirement`。这一尾部没有自己的 grant，也不能由先前已经结算的物理清理 grant 追认。

现在原 worker 只归还自己的物理尾部并等待完成墓碑；实际终态发布、Linux 终态检查及 dynamic 余额检查均由下一次真实 `Class::Recovery` grant 执行，成功结算该 grant 后才允许 worker 完成。原 worker 等待不持有 Group 元数据或 owner activation。没有新增预算，没有改变原 8 ms Recovery、2 ms Coordination 窗口额度、业务 2 ms 上限及任何原生验收阈值。

**该供给接缝的实现与 host/生产目录编译验证完成；完整原生退休验收仍为 OPEN。** 本次没有重跑仍被早期 CPU0 startup budget gate 阻断的 Guest，也没有把先前的 Guest FAIL、host 交错或 typecheck 升格为 L2。原 F02-03 的全部失败证据继续保留，下一独立项继续定位启动 Recovery/Coordination 超额。

## 为什么不能直接把 `Done` 当作完成

`linux_process::finish_retirement` 的原契约要求 VM 已回收、注册已退休，而且外层固定 root 和原 worker 的局部 Context 已归还。F02-03 的 backend `Done` 只完成了其中的受保管物理义务；原 worker 的 `*context = user::Context::empty()` 位于 paid drain 之后。把 Linux finish 直接挪到第一次 `Done` 会提前越过这个真实依赖。

本项保留 `signed_business::retire` 原顺序：先验证原固定 root 绑定及其已退休事实，再清空局部 Context，再确认 D01 已由 paid drain 移除，最后进入 `parallel::retirement_complete`。这个唯一调用点用完整 epoch 和登记的原 `GROUP_CPU` 身份交接 worker 尾部；它不能代替 VM、TLB、FD、continuation 或原停止证明。CPU0 发布阶段仍在实际 Group 访问中重新检查这些原义务。

## 有限状态和供给

| Group 状态 | 真实含义 | 下一步及其供给 |
| --- | --- | --- |
| `REQUESTED` | 原退休责任已保管，仍可能有停止、TLB、FD 等义务 | 原 Recovery 轮转推进一个有限 backend 步骤 |
| `DRAINED` | backend 的真实物理步骤返回完成；其 grant 尚未成功结算 | 仅原 grant 的成功 debit 可以提交 `SETTLED` |
| `SETTLED` | 物理清理收据已成立，worker 的局部 Context 尾部还未交接 | 不发无效 Recovery turn；等待唯一原 worker 的尾部确认 |
| `WORKER_RETURNED` | 原 worker 已完成 root/Context/D01 尾部交接 | 等待下一次合法 Recovery grant；预算不足或元数据竞争时保留本状态 |
| `PUBLISHING` | 原 gates、借用和实际 effects 检查通过；正在一次性执行终态发布和 finish | 等待这一次 grant 的成功 debit；不可重新执行 finish |
| `PUBLISHED` | 发布工作已返回，且其 grant 已成功结算 | 原 worker 只确认这份墓碑；重复确认无额外发布或 owner activation |

发布 turn 仍经 `signed_resident::recover_one_role` 的原 ledger reserve、deadline/checkpoint 和实际 CPU settlement。`recover_retirement` 首先验证 CPU0、完整 epoch 和原 owner 注册；短元数据 guard 内再次要求 Group gates 真正 quiescent、Context loans 为零，并检查 `runtime_legacy_effects_retired()`。该检查包含实际 root/VM/FD/continuation 结果；backend 发布函数继续检查它的真实阶段，而不是由一个外部布尔量宣布完成。

只有这些前提成立后才把状态推进到 `PUBLISHING`，执行原 `runtime_legacy_publish_retirement` 和 `finish_linux_retirement`。返回时 Group guard 和 owner activation 已释放。resident 按原规则结算同一 grant，成功后才提交 `PUBLISHED` 收据。这个结算后的原子收据提交不重复终态工作，worker 也不再执行任何 Linux/dynamic 终态写入。

`retirement_settled` 现在明确表示**物理清理收据**；`retirement_published` 表示发布 grant 也已结算。这两种事实不能互换。物理收据仍用于原 root 清理和 D01 去重确认；最终 worker 释放等待严格的 `PUBLISHED`。

## 中断和失败仍保管原义务

- worker 可以停止在 Context 清空之后、交接之前。状态仍是 `SETTLED`，物理收据不丢失；既不重新清理，也不凭 Context 的空值推断已授权发布。
- `WORKER_RETURNED` 遇到预算不足、元数据竞争或原 gate 未归静时，保留原身份和状态。没有未经 reserve 的终态工作。
- 发布前先进入 `PUBLISHING`。发布或 finish 中途失效时，即使部分真实终态记录已经写入，也不能生成最终墓碑，不能另拿一份 grant 重做非幂等 finish。
- 发布 grant debit 失败时，把 fence 置于状态高位，保留原阶段。例如 `PUBLISHING | FENCED` 同时保留“物理清理先前已经成功结算”和“发布 grant 未成功结算”两个事实。`recovery_pending` 拒绝该请求再次获取执行供给，`retirement_published` 仍为 false。没有把已发生的真实物理回收改写成未发生，也没有把预算错误吞成完成。

状态仍使用原有七个 `AtomicU64`，固定元数据仍为 56 B，没有新增分配或元数据预算。child-only 发布路径、独立 arena、非 dynamic fork-vm 的既有 paid drain 不变。后两类的原 `retirement_complete` 行为保留在其互斥 cfg 分支中。

## 验证与反例

验证使用 Rust 1.95.0。实际 coordinator、Custody、Gate、Scheduler、resident Recovery reserve/settle 接线及固定 root 身份检查来自生产源；host clock/ledger 和 Group VM/TLB backend 是显式 seam。另一个既有 drain harness 执行真实 D01/D02/FD/OFD；这些测试都不提供原生 TLB、EL0 或 WCET 证明。

| 验证 | 结果与范围 |
| --- | --- |
| 原始无供给 publisher RED | 将公开 F03 提交 `aab2b912d731d31912cbef6167b1443ad09c1dfe` 的原 `retirement_complete` 原样放回实际 ancestry；在“terminal publication must spend its own Recovery grant”处按预期失败 |
| 实际 coordinator | 23 个行为子例通过；包含新发布 turn、成功 debit 前不交付墓碑、worker 交接前停止、预算不足、元数据竞争、错误 CPU/epoch、发布中断、发布 debit 失败、原 child 退出码及独立预算错误保管 |
| 原始及变异负向控制 | 9 个预期失败重放均被测试识别；涵盖旧 guard 内等待、旧 unpaid 发布、缺少真实 custody、清理权冒充运行权、原退出码被 125 覆盖、跳过 worker handoff、提前墓碑、擦掉物理收据及遗漏 debit fence |
| 既有回归 | 16 个 Python 测试方法构成的集合最终均已通过，含 legacy drain、fork/arena recovery、Group custody 和原 worker settlement。首次 15 个方法通过；legacy drain 的 shell 未包含 cargo PATH，在编译前失败。补全环境后其 6 个实际 Rust 子例通过，原环境失败日志保留 |
| AArch64 生产目录 | `v0303-group-parallel-trial`、其与 `v0303-dynamic-channel-trial` 的组合、`v0303-native-fork-vm-trial,v0303-dynamic-channel-trial` 三组 `cargo check --locked --offline --release` 均通过 |
| 格式与差分 | `cargo fmt --all -- --check`、`git diff --check` 通过 |
| 本候选原生运行 | 未执行；先前 startup gate 故障尚未修复，本项不通过重复无改动启动筛选结果 |

原始 RED 单例先在未修改的本地 F03 实现上复现；归档的负向回放改用已发表的公开 SHA，以保证远端完整历史可以复现。两个来源的原 publisher 函数内容哈希相同。日志中的预期 Rust `FAILED` 属于反例控制；Python wrapper 校验其退出码为 101 后才把该负向控制判为通过。唯一意外的环境前置错误单独在 validation manifest 中标识。

生产编译复用 F02-03 已归档的 PUBLIC runtime-parallel / dynamic catalog；它们只是本候选的构建输入，不是新的动态运行证据。输入文件哈希、逐项命令、源码文件哈希、实际日志、原函数和精确差分位于 [`evidence/f02-03-paid-group-publication-20261214`](evidence/f02-03-paid-group-publication-20261214/validation.json)。源码基线为本地 F03 `7af40055a5d89a45d10647de2514af80d28da54d`；补丁只包含本项两个生产文件、两个 harness 文件及说明/证据，未重复带入已发表的 F02-02/04/05/06/07 改动。


## 当前分支集成验证

合入公开 `96cb23c0785ea2fc5d3959d2e1a0376c8000bf66` 后，包含 F02-06 和完成供给前置能力的组合验证通过 23 个 Python 测试入口；实际 parallel PUBLIC catalog 的 AArch64 release check 通过。精确源码和原始日志见 [integration.json](evidence/f02-03-paid-group-publication-20261214/integration.json)。本次没有新增 Guest 通过证据，原完整退休验收仍 OPEN。
