# F02-01：已停止派发的独立完成供给前置步骤

日期：2026-12-14。对应 CPU 调度与进程管理审核报告 F02-01，依据融合版 F02
§8.1、统一 CPU 调度与时间预算条款，以及 F12 完成／恢复供给和未结算责任条款。

**本次交付原生产 `Scheduler` 的前置能力；F02-01 整体保持 OPEN。** 新接口尚无
原生调用者，不表示默认签名入口已支持 CPU0 业务、角色迁移或 1/2/4 CPU。当前
只支持 GENERAL-only CPU；同 CPU 存在任何已准入 RT 合同，即使尚未释放，也明确
返回 `Unsupported`。原 RT 入口及完成、发布期限语义继续使用原实现。

## 1. 为什么先补这一步

实际默认内核使用 `cyxia_prototype::domains::tasks::Scheduler`；crate 名称中的
`prototype` 不表示它是与生产路径分离的调度模型。该 owner 原有每 CPU 的
`CpuCredit` 同时承担执行占有和未结算预留。业务已经返回、原回执尚未结算时，
其 Business credit 仍然存在；普通 Control credit 因 CPU 已有 credit 而不能发放。
如果直接将 CPU0 业务执行放入 resident 循环，就无法在原 CPU 上取得完成工作
的独立供给。直接删除原 credit 会丢失原债，另建一个可消费额度则会重复出售
同一物理 CPU 时间。

本次在**同一 owner、同一物理计账行**中，为将来要进入业务的派发同时预付
必要完成服务。只有可信上下文 owner 证明原业务停止后，这份已经扣账的服务
预留才能开始消费。原 Business credit 在真实业务费用结算前始终保留。

本地实现起点为 `5dc3cfa496f1a160c07e0303aaf5ba2ec1db532f`，并先引入独立的真实
存储检查修复，得到 `9b2d526`。该检查修复的原始提交是
`6b11f097c4a3cbca73b2f838357a76811dbc8221`，不计作本前置步骤的新生产改动。

## 2. 新接口与状态责任

代码位于 `crates/prototype/src/domains/tasks/scheduler.rs`，沿用原 `&mut Scheduler`
唯一写者和原 owner gate。新接口没有等待、独立锁、分配器或第二份计费账本。

| 接口／类型 | 责任 |
| --- | --- |
| `dispatch_with_completion_reserve` | 在原派发门同时准备业务和完成预留；容量不足返回 `None`，不发布派发、不扣任何预留 |
| `CompletionDispatch` | 返回原 `Dispatch` 与私有字段的 `CompletionReservation`；调用者不能自行构造或扩大完成额度 |
| `confirm_dispatch_stopped` | 将精确原 `Dispatch` 交给可信 stop callback；成功后保管一次性的 `ExecutionStop::NotEntered/Returned` 事实 |
| `dispatch_stopped` | 只读区分已停止执行与仍未结算的原派发；原 `active()` 仍显示原债 |
| `begin_completion` | 在原 CPU、相同代际及健康资格下开始唯一完成 turn；不再扣款、不重补额度 |
| `complete_completion` | 业务结果已结算后，用独立实测 CPU 费用结清完成服务；成功或已完整计费的超支才释放保管记录 |

`NotEntered` 必须来自可信 owner 的未进入证明。业务已进入后即使失败，也只能
保管 `Returned`。重复 stop 确认不能把 `Returned` 改为 `NotEntered`；回执中的
`ran_workload=false` 不自动证明从未进入。未知的零计量保持原预留，不能退款。

| 阶段 | 原业务债 | 完成债 | 可进行的工作 |
| --- | --- | --- | --- |
| 已配对派发，尚未证明停止 | 完整原 Dispatch | 完整预付额度 | 只有原执行责任；拒绝完成 turn |
| 已证明停止，尚未开始完成 | 原 Dispatch 仍 active | 完整预付额度 | 可以开始一次完成 turn，不能重新派发或迁移 |
| 完成已开始，原结果尚未结算 | 原 Dispatch 仍 active | 原 turn 及完整预留 | 处理原回执；缺证或非法结果保留两项责任 |
| 原结果已结算，服务尚未结算 | 原实际费用已入账 | 原 turn 及完整预留 | 完成服务的实测结算；拒绝业务／控制派发、迁移、删除和槽复用 |
| 两项费用均已知并结清 | 实际费用保留 | 实际费用保留 | 普通准入重新按既有容量和隔离规则判断；旧回执为 `Stale` |

业务结算沿用原 `settle_dispatch`。对配对派发，它额外要求已确认停止且完成
turn 已开始，原业务 `finished_ns` 不得晚于完成 turn 开始时间，避免将之后的
等待／完成费用混入原执行区间。`NotEntered` 与 `ran_workload=true` 矛盾时拒绝。
原 `cancel_unstarted` 和 `resize_dispatch` 对配对派发返回 `Busy`，不能单独取消
原债而遗留可消费的完成额度。已证明未进入时，可以在付费完成 turn 内结算
业务的零费用，再独立结算真实完成开销。

**停止、计量与发布不是一个时间点。** 本步骤只对 GENERAL 规定上述原执行
区间边界；不把早先的 stop 当作 RT 的真实作业完成或结果发布时间。
`signed_business::settlement::apply` 当前使用结算时 `now_ns()` 的旧路径完全保留。
未来接入配对接口时，必须分别保存 stop、业务实耗、结算和结果发布时间，并
保持原 RT deadline、迟到和撤销规则。

## 3. 容量与完整计账

沿用原 100 ms 窗口、90 ms 物理上限和 70 ms Control 上限，没有新增可消费额度。
设当前物理计费为 `S`、原有未花费线程承诺为 `P`、本次完成预留为 `C`，必须
同时满足：

```text
S + P + C <= CPU_BUDGET_NS       // 90 ms
control_spent + C <= CONTROL_BUDGET_NS  // 70 ms
```

不能只检查当前已经花费的 `S`；那会侵占其他线程尚未兑现的承诺。原有一个
90 ms 根任务即已占满承诺，因此新接口对该配置返回 `None`。本次没有降低
根任务预算、扩大物理上限或凭空从 IRQ／维护保留中借额。

成功派发时，CPU 物理行增加 `business_reserved + C`，Control 行增加 `C`；原
线程／组只计原业务预留。原业务结算只以原业务实耗替换原预留；完成结算再
以其独立实耗替换 `C`。完成责任在保管期间绑定原线程身份，但不伪装为该业务
执行了第二次，也不把服务 CPU 再加到原业务实测区间。

开始完成时不会滚动窗口或重发预留。业务和完成债未结清时，普通窗口刷新、
派发、控制扣账和 CPU 恢复都被阻止。读侧 `cpu_window_usage` 在跨窗时仍显示
完整未结算预留。已知的跨窗实际费用沿用现有保守 carry 规则，旧窗和实际
完成窗的责任不因延迟而被清空。

超出原预留的实际费用完整记入物理和相应业务／服务账目，并隔离 CPU。
`Budget` 表示该已知超支已完整计费；重放会返回 `Stale`。`Busy`、`Range`、
`NotReady`、身份或代际错误不消除真实未结算责任。一个未知 turn 不可再通过
`begin_completion` 领取新额度；本步骤没有新增重试补额协议。

元数据增加 64 个固定 `Option<CompletionDebt>` 和一个线程槽位索引，64 位构建
共增加 5640 字节。`Scheduler` 实测 71408 字节，声明固定上限为 75480 字节；
原内核按实际 `size_of::<Scheduler>()` 计费。512 KiB KernelMetadata、4096 字节
BBM 合同和部署配额均不改变。

## 4. 验证范围

RED 使用真实生产 Scheduler 编译新功能测试，因相关 API 尚不存在报 `E0599`、
exit 101。这是新增能力的编译 RED，不冒充已执行过的旧原生缺陷复现。

`stopped_completion_supply.rs` 的 14 个宿主行为用例覆盖：

- 原 stop callback 收到精确 Dispatch，失败不释放占有，重复确认不重放证明。
- 业务和完成额度只在原 owner 中预付，90 ms 原承诺不被侵占，70 ms 服务上限
  与短窗口尾部同样受限；拒绝不创建派发或费用。
- 未停止不能开始，原债未结算不能释放完成 turn；正常派发、控制扣账、远端
  broker 服务、迁移、删除和槽复用均受未结算责任约束。
- 原结果非法、原执行和完成区间重叠、进入后未知零计量、服务零计量、错误 CPU、
  不健康资格、替换代际和旧回执都不能退款或重发。
- 业务和服务超支全额入账，隔离不被完成成功解除；跨窗保留预留和真实 carry。
- 真实未进入可经原独立完成供给安全收尾；原身份退休并复用后，旧 turn 不能
  命中新身份及下一份预留。
- 任一已准入 RT 合同会拒绝配对接口，原 deadline 等号成功和晚完成撤销继续
  由原入口判断。CPU 0/1/3/63 的 owner 状态检查只证明编号无特殊含义，不能
  当作原生 1/2/4 CPU 运行证据。

最终固定源码验证命令和结果见配套原始证据；Rust 工具链为 1.95.0。

| 最终验证 | 实际结果 | 能力边界 |
| --- | --- | --- |
| `cyxia-prototype` 全套 | 905 个 Rust 测试通过，含本次 14 个用例及 2 个 doc tests；exit 0 | 宿主 owner／状态和计账回归，不能当作原生执行 |
| 实际存储、原结算与 RT adapter | 4 个 Python 测试方法通过；各方法继续运行真实 Rust 源码及负向控制；exit 0 | 不代替平台 stop/IRQ 证明；不与上一行相加 |
| 默认签名 catalog AArch64 release check | exit 0 | 编译检查，未执行新接口 |
| 新接口的 QEMU／实体运行 | NOT_RUN | 尚无原生调用者；F02-01、实体时序和原生迁移仍 OPEN |

```sh
cargo test --locked --offline -p cyxia-prototype -- --nocapture
python3 -B -m unittest \
  tests.host.test_process_vm_owner.ProcessVmOwnerTests.test_actual_frozen_startup_storage_contracts \
  tests.host.test_signed_scheduler_settlement \
  tests.host.test_realtime_worker_settlement
CYXIA_STARTUP_CATALOG_DIR=<原固定 PUBLIC periodic-off catalog> \
  cargo check --locked --offline -p cyxia-kernel --release \
  --target aarch64-unknown-none-softfloat
```

存储检查直接使用原 Request／Receipt、mailbox、数组、游标和生产尺寸表达式。
原超大 BBM 和漏计结算存储负向控制保留；不是用零值占位来获得编译通过。
本步骤不启动新的 QEMU 场景，因为新 API 尚未接入 Guest 入口；AArch64 编译
通过只证明当前配置可编译，不产生原生执行、IRQ-off 上界或硬件时序 PASS。

配套 `evidence/f02-01-completion-supply-20261214/original-evidence.tar.gz` 保存最终
三份原始日志、精确源码增量、新测试文件、执行前后文件摘要、命令、固定输入
摘要和初始 RED 日志。执行前后生产／测试文件摘要相同；文档和证据包装在执行
完成后添加，不影响所测代码。初始 RED 使用尚未存在 API 的首批 8 个测试，原
测试草稿未单独保存，因此只作为缺少新 API 的编译记录，不与最终 14 项混同。

## 5. F02-01 仍然需要完成的正常入口工作

1. 为真实部署同时准备业务、必要角色与完成供给，核对 90 ms 根任务承诺、
   1/2/4 CPU 实际容量和每个主体的费用归属。不能把三份 90 ms 承诺原样塞入
   一个 90 ms CPU，也不能把本测试的 100 µs 预留值当作已批准部署 Profile。
2. 在 resident 的连续 `Budget` 计量中实现明确的业务执行区间交接，物理费用
   与 Coordination／Recovery 费用不重复。原角色 70 ms 账本与物理 CPU 行仍需
   同一真实供给和执行路径协调，不能仅改调度 mask。
3. 将普通根任务的真实地址空间／上下文 owner 从固定 slot 接到实际执行 CPU；
   核对 source-stop、目标资源预留、唯一执行 owner 和既有未结算义务。
4. 在实际入口安排有限 worker step、停止证明和独立计量；处理无法停止、未知
   计量及服务失败的保管／恢复。当前一次性 completion 供给不自动授予无界
   重试、跨 CPU 转移或严格服务期限保证。
5. 原生验证 CPU0 和其他合格 CPU、冷 OFF、角色与业务交错、迁移、竞争和
   1/2/4 CPU 可实现工作负载；分别报告 RT 的 stop／完成／发布截止证据。

这些条件未被本次宿主状态测试关闭。已记录的 F02-02 原生 Coordination overrun
及其他审核项的失败、NOT_RUN 和 OPEN 状态不受本步骤改变。


## 集成验证

本步骤合入公开分支 `13cf6b11c1dd3ff78438f2ec7174d141b3d210db`（含 F02-03/F02-06）后，完整 prototype 的 905 个 Rust 测试通过；实际存储、保留结算、RT adapter 和精确绑定的 13 个 Python 方法通过；workspace 格式检查和 parallel 生产 catalog 的 AArch64 release check 通过。未增加新原生调用者或 Guest 执行结论。合成源摘要和原始日志见 [integration.json](../../evidence/f02-01-completion-supply-20261214/integration.json)。
