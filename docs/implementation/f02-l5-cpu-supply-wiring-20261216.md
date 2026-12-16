# F02 L5（S5）：停止派发独立完成供给的调度器/模型侧接线与宿主证据

日期：2026-12-16。分支 `work/f02-l5-cpu-supply`，起点 `58448207`。对应 ADR-303-001
（Accepted，统一 CPU 池 A=online∩healthy∩admitted、CPU0 引导后同等）、F02 §8.1 与
「V0.30.3 统一调度、层次预算与迁移契约」、01 总体 §2/§4，以及 F02-01 前置交付
`f02-01-stopped-completion-supply-20261214.md`。

**本 lane 只做调度器/模型侧接线与宿主证据。默认签名入口尚未接线；CPU0 业务准入、
角色迁移、1/2/4 CPU 原生运行均 NOT_RUN。原生 resident 循环调用者属 L1
（`kernel/src/arch/aarch64/production/signed_resident.rs`），本 lane 未编辑该文件。**

## 1. 供给接线（模型侧调用者）

F02-01 已在原生产 `Scheduler` 交付配对前置能力，但「尚无原生调用者」。本 lane 补上
**宿主/模型侧调用者**，把完成供给接进真实派发/结算路径：

- 新增 `crates/prototype/src/domains/tasks/scheduler/completion_supply.rs`：
  `CompletionSupply` 句柄 + `BusinessReceipt`/`CompletionReceipt` 两个独立计量回执。
  `reserve → confirm_stop → begin_completion → settle(先业务后服务)` 全程委托原
  `Scheduler` 公开原语，在同一物理计账行完成，**不新增可消费额度、不另建账本**。
- 关键行为：GENERAL-only CPU 业务返回后、原回执未结算期间，独立完成工作仍能在
  **原 CPU** 经 `begin_completion` 取得已预付供给；原 Business 债在真实结算前保持
  `active()`；普通派发/控制/迁移被未结算责任围栏。
- 守恒：唯一写者（`&mut Scheduler`）、代际（`core_generation`）、请求/线程身份、
  累计消费与周期锚点不清零；业务与服务分别用独立实测 CPU 费用结算，不丢原债、
  不重复出售同一物理 CPU 时间。`settle` 强制「完成 turn 已开始 → 先结业务 → 再结服务」。

该驱动是 L1 原生 resident 循环应当镜像的参考时序；它本身不运行任务体、不采集硬件
停止证明、不产生原生执行结论。

## 2. RT 共存边界固化（代码 + 测试）

- 代码：把原内联判断提取为命名不变量 `Scheduler::cpu_has_admitted_realtime`
  （`scheduler.rs`），并在 `scheduler/realtime.rs` 的 RT 准入路径补注反向围栏。
  双向互斥：同 CPU 有**任何**已准入 RT 合同（staged/active/blocked/revoked-but-retained，
  即使未释放）→ 配对供给 `Unsupported`；反之配对 Business credit/完成债占用 CPU 期间
  RT 准入 `Busy`/`None`。两种先后顺序均不能共存。
- 测试：`crates/prototype/tests/supply_rt_boundary.rs` 覆盖 staged/active/blocked/
  revoked-retained 各状态、反向准入围栏、RT 结算并移除后 CPU 恢复 GENERAL-only。
  原 RT 入口的 deadline 等号成功/晚完成撤销语义不变。

## 3. 迁移协议宿主行为证据

顺序：目标预留 → 关源新增派发 → 源停止证明 → 原子 owner 切换（owner_epoch+1，
身份/代际保持）→ 目标可运行；源停止未知不在目标执行；可证未使用的目标预留可撤回，
但不释放源未知义务；累计消费/债务/周期锚点随任务保留，单次有效提交可重放不双跑。

- `crates/kernel-core/tests/l5_migration_supply.rs`（`v0302-candidate`）：
  `TaskPlacement`（begin/commit/withdraw/finish_target_withdrawal）与生产 `Scheduler`
  （relocate/settle）联动的有序迁移与「源停止未知 + 目标撤回」交错，含债务守恒。
- `crates/prototype/tests/supply_migration_debt.rs`：配对供给在两份回执结清前围栏
  relocate；relocate 携带累计消费、保留源窗口借记、代际/身份不变、拒绝非法目标不移动债务。

## 4. 原生集成点（后续协调项，L1，未改）

CPU0 业务准入要进入原生 resident 循环，需要 L1 在 `signed_resident.rs` 侧：

1. 在 GENERAL-only 合格 CPU（含引导后的 CPU0）的真实派发点改调
   `dispatch_with_completion_reserve`（或经 `CompletionSupply::reserve`），同时预付
   业务与必要完成供给；核对 90 ms 根任务承诺与 1/2/4 CPU 实际容量，不得把三份 90 ms
   承诺塞入一个 90 ms CPU。
2. 由可信 owner 采集**精确原 Dispatch** 的停止证明（`confirm_dispatch_stopped` 的
   `NotEntered`/`Returned`），区分停止、业务实耗、结算与结果发布四个时间点；
   `signed_business::settlement::apply` 现用结算时 `now_ns()` 的旧路径在配对入口接入时
   必须分别保存这些时刻，并保持原 RT deadline/迟到/撤销规则。
3. 在 resident 连续 `Budget` 计量中实现业务执行区间与 Coordination/Recovery 费用的
   独立交接（`begin_completion`/`complete_completion`），物理费用不重复。
4. 将普通根任务的真实地址空间/上下文 owner 从固定 slot 接到实际执行 CPU，核对
   source-stop、目标资源预留、唯一执行 owner 与既有未结算义务（迁移契约）。
5. 处理无法停止、未知计量、服务失败的保管/恢复；一次性完成供给不授予无界重试、
   跨 CPU 转移或严格服务期限。

所需接口（均已存在于生产 `Scheduler`，本 lane 未新增原生授权）：
`dispatch_with_completion_reserve`、`confirm_dispatch_stopped`、`dispatch_stopped`、
`begin_completion`、`complete_completion`、`settle_dispatch`，以及模型侧
`CompletionSupply`/`BusinessReceipt`/`CompletionReceipt`。默认路径的固定
`BUSINESS_MASK`/arena CPU3/CPU0-only-staging 现状见
`crates/kernel-core/src/control_plane/cpu0_v0199.rs` 顶部新增边界说明（未改行为）。

## 5. 验证范围与命令（宿主，Rust 1.95.0）

新增/相关宿主测试（本树实际运行，见提交与原始输出）：

```sh
git cyx-run cargo test --locked --offline -p cyxia-prototype \
  --test completion_supply_wiring --test supply_rt_boundary --test supply_migration_debt \
  --test stopped_completion_supply
git cyx-run cargo test --locked --offline -p cyxia-kernel-core \
  --features v0302-candidate --test l5_migration_supply --test v0302_cpu
```

本树实测计数（宿主，Rust 1.95.0；缓存卷迁 MacApp APFS 后逐二进制串行运行，
`xattr -c` + adhoc `codesign` 绕过 notarization 首启阻塞；`learning_worker` 因迁移
损坏的 lib 常量求值缓存一度触发 rustc CTFE ICE，清缓存新鲜重建后通过）：

| 套件 | 通过/失败 |
| --- | --- |
| prototype lib 单元 | 55 / 0 |
| prototype 集成（134 个测试文件，含本 lane 3 新套件 7+6+3、stopped_completion_supply 14、learning_worker 10） | 897 / 0 |
| prototype doc tests | 2 / 0 |
| kernel-core l5_migration_supply（v0302-candidate） | 2 / 0 |
| kernel-core v0302_cpu（含 sec_p06，v0302-candidate） | 13 / 0 |

prototype 全套合计 954 通过 0 失败；kernel-core 相关 15 通过 0 失败。
`supply_migration_debt` 3/3 绿（修正测试单调时间戳后，relocate 行为未改）。

| 验证 | 类别 | 能力边界 |
| --- | --- | --- |
| 上述宿主测试 | 宿主 owner/状态/计账回归 | 不是原生执行，不是 CPU0 业务已准入 |
| 默认签名入口 CPU0 业务 / 角色迁移 / 1/2/4 CPU | NOT_RUN | 默认路径尚未接线（L1） |
| 新接口 QEMU/实体运行、原生迁移、实体时序 | NOT_RUN | 尚无原生调用者 |

红线遵守：不提预算/容量/判据变更；不以宿主冒充原生 PASS；不宣称 CPU0 业务已准入；
如实标注默认路径尚未接线。未触碰 L1/L2/L3/L4/L6/L7/L9/L10 文件；未 push。