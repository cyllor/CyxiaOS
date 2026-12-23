# A09-07 WP-03/WP-04 接入准备：统一 CPU 派发与所有权的最小边界

日期：2026-12-19。分支 `work/a09-07-dispatch-integration-20261219`，工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-07-dispatch-integration-20261219`，
起点 `fb6e0482db6916b4b799490afd7df9b0ede4b096`。

> **状态：PREPARATION_ONLY / BLOCKED（默认切换）。** 本文件是 WP-03（统一就绪与抢占）
> 与 WP-04（所有权与共享服务）的接入准备和缺口闭合材料，不是实现交付，不是 G1 通过。
> 设计包仍是 Proposed，正式门仍是 G0 `REVIEW_PENDING`、G1 `NOT_READY`、G2/G3/G4-QEMU/G5-ARCH
> `NOT_RUN`；`G1-IF-01` 仍是 `g1_status: NOT_READY`、8 个 gap 全部 `OPEN`、
> `deployment_values_status: UNFROZEN`。本次没有修改 `docs/design` 或 `contracts/g1`，没有修改
> 默认调度路径、`BUSINESS_MASK`/`BUSINESS_CORES`、任何 `cpu == 0` 拒绝或 `CPU0` 断言，也没有
> 接入统一准入。唯一新增的非文档物是 `tests/host/test_a09_07_dispatch_integration_preflight.py`
> 这一份**边界盘点 tripwire**（默认路径无行为变化，见 §10）。

## 0. 摘要结论

1. **不能靠改 mask/删断言得到 WP-03。** 现树不是“只有 `BUSINESS_MASK` 挡住 CPU0 业务”：
   控制角色调度、角色/能力/发布授权、地址空间与上下文、预算账本、结算邮箱、唤醒路由、
   上下文槽位各自还有一个 CPU0 或固定 4 槽假设。单改任何一层会留下互斥/悬空/下溢路径。
2. **当前 CPU 时间有两个独立所有者。** CPU0 由 `signed_resident` 的
   `Budget`/`Cpu0BudgetLedger` 直接排 8 个 signed 角色（70 ms 控制类窗口）并承担
   Recovery/审计/文件/快照；CPU1–3 由 `signed_business::worker` 各自调用 prototype
   `Scheduler`（90 ms 业务窗口）排业务根。两者没有共同的最终派发点，也没有跨 CPU 合并的
   计账。CPU0 一旦执行业务，就必须先解决“谁排控制角色、谁消费 settlement mailbox、谁付
   Recovery”的问题；这不是 mask 改动可以解决的。
3. **WP-04 必须在“让 CPU0 业务/角色迁移”之前把上下文/地址空间交给任务而不是 CPU 槽。**
   `signed_business` 的 `CONTEXTS`/`ROOTS`/`BACKING` 按 `slot-1` 固定；`signed_resident`
   与 `role_loader` 的 8 个角色上下文、TTBR 根、ASID、注册表都由 CPU0 独占。仅改调度资格
   而不同批改所有权，会得到“同一任务两个 CPU 可执行”或旧 CPU 页/上下文已被新 CPU 覆盖。
4. **`G1-IF-01` 的 migration_and_retirement（及 encoding/semantic fields）仍未闭合。**
   本文件提供逐项 gap 对照、建议顺序、同批清单、stop proof 清单、1/2/4 CPU 与 CPU0 业务
   验收清单和回滚边界；不能替代所有者的版本化规范、哈希、正反例黄金向量、独立判定器
   或正式批准记录。
5. **本轮可交付的最小候选边界是文档 + 源码边界盘点测试（默认路径不变），不需要也不应
   合入 12/19 completion-caller 候选。** 该候选只把 GENERAL-only 停止后结算接进
   `signed_business`，默认编译门关闭，不能承担 WP-03 的 RT/CPU0/迁移。详见 §2.6 和 §9。

## 1. 合同锚点（本文件只引用，不修改）

| 主题 | 设计 / 合同 | 关键条款 |
| --- | --- | --- |
| 统一 CPU 池 | [01 总体架构](../../design/v0.30.3/01_总体架构设计.md#L31)、[§403](../../design/v0.30.3/01_总体架构设计.md#L403)、[§467](../../design/v0.30.3/01_总体架构设计.md#L467)；[F01 §227](../../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L227)；[F02 §68](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L68) | A = online∩healthy∩admitted；Eligible(t)=A∩affinity∩feature∩partition；CPU ID 不授予角色权限，CPU0 引导后同等。 |
| 预算 / 迁移 / 计量 | [F02 §74](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L74)、[F02 §769](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L769)；[F12 §138](../../design/v0.30.3/分册/F12_并发机制与分片资源账本.md#L138)、[F12 §382](../../design/v0.30.3/分册/F12_并发机制与分片资源账本.md#L382) | 迁移顺序：目标预留→关源派发→源停止/上下文保存证明→原子 owner/owner_epoch→目标；预算、周期、债务保留；系统服务与业务同池；实际 CPU 区间唯一计费、跨 CPU 累加。 |
| WP-03 / WP-04 | [04 §150–151、§159](../../design/v0.30.3/04_实施阶段与开放事项.md#L148) | WP-03 同一 F02 最终派发点选 RT、确实的定时抢占与立即重调度；WP-04 独立上下文/地址空间保管和共享服务有界同步，逐 CPU 停止后才解除相应 barrier，RT 不进入旧整批等待。禁止删整批屏障、调优先级或把 max_parallelism 改为核数冒充。 |
| 验收身份（正式，均 NOT_RUN） | [03 §771 V302-IT02](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L771)、[§823 A02](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L823)、[§825 A04](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L825)、[§837 E03](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L837)、[§852 J01](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L852)、[§928 SEC-P06](../../design/v0.30.3/03_需求与验收追溯矩阵.md#L928) | CPU0 业务、稀疏 ID、CPU 故障/迁移、预算跨核不双记、能力不随 CPU 位置授予；正式 TestRegistry 未冻结，本文件的 C/S 清单（§8）只是准备用索引，不是新增正式测试 ID。 |
| G1-IF-01 | [02 §317](../../design/v0.30.3/02_架构决策与接口契约.md#L317)；[freeze_register.json §515](../../design/v0.30.3/contracts/g1/freeze_register.json#L515) | 8 gaps：semantic_fields / authority / lifecycle_and_linearization / encoding_and_compatibility / finite_capacity / positive_negative_vectors / independent_oracle / migration_and_retirement，全部 OPEN。 |
| 同族依赖 | G1-IF-02（本地资源准入）、G1-IF-08（定时器与异步 work）、G1-IF-09（审计与恢复） | 都是 8 OPEN；不能在 IF-01 未闭合时先做出“统一准入”真实路径。 |

## 2. 现状：CPU0 / 固定槽的硬边界盘点

以下行号对应当前 HEAD `fb6e0482`。这些是**必须保持**的 fail-closed 默认路径；本文件提议的
任何 cutover 都必须把它们改成“由冻结 profile 派生 + 授权绑定更严格”的等价检查，而不是删除。

### 2.1 CPU0 run/settle loop 与预算所有者

| 位置 | 事实 | 对 WP-03/04 的含义 |
| --- | --- | --- |
| [signed_resident.rs:4138–4144](../../../kernel/src/arch/aarch64/production/signed_resident.rs#L4138) | `run()` 第一个断言 `assert_eq!(cpu::slot(), 0)`；`Budget { ledger: Cpu0BudgetLedger::new() }` | signed resident 控制角色/Recovery/审计循环只有 CPU0 执行。 |
| [signed_resident.rs:1168–1186](../../../kernel/src/arch/aarch64/production/signed_resident.rs#L1168) | `Budget` 只有一个 `Cpu0BudgetLedger`；`begin_boot`/启动的 `reserve_kernel_with_wall` 以 `cpu::slot()` 入账 | 账本与 CPU0 绑定；“CPU0 当前正在跑业务”时没有第二个 Budget 所有者。 |
| [role_budget_v0199.rs:1–4、13–21、132–145](../../../crates/kernel-core/src/control_plane/role_budget_v0199.rs#L132) | 文件标题即 “CPU0-only shared control accounting”；`CLASS_LIMITS=[30,8,7.5,8,8,8.5] ms/100 ms`；单个 `active: Option<Turn>`；`window/last_ns` 为全局 | 不是每 CPU 可复制的账本：一个 `active` turn、一个窗口累计；控制角色预算也没有与业务 `Scheduler` 的 90 ms 行合并。 |
| [role_budget_v0199.rs:178–184、202–208、303、378、539、573、628、646、774、876](../../../crates/kernel-core/src/control_plane/role_budget_v0199.rs#L178) | 所有 `start_continuous`/gap/`reserve_*`/`settle_*` 入口都 `if cpu != CONTROL_CPU { return Err(Denied) }`；`settle` 还拒绝非 CPU0 | 角色迁到 CPU1–3、或在 CPU1–3 为被抢占角色结算，都会拒绝；且 `settle` 只接受预留时同一 `Turn`。 |
| [signed_resident.rs:2514–2550](../../../kernel/src/arch/aarch64/production/signed_resident.rs#L2514) | `settle_pending_business` 在 CPU0 用 `Class::Recovery` 的 `SETTLEMENT_CPU_NS=100_000`/`SETTLEMENT_WALL_NS=2_000_000`，且硬编码 `reserve_kernel_with_wall(0, ...)`；一次只做一步 `settlement_recovery_step` | CPU0 代 CPU1–3 结算完成回执的现有路径。CPU0 业务时它自己没有 Recovery grant 可做此事；它自己的 mailbox 也无第二个 CPU0。 |
| [signed_resident.rs:929–935](../../../kernel/src/arch/aarch64/production/signed_resident.rs#L929) | `with_recovery_reports` 断言 `cpu::slot()==0`；`run_tasks` 的 console/role/audit/recovery 循环全部围绕 8 个 `ROLE_COUNT` 角色 | 控制角色不是 `Scheduler` 的线程；要通过同一最终派发点选择 RT（WP-03），必须先把它们纳入同一执行/计量权威，或提供被审查的等价最终派发点。 |
| [signed_resident.rs:2560–2615](../../../kernel/src/arch/aarch64/production/signed_resident.rs#L2560) | `recover_one_role`、arena/旧恢复步都从 CPU0 的 `Budget` 取 Recovery grant | 角色重建/恢复的供给是 CPU0 控制账，不是按主体/可用 CPU 的层次预算。 |

**结论：**仅把 `BUSINESS_MASK` 改成含 CPU0，会得到“CPU0 resident 控制循环不存在时 CPU0 业务
跑起来、控制角色/恢复/审计停滞”；CPU0 回来后也无法在 `Cpu0BudgetLedger` 上同时为 8 角色与
业务根正确预算。WP-03 “同一最终派发点”要求把控制执行实体、业务根与共享服务工作放进
同一调度/计量权威；这是 WP-01/02 的合同前置，不是 A09-07 单独能做的。

### 2.2 `signed_business.rs`：固定 3 业务核、CPU0 禁止、槽位数组

| 位置 | 事实 | 不能漏掉的联动 |
| --- | --- | --- |
| [signed_business.rs:305、411–434](../../../kernel/src/arch/aarch64/production/signed_business.rs#L305) | `BUSINESS_CORES = 3`；`BACKING/CONTEXTS/ROOTS/ACTIVE/STOPPED_ROOTS/IDLE_ARMED/TURNS` 均以 3 或 `slot-1` 索引；`sleep_until` 同样 `cpu::slot()-1` | 稀疏/非连续 CPU 与会话 CPU0 需要新的 CPU 对象/槽映射；不能只把常数改 4（数组、`slot-1`、TID 都会越界/0 下溢）。 |
| [signed_business.rs:88–99、153–175](../../../kernel/src/arch/aarch64/production/signed_business.rs#L88) | `register_realtime_wake` 拒绝 `slot > BUSINESS_CORES`；`realtime_routes` 只返回 3 个 route；SGI12 仅业务核、SGI11 通知 CPU0 | 统一池后唤醒目标由实际 eligible 集决定。`WAKE_TARGETS`（一个 AtomicU64）、SGI 路由与 `SETTLEMENT_*` 单写者状态必须同批改。 |
| [signed_business.rs:897–902、961–986](../../../kernel/src/arch/aarch64/production/signed_business.rs#L897) | `layout(epoch)` 的 `business_mask=BUSINESS_MASK`、`healthy_mask=ONLINE`；`on_signed_cpu` 要求 `REQUIRED_ONLINE` 全等 + `registered_slot` + affinity；`prepare` 要求 `on_signed_cpu(0)` 且 `slot ∈ 1..=3`，再调用 `authorize_business_core` | 这是 CPU0 不在业务集合的最初门。`authorize_business_core` 自身也 `if cpu == 0`（见 §2.4）；仅改其中一个仍会被另一个拒绝。 |
| [signed_business.rs:1313、1341、1377、1444](../../../kernel/src/arch/aarch64/production/signed_business.rs#L1313) | `seal_prepared/open` 要求 `on_signed_cpu(0)`，`PREPARED == BUSINESS_MASK`；`open` 只遍历 `1..=BUSINESS_CORES` 的 `GATES`，`close` 同样只关 1–3 | CPU0 业务时的 gate open/close 与 `EPOCH`/`PUBLISHED` 发布序列要整批覆盖；不能漏关 CPU0 gate。 |
| [signed_business.rs:2027–2028](../../../kernel/src/arch/aarch64/production/signed_business.rs#L2027) | `worker(slot)` 断言 `(1..=BUSINESS_CORES).contains(&slot)` 且 `cpu::slot()==slot`；worker 从 `slot-1` 取 storage/context/thread | CPU0 没有业务 worker；SMP `secondary_entry` 只启动 CPU1–3 的 `signed_business::worker`（`smp.rs:936–985`）。要允许 CPU0 业务，需要新的 CPU0 入口并与 resident 调度统一。 |
| [signed_business.rs:1571–1595](../../../kernel/src/arch/aarch64/production/signed_business.rs#L1571) | `entry_mailboxes(slot, tracked=true)` 支持由 `TRACKED_ACTIVE[sized CPU_COUNT=4]` 按 slot 取（含 slot 0 的注释与 `slot == 0` 前景检查）；`tracked=false` 仍 `slot.checked_sub(1)` 且 `slot 0` fatal | 仅在 `cyxia_business_task_services` 的受跟踪路径里存在“slot 0 可索引”的**雏形**；它不改变 `worker`/准入 gates 仍未接 CPU0，不能当作 CPU0 已支持。 |
| [settlement_finish.rs:5–19](../../../kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs#L5) | `let index = slot - 1;`（无检查） | 允许 CPU0 业务前必须改成 CPU 对象索引并加边界检查，否则 **slot 0 下溢**。这是“同批”的硬点。 |
| [settlement.rs:17、87、317–350](../../../kernel/src/arch/aarch64/production/signed_business/settlement.rs#L17) | `CPUS=4`、`MAILBOXES[4]`；`submit` 要求当前 CPU == `request.dispatch.cpu`；`take(slot)` 要求当前 CPU == slot，并且是 COMPLETE→READING 单消费者 | mailbox 槽位不是“可任意在别的 CPU 消费”的；换 CPU 或迁移必须带原 Dispatch 身份/CPU 代际核对。 |
| [settlement.rs:356–408](../../../kernel/src/arch/aarch64/production/signed_business/settlement.rs#L356) | `recover` 要求 `registered_slot()==Some(0)`；它从 `NEXT` 轮转 4 槽找 `pending`，`try_claim_settlement_scheduler()` 后取一个 claim；调用者必须持有独立的 Recovery grant | CPU0 正在业务时，CPU0 不能以 `recover` 代结算；其他 CPU 调用又会被拒。必须改成“任意合格 CPU 用自己实际执行成本付 recovery”，并与 CPU0 业务入口同批。 |
| [settlement.rs:239–290](../../../kernel/src/arch/aarch64/production/signed_business/settlement.rs#L239) | `apply` 在**结算时刻**取 `now_ns()` 作为 `finished_ns`，然后 `realtime::settle_dispatch` / 普通 `settle_dispatch` | 与 completion-caller 候选要求的“停止时刻 `stopped_ns` ⟂ apply/build 时刻”不同。若把候选的 stop→completion→settle 顺序用于 mailbox/CPU0，必须同批改 `apply` 的时间与 `scheduled` 真值，不能把等到 gate 的时间算成业务 CPU。 |

### 2.3 授权与 CPU ID 的硬绑定（manifest / cap / syscall / process / role_loader）

这些点表明 “CPU ID 不是权限” 尚未实现：**当前代码把 CPU0 地位直接等于控制角色/能力/
发布的必要条件**。统一路径要解耦的是“执行位置”和“授权身份”，不是申请新的 CPU 权限。

| 文件 / 位置 | 当前绑定 |
| --- | --- |
| [role_manifest_v0199.rs:15–18](../../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs#L15) | `CONTROL_CPU=0`、`CONTROL_MASK=1`、`BUSINESS_MASK=0b1110`、`REQUIRED_ONLINE_MASK=0b1111`。 |
| [role_manifest_v0199.rs:342–362](../../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs#L342) | `validate_inventory` 要求 `online_mask == REQUIRED_ONLINE_MASK` 与每个 `entry.cpu_mask == CONTROL_MASK`（8 成员）；容量按在线全 4 核算。 |
| [role_manifest_v0199.rs:277、418、518–525](../../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs#L518) | `LifecycleBinding::authenticate_binding` 拒绝 `cpu != CONTROL_CPU`；`endpoint_holder` 拒绝非 CPU0；`can_act_validated` 直接 `if cpu != CONTROL_CPU ... return Denied`，即使 holder/cap/actor 全对。 |
| [role_manifest_v0199.rs:207、244、418–430、441–499](../../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs#L418) | 角色的 `check_aux` / `check_snapshot_view` 也经路径的 CPU 门（`Actor`、endpoint）。 |
| [cap_record_v3.rs:336–342、358–397、427–436、460–486](../../../crates/kernel-core/src/security/cap_record_v3.rs#L427) | `StaticControlCaps` 是单张可变表（`&mut self` issue/fence），`lookup` 拒绝 `cpu != CONTROL_CPU`；`issue_checked` 把 `manifest.can_act(..., 0)` 硬编码 CPU0；`lookup_current` 同样把实际 `cpu` 传入 `can_act`。没有跨 CPU 共享读/撤销的同步机制。 |
| [syscall.rs:164–191](../../../crates/kernel-core/src/security/syscall.rs#L164) | `can_publish_fixed` 与 `can_publish_cpu0_v0199` 都要求 `executing_cpu == CONTROL_CPU` 且 `control_mask == CONTROL_MASK`；`can_publish` 本身已经比较 holder/publisher 身份。 |
| [process.rs:69–107](../../../crates/kernel-core/src/security/process.rs#L69) + [cpu0_v0199.rs:27–78](../../../crates/kernel-core/src/control_plane/cpu0_v0199.rs#L27) | `permits_business` 直接 `if cpu == 0 ... false`；`authorize_business_core` 又先 `if cpu == 0 { return Err(Unauthorized) }`；`validate_snapshot`/`fixed_masks` 要求 C={0}, B={1,2,3} 全等。 |
| [role_loader.rs:104–107、146、353–368、543–553、588–594、658–685](../../../kernel/src/arch/aarch64/production/role_loader.rs#L353) | 角色 backing/tables 按 `ROLE_COUNT` 静态；`load_role_with_identity` 的 lifecycle 分支要求 `cpu == CONTROL_CPU`；`REGISTRATIONS` 是 CPU0 独占的单写静态；`registered_role_binding`、`retire_stopped_role`、`role_stop_verified` 检查 CPU0。`role_asid` 也是按角色索引而非按执行 CPU。 |

注意：这些是共享安全合同模块/原生角色 loader 的边界。某些入口在当前 signed resident 具体
启动组合里的调用点不同（如 `StaticControlCaps` 主要在 cap/IPC 合同测试里出现，signed resident
的活跃 lifecycle 走 `role_loader`），但**不能**据此删掉 `cpu != CONTROL_CPU` 检查；需要逐入口
确认新路径不使用旧能力/发布门，或按 G1 新规范替换。仅“把 CPU 比较删除”会把 CPU ID 变成
授权或让撤销/代际失效。

### 2.4 WP-04：上下文/地址空间属于 CPU 槽，而不是任务

- `signed_business` 的 `CONTEXTS: [user::Context; BUSINESS_CORES]`、`ROOTS: [Option<Root>; ...]`、
  `BACKING: [Backing; ...]`、`TURNS`、`TRACKED_*` 与 `GATES` 都以槽位而非任务持有（§2.2）。
  `ROOTS`/`BACKING` 是固定 slot 的地址空间根；没有“任务迁移后旧槽保留给谁”的所有权证明。
- `signed_resident` 8 个 `Task`（`ROLE_COUNT=8`）的 `user::Context` 与 `NativeRole` 的
  `ttbr0_root`/`private_rw`/ASID 是 CPU0 的串行前景；`role_loader` 的 `TABLES`/`BACKING`/
  `REGISTRATIONS`/ASID 也都是按**角色**静态。没有按 CPU 的可重装注册和迁移后的引用退休。
- `Scheduler` 的 `ThreadSpec.cpu: u16` 是固定 home CPU，`Cpu::home_slots` 决定可在哪执行；
  `CpuLayout` 只有 `business_mask`/`healthy_mask`/`generation`，没有 draining/suspect/offline。
  host 模型已有 `Scheduler::relocate`（[scheduler.rs:1815](../../../crates/prototype/src/domains/tasks/scheduler.rs#L1815)）
  但明确拒绝 active/in-flight，以及 `if initial.realtime.is_some() { return Err(Unsupported) }`
  （[scheduler.rs:1842–1847](../../../crates/prototype/src/domains/tasks/scheduler.rs#L1842)）。它的
  “源停止后切换 owner”只到模型层；原生 owner/context/ASID 尚不存在。
- 设计提到的 legacy desktop 整批 phase barrier（[desktop/user/parallel.rs:1–7、320–420](../../../kernel/src/desktop/user/parallel.rs#L1)）
  仍是“整批 root 退出后才做共享 user-memory/service 工作”。但 AArch64 组合里
  `desktop/user` 受 `#[cfg(not(feature = "selftest"))]` 门控
  （[composition/aarch64.rs:130–135](../../../kernel/src/composition/aarch64.rs#L130)），
  默认 `v020-production`（`kernel/Cargo.toml:19`）经 `smp-selftest` 启用 `selftest`，因此
  **它不在默认生产构建内**；signed resident 生产路径由 `v020-production-signed-resident`
  选择。**不能只改/删 desktop barrier 就声称 WP-04 完成**，也不能把 desktop 的“按整批
  退出再放行共享状态”复制进统一池让 RT 进入旧整批等待。若实际启用该 legacy 路径，
  仍须按其 owner/phase 证据单独改并证停止。

### 2.5 两个“90/70”不是同一账本

- prototype `Scheduler`：`CPU_BUDGET_NS = WINDOW_NS - IRQ_MAINTENANCE_RESERVE_NS`（90 ms，窗口 100 ms），
  `CONTROL_BUDGET_NS = 70 ms`（[scheduler.rs:23–25](../../../crates/prototype/src/domains/tasks/scheduler.rs#L23)）。
  业务根按 `Dispatch` 承诺入账；调度器只有 `dispatch_with_window_headroom` 等原语，未含
  CPU0 8 角色的控制时间。
- signed resident：`Cpu0BudgetLedger` 70 ms 控制类限额（`LIMIT_NS=70_000_000`）按 100 ms 窗口，
  Recovery/Coordination 等分类，`active` 单 turn；CPU0 的 8 角色和 recovery 从这里取卷。
- 两者之间没有共同的总物理行；把角色或业务搬过边要么重复计费，要么漏费。WP-03/WP-04
  必须先做“同一主体/资源域的授权预算 + 实际 CPU 区间唯一归账”，不是把两个账本各复制到
  每 CPU。

### 2.6 12/19 completion-caller 候选（独立 lane，不能当 WP-03 交付）

- 分支 `work/v0303-f02-completion-caller-20261219`，`b711eaea`（feat）+ `ff31b59a`（test）；
  基线 `243fe78e`（是 `fb6e0482` 的父提交），**不是本 HEAD 的祖先**。本树没有合入。
  只读核实：`git diff 243fe78e work/v0303-f02-completion-caller-20261219 -- <5 个候选文件> |
  git apply --check` 在本工作树 exit 0，说明文本上可机械应用；这不等于本 lane 已合入或验证。
- 改动范围仅 `kernel/build.rs`、`signed_business.rs`、新
  `signed_business/completion_supply.rs`、host test、`docs/implementation/f02-l09-...md`；
  不碰 scheduler / task_services / settlement mailbox。构建门 `CYXIA_COMPLETION_SUPPLY=1`
  默认未设，默认路径走原 `dispatch_with_window_headroom`；所有 RT/task-service/file/net profile
  在门开启时 compile_error fail-closed。
- 它把 plain GENERAL 根承诺从 90 ms 改为 89 ms 并在同一物理账本预付 1 ms 的 completion
  reserve。`can_prepay` 要求 `thread_count()==BUSINESS_CORES`、`committed_ns(slot)==89ms`、
  window 有 `maximum+RESERVE` 等，所以**只在 CPU1–3 的 3-root 配置**可达；CPU0 不是它的
  可达槽。它在原 CPU inline 走 `confirm_dispatch_stopped → begin_completion → settle_dispatch
  → complete_completion`，不经过 `settlement::submit`/mailbox；用 `entered ? Returned : NotEntered`
  作为停止事实，`stopped_ns` 取自停止点（不改旧默认 apply 的 `now_ns()`）。
- 它的已知残余（其文档自述）：同 CPU 有任何已准入 RT 就 `Unsupported` 回退旧路径；
  paired grant 不可 `cancel_unstarted`/resize（要求 `reserved_ns == maximum_ns`）；完成工作只测
  “原 CPU 停止后的结算记账”，不是完整恢复服务；不覆盖 CPU0 业务/迁移/1-2-4 CPU；BSP 完成
  调用者不在其范围。**这些正是 WP-03/WP-04 未闭合项**。
- 本 lane 的判断：可以把它作为“stop→completion→settle 时序/测量”的参考模板，但不能
  cherry-pick 后宣称 WP-03；必须在 §5 的 B1–B4 之后另行整合，并重新评估 89/1 ms 候选参数
  与冻结的 DeploymentProfile（不得把候选常数当部署值）。
- 其 host 测试 `test_f02_completion_supply_native.py` 含真实 Scheduler 的宿主模型与静态断言；
  host 结果不是 native/QEMU 证据。FF31 的测试 staging 修正只为本树无 L01 `profile` 模块时
  兼容，不等于 baseline 已具备 L01 后文件。

## 3. 最小候选边界（本 lane 现在能做 / 不能做）

**能做且本轮已做：**
- 本准备文档（缺口对照、顺序、同批、stop proof、验收清单、回滚）。
- `tests/host/test_a09_07_dispatch_integration_preflight.py`：只读源码/G1 寄存器盘点，检查
  当前固定 CPU0 边界与 G1-IF-01 8 OPEN 仍然存在；**默认路径无行为变化**，无新 syscall、
  无新准入、无 mask/断言修改。它是 cutover 的 tripwire：任何一处边界移动而其余不动时
  测试会失败，要求同批更新计划证据。

**以后可以做的默认关闭候选（必须等前置）：**
- A09-02 方向的纯观察层（`security/unified_cpu.rs` 之类的 typed eligibility model）只按
  冻结 G1 规范实现 `CpuId`（不透明定位符）→ `A`/`Eligible` 的纯判定；不返回 grant、
  `Dispatch` 或授权；默认 off、无生产调用者；带 1/2/4 CPU、CPU0、稀疏 ID、空集、未知态、
  generation 耗尽的 host 正反例。只有通过独立复核及 G1 适用判定后才可被生产 adapter 消费。
- 可加一个默认关闭的“profile 观察 adapter”把真实 HardwareCapabilities→资格快照输入
  该纯判定；在未冻结字段前不得自创 wire 编码。

**明确不能做（反模式）：**
- 把 `BUSINESS_MASK` 改为含 CPU0 的常量、把 `BUSINESS_CORES` 改 4 或直接扩数组；删
  `permits_business` 的 `cpu == 0`/`authorize_business_core` 的 CPU0 拒绝；删除
  `role_manifest`/`cap_record_v3`/`syscall`/`role_loader` 的 CPU0 检查以“通过测试”。
- 把 `settlement::recover` 的 CPU0 检查删掉却不改“谁付费/谁写 NEXT/谁消费 mailbox”，
  或让 `settlement_finish` 对 slot0 下溢。
- 在 CPU0 业务启用前不修 `CONTEXTS/ROOTS/BACKING/GATES` 与角色上下文的槽位归属。
- 用“调整优先级、把 max_parallelism 设为核数、改整批 barrier”冒充 RT 抢占/服务同步。
- 把 12/19 的候选 89 ms + 1 ms 当批准的部署值；把 host 测试当原生证据。
- 在 `docs/design` / `contracts/g1` 改状态或宣称 G1 通过（本 lane 未做，也不得做）。

## 4. 建议实施顺序（前置 → 默认关闭 → 同批切面 → 才允许开关）

### S0. 只做合同冻结（F01/F02/F12 所有者 + F15 判定器；本 lane 不替代）

入口：`G1-IF-01` 8 gaps 有版本化规范+哈希+正反例+独立复核；关联的 G1-IF-02/08/09 的适用项
与 WP-01/02 合同也闭合；`DeploymentProfile`/`Budget` 的实际部署参数（有限值）给出，不能是
null/示例常数；`HardwareCapabilities`/拓扑/代码代际/健康/IRQ/时钟/亲和有可核验来源。
出口（必须全部）：精确 CPU 实例 identity/generation、topology/config 分离、未知态、最终
派发前重验；权限来源不是 CPU ID；lifecycle online/suspect/draining/offline 与可靠停止规则；
CPU 集合/资格快照的宽度、端序、对齐、最大元素数与后端；有限容量/保留/派生式；黄金向量；
独立 oracle；迁移/降级/权威代际规则。**任一缺失：停止在准备状态，无法进入 S1 之后。**

### S1. 默认关闭、无行为变化的资格观察层（可在 G1 语义字段草稿后开始）

1. 把不透明 CPU 定位符与现有 dense slot 数组分开：新增 `CpuId`（可稀疏、可非零）与
   执行槽 `CpuSlot`/index 的显式类型；不得复用 `u64` mask 位或 `u16 slot` 表达授权。
2. 把 `CpuLayout` 的 `business_mask/healthy_mask/generation` 扩为冻结的资格快照/代际字段，
   含 online/healthy/admitted/draining/suspect/unknown 与 topology/config epoch；逐派发和
   逐抢占重验，不缓存 ALLOW。
3. 只增加纯 `Eligible` 判定及 host 正反例（1 CPU、2 CPU、4 CPU、CPU0、稀疏 ID、空集、
   generation 耗尽、guest pause/steal 缺证 UNKNOWN），并保留旧固定路径。
4. 禁止接入：不得改 `authorize_business_core`/`manifest`/`scheduler` 调用者；不得改默认。

### S2. 同一批：执行实体/槽位/预算主账（WP-02/WP-03 的底座）

以下必须同批，否则出现两套所有者/账本并存：

- **S2a CPU 对象与槽位**：把 3 个 `BUSINESS_CORES` 固定数组、`slot-1` 索引、`thread()`
  的 `BUSINESS_THREAD_ID_BASE+cpu`、`GATES[1..=3]`、`entry_mailboxes` 未跟踪分支、`ROOTS/
  CONTEXTS/BACKING` 改为按冻结 profile 的 CPU 对象/任务对象索引；处理 0 号槽、稀疏 ID、
  TID 范围与 `thread_count`。所有原边界断言保留语义（越界/失配仍 fatal/Denied）。
- **S2b 统一就绪/最终派发点**：让 8 个控制角色（当前 `signed_resident::run_tasks`/`turn`
  的 `Cpu0BudgetLedger` 直接预算）与业务根、共享服务进入**同一个**权威最终派发点（或不
  经第二个判定的等价受保护 adapter）。`Scheduler::dispatch*` 在一次最终调用中选 RT 实体；
  不得在 resident 再调用一份 `dispatch` 形成第二个派发者。
- **S2c 预算主账**：实现“资源域/主体授权预算 + 实际 CPU 区间”跨 CPU 唯一主账；把 CPU0
  `Cpu0BudgetLedger` 的 `active`/`window`/class 硬约束迁成 per-subject/domain 与 per-CPU
  区间归因（同一调度的 `Turn`/grant 仍唯一）；IRQ/maintenance/recovery 独立账，绝不进入
  普通可借池。不是每 CPU 复制一份 70/90 ms 承诺；子任务/域超额汇总拒绝。
- **S2d 抢占/唤醒**：CPU0/单核/多核都走同一资格+最终派发；定时器到期是抢占触发，
  但不能当停止证明；实际定时抢占+立即重调度必须有界；SGI/PPI 路由按 eligible 集，不按
  C/B 分类。`WAKE_TARGETS`、`SETTLEMENT_*` 单写者词、`realtime_routes` 同批改。
- **S2e 停止/结算时间**：为每个实际执行的 Dispatch 保留 exact identity；源 CPU 在异常/
  返回路径抓 `stopped_ns`/`entered`/`Returned|NotEntered`；`settlement::apply` 的旧
  `now_ns()` 不能与 completion-caller 的 `stopped_ns` 混用。业务实际 CPU、停止后完成工作、
  等待 gate 的墙钟/CPU 分开；完成后仍按原 RT 结果发布 deadline，不把物理停止当完成。
- **S2f settlement 泛化**：`settlement::recover` 允许任意有资格 CPU 在其自有的已付费
  Recovery/Completion 供给下消费；`NEXT`/mailbox 轮转需并发安全；`submit` 仍必须由原执行
  CPU 验证 exact `dispatch.cpu`/dispatch，不能改成“任何 CPU 可提交”；`finish` 用对象映射而
  非 `slot-1`；失败/未知保留 `APPLIED`/`CLAIMED`，绝不重放 apply。

### S3. 同一批：授权解耦（manifest/cap/syscall/process/role_loader）

必须同批替换 §2.3 中的 CPU0 授权门：
- `role_manifest_v0199::validate_inventory` 的 `online_mask==REQUIRED_ONLINE_MASK`、
  `cpu_mask==CONTROL_MASK`、`can_act_validated`/`endpoint_holder`/`check_*` 的 CPU 条件；
- `cap_record_v3::lookup`/`lookup_current`/`issue_checked` 的 CPU 参数与 `manifest.can_act(...,0)`；
- `syscall::can_publish_cpu0_v0199`（及 legacy `can_publish_fixed` 不应用于新路径）的
  `executing_cpu==CONTROL_CPU`；
- `process::authorize_business_core` 与 `cpu0_v0199::permits_business/fixed_masks/
  validate_snapshot` 的 `cpu==0` 拒绝与固定 C/B mask；
- `role_loader` 的 lifecycle/注册/retire/stop-verified/registered binding 的 CPU0 条件。

替换后必须同时满足：holder 的 signed identity/generation、角色/能力/对象代际与 authority
fence 仍是必要条件；CPU ID/资格只决定放置，不能把“在 CPU0 上”当 holder 授权。cap 表/角色
注册表若被多 CPU 读，必须有受保护同步/撤销线性化，不能把 `&mut` 独占表裸共享。上述文件中
**只要漏一个**，就会留下“某个入口仍拒绝非 CPU0”（死路径）或“某入口不再校验 holder/
撤销”（权限漏洞）；所以同批 + 同一负向测试矩阵。

### S4. 同批：WP-04 所有权与共享服务（先于启用 CPU0 业务/迁移）

1. 将上下文/地址空间/TTBR root/ASID/TID/栈/寄存器保存/映射 owner 从 CPU 槽移到**任务或
   角色实例**；`owner_epoch` 维护当前有效执行所有者。`ttbr0_root`/ASID 不随 CPU 改变，
   或按冻结的迁移协议显式换装并证明旧映射不再被任何 CPU 引用。
2. 完成 `Scheduler` host `relocate`/`TaskPlacement` 的原生对照：目标资格/预算预留 →
   关闭源新派发 → 源线程停止+上下文保存证明 → 原子 owner 切换+`owner_epoch` 推进 → 目标
   可运行。迁移保留 JobKey/线程身份/原域/累计消费/周期锚点/request_id/债务；目标预留不是
   第二份可消费业务预算；未用目标预留只有“证明未消费”才可撤。
3. `ThreadSpec.cpu`/`home_slots`、`allowed_mask`、scheduler 的 per-CPU 队列要能接收
   “同一任务迁移后只有一个有效执行位置”。`relocate` 对 active/in-flight busy、RT
   `Unsupported` 的规则保留（除非另做被授权的替换协议+重算分析）；不要用普通迁移把 RT
   deadline 语义抹掉。
4. 共享服务/地址空间同步独立于整批 barrier：用有界 owner/引用/停止证明，RT 不进入旧整批
   等待。legacy desktop barrier 和 signed resident/role_loader/任务服务现有 owner 分别
   证明；不得删除 barrier 来“打通”。
5. 资源/引用退休：DMA/TLB/IPC/页/栈/ASID 引用未排空不能释放；超时不是停止；UNKNOWN 保留
   并报告。停止后仍要保留必要审计/恢复/结果记录的独立供给。

### S5. 之后才整合 completion-supply caller（WP-02/WP-06 的交叉点）

- 以 12/19 候选的时序为模板：exact Dispatch stop proof → `confirm_dispatch_stopped` →
  `begin_completion` → 先结业务 → 再 `complete_completion`（实测 CPU 时间）；不重跑业务、
  不对未知/零测量伪造费用。
- 只在统一 profile 允许“业务 + 完成 + IRQ/recovery”容量时预付；不能用固定的 89/1 ms
  候选代替冻结 DeploymentProfile，也不把 completion 预留拿走 IRQ/recovery 必要额度。
- 同 CPU 有已准入 RT 时，不能把 RT 的发布 deadline 换成物理停止时间；保持 `Unsupported`
  回退或走单独授权的 RT 协议。CPU0 走的同批路径要考虑 `recover` 已泛化、mailbox 不再
  只由 CPU0 消费。
- 若保留“配对路径不走 mailbox”的设计，必须有独立证明：该 CPU 的 mailbox 不被 paired
  path 并入，失败时 `APPLIED`/完整责任仍可恢复；否则统一走 mailbox 必须在 S2f 同批改。

### S6. 最后才是入口开关（默认保持 fixed legacy profile）

- 用一个冻结的 profile/config 开关按明确版本开启统一资格；启动时用真实 HardwareCapabilities
  验证而非编译假设；`HardwareCapabilities` 未声明/未知/后端不支持时 fail-closed 拒绝新
  资格，保留旧已验证路径。
- 按 1 → 2 → 4 CPU 的验收顺序开启；CPU0 业务作为独立资格场景逐项验收。每次只改变资格
  或部署参数的一个版本，`config_epoch`/`topology_epoch` 推进且报告 effective/desired。
- 旧固定路径保留为回退；直到新路径全部证明且所有者批准“退役旧路径”，才单独做移除。

## 5. 必须同批的改动（提交/合并块）

| 批次 | 必须放在同一变更（或按顺序不可分开的两提交，评审视为一个块） | 若拆开的失败模式 |
| --- | --- | --- |
| B1 | `process.rs` CPU0 资格、`cpu0_v0199` 固定 mask→profile 派生、`signed_business` `on_signed_cpu(0)`/`prepare`/`worker`/`GATES[1..]`/`thread`/数组/`slot-1`（含 settlement_finish 下溢） | CPU0 仍被一个旧门拒绝（死代码）或通过一半后在 `slot-1`/TID/数组越界。 |
| B2 | manifest / cap / syscall / process / role_loader 的 CPU0 授权条件改为 holder+generation+fence；新共享同步；`can_act` 等保留对象授权 | 只删 CPU0 检查 = CPU 位置授权/撤销绕过；只改 manifest 不改 cap/syscall = 能力拒绝；反之亦然。 |
| B3 | `signed_resident` 8 角色/`Cpu0BudgetLedger` 与 `Scheduler` 单一最终派发点、统一主体/域预算、per-CPU 区间归因、抢占/唤醒路由（`WAKE_TARGETS`、`SETTLEMENT_*`） | CPU0 业务时控制角色/Recovery/完成供给饿死；两个派发者/两个账本重复或漏计；唤醒丢失。 |
| B4 | `settlement::recover` 泛化、per-CPU mailbox 并发安全、actual-CPU 付 Recovery、`apply`/`finish` 时间与槽位、completion caller 的 stop→completion→settle | CPU0 业务时 mailbox 无人消费/不能代结算；`now_ns()` 把等待算业务；slot0 下溢；`APPLIED` 重放/丢失。 |
| B5 | WP-04 任务/角色上下文、地址空间、TTBR/ASID/TID/栈所有权 + 迁移协议；共享服务/旧 barrier 退出证明 | 同一任务双核运行/旧上下文覆盖；DMA/页/TLB 被提前释放；RT 等整批 barrier。 |

**可以独立于这些批次先做的只有**：S1 的 default-off 纯验证模型/盘点测试，且不得写生产调用者。
**不得单独先做**：任何会改变默认 `BUSINESS_MASK`/`BUSINESS_CORES`/CPU0 拒绝/`Cpu0BudgetLedger`
CPU 条件/`settlement::recover` CPU0 条件的部分改动。

## 6. 不能缺的 gating 与 stop proof

| 项 | 必须成立 | 现有弱点（证据） |
| --- | --- | --- |
| G1 profile/gating | `G1-IF-01` 8 gaps 有版本化规范/哈希/正反例/独立复核；`DeploymentProfile` 有限值；实际 `HardwareCapabilities`（拓扑、时钟、IRQ、ISA、健康、代码发布 ACK）与运行构建绑定。 | 现树 `deployment_values_status: UNFROZEN`；`CpuLayout` 无 per-instance generation/状态；有固定 3/4 和 70/90 ms 常数。 |
| 最终派发前重验 | 不缓存 ALLOW；每次最终选核/唤醒/抢占/迁入重验 A∩affinity∩feature∩partition 与配置/代码/对象代际；unknown/offline/suspect/draining → 禁止新派发。 | `CpuLayout::permits` 只有 `business_mask & healthy_mask & (1<<cpu)`；`on_signed_cpu` 只看 `registered_slot/ONLINE/affinity`。 |
| 唯一执行所有者 | 同 job/thread 最多一个有效 owner；源停止证明前不得新目标执行；一次 owner_epoch 提交；opaque CPU ID 不授予角色权限。 | `signed_business` 固定 slot 上下文；角色/业务不是同一派发权威；`relocate` 仅 host 模型、RT 拒绝。 |
| 可信停止证明 | 必须是实际异常/返回路径捕获的 exact Dispatch（thread, core_generation, sequence）停止事实：`Returned`（含 entered 后失败）或 `NotEntered`；由执行 CPU 取得；与 CPU 实例+代际/owner_epoch 绑定。 | 定时器到期、epoch 变化、超时、ACK、IRQ 延迟、`now_ns()` 都不是停止证明；`settlement::apply` 用 apply 时 `now_ns()`。现有 tracked/settlement 只有局部 stop 变量。 |
| 停止证明的保管/使用 | `PENDING→CLAIMED→APPLIED→COMPLETE` 单消费者；结算失败保留 `APPLIED`，不重发/不重跑业务；邮箱按实际执行 CPU，迁移需旧/新 CPU 代际；`finish` 先有停止证明后才能退休/释放上下文。 | `Mailbox` 已有 APPLIED 语义；但 `recover` 仅 CPU0、`finish` 按 `slot-1`、`apply` 时间错位，且 `submit` 强制当前=dispatch CPU。 |
| 实际 CPU 计费 | 只按真实 CPU 区间一次计入实际 CPU；wall 等待/阻塞/steal 分开；业务+完成+IRQ/maintenance/recovery 分别账；跨 CPU 同主体相加；迁移/重启/周期不重置消费、债务、锚点。 | `Cpu0BudgetLedger` 单 active/单 CPU，`apply` 延时计费；`Scheduler` 90 ms 行与 CPU0 控制行未合并；`relocate` 模型虽有 carry，但 native 无 owner/账本绑定。 |
| 能力/发布不因 CPU 变 | holder identity/generation、cap/对象代际、authority epoch 仍检查；CPU 只决定放置；撤销/fence 在所有 CPU 生效（多 CPU 共享读须同步）。 | manifest/cap/syscall/role_loader 的 `cpu==CONTROL_CPU` 是绝对条件；没有跨 CPU cap 表同步证明。 |
| 失败语义 | 资格无效/未知、停止未知、计量为 0/未知、容量不足、版本失配：拒绝新派发/保留旧义务/报告 UNKNOWN/可查询原始键；不可当 free，不回收，不重放。 | `Cpu0BudgetLedger`/`Scheduler` 有部分 fail-closed；CPU0 业务接入后缺少跨 CPU/迁移的完整失败矩阵。 |
| 证据分类 | host/模型、编译检查、QEMU/native、实体 A53 必须分开登记；本文件的 host 清单/测试不是 native PASS，不是正式 TestRegistry PASS。 | 本文件全部验收项 NOT_RUN；没有 QEMU/实体/Chromium 运行。 |

## 7. 对照 G1-IF-01 的八项 gap（全部保持 OPEN）

| gap | 需要的冻结内容（exit 条件不变） | WP-03/WP-04 边界上的缺口 / 现有代码阻断 | 本 lane 交付 / 不可交付 |
| --- | --- | --- | --- |
| `semantic_fields` | CPU 实例 identity/generation 与 topology/config 分别定义；资格位未知态与派发前重验 | `CpuLayout` 只有 `business_mask/healthy_mask/generation`（[scheduler.rs:47](../../../crates/prototype/src/domains/tasks/scheduler.rs#L47)）；无 CPU instance/代际、无 per-CPU online/suspect/draining/offline；`on_signed_cpu` 只查 global ONLINE/affinity。 | 本文件列清所需字段和阻断；没有定义/哈希/正反例，不闭合。 |
| `authority` | 只有本地平台管理入口与获准执行器可改变实际资格；CPU ID 不授予角色权限 | §2.3 的 manifest/cap/syscall/process/role_loader CPU0 条件；`authorize_business_core` 的 cpu0 拒绝；`permits_business` 固定 mask；cap 表无跨 CPU 同步/撤销证明。 | 本文件列准入/授权解耦同批清单；不能提供正式权限规范/批准。 |
| `lifecycle_and_linearization` | online/suspect/draining/offline、计划下线与硬故障分别建模；无可靠停止不转移旧 owner | 无 per-CPU draining/suspect 字段；调度器没有生命周期状态机衔接；`recover`/`finish` CPU0/固定槽；`relocate` host-only 且拒绝 RT/in-flight；没有 native 迁移 stop proof 路径。 | 本文件给迁移顺序/stop proof 清单；无原生轨迹或独立 oracle 结果。 |
| `encoding_and_compatibility` | 资格快照/CPU ID 集/版本/能力记录的宽度、端序、对齐、最大元素数逐后端冻结 | 现用 u64 `business_mask` + `u16`/dense slot，`BUSINESS_CORES=3`、`CPUS=4`；无法表达稀疏/非 0 起点/不同容量；没有新 Schema/字节布局。 | 本文件不定义字节编码（避免伪造 G1 字段）；只指出需独立 Schema，未闭合。 |
| `finite_capacity` | 合格 CPU 集合、每核可用供给、IRQ/恢复保留、主体配额由实际 profile 有限值给出并校验派生式 | 70/90 ms、`CLASS_LIMITS`、`BUSINESS_CORES`/`CPUS` 是参考常量；`deployment_values` null/UNFROZEN；两个账本无总物理行/跨 CPU 归因；没有 `DeploymentProfile` 限量。 | 本文件要求 profile 来源、同批预算改造；没有实际有限参数/派生校验，不闭合。 |
| `positive_negative_vectors` | 单核、CPU0 业务、稀疏 ID、空资格、代际耗尽、guest pause 的正负向量 | 无按新资格模型的官方黄金向量；现有 host 用例未覆盖未冻结字段；本文件 §8 是未定稿清单。 | 本文件 §8 作为准备清单（不是正式 test ID/向量）；无已验结果。 |
| `independent_oracle` | 调度轨迹独立判 owner 唯一、资格有效、CPU 计费守恒；实体停止另证 | 没有独立判定器绑定新字段/轨迹；现有 PMU trace/`V0303_SETTLEMENT_WAIT_ATTRIBUTION`/host 模型只是观测或模型；`settle`/`apply` 仍在同一实现内。 | 本文件明确 oracle 输入/判据要求；不交付 oracle 结果或独立复核。 |
| **`migration_and_retirement`** | 迁核不改变服务/权威代际；能力降级保持旧义务；当前 effective 与 desired 分开报告 | 见下方专门拆解：角色/能力/发布/上下文全绑 CPU0 或固定槽，`relocate` 仅模型且拒绝 RT；账本 `active`/窗口全局；无 effective/desired；降级只能整组 fail-closed，不能保留旧义务后继续。 | 本文件给迁移顺序、同批、回滚；无冻结编码/权威代际规范/向量/批准，不闭合。 |

### 7.1 migration_and_retirement 专门拆解（本 lane 重点）

requirements 的原文（G1-IF-01）：**“迁核不改变服务/权威代际；能力降级保持旧义务，当前
effective 与 desired 分开报告”**。本 lane 可审查的缺口：

1. **执行 owner 与 authority 代际的字段缺失。** 现有一个 `core_generation`/boot epoch 在
   `CpuLayout`、`Token`、`Dispatch` 中混用；`Scheduler::relocate` 的 host 模型能推进 owner
   但原生没有 CPU instance/owner_epoch/authority_epoch 分离字段；`role_manifest`/role_loader
   用 CPU ID + role identity 作授权，cap 表按 holder generation，**无法区分“角色实例重建”**
   与“同一实例迁核”。必须先按 G1 冻结新字段，不得复用 `controller_epoch` 或旧 reserved。
2. **角色与业务在“不同执行权威”下。** 8 角色在 CPU0 的 resident 循环；业务根在 Scheduler；
   角色迁移会跨出 `Cpu0BudgetLedger`/role_loader 的 CPU0 假设。service authority 的重建
   （controller/publisher/恢复 role）与任务迁移必须分开：迁移不推进 controller/authority
   epoch；只有实例真正重建才走所属生命周期。现实现没有这种粒度。
3. **上下文/地址空间所有权按槽而非任务。** §2.2/§2.4 的固定数组和 ASID/注册表;若迁移时
   直接把 `ttbr0_root` 装到新 CPU，旧 CPU 仍可能持有它/其设备引用；没有 target reserve、
   旧源 stop、context-save、atomic owner switch、旧引用退休的组合证据。必须先做 S4。
4. **能力降级：effective/desired 与旧义务。** 现状 `authorize_business_core`/`CpuLayout`
   （只有 healthy mask）在 CPU 状态变化时会整体拒绝新派发，但没有“desired 降级、effective
   保留在途承诺”的记录；`on_signed_cpu` 还要求 `ONLINE == REQUIRED_ONLINE` 全等，局部变化
   会让整条路径失效。必须引入 per-CPU lifecycle 和 domain 的 desired/effective 字段，
   降级只关新委托，既有预算/债务/停止后完成/审计/页/DMA 引用保留；缩容不能回收未知。
5. **迁移时的预算/周期锚点。** `Cpu0BudgetLedger` 的 `window/last_ns/active` 是单账本全局；
   `Scheduler::relocate` host 模型会保留已花时间但**拒绝 active/in-flight/RT**；native 没有
   owner 切换后的实际 CPU 区间归因。迁核必须保留累计消费、原窗口债务、周期相位、job identity
   和 request_id，目标预留不得成为第二份可消费业务预算。当前两套账本都没有跨 CPU 同主体
   的权威行。
6. **停止证明是迁移的硬门。** 定时器到期、quarantine、迁移请求、epoch 变化、ACK、超时都
   不是源 owner 已停。迁移必须先在源 CPU 取得 exact Dispatch 的 `Returned`/`NotEntered`；
   未知时保持源 owner/quarantine，不能转目标执行，不能回收其页/DMA/TLB/上下文。现有
   `entered` 只在 `signed_business` 完成结算路径使用，尚不是通用 owner 证明。
7. **“服务/权威代际不随迁核改变”的负向要求。** 迁移/降级不能通过重新签发 capability、
   重建 role instance、重用 `boot_epoch`/`controller_epoch` 来规避；也不能把能力句柄、ASID
   或 TID 当成可随 CPU 槽复用的资源。需要独立的负向向量和轨迹 oracle。

因此 `migration_and_retirement` 的 exit 条件没有被本文件满足；八个 gap 的 `status` 保持
`OPEN`，不能写“已闭合/准备完成即通过”。本文件是供所有者审查的缺口输入。

## 8. 1/2/4 CPU 与 CPU0 业务验收清单（准备用；全部 NOT_RUN）

说明：编号 `A09-07-C*` 只是本文件导航，不是正式 TestRegistry ID、不是新 syscall/cap/wire。
每项须由正式身份/冻结 profile/独立 oracle 绑定后另行登记；host 模型只能证明模型性质，
原生/QEMU/实体必须分开取证。`A02/V302-IT02/J01/SEC-P06/E03/A04/A01` 是已有正式身份但本轮
未运行，不能用本清单替代。

### 8.1 1 CPU（仅一个合格 CPU，含 CPU0 或非零稀疏 ID）

- [ ] `1-01` 引导完成后，唯一合格 CPU 同时承载 signed 控制角色与一个 GENERAL/RT 业务根，经**同一
      最终派发点**选择；定时器中断触发实际抢占和立即重调度；控制/恢复/审计/完成服务仍进展，
      不被业务饿死（含 CPU0 是唯一 CPU 的 1-CPU 情形）。
- [ ] `1-02` 唯一 CPU 上没有足够容量（业务 + IRQ/maint + recovery + 已完成义务）时，新业务/
      新周期拒绝，不挪用 IRQ/recovery 保留；不把 `max_parallelism` 或并发度设为核数冒充供给；
      明确报 EAGAIN/ENOMEM/UNKNOWN 等既有语义而非静默过载。
- [ ] `1-03` 非零/稀疏的唯一 CPU（如 ID 7）与 CPU0 用同一资格规则；引导期特殊只限引导完成前；
      不要求连续 ID/从 0 开始/最大 ID 不决定容量。
- [ ] `1-04` 负向：伪造 CPU ID、把 mask 全置位、用 CPU 号冒充控制角色/cap/发布 → 拒绝；
      offline/suspect/draining/空集合、未知代际、stale generation、非法亲和 → 不派发；同一 job
      不会出现两个 owner。
- [ ] `1-05` 业务运行中触发 CPU 降级/失联：新派发关闭，旧业务/停止后完成/审计义务保留；
      无可靠停止时不得迁往别处（此场景可能只剩一个 CPU）；超时不得当停止；有独立恢复供给。

### 8.2 2 CPU（CPU0 + 一个其他合格 CPU）

- [ ] `2-01` CPU0 与另一 CPU 都是可调度集 A 的普通成员：控制角色/业务可各在其一，CPU0 运行
      业务时控制角色在另一 CPU 正常经同一最终派发点抢占/完成；不存在“CPU0 专用控制”禁區。
- [ ] `2-02` 迁移：目标资格/预算预留 → 关闭源新派发 → 源 exact stop proof/上下文保存 →
      owner_epoch 一次提交 → 目标可运行。服务/权威代际不变；JobKey/TID/thread、累计 CPU
      消费、周期锚点/债务、request_id 保留；目标预留未用只能在证未消费后撤回。
- [ ] `2-03` CPU0 执行业务并产生 pending/completed settlement 回执时，另一个合格 CPU 能以其
      自己实际执行的 Recovery/Completion 供给消费 mailbox/完成结算；不是硬编码 CPU0 Recovery，
      不重复计费；若采用 paired completion path（§9），同样只在原 CPU 或经证明的替代路径结算。
- [ ] `2-04` CPU 降级/失效（包括 CPU0）：desired 降级、effective 旧义务保留并分别报告；新核准
      拒绝该 CPU；无停止证明不迁移/不释放；受影响作用域外的 CPU 继续合法工作。
- [ ] `2-05` RT 不能普通迁核：`Scheduler::relocate` 对 realtime 的 `Unsupported` 保留（另走路
      授权替换协议/重分析才可）；任何“迁移成功”都不得重置 RT job/deadline 语义；
      同 CPU 与 completion reserve 的互斥（若有）不被破坏。
- [ ] `2-06` 负向：源停止未知 + 目标撤回交错；目标无容量；迁移与 IRQ/唤醒竞争；旧 CPU 迟到
      IRQ/ACK/回执不得被当新 owner 完成。

### 8.3 4 CPU（REF-A53-QEMU-4 参考 + 差异）

- [ ] `4-01` 4 个合格 CPU（含 CPU0）都在同一 A/资格规则下；控制角色、业务根、共享服务跨
      4 CPU 运行；实例/拓扑代际与稀疏 ID 场景另测；`cpu_id` 不决定授权。
- [ ] `4-02` 同一主体/域在多个 CPU 的**实际 CPU 区间相加**才计入其配额/上限；多核并发不把
      每核 90 ms/70 ms 当独立承诺；子域/任务消费不超过父域；跨窗/周期/迁移不重置。
- [ ] `4-03` 每个 CPU 的定时抢占/最终派发/IRQ 有效；共享服务状态同步有有界所有权证明；
      RT 不进入 legacy 整批 barrier/不等待整批退出；无 deadlock/priority inversion。
- [ ] `4-04` 任一 CPU（含 CPU0）失联/热移除/隔离：不因 CPU0 失联默认全停；按实际对象/设备
      依赖计算影响集；没有可靠 fence/stop 不启动第二有效写者、不回收页/DMA/TLB；其余健康
      CPU 按独立供给继续；有效/期望与受影响范围可查询。
- [ ] `4-05` 完成/恢复链：4 CPU 共享 mailbox/完成队列、CPU 迁移与停止交错；一次应用、
      单消费者、失败保留 APPLIED；结算/完成使用实际执行 CPU 的已付费供给；IRQ 可路由到
      CPU0 但不以 CPU 类型/编号判断；迟到/重复中断按代际拒绝。
- [ ] `4-06` 组合：1/2/4 CPU、CPU0 业务、稀疏 ID、guest pause/steal（缺证 UNKNOWN）、
      generation 耗尽、空资格/容量不足为明确拒绝/降级，不按最大 ID/核数外推容量。

### 8.4 CPU0 业务专项

- [ ] `C0-1` CPU0 只有在 A 的同一 `online∩healthy∩admitted∩affinity∩feature∩partition` 下
      成为业务 CPU；不是在 `permits_business` 里写 `cpu==0` 特例。CPU0 业务不能凭 CPU 号
      获得控制角色、capability、发布或控制面权限（role manifest / cap / syscall / loader 的
      授权检查保持持有者/代际/fence 语义）。
- [ ] `C0-2` CPU0 引导期仍只做平台初始化/bring-up；引导完成后才按普通资格参与。CPU0 上业务
      运行时，8 个 signed 角色、Recovery、审计、必需完成服务按同一最终派发点获得时间并进展；
      不存在 CPU0 专用串行等待/饿死。
- [ ] `C0-3` 固定槽位假设先消除：`settlement_finish::finish` 的 `slot - 1` 改为对象索引+
      边界断言（slot0 不下溢）；`BACKING/CONTEXTS/ROOTS/GATES/TURNS/TRACKED_*`、
      `thread()`/`BUSINESS_THREAD_ID_BASE+cpu`、`GATES[1..=3]`、`entry_mailboxes` 的未跟踪
      分支都可表示 CPU0；`BUSINESS_CORES` 不再作为“唯一业务核数”。
- [ ] `C0-4` CPU0 业务与 settlement/wake 无死锁：`settlement::recover` 可被其他合格 CPU 在
      各自已付费 Recovery/Completion 供给下调用（或 CPU0 自己停止后以同一规则结算）；不是
      把 `registered_slot()!=Some(0)` 干脆删掉；`submit` 仍绑定实际执行 CPU 与 exact Dispatch；
      唤醒目标/SGI/`SETTLEMENT_*` 单写者词按新资格集工作，无丢唤醒。
- [ ] `C0-5` CPU0 业务迁出/迁入、降级、失效：有 exact stop proof 才切换 owner；迁核不改变
      服务/权威代际、不重置预算/周期/请求身份；CPU0 失效不自动全停，但旧 owner/页/DMA/TLB
      未 fence 前不得开第二写者；旧 CPU 迟到中断按代际拒绝。
- [ ] `C0-6` 负向：只改 `authorize_business_core` 的 `cpu==0` 拒绝、或只改 `on_signed_cpu(0)`、
      或只把 `BUSINESS_MASK` 扩一位、或只删 `Cpu0BudgetLedger` 的 CPU0 检查，都不能通过本
      清单；每项的“单独改动”应有失败测试或静态断言能指出还缺哪一层。

## 9. 失败与回滚

**保留的默认安全路径：**
- 在上述所有冻结/同批证明完成前，默认仍是 fixed legacy profile：CPU0 signed resident +
  CPU1–3 business worker；本次没有改动或删除任何 mask/断言/停止证明。
- 新资格/统一路径必须由冻结 profile/config 的显式版本开启（默认关闭/默认 legacy）。
  每次新准入都重验当前资格；不在运行中缓存 ALLOW。资格未知/版本不匹配/容量不足 → 拒绝新
  派发（保留旧己受理义务）；不回退到“宽松 mask”或“默认允许”。

**失败时（cutover 之后）必须：**
1. 立刻关闭新派发/新迁移/新资格（fence 相关入口），保留已受理的预算、债务、周期、请求键、
   未决结算/完成、审计、页/DMA/TLB 引用和已进入执行的所有者；报告 UNKNOWN/降级范围。
2. 若源停止不可证：不切第二个 owner，不迁移，不复用上下文/栈/ASID/TID，不回收相关物理
   资源；保持源隔离/quarantine；超时不是停止；按原键对账查询，不重发。
3. 若目标预留失败/未消费：只撤回可证未消费的目标预留；源预算/债务/周期保留；不能把目标
   失败当源释放；不得重复授予同一物理时间/页/槽。
4. 若 settlement/完成记账失败（APPLIED 但服务 grant 不够）：保留 APPLIED/原 Dispatch/原键，
   不重放 apply，不重跑业务体；用独立 Recovery/Completion 供给恢复服务，不以清理 mailbox
   恢复容量。
5. 若需要回退到旧固定路径：这是**新配置事务**（F02/F12/SAD 配置语义）：发布回退
   desired/config_epoch → 停止统一路径的新委托 → 所有在 CPU0/其他 CPU 的统一任务按同一
   “源停止证明→owner 切换/退出”协议 drain → 旧义务/未决完成按原域保留 → 确认无旧统一
   owner 后旧路径才接管新准入。不得“翻回 `BUSINESS_MASK=0b1110`”而留下 CPU0 业务运行；
   不得使旧路径在看到同一任务时再执行一次。不能证明停止/排空时保持隔离与旧路径并行拒绝，
   报告不能恢复，而不是伪装回退成功。
6. 回滚不得清空已花 CPU 时间/债务/周期锚点/request_id；不得改变服务/controller/authority
   代际；不得回收未知页/DMA/TLB。旧的、已冻结并经验证的发布配置才可回退；不能在 V0.30.3
   身份下悄悄恢复“CPU0 专用控制核”作为永久语义（01/02）。
7. 回滚后必须有负向验证：旧路径不接 CPU0 业务，不重用统一路径的旧 owner/上下文/句柄；
   旧语义下的 1/2/4 验收重新走原证明，不继承统一路径的 host 结果。

**本 lane 的静态回滚/评审门：** `git diff` 应只有准备文档与 tripwire 测试；若任何生产文件/
design/contracts 出现差异，应视为越界并从 diff 移除（本 lane 没有做）。若测试失败（有人单独
改了边界），先停并补齐同批 + G1 证据，而不是删测试。

## 10. 本轮实际改动与验证记录

**新增（仅这两个文件，未提交）：**
- `docs/implementation/a09-07-wp03-wp04-dispatch-integration-preparation-20261219.md`（本文件）。
- `tests/host/test_a09_07_dispatch_integration_preflight.py`：只读盘点当前固定边界与 G1-IF-01
  8 OPEN；默认路径无行为变化。测试仅读取源码/JSON，不调用生产代码、不改设计状态。

**静态/只读检查（本 worktree，HEAD `fb6e0482`）：**
- `git status --short --branch`（开始）→ `## work/a09-07-dispatch-integration-20261219`，无改动。
- `git rev-parse HEAD` → `fb6e0482db6916b4b799490afd7df9b0ede4b096`。
- 12/19 候选相对本树：`merge-base = 243fe78e`，不是 `fb6e0482` 祖先；
  `git diff 243fe78e work/v0303-f02-completion-caller-20261219 -- <5 candidate files> |
  git apply --check` → exit 0（只验证文本可应用，不合入）。
- 本轮实际测试命令与退出码见交付消息；未运行 QEMU/实体/全 workspace/Chromium。

| 检查 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_07_dispatch_integration_preflight -v` | 0 | Ran 8 tests in 0.002s, OK；只证明边界盘点/文档存在/测试本身可运行，不是行为正确性证明 |
| `git diff --check` | 0 | clean |

**未运行（NOT_RUN）：** signed resident / signed_business 的原生/QEMU/实体 A53 启动；
1/2/4 CPU 原生运行；CPU0 业务；迁移/停止/IRQ 时序；PMU 计费实测；独立 oracle；完整
workspace/Chromium；任何正式 G1/G2/G3/G4/G5 门。本文件与 tripwire 不关闭任何 gap、不等于
任何 TestRegistry 项通过、不主张 F02-01/统一 CPU 已验收。

## 11. 引用

- 设计：[01](../../design/v0.30.3/01_总体架构设计.md)、[02](../../design/v0.30.3/02_架构决策与接口契约.md)、
  [03](../../design/v0.30.3/03_需求与验收追溯矩阵.md)、[04](../../design/v0.30.3/04_实施阶段与开放事项.md)、
  [F01](../../design/v0.30.3/分册/F01_原生启动与平台HAL.md)、[F02](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md)、
  [F12](../../design/v0.30.3/分册/F12_并发机制与分片资源账本.md)。
- G1：[freeze_register.json](../../design/v0.30.3/contracts/g1/freeze_register.json#L515)、
  [02 G1 表](../../design/v0.30.3/02_架构决策与接口契约.md#L317)。
- 代码基线：`signed_resident.rs`、`signed_business.rs`、`signed_business/settlement.rs`、
  `signed_business/settlement_finish.rs`、`signed_business/settlement/mailbox.rs`、
  `control_plane/role_manifest_v0199.rs`、`control_plane/role_budget_v0199.rs`、
  `control_plane/cpu0_v0199.rs`、`security/cap_record_v3.rs`、`security/syscall.rs`、
  `security/process.rs`、`production/role_loader.rs`、`domains/tasks/scheduler.rs`、
  `domains/tasks/scheduler/realtime.rs`、`desktop/user/parallel.rs`、
  `arch/aarch64/smp.rs`。
- 12/19 completion-caller 候选（未合入本树）：分支
  `work/v0303-f02-completion-caller-20261219`，`b711eaea` + `ff31b59a`，
  `docs/implementation/f02-l09-completion-supply-20261219.md`。
