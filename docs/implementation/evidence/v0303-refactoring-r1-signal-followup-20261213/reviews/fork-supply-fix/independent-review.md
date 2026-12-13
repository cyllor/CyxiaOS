# non-arena fork-VM 执行器退休：独立只读审阅

日期：2026-12-13。审阅者：`/root/gap_review`。

阅读顺序：第 1–5 节保留首次基线/契约审阅，第 6 节保留实施中反馈；**第 7 节为固定生产快照与后续 HOST 结果的最新复核结论**。阶段记录不互相覆盖。

## 结论与证据范围

基线 `a68af0b58ce78a147859a59f7047f1690c7e7b94`，完整 tree `a3ec8692c878acd02806c3bd9caf23a894cd3e5d`；隔离工作树为 `/workspace/scratch/4f7e794cfa2e/CyxiaOS-fork-supply`。本轮只读源码、现有 RED 与实施契约，未运行宿主测试或 Guest，未修改生产/测试文件。以下是**基线缺陷核验与实施验收要求**，不是尚未完成的新实现的 GREEN 结论。

已证实的缺陷是：non-arena 配置下，CPU3 的固定基任务可以退休并 park，而已准入、绑定 CPU3 的 fork child 仍占有 scheduler 记录；原路径没有向独立恢复执行器转交这份责任。实际 `retire`/`remove_retiring_worker` 与真实 Scheduler 的 RED 足以支持这个结论。它**不能独立证明 CEBB 的 60 秒超时由此造成**，该次超时的唯一首因仍未确定。

`implementation-contract.md` 的 CPU0 原 Recovery 额度、分段清理、保留 quarantine、`REQUESTED → DRAINED → SETTLED` 方案方向成立。须落实下文的截止线性化、已结算失败与未知结算区分、原 grant 结算屏障及真实 owner 路径负控。本报告的源码结论绑定上述基线；成文时并行实现已开始出现生产修改，未完成 diff 不在本轮审阅结论内。本报告不授予目标运行、全平台或正式验收状态。

## 1. RED 接缝可信度

本目录 `red.json` / `red.log` 记录 1 个 Python wrapper 失败；其编译出的 Rust 测试为 3 个目标行为失败、2 个 Scheduler 辅助测试通过。失败来自“base 已 park 且无 drain owner”，不是构建错误。`park()` 的 panic 被测试捕获，随后确实断言固定 base root 已清、base scheduler key 已移除、child key 仍存在。

| 被证明的部分 | 实际来源及边界 |
| --- | --- |
| 固定 worker 退休与删除分支 | `tests/host/test_native_fork_supply.py::source()` 每次提取生产 `signed_business.rs::{retire,remove_retiring_worker}`。编译启用 group-parallel、native-fork-vm、linux-process，未启用 arena。 |
| D01 派发、真实超额结算、quarantine 与删除 | `test_native_arena_recovery.py::scheduler_source()` 引入实际 `tasks/scheduler.rs`、其 realtime/observation 子模块及原类型/常量；没有以自制 scheduler 替代。超额例实际记入 2,508,827 ns，quarantine mask 保持 8，再 dispatch CPU3 得到 NotReady。 |
| child 资源仍在 | harness 的 root/FD/terminal 是明确布尔接缝；没有执行实际 VmPool、OFD、TLB 或物理回收。因此只能说明退休代码没有触发其转交接点，不能称物理资源闭环已经运行。 |
| admission 与退出交错 | 第三个测试是在实际 base park 后直接调用真实 `Scheduler::admit`。它证明 scheduler 不把 executor park 当作 admission fence；**没有运行真实 `runtime_launch/runtime_admit/D02` 的在途构造**，不能单凭此例宣称该并发链已动态复现。静态源码支持风险可达，仍需新实测接缝补齐。 |

已复算：`red.log` SHA-256 为 `8a6eea0acf07bad0965c5437c133b0ba309463e279de82487f839318757b6fc6`；生产退休源码基线与核对当时工作树字节均为 `35c943b855b0104be86de05d5d4672a19e9a9576f244f1f02cd7dde3609cb730`，与 RED 元数据相符。现有 RED 清单只列这一生产文件；最终 GREEN 清单还应绑定 harness、提取器、Scheduler 依赖、实际新增 drain 文件、cfg 与编译器，避免将后来修改的测试追认为原 RED 字节。

## 2. 实际所有权链

仓库根为上述隔离工作树；以下路径和符号均已读取。

1. `kernel/src/arch/aarch64/production/signed_business.rs::retire`：只有 arena 的 CPU3 分支发布 `request_retirement`；parallel 的 CPU2 才调用 `parallel::retire`。随后原固定 root 经 actor/generation/slot/ASID 绑定检查、清除、scheduler 删除、RETIRED 记录后 park。non-arena CPU3 的 child 不属于其固定 root，删除 base key 也不会删除 child key。
2. `.../task_services/parallel.rs::{drive,drive_context,retire_child,retire}` 与 `group_custody.rs::Custody`：metadata guard 与 Context loan 分离；child Context 返回 Group 后 loan 才释放。`close()` 仅设置原子 closing，禁止新 loan，并不等待 metadata writer、不制造 architectural return、不清 scheduler active。baseline parent retirement 调用的是可等待的 `finish/Group::retire` 路径。
3. `.../task_services/native_runtime.rs::{runtime_launch,runtime_admit,runtime_release_child,runtime_drain_creation}`：FD、Context、launch cursor 先被保存；D02 的原 request/digest/Started ticket 与 outcome 随后被保存；scheduler 先安装 BLOCKED child，receipt 后再发布 runnable。UNKNOWN 不能当 Queued 取消。真实 `runtime_child_cpu()` 对有 legacy fork registration 的独立 child 选择 CPU3。
4. `.../task_services/native_owner.rs::{Pending,resume_native_owner}`：完整复制消息、原 Context、actor、root、VM key、session 是独立的保留义务。退出时不能只清 `self.pending`/admission 而遗漏已接受 owner RPC，更不能用新请求替换 UNKNOWN。
5. `.../task_services/owner_context.rs::{registration,activate,with_registration,authorize}` 与 `.../task_vm/pool.rs::{with_space,drain_fork_jobs}`：CPU0 必须激活真实父 registration，再在原 child registration 下访问 child VM。foreground activation 不是执行许可或 TLB ACK。fork job 的 source-stop 责任先收敛/转移，后续才进入各空间的退休。
6. `.../task_vm.rs::try_retire_step`：保留 execution fence、retirement batch、原目标 ACK、pin、backing、owned frame 与 table 责任。`linux_retirement_usage()` 将仍在途的退休键等计入 physical。它提供真实有界推进接点；旧 `try_retire`/`retire` 及 `VmPool::retire_space` 外层并不等价于每 turn 单步。
7. `.../task_services.rs::{disconnect_child,retire_child,retire}`、`fixed_tables.rs::Root::clear`、`d02_owner_v0199.rs::Owner::exited`：固定 root 清除包含原 ASID invalidation，之后才能完成 scheduler/D02 退休。`exited` 消费 occupied 位，重复调用返回 Stale；必须以保留阶段证明一次完成，不能吞 Stale 伪造成功。
8. `signed_resident.rs::recover_one_role`：原 Recovery 是 8,000,000 ns CPU、50,000,000 ns wall、2,000,000 ns operation margin；先执行一次恢复，再 `budget.settle(grant,start,0)?`，之后才 complete。`recover_one_role` 的槽选择、worker retirement-request 检查、resident 主循环与 FILE extra slack 的竞争检查当前均有 arena cfg，non-arena 接线需成套扩展。

## 3. 对实施契约的 P0 / P1 意见

审阅契约 SHA-256：`c2b339deee25567d0137b1375cde2c7b8eef56268721cfae4a93baf7bf62bb99`。以下已直接发送给 build_readiness/root；它们是实施出口约束，不能以纯状态模型通过代替。

### P0：必须由实现与行为证据消除

- **明确两阶段 cutoff。** CPU3 的 REQUESTED/`CUSTODY.close()` 可以关闭新 loan，但 metadata writer 可能已在 admission 检查之后。即使在 metadata 中再读一次 closed，也不能与异步 close 原子化。应以稍后持同一 metadata guard 的 cutoff 作为构造截止；此前在途动作先保存真实 Created/released 事实，再由 CPU0 清理。绝不能在 scheduler 已安装 child 后、保存 outcome 之前因 close 直接返回。
- **纠正“failed settlement 全部阻断”的歧义。** 真实 `Scheduler::settle_dispatch` 的 Err(Budget) 已记 actual 并 `retire_active`，随后 quarantine；该失败应允许独立 drain，同时保留费用与非零结局。Err(Range)，以及进入 RT 后 actual=0 的 Err(NotReady)，在 active 释放前返回，仍须阻断。判断必须消费原 Dispatch/active 状态证据，不能只看 `result.is_err()`。
- **DRAINED 不能洗掉原 grant 的失败。** 保留 `budget.settle(...)?` 在 complete 之前的故障边界；若物理清理已进入 DRAINED，而最终 settlement 失败/未知，下一张新 grant 的成功不能冒充原 grant 已结算。需要原债务封锁或等效精确绑定，CPU2 duplicate root/removal proof 同样不得提前可用。
- **CPU0 每次必须有限返回。** 不调用旧 `finish/poll_later`、`runtime_drain_creation`、`runtime_retire`、`Group::retire`、`disconnect_child`、`with_fixed_table_ledger` 内部循环。scheduler、metadata、ledger、VM Busy 应保留阶段并返回 pending；不在持 Group guard 时等待另一个 owner。Context、FD、VM、root/ASID、scheduler、D02 与 owner Pending 均未完成前不得发终态。

### P1：证据和边界补齐

- 新分支的统一条件应是 `fork-vm && !arena && !dynamic-runtime`；Cargo feature 可叠加，不能只凭 SDK 判定器禁止组合来当编译互斥。对应旧路径的反条件、状态字段、metadata charge、Recovery 选择及 OFF 供给也要一致。该 cfg 限定的是构建，不自动证明每个 child 都是 `Mode::Fork`；同构建已受理的 Thread/Exec 模式须按真实 shared/independent root 处理，或以实际获准 profile 证明不可达，不能忽略。
- 基线 `runtime_thread_exit` 最多遍历 64 个 robust 节点，静态 native-owner metadata profile 的 `Descriptors::close_all` 扫描 16 个 FD；“有限”不独立证明符合 8 ms turn。建议游标推进并保留原遍历上限，Busy 不从头重复已完成效果；如保留固定批次，必须报告实际代价边界。`Descriptors::close` 在后端 close 前已删除 FD；不能用重试的 Badf 当完成。
- 新状态按实际 `size_of` 纳入 `native_runtime::METADATA_BYTES` / `parallel::METADATA_BYTES` 及上层 `OWNER_CONTEXT_METADATA_BYTES`。已属于 State 的字段不可漏算或重复计费；记录原上限、实际增加字节、剩余余量，而不是扩大 profile。原 CPU3 花费、group 花费和 quarantine 必须跨退休保留。
- 请求标志被设置不是独立 owner 闭环。GREEN 必须实际推进新生产 drain 至终结，并通过下列反例；VM/架构 seam 可保留，但需逐一标明真实被提取的所有者函数和不能证明的原生行为。

## 4. 必须通过的八组行为反例

| 编号 | 受控交错/故障 | 必须观察的行为与真实接点 |
| --- | --- | --- |
| F1 并发构造截止 | 父已持 metadata；分别停在 FD/launch 已保存、D02 Started、scheduler 已 Created 但 receipt 未写、runnable 发布前后，再请求退休。 | 截止前实际效果保留原 request/digest/ticket/actor；截止后无新受理。Queued 仅在原无效果证明下取消；UNKNOWN 不清票据；Created 必须追踪并退休。调用真实 `runtime_admit/release` 或其完整真实单步函数，不能只直接 Scheduler.admit。 |
| F2 loan 与 active 独立归还 | 关闭时父/子各自持 Context loan；再分开归还 Context、gate permit、scheduler active；另令结算 Range/unknown 保持 active。 | 任何一项仍在，均不清 root/FD/VM，不产生 terminal；metadata 竞争返回 pending。最后真实归还后才能推进。使用真实 Custody、dispatch gate 和 Scheduler。 |
| F3 隔离不可复活 | 原 CPU3 grant 实际超额，随后 base retirement；与已准入 child、尚未准入 child 两侧组合。 | 原 actual/group 计费与 quarantine 保留；CPU3 不能重新 dispatch，也不迁到其他 CPU 伪造业务供给。已归还的 Err(Budget) 可由 CPU0 Recovery 接管，未完成 active 则不行。原三个 RED 都须保留而转 GREEN。 |
| F4 DRAINED / SETTLED | 完成最后物理 drain 后令原 Recovery settlement 失败/未知；再尝试 complete、CPU2 duplicate removal 和后续新 grant。 | 均不得提升为最终退休。成功路径须在同一正确 grant 的结算屏障后发布 SETTLED；重复 complete/外层清理不重复删除、计费或 D02 exit。 |
| F5 来源与代际 | 错 epoch、错 CPU、同数值 id 的错 generation、错 registration/root/ASID、错 request digest，及旧 child receipt 重放。 | 原请求和资源不被错误调用消费；只接受原不可变注册、VM key 代际和完整身份。CPU0 权限不来自 CPU 编号；禁造 CPU2/3 TLB ACK。 |
| F6 物理/逻辑收敛顺序 | fork source-stop 未完成、child/parent TLB ACK 缺失、pin/backing/table 未回收、固定 root ledger Busy、FD/pipe lease 未归还；每个阶段至少一次 Busy。 | 全部保留同一游标与原义务，无提前 receipt/最终 Linux state 4；原 root clear/ASID 完成、scheduler 精确删除和 D02 exited 一次后才终态。native-owner saved request 仅在实际效果被解决后释放。 |
| F7 有界性与配额 | 各锁/ledger 持续 Busy；robust 最长 64 节点；本 profile 全部 FD；到达原 CPU/wall 边界。 | 每个 Recovery turn 有限返回并计原 PMU 实耗；不重置原绝对截止、不在一 turn 循环到清空。编译的新增 metadata 精确计费，原 profile/限额不变；永久 close 错误不能靠 Badf 重试变成功。 |
| F8 恢复供给接线 | CPU3 请求后父正 wait4/Blocked；control OFF、业务 executor quarantined、其他 recovery/FILE 竞争同时存在；并编译原 arena/dynamic 对照。 | 原 resident 轮转实际选中新的恢复责任，父进入无 loan/dispatch 的退休等待；不能仅测试直接调用 recovery helper。OFF 不关闭完成供给；原轮转/预算保持，非本 scope 配置保留原路径。 |

## 5. 后续记账

本次只读审阅通过了 RED 文件身份与基线代码关系核对，发现并反馈上述实现条件；未声称任何新修复已 GREEN。最终实现应同时保存：真实生产提取源及 harness 摘要、原三个 RED 的 GREEN、八组行为反例、实际预算/metadata 明细、固定源码构建，以及 root 独立安排的原始 Guest 结果。即使宿主与后续 Guest 通过，也应继续把“生命周期缺陷修复”与“CEBB 旧超时首因”分开，除非另有该次旧运行的完整因果证据。

## 6. 新生产原型复核：固定 HOST 快照前的观察

root 后续要求继续只读审核新 diff。已先向实现者确认：本节检查时实现仍在修改、HOST 尚未固定，故以下是逐项静态观察和反馈记录，不能提升为完整审核通过。实现者首次 AArch64 检查修正名称/可见性问题后，现有 `check-static.log` 记录 dev cargo check 成功（4.58 秒）；独立审阅者读取了该日志，没有重跑编译，也不将其当 Guest 证据。

### 6.1 已反馈并在随后读取中看到修正的两项

**P0：已正常退休的 child 再进入整组 drain。** 第一版 `ChildVm` 无条件以 `self.child` 调 `runtime_vm_retire_step`。正常 `disconnect_child` 会令 `self.child.tables=None`，而 `VmPool::key_for_space` 明确要求 observed/canonical 两个 token 都是 Some，因此“child 已退休、parent 仍 live、CPU3 此时请求退休”的路径会得到 Stale。准确原因是 token 缺失；`Space::root()` 此时回退 backing.root 地址，并非返回零。实现者已改成 `legacy_child_key → VmPool::with_space → Vm::try_retire_step`，沿原 header 获取真实退休证明。该修改静态上针对了反例；真实 phase HOST 的空 child 与已退休 child 两侧仍待固定结果。

**P1：SETTLED 后 metadata Busy 被误当缺失证明。** 第一版 `root_retirement_complete` 使用 `access(...).unwrap_or(false)`，其调用者 `clear_parent_root` 会将 false 当错误 fatal，`remove_retiring_worker` 则可能落入已经删除任务的再次 remove。Context loan/active 归还不等于观察尾段永不再借 metadata。实现者已把这个 CPU2 外层证明查询改为原 `finish` 重试；该等待发生于无 dispatch/loan 的 CPU2 外层，不进入 CPU0 Recovery step。静态上已区分 Busy 与证明缺失；相应 HOST 尚待固定。

### 6.2 root 追加三项核对的当前判断

1. **ABI registration 与 VM owner registration 不同。** `Child.registration` 的类型为 `security::linux_process::Registration`，`retire()` 仅将其本地 ABI `binding` 设为 None。`runtime_legacy_fork_registration()` 则读取 `VmPool` 原 header 中的 `owner_context::Registration`；没有因前一操作而清除。`ChildRoot` 后续仍能使用原 owner token，不能把 ABI 关闭误解为已回收 VM 注册。
2. **空子 VM 与已退休子 VM 都消费原 header。** `prepare_child/prepare_fork_child` 在启动时已准备 canonical child key/registration，即使 D02 尚未创建 child。当前 `ChildVm` 对空 VM 仍调用真实 retirement fence/ledger/table 路径；对已退休 VM 由 `Vm::try_retire_step` 的原 `header.retired` 分支给出完成。`tables=None` 本身不再充当完成证据。物理 ACK、ledger 等动态效果仍待相应验证，不能只凭该静态链报告原生回收通过。
3. **FENCED 不可借新 grant 成为 SETTLED。** 当前 `recover_retirement` 只在 REQUESTED 状态执行 drain；FENCED 返回未完成。`complete_retirement` 只接受 DRAINED 的 CAS；resident 在原 `budget.settle` 失败时先调用 `retirement_settlement_failed` 再返回 Fault。静态上没有 FENCED 经新 grant 直接完成的路径；仍需 HOST 验证该分支及原 final grant 的顺序。

另见普通 owner drain 的 `OPEN → OWNER_DRAIN → OWNER_COMPLETE` 仲裁：迟到的 `request_retirement` 看到 OWNER_COMPLETE 后直接返回，不调用失败 latch；OWNER_DRAIN 与请求竞争则通过 OWNER_FAILING/OWNER_FAILED 保留先发生的失败。当前所有新入口、字段与恢复接线使用 `fork-vm && !arena && !dynamic-runtime`，原 arena 由并列分支保留。这是静态核对结果，完整 cfg 编译对照与迟到退休 HOST 尚待固定快照。

## 7. 固定生产快照与 HOST 证据复核结论

### 7.1 读取身份与实际验证方式

实现者提供格式化前的 `production-review-snapshot.json`，SHA-256 为 `527a571958b3b6e5da53f683ea316257ae3ad0b6300f4bab8e513bb725cf4a4d`。独立复算其八个生产文件，当时全部逐字匹配：`signed_business.rs`、`signed_resident.rs`、`linux_process.rs`、`native_owner.rs`、`native_runtime.rs`、`native_runtime/fork_retirement.rs`、`parallel.rs`、`parallel/fork_retirement.rs`。基线仍为 a68，上述摘要是未提交修改的固定身份，不能误写成“a68 原提交已包含修复”。更新后的实施契约摘要为 `ee55ed78c78b7b5cb34d16490c0fd9f5aa23021388e63a4eb14f2f801063edf5`。

随后仅新增的两个模块经仓库默认 rustfmt 格式化，其余六个生产摘要不变。独立重新完整读取两个格式化模块，状态、条件、调用顺序与前述修正相同；本轮最终审阅绑定的新摘要为：`native_runtime/fork_retirement.rs` = `760191bdc033ae7d3633de2400dc968c712cbcdc84a97a1b7046914fed957631`，`parallel/fork_retirement.rs` = `d7fc15c6dd38e0ff29995d86a0ca9c02a638ec3130fa3a17d32268924764c7e2`。最终 125-test 批次对格式化后源码再次通过。六配置 target check 与 metadata 编译仍绑定格式化前摘要，保留各自实际来源，不改写为之后新字节的构建记录。

独立审阅方式为：读取完整新模块与接线 diff、HOST 提取器及 harness、原始输出，复算文件身份。没有另跑测试、编译或 Guest。以下 PASS 是对实现者实际产物的复核，不是独立重跑声明。

### 7.2 四项 P0 与两个实施中发现的处理结果

| 审阅点 | 固定代码和 HOST 中的对应证据 | 判断 |
| --- | --- | --- |
| admission / close 截止 | `runtime_admit` / `runtime_release_child` 保留真实 effect 后再结束当前 metadata turn；协调器首次在 metadata 内同时检查 closed、loan、gate、active，才进入 drain。`closure_inside_inflight_admission...` 在真实 Scheduler 已创建 child、blocked/outcome 记录前触发关闭；Created/receipt 仍被保留，后续 release 被拒。`closure_inside_runnable_publication...` 在真实 set_runnable 操作的时间接缝处关闭，released 事实仍被记录。 | P0 的线性化条件已落实。接缝只注入关闭时序，D02/D01 操作是真实现。 |
| 已结算失败 / 未结算 active | coordinator 用真 Scheduler 制造 Budget 及 Range；Budget 的 actual=2,508,827 ns、quarantine=8 保留且可 drain；Range 的原 active 与费用保留，shutdown 未被调用。loan、permit 分别单独保留的反例也阻断 drain。 | P0 已落实，不以 Err 一概代替未完成证明。 |
| 原最终 Recovery grant | 真实 `recover_one_role` 的 settle 错误分支先 FENCED，再返回 Fault；后续新 grant 不再调用 shutdown、不产生 SETTLED。另有 partial-step settle 失败和强行 complete 的反例。去掉 fence 的编译后负控确实失败。 | P0 已落实于当前唯一 CPU0 调用链；CPU0 ledger/clock 是明确宿主接缝，未测原生 PMU。 |
| CPU0 有界清理 | 新 phase 每次处理一个阶段、一个 robust 节点、四个 FD 索引或原 VM batch；Busy 返回并保留阶段。HOST 将 `poll_later` 设为失败，覆盖实际 shutdown、creation-step 与 thread-exit；真实 FD/OFD/pipe 后端永久错误会 Poisoned，不能以 Badf 重试洗成成功。 | P0 的无内部等待与单调责任路径已落实。有限批次不能替代原生 CPU 耗时界。 |
| 已退休 child 再清理 | 已改为原 canonical VM key → `with_space` → `try_retire_step`。HOST 的已退休 child 保留旧成功 terminal，不重复 D02.exited；新增空 staged child 不伪造 receipt。 | 实施中 P0 已修；VM header/ACK/物理动作在 HOST 中仍是接缝，源码使用的是实际 pool/header 路径。 |
| SETTLED 后 metadata Busy | 外层 CPU2 证明读取改用原 `finish`，CPU0 step 保持 access-once。HOST 保持 metadata guard、等待 CPU2 进入 poll，放行后只完成一次退休；恢复旧 `unwrap_or(false)` 的编译后负控失败。 | 实施中 P1 已修，不以 Busy 当缺失证明或 scheduler Stale。 |

### 7.3 正常完成、registration 与代际前提

`normal_owner_completes_before_late_request_without_reopening_cleanup` 执行实际 coordinator 的正常 owner 路径，先完成外层精确 scheduler 删除，再调用迟到 request；结果保持 0、没有新 Recovery 工作。另两项确定性交错验证：normal drain 中请求保留原 owner，failure latch 未结束时 owner 不先发布完成。这些测试使用 Condvar/明确暂停点，没有靠任意 sleep 猜并发时序。

当前实现保留两类注册的边界：Linux ABI `Registration::retire` 只关闭 ABI binding，VM pool 的 `owner_context::Registration` 仍作为原 root/ASID 元数据操作的来源；HOST 对 native registration 的实现是接缝，此判断同时依赖已读取的真实类型/实现，不能称架构授权已原生运行。

**这是单次启动、不可重新绑定的 epoch 记录。** `GROUP_READY` 只有 `prepare_child` 在要求旧值为 0 时写入 epoch；能清零的 `abort_prepared` 断言 `PUBLISHED==0`。启动发布后不会把该记录重新绑定到另一 epoch。新生命周期 atomic 只保存状态标签，完整身份通过真实 `prepared(epoch)` 检查，因此没有 state-tag 位截断；这不构成通用多 epoch 复用算法。u64::MAX HOST 只检查该身份条件，测试明确绕开 dispatch Gate 自有的代际上限，不宣称 Gate 支持该值。

### 7.4 已读取的测试与构建结果

| 产物 | 实际结果 | 限定 |
| --- | --- | --- |
| `host-fork-coordinator.json/.log` | 19 个 recovery case + 3 个原 supply case 全部通过；3 个编译后 mutation 产生预期失败，wrapper 通过。 | 实际 coordinator/Custody/gate/Scheduler/resident 顺序；Group shutdown、VM/FD/TLB、CPU0 ledger/clock 为显式接缝。 |
| `drain-initial.log` | 第一轮 14 个 Rust case 通过。 | 完整新 shutdown 与实际 admit/release/creation-step/thread-exit；链接真实 D02/D01/POSIX FD/OFD/pipe。 |
| `green-preformat.log` | 新增空 staged child 后的 15 个 drain Rust case 全部通过；相关 125 个 Python tests 在 15.901 秒完成，结果 OK。 | 125 是 Python 测试分母，不与 Rust case/负控混加。VM、root、native activation、内存访问/时钟仍为已声明接缝。 |
| `green-formatted.log` | 格式化后相同 125 个 Python tests 在 17.517 秒完成，结果 OK。 | 日志 SHA-256 为 `62cb00c9e12ed5fe7e3bbd59a1d4dbe7db9f689ad7af4585f7f5326865dbe156`；属于最终格式化源码的 HOST 回归。 |
| `compile-matrix.json` 与六份 `check-*.log` | static-fork、native-thread、parallel-thread、arena、dynamic、fork+dynamic 的真实 AArch64 `cargo check` 均 exit 0，六份日志均有 Finished dev。 | target 为 `aarch64-unknown-none-softfloat`，原 catalog 输入；没有 Guest 执行或原生时延测量。 |

coordinator 元数据的运行前后 22 个输入摘要一致；首次独立核对时 22 个当前输入亦全部一致，日志摘要复算为 `998efc604d0c894fd990515c39a591c5adc749206de59d950dace4632ed97688`。随后只修改了旧 arena 测试的负控定位，不改变其中被导入的 `scheduler_source`；最终综合批次又执行了上述新测试。15-case drain 的提取器和 harness 摘要分别为 `566fcb3d045144705138f920f200faeb839effeef35d6534515e00c0fccbe9a3`、`41816d764f24fc2e129a3b3530e18d914be0a18e91c30fd7322aa74c33063483`。

**保留首次综合失败。** 在成功重跑前，125-test 批次有且仅有一项失败：旧 `test_native_arena_recovery` 的 `worker-release-before-settlement` 负控依赖旧结算语句字符串，替换未发生，`assertNotEqual(mutated,actual)` 正确拒绝了无效负控。修正是提取实际 settlement block 并与 completion block 交换位置；仍要求变体真实改变、编译后以原行为判据失败。没有移除 case 或降低判据。`validation-history.json` 诚实记录初轮日志曾被复用、部分只剩会话输出/事件摘要，未伪造原始日志；本次独立审阅确实在重跑前观察到该 125-test/1-failure 输出。成功重跑不能反称首轮也通过。

### 7.5 适用范围与保留事项

固定八个生产文件内，未发现尚未处理的 P0 或需要大幅返工的状态机缺陷；先前发现的两项均有定点修正与反例覆盖。当前证据支持**静态 non-arena/non-dynamic fork 构建的有界生命周期实现候选与宿主阶段结论**。原正常 owner cleanup 保留，失败由原独立 Recovery 供给收敛；没有扩大 profile、预算、截止或原生 case 分母。

源代码通过实际 `size_of::<State>()` 纳入 Drain，通过 `parallel::METADATA_BYTES` 纳入 request atomic，未漏掉新增字段。后续 `metadata-proof.json` 已补实际 AArch64 编译常量。独立复算 LLVM IR 摘要 `70b655bb7dd27b3c8074fc9207c2979bcf8b7c6715b71b0f6226e10240f7c679`，解码 `V0303_KERNEL_METADATA_REPORT` 的四个 little-endian u64 为 magic、version=1、516,770、524,288；再直接从旧 CEBB fork-VM kernel ELF 的同一 symbol 读取基线 516,714 / 524,288。由真实目标编译常量得到新增 **56 字节**，与 Drain 48 + atomic 8 一致；原上限不变，余量 **7,518 字节**。该编译在纯格式化前，明确保留旧八文件摘要；它是目标布局/配额常量证据，没有执行 Guest。

没有新的 Guest、真实 TLB/ASID/pin 回收或 PMU 最坏耗时证据。coordinator 与 drain 的 HOST 是相互补充的实际源码切片，尚不是单一宿主中完全真实的 VM/架构闭环。`recover_one_role` 轮转已经执行验证，但完整 `run_tasks` 冷 OFF、真实中断推进及受隔离 CPU 的目标清理仍需 root 的固定源码原生验证。CEBB 原超时首因继续单列未知；后续 PASS 也不能自动追认为该旧运行的因果证明。
