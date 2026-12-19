# A09-impl-06 settlement 泛化候选（默认关闭）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-06-settlement-generalize-20261219`，
分支 `work/a09-impl-06-settlement-generalize-20261219`，起点 `fb6e0482db6916b4b799490afd7df9b0ede4b096`。

> 状态：**默认关闭候选 / 未接入生产调用者**。G1-IF-01 仍 NOT_READY，设计/合同状态未改；
> `unified-cpu-pool` 只增加候选入口与模型测试，不禁用任何旧门、不被 default feature 引用。
> host 模型不是 native/QEMU/实体证据，不关闭任何 G1 gap 或正式验收项。

## 合同边界（A09-07 S2f）

`signed_business/settlement.rs::recover` 原要求 `registered_slot()==Some(0)`。本候选保留该函数和
CPU0 检查不变，仅在 feature `unified-cpu-pool` 下新增 `recover_admitted`：

- `recover_admitted(admitted, supply, checkpoint)` 要求实际执行槽 `cpu::registered_slot()` 存在、
  `< CPUS`、等于 `ServiceSupply.cpu`、`paid_ns > 0`、`admitted(executing)` 为真（每次重新判定），
  并通过原有 `checkpoint`。任一不满足返回 `Unauthorized`，不扫描/不 claim mailbox。
- `admitted` 与 `ServiceSupply` 是调用者供给的候选接缝，不是新的资格编码或授权来源：冻结的
  资格判定、per-CPU/profile 供给账本与 Completion/Recovery reserve 字段属于 G1-IF-01/02/08/09
  与预算/完成供给 lane，尚未签核。本 lane 不定义 wire 编码、不读取 `BUSINESS_MASK` 当新资格。
- `ServiceSupply` 只能绑定实际执行 CPU；调用者仍须先用自身的已付费 Recovery/Completion grant
  预留，并在 `checkpoint` 中报告 deadline/CPU 用量。settlement 只验证绑定与零预留，不能替代
  账本权威。

## 保留的不变量

- mailbox 仍是 `PENDING→CLAIMED→APPLIED→COMPLETE`：`claim` 的 CAS 保证单消费者；claim 后
  `applied()` 写回执一次；丢弃 `Completion` 保留 `APPLIED`（不可重放、不可交付）；`complete()`
  才发布 `COMPLETE`，`take()` 仍要求 `registered_slot()==Some(slot)`。
- `submit` 与 `take` 的原有 CPU 绑定和 `cpu==0` 检查未改；`recover` 原 CPU0 检查仍在。
- feature 下 claim 后额外校验 `dispatch.cpu == mailbox slot`、`dispatch.core_generation`/
  `sequence` 等于原始 `Key`；不匹配时保留 `CLAIMED`、释放 gate、返回 `Unauthorized`，不 apply。
- `settlement_finish::finish` 在 feature 下把 `slot - 1` 换成 `checked_sub(1)`，CPU0 索引不
  下溢（fail-closed `fatal(BUSINESS_FAULT)`）；默认分支仍是原表达式。CPU0 业务 worker 的
  对象映射、`BUSINESS_MASK`/TID/GATES 属于同批其它 lane，未在本树启用。
- `NEXT` 轮转由单一 `SCHEDULER_GATE` 串行 apply，claim CAS 兜底单消费；新增 host 并发用例
  两个不同 CPU 同时尝试，恰好一次 apply / 一次交付。
- 默认构建路径没有新调用者、没有 mask/CPU0 拒绝修改，也没有新增 syscall/ABI。

## 改动文件

- `kernel/Cargo.toml`：新增默认关闭的 `unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]`（开启时传递 kernel-core 的同名候选 feature）。
- `kernel/src/arch/aarch64/production/signed_business/settlement.rs`：`ServiceClass`、
  `ServiceSupply`、`recover_admitted`，公共 body 提为 `recover_current`；默认 `recover` 行为不变。
- `kernel/src/arch/aarch64/production/signed_business/settlement/mailbox.rs`：feature 下
  `Claim::key()` 只读访问器。
- `kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs`：feature 下
  checked slot 索引防下溢。
- `tests/host/native_scheduler_settlement_harness.rs.in`：6 个候选模型用例（默认关闭编译）。
- `tests/host/test_signed_scheduler_settlement.py`：feature 编译运行与默认关闭/CPU0 检查/
  submit/take 绑定的源码断言。
- `tests/host/test_native_arena_recovery.py`：基线 `scheduler_source()` 补上已存在的
  `scheduler/completion_supply.rs` path 注入；否则基线 host harness 因缺文件无法编译
  （基线缺陷修复，不改变生产行为）。

## 验证（本 worktree）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_scheduler_settlement -v` | 0 | 5 tests OK；默认 22 个 Rust host 用例；`--cfg feature="unified-cpu-pool"` 下 28 个（原有 22 + 候选 6） |
| `git cyx-run python3 -B -m unittest tests.host.test_settlement_wake_handshake tests.host.test_realtime_worker_settlement -v` | 0 | 4 tests OK（mailbox/wake 与 realtime 适配宿主回归） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features unified-cpu-pool --locked --offline` | 0 | 编译通过，31 warnings（默认=31，无新增） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 默认构建通过，31 warnings |
| `git diff --check` | 0 | clean |

**未运行**：QEMU、实体 A53、native signed resident/signed_business 启动、1/2/4 CPU 运行、
正式 G1 G2 G3 G4 G5 门、全 workspace、Chromium。未 commit。

## 后续同批仍需（不在本候选）

- 冻结资格谓词/CPU 实例 generation 与生命周期状态（G1-IF-01 `semantic_fields` /
  `lifecycle_and_linearization`），实际 per-CPU 已付费 Recovery/Completion 供给与 reservation
  identity（预算/完成供给 lane）。
- `settlement_recovery_step` 的生产调用者（CPU1–3 的 worker 侧消费者）、唤醒路由
  （`SETTLEMENT_*`/SGI）、CPU0 business worker 与对象槽映射（I02/I05/I08/I09 同批）。
- 迁移/停止证明时间（`apply` 当前仍用 `now_ns()`）与 completion-caller stop→completion 时序。
