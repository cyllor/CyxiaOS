# A09 第二轮 W06：settlement caller 候选接线（默认关闭）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w06-settlement-caller-20261219`，
分支 `work/a09-r2-w06-settlement-caller-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`，并已机械导入
`work-a09-int-20261219` 的 51 项默认关闭候选改动。

> 状态：**partial——最小候选接线切片，未激活任何默认或 feature-on 的 CPU 资格**。
> G1-IF-01 仍 `NOT_READY`，设计/合同/G1 状态未改；未 commit。
> host 模型不是 native/QEMU/实体证据，不关闭任何 G1 gap 或正式验收项。

## 合同边界

W06 把 I06 的 `settlement::recover_admitted` / `ServiceSupply` 候选接到
`signed_resident::settle_pending_business` 这一既有 CPU0 生产结算边界，仅在
`unified-cpu-pool` feature 下编译：

- `signed_business::settlement_recovery_admitted` 是新增的 feature-gated 生产封装。
  它自己调用 `cpu::registered_slot()` 取实际执行 CPU，并构造
  `ServiceSupply::new(executing, class, paid_ns)`；不接受调用者给出的 CPU，也不从
  mailbox 的 `request.dispatch.cpu` 取供给身份。`paid_ns` 由调用者在付费后传入。
- `settle_pending_business` 在 feature 下把本 CPU 的 Recovery grant 记到
  `cpu::registered_slot()`（而不是固定的 0），然后把
  `grant.reserved_ns()`（本次已预留的 turn）交给 admitted 入口。CPU0 走原有
  `settlement_recovery_step`（即
  `settlement::recover`），该默认 CPU0 recover 的函数、检查和语义未改。
- 新增 `settlement_candidate_admitted(_slot) -> bool`，唯一实现为 `false`：
  当前树没有已冻结的 G1-IF-01 资格 observation/admission 来源，因此 admitted 谓词
  默认拒绝每个 CPU，并且在每次尝试重新调用（不是缓存 ALLOW）。非 CPU0 的
  admitted 分支只有在该谓词被真实的、每次重验的资格来源替换后才可能放行。
- `ServiceClass` 的可见性从 `pub(super)` 改为 `pub(in super::super)`，并只在
  feature 下由 `signed_business` 重导出，供结算边界命名 Recovery/Completion 类；
  没有新增 wire 编码或 syscall。

## 保留的不变量

- **默认路径**：`#[cfg(not(feature = "unified-cpu-pool"))]` 分支保留原来的
  `reserve_kernel_with_wall(0, ...)` 调用与
  `signed_business::settlement_recovery_step(&mut checkpoint)`；默认构建的
  feature 集、`BUSINESS_MASK`、CPU0 拒绝点、`Cpu0BudgetLedger` 类型和
  `settlement::recover` 的 CPU0 检查都未改。I10 boundary tripwire 通过。
- **只用本 CPU 自己已付的供给**：feature 下预留以实际 registered slot 记账；封装
  重新读取实际 slot 并绑定 `ServiceSupply.cpu`；`recover_admitted` 原有的
  `supply.cpu != executing`、`supply.paid_ns == 0`、`executing >= CPUS`、
  `!admitted(executing)` 四个拒绝条件未改。CPU0 不能拿零预留或别人的 CPU 身份
  通过 admitted 路径。默认 CPU0 代结算只走原 `settlement::recover`
  （它自己的 Recovery grant 仍然是付费前提）。
- **mailbox 唯一应用/无重放**：`submit`/`take` 的原 CPU 绑定、`claim` 的单消费者
  CAS、`APPLIED` 不可重放、`complete()` 才发布 `COMPLETE` 均未改；I06 的 claim key
  校验（dispatch CPU/generation/sequence）未改。
- **slot 0 不溢出**：`settlement_finish` 的 feature 下 `checked_sub(1)` fail-closed
  分支保留；新增 host 边界用例通过 CPU1 的 admitted 入口恢复 slot 0 mailbox 后只
  交付一次。

## 改动文件（相对导入的 51 项候选新增）

- `kernel/src/arch/aarch64/production/signed_resident.rs`：默认拒绝的资格谓词；
  `settle_pending_business` 的 feature 分支按实际 CPU 预留、调用 admitted 封装；
  默认分支保持原调用。
- `kernel/src/arch/aarch64/production/signed_business.rs`：feature-gated
  `settlement_recovery_admitted` 封装与 `ServiceClass` 重导出。
- `kernel/src/arch/aarch64/production/signed_business/settlement.rs`：
  `ServiceClass` 可见性到 `production`（只为候选封装命名）。
- `tests/host/native_scheduler_settlement_harness.rs.in`：host 资格接缝
  `CANDIDATE_ADMITTED` 默认无 slot 放行；新增 3 个 caller 边界用例；付费账本桩记录
  被记 CPU、`Grant` 提供 `reserved_ns()`。
- `tests/host/test_signed_scheduler_settlement.py`：把 I06 的“无生产调用者”文本断言
  改为 W06 的 feature-gated 边界断言（默认路径仍无候选调用、谓词默认 false、wrapper
  取实际 slot、paid 来自 grant、CPU0 仍走原 recover）。
- `ports/chromium/sandbox_profiles.json` / `ports/chromium/upstream.lock.json`：
  仅刷新本 slice 改动的 3 个 bound source 的 sha256 与 profile 文档 digest
  （drift_reason 记录“default-off settlement caller seam，无资格/mask/budget/
  CPU0 gate/验收变化”）；`test_chromium_binding_freshness` 通过。

## 验证（本 worktree，均经 `git cyx-run`）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_scheduler_settlement -v` | 0 | 5 Python tests OK；默认 22 个 Rust host case；feature 31 个（I06 的 22+6 加 W06 的 3 个）；其中 idle poll 12×2 flags 通过 |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire -v` | 0 | 6 tests OK；默认边界/G1 NOT_READY 仍成立 |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_recovery_admission tests.host.test_settlement_wake_handshake tests.host.test_realtime_worker_settlement -v` | 0 | 6 tests OK |
| `git cyx-run python3 -B -m unittest tests.host.test_chromium_binding_freshness -v` | 0 | 9 tests OK（W06 source digest rebind 后） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features unified-cpu-pool --locked --offline` | 0 | feature 构建通过，31 warnings（与默认同） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 默认构建通过，31 warnings |
| `git diff --check` | 0 | clean |

另跑了读取这三个改动文件的相关 host 测试集（22 个模块，59 tests，退出码 1）：
1 个失败 `test_native_legacy_recovery` 的
`interrupted_publication_is_retained_without_repeating_finish`
（在同一 `fb6e0482`+51 导入的 `work-a09-int-20261219` 只读复跑有同样失败，属于基线既有，
与 W06 无关）；1 个 error 是 `test_chromium_page_tables.setUpClass` 需要 `RUSTC`
环境变量（`git cyx-run` 未设置），属于 host 环境前置；其余 57 个通过。

## 剩余缺口（partial 原因，不能当作已接线完成）

1. **没有冻结资格来源**：`settlement_candidate_admitted` 当前永远返回 false；没有
   G1-IF-01 的 semantic_fields / authority / lifecycle 正式编码与真实 per-attempt
   observation，所以 feature-on 时非 CPU0 的 admitted 分支不会真正放行（host 才用
   `CANDIDATE_ADMITTED` 接缝验证调用连接）。不能拿 `CpuLayout`/`BUSINESS_MASK` /
   registered slot 冒充资格。
2. **没有 per-CPU 付费账本**：生产 `Cpu0BudgetLedger::reserve_kernel_with_wall` 仍
   只接受 `CONTROL_CPU == 0`。真实非 CPU0 目前拿不到自己的 Recovery/Completion
   grant；I07 `DomainBudget` 仍是纯候选、无生产调用者。feature 下给 `charging_cpu`
   做预留时，非 CPU0 会在 ledger 处 `Denied`（安全 fail-closed，但也意味着“无供需
   放行”）。需要 I07 与预算 owner 同批接线。
3. **没有非 CPU0 生产调用者**：`settle_pending_business` 的唯一调用点是
   CPU0-only 的 `signed_resident` 循环（`assert_eq!(cpu::slot(), 0)` 尚在）；CPU1–3
   worker 的 settlement consumer、唤醒路由（I08 的 SGI/IRQ）、CPU0 业务槽阵列
   （I05）仍缺。所以现在能验证的是“CPU0 原路不变 + CPU1 边界 host seam”；不能宣称
   native 的 1/2/4 CPU 恢复已可用。
4. **未动正式门**：G1-IF-01 8 个 gap 全 OPEN；未改 docs/design、contracts/g1、
   未 commit；未运行 QEMU、实体 A53、native signed resident/signed_business、
   全 workspace、Chromium、正式 TestRegistry/oracle。
