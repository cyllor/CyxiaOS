# V0.4.0 F12 WindowAdmission 生命周期补齐（2026-12-26）

> **Owner 接受（2026-12-26）**：owner 决策 D3 仅把 `DeploymentSchedulingBudget` 的
> 100 ms window / 10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent
> 接受为**本分支参考部署候选**（经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）；
> **不关闭 R-02/R-03、不提升门**。见 [owner 决策 D3](v040-owner-decisions-20261226.md)、
> [round16 记录](v040-f12-owner-acceptance-round16-20261226.md)。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。保留工作树已有的未提交改动，
未 revert、未 commit。设计仍是 Proposed / NOT_RUN；没有改 `docs/design`；
没有新增 syscall/ABI；默认 constructors 与 `signed_business` 仍然不 attach
window gate。

## 结论

在已有 `unified-cpu-pool` optional gate 内，把普通（非 RT）thread 已由
`WindowLedger::admit` 承认的承诺接到完整的窗口生命周期上：

- admit：`admit(budget_ns)` 产生 `P/U`，同时按 scheduler thread slot 记下
  “这部分 U 属于该线程”的归属量（`committed`，不属于全局 `alloc`）。
- dispatch：`activate(reserved_ns)` 把该线程承诺的一部分 `P→A`；activation
  永远不超过该线程自己的剩余承诺，绝不把 per-CPU 额度或别的线程承诺当额度。
- settle/complete：真实消费 `consume(actual)` 进 `S` 并从 `U` 撤掉，
  `complete(actual)` 把已消费未退休的 `A` 退休，未用的 active 余量
  `release_active_unconsumed` 退回 `P`；`actual` 超出本次 `reserved_ns` 时先
  使用该线程仍 promised 的部分，只有超过该线程全部 admitted 承诺的测量值才
  记 `charge_overrun`（`S` 直接增加，并记录 `deficit`），不伪造 U/P/A/Q/供给。
- `cancel_unstarted`：`release_active_unconsumed` 把未启动 dispatch 的
  active-unconsumed 退回 `P`（不是记成 `S`，也不是取消线程承诺）；
  `resize_dispatch` 只移动 active 的增减量；`remove` 对线程仍未消费的
  promise 调 `cancel`（`P→F`），已消费的 `S` 保留。取消/失败不留不一致。
- RT 独立合同：`admit_inner` 的 window gate 只对普通 admission 打开
  （`window_gate` 参数；`realtime.rs` 显式传 `false`），RT dispatch/settle
  也不触碰该 ledger。这修正了上一轮 doc 中 “RT 不受 gate 影响” 的说法与实际
  `admit_inner` 路径不一致的地方。

原语不足处只加了两个最小模型转换：`release_active_unconsumed`（`A→P`，逆
`activate`，不动 `S/U` 与 `R_close` 分区）与 `charge_overrun`（真实测量超出
承诺时只增 `S` 并记录 `deficit`）。没有新增供给、窗口、时间或父域数值。

## 改动（file:line）

- `crates/kernel-core/src/v0302/budget/window_ledger.rs`
  - `:618-662` 新 `release_active_unconsumed(key, amount)`：`A→P`，要求
    `amount <= active_unconsumed`（超过即 `InsufficientUnconsumed`，即使
    consumed-unretired 的 `A` 仍够）；`amount==0` `Invalid`，未知 key
    `UnknownWindow`，所有检查先于写入；`P+A` 不变，`U` 与 `S` 不变。
  - `:692-716` 新 `charge_overrun(key, amount)`：`S += amount`，不建
    `U/P/A/Q`；在副本上算 `note_shortfall` 后才写回（溢出无副作用），随后
    `admit` 因 `S+U+F_new > C_W^lo` 返回 `LowerBound`。
  - 顶部模块注释 `:6-16`、`:33-39` 与 `deficit()` 注释同步说明这两个
    transition 及适配器现在是 admission + ordinary lifecycle（不再是仅 admit）。
- `crates/prototype/src/domains/tasks/scheduler/window_admission.rs`
  - `:52-63` `WindowAdmission` 新增 `committed: [u64; MAX_THREADS]`；每 slot
    记录属于该线程的 `U`（promised + in-flight active_unconsumed）。
  - `:100-112` `admit(now, slot, new)`：先做窗口时间/空 slot 检查，再
    `WindowLedger::admit`，成功后写入归属量。
  - `:120-128` `activate_dispatch`；`:130-194` `settle_dispatch`（先在 clone
    上完整执行，成功才替换 self，失败不动账）；`:196-219` `resize_dispatch`；
    `:221-231` `release_unstarted`；`:233-245` `remove_thread`。
  - `:32-40` 模块头同步：single-window 无 rollover/carry 的阻断仍保留，不再
    声称生命周期没接。
- `crates/prototype/src/domains/tasks/scheduler.rs`
  - `:1245-1255` / `:1340-1347` `admit_inner(..., window_gate)`；
    `:1234/:1240` 普通 `prepare_admission`/`admit` 传 `true`。window gate 同时
    写 `window.admit(now, i, budget_ns)`（`i` 是实际 thread slot）。
  - `:1405-1410` `remove` 在检查完 Busy 后、移出 thread 之前
    `window.remove_thread(i)`。
  - `:1697-1707` `dispatch_inner` 在 sequence 固定、所有旧检查通过后，
    `activate_dispatch(i, reserved)`；之后若 `attach_parent_turn` 失败，
    `cancel_unstarted_local` 会把它退回。`:1840-1848` `dispatch_service`
    同样对普通 thread 做 activation（settle 共用 `settle_dispatch`）。
  - `:1964-1970` `resize_dispatch` 用 `resize_dispatch(i, old, new)` 只移动差值；
    `:2031-2038` `cancel_unstarted_local` `release_unstarted`。
  - `:2086` 记录 `ordinary = t.realtime.is_none()`；`:2111-2127` 在真实
    `domain.settle`/本地收费之前，先在 window 的 clone 上做 settle；
    `:2188-2191` 在主收费/退休后且在 overrun `Err(Budget)` 返回前提交该 clone。
    domain.settle 失败时 drop clone，原 window 账不变。RT 的 settle 不建 clone。
  - `:141-144` 的 feature metadata limit 表达式本来就以
    `size_of::<Option<WindowAdmission>>()` 计入；新增 slot 数组随之被计入该
    显式 feature 的 limit。无 feature 与默认 scheduler 布局/常量/行为不变。
- `crates/prototype/src/domains/tasks/scheduler/realtime.rs:411-413`：RT
  admission 调用 `admit_inner(..., false)`，保持其独立合同（不改 RT 数值/状态）。
- 测试：
  - `crates/prototype/tests/f12_window_admission.rs:255-289` admit→dispatch→
    settle→dispatch→settle→remove，断言每步 S/U/P/A/active_unconsumed 及
    remove 后 F_new=70 刚好满足 C_W^lo=100（`S=30,U=0` 的自由度）。
  - `:292-331` cancel_unstarted、active 时 remove/dispatch 的 Busy 负例、无
    可运行线程/`maximum_ns=0` 失败不改账、未知 key remove 失败不改账、真实
    remove 只 cancel 剩余 35。
  - `:334-359` resize 增/减及越界 `Budget` 失败不改账。
  - `:362-427` 结清欠费（actual>reserved，仍在使用 thread 自身 promise 内时
    S 增大且不产生假 U）；超过全部 admitted 承诺的 10 记 `S` 与
    `deficit`，后续 admission 因 `LowerBound` 拒绝（不是 per-CPU/pool 限）。
  - `:430-446` 普通 `dispatch_service` 也走同一 activation/consume/complete。
  - `:449-474` RT admission/dispatch/complete/remove 不触碰普通窗口账
    （window 保持 0）。
  - `crates/kernel-core/tests/window_ledger.rs:321-379` 新
    `release_active_unconsumed` 正负例（含“已消费未退休的 3 不能当未用退回”、
    0 与未知窗口）；`:382-418` `charge_overrun` 正例与 `LowerBound` 后续拒绝；
    `:421-436` 溢出不改账。
- 未改 `docs/design`、`ledger` 的其他文件、`signed_business`、syscall 名单、
  默认 `Scheduler::new/new_with_profile/new_with_capacity` 的 window=None。

## 验证（cwd = 工作树，均经 `git cyx-run`，除 rustfmt）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 13 passed（原 7 + 新 6） |
| `git cyx-run cargo test -p cyxia-prototype --test f02_parent_budget --test f02_pool_budget --test f02_scheduling_profile_validation --test f02_scheduling_profile_behavior --test realtime_scheduler --test dispatch_window_boundaries --test completion_window_boundaries --locked --offline` | 0 | 73 passed（5+6+8+8+37+5+4） |
| `git cyx-run cargo test -p cyxia-kernel-core --test window_ledger --locked --offline` | 0 | 12 passed（原 9 + 新 3） |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --locked --offline` | 0 | 1149 passed / 0 failed / 0 ignored（含 doc-tests） |
| `git cyx-run cargo test -p cyxia-prototype --locked --offline` | 0 | 1075 passed / 0 failed / 0 ignored（默认无 feature） |
| `git cyx-run cargo check -p cyxia-prototype --locked --offline` | 0 | Finished；0 warnings |
| `git cyx-run cargo check -p cyxia-prototype --features unified-cpu-pool --locked --offline` | 0 | Finished |
| `git cyx-run cargo check -p cyxia-kernel-core --locked --offline` | 0 | Finished |
| `rustfmt --edition 2024 --check <window_admission.rs scheduler.rs realtime.rs window_ledger.rs window_ledger tests f12_window_admission.rs>` | 0 | 通过 |

（`cargo fmt --all` 有其它并行改动的既存差异，未作为本轮结论；只对上述本轮文件
做 rustfmt 检查。）

## 仍缺 / 残余风险

- `WindowLedger<1>` 仍是单窗、无 rollover/carry：`now` 出该 key 后新 admission
  fail closed；`roll` 重置 scheduler 的 per-thread `spent` 但 window 账没有跨窗
  `carry_debt`/旧 `S` 保留映射，也未接 `scheduler_domain`/`signed_business`
  （无合法 `C_W^lo`/`WindowKey` 来源；P-F12-04 仍 UNBOUND）。
- 没接 window 级 `quarantine`/`Q` 对账：失败/超时只走 scheduler 既有
  quarantine 与测量收费；`charge_overrun` 是本次新增的候选模型语义（会把 `S`
  推过 `C_W^lo` 并记 `deficit`），需要 F12 owner 认可，不是正式门通过证据。
- completion reserve/control 的 CPU 时间不在该 window 账内（它们有各自独立的
  control/completion 账）；`WindowAdmission` 只镜像普通 thread 的 business
  reserved/actual。`WindowLedger` 的跨窗 `carry_debt`、`revise_supply`、
  `quarantine` 亦未从 scheduler 调用。
- 本树没有 `Scheduler::reap` 路径（grep 无此 API）；实际移除路径就是
  `remove`，已覆盖。没有新测试覆盖 window + domain 同时 attach 的组合
  （window staging 在 `domain.settle` 前做 clone，只有成功才提交）。
- 未运行 QEMU/真实 EL0/native；以上只是 host 算术向量/类型检查。
