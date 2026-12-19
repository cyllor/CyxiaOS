# F02 L09（G3）：完成供给原生调用候选（GENERAL-only，默认关闭）

日期：2026-12-19。分支 `work/v0303-f02-completion-caller-20261219`，基线 `a58d48a1`。
对应 F02-01 剩余项：`Scheduler` 的
`dispatch_with_completion_reserve` / `confirm_dispatch_stopped` /
`begin_completion` / `complete_completion` 已有模型侧调用者
（`crates/prototype/.../scheduler/completion_supply.rs`，F02 L5），但
`kernel/src/arch/aarch64/production/signed_business.rs` 原生生产路径没有调用者。

**本 lane 交付的是默认关闭的原生调用候选，不是已启用/已验收的原生完成供给。**
未改 `crates/prototype/src/domains/tasks/scheduler.rs`，未改
`task_services/native_runtime*`/`parallel*`，未改 `settlement.rs` /
`settlement_finish.rs` / `settlement/mailbox.rs`；默认构建（未设
`CYXIA_COMPLETION_SUPPLY`）的派发、停止证明、邮箱结算与计账代码逐字保持原路径。

> **I09 移植注记（2026-12-19）**：本文件随 `b711eaea` + `ff31b59a` 移植到
> `work/a09-impl-09-completion-supply-20261219`（起点 `fb6e0482`），作为 A09-07 S5
> 的输入候选；`CYXIA_COMPLETION_SUPPLY` 仍默认关闭，不是 CPU0/统一 CPU 交付。
> §1–§6 保留候选原验证记录（原基线 `a58d48a1`）；fb6e 基线的复核、测试 staging
> 差异与结果见 §7。

## 1. 原生派发/停止/结算调用点映射（改动前）

| 阶段 | 生产调用点 | 原行为 |
| --- | --- | --- |
| 派发 | `signed_business.rs` `worker()` 内 `try_scheduler` → `dispatch_with_window_headroom`（旧行 2308） | 普通根任务 `maximum_ns = native_turn::DISPATCH_NS = 4 ms`（含 2 ms 执行片 + 2 ms 停止余量），不预付完成额度 |
| 根任务预算 | `prepare()`：`let budget_ns = CPU_BUDGET_NS;`（旧行 1150，90 ms） | 每 CPU 根任务承诺占满 90 ms |
| 进入/停止 | `'turn`（旧行 2610）→ `enter_tracked`（旧行 2661，定义在 1947）→ `entered`（旧行 2598）与 `next` | 返回到 EL1 后 `entered=true`；未进入、校验拒绝等为 `false`。当前只有结算阶段才使用该事实，未作为完成供给的停止证明 |
| 旧结算入口 | `let mut request = settlement::Request::new(dispatch, next, entered);`（旧行 2739）→ `settlement::submit(request)`（旧行 2770） | 经 `settlement::apply`（`settlement.rs:245`）用**结算时** `now_ns()` 作为 `finished_ns` 调 `settle_dispatch`（`settlement.rs:264`），RT 走 `realtime::settle_dispatch`（`realtime.rs:238/260`） |
| 邮箱/恢复 | `settlement::submit`（`settlement.rs:324`）、`settlement::recover`（`settlement.rs:375`） | 原 CPU 抢不到 scheduler gate 时发布 mailbox；CPU0 独立 Recovery grant 可代结算；`settlement_finish::finish` 做退休决策 |
| 其他原生调用 | `network_worker.rs:275/287`、`task_services`、file owner | 仍走旧 `dispatch_with_window_headroom` / `complete`，本候选不适用 |

关键事实：`dispatch_with_completion_reserve` 要求
`spent + promised + completion <= CPU_BUDGET_NS`。现有所有原生 profile 都把
90 ms 完整承诺给线程（普通根 90 ms；有子任务/文件/网络时也恰好填满 90 ms），
所以**默认原生配置调用配对接口必然返回 `Ok(None)`**；在不重新分配承诺的前提下
不存在可用的完成预留。这是 G3 的首要接口/Profile 缺口，不是调用点缺失本身。

## 2. 本 lane 的最小增量

### 2.1 构建门（默认关闭）

- `kernel/build.rs`：新增 `CYXIA_COMPLETION_SUPPLY`（只接受 `0`/`1`，未设视为 `0`），
  验证后发出 `cargo:rustc-cfg=cyxia_completion_supply` 并声明
  `cargo:rustc-check-cfg`。默认构建不设该门，新模块不编译。
- 未改 `kernel/Cargo.toml`；用 build.rs 环境门而不是 Cargo feature，减少对
  共享 Cargo 清单的改动面。
- `kernel/src/arch/aarch64/production/signed_business/completion_supply.rs`：
  `#[cfg(any(cyxia_business_task_services, cyxia_file_owner_package,
  cyxia_resident_net, cyxia_business_realtime))] compile_error!` —— 若把门开在
  RT/任务服务/文件/网络 profile 上，编译期 fail-closed，不静默改变其账本。

### 2.2 实际原生调用（均受 `#[cfg(cyxia_completion_supply)]`）

新增模块 `kernel/src/arch/aarch64/production/signed_business/completion_supply.rs`
（`signed_business.rs:207-210` 声明；模块内 `compile_error!` 限制 profile）：

1. `completion_supply::dispatch(...)`
   （`completion_supply.rs:108-148`，生产调用 `signed_business.rs:2323-2332`）：
   先做容量前置检查，再调 `scheduler.dispatch_with_completion_reserve`；成功时把
   私有 `CompletionReservation` 交回 worker。任一前置条件不满足、`Ok(None)` 或
   `Err(Unsupported)`（同 CPU 有已准入 RT 合同）→ **回退原
   `dispatch_with_window_headroom`**（`completion_supply.rs:148`，旧调用仍在
   `signed_business.rs:2333-2340` 的 `#[cfg(not(cyxia_completion_supply))]` 分支）。
   前置条件同时证明业务片一定拿到完整 `maximum_ns`，从而不会落入“短尾已派发
   却无法 `cancel_unstarted`（配对凭据拒绝取消）”的非法路径。
2. 停止证明：`'turn` 结束后 worker 已持有精确 `Dispatch` 与 `entered` 事实
   （`signed_business.rs:2598`、`2661`、`2762`），在配对分支把
   `entered ? ExecutionStop::Returned : NotEntered` 交给结算；失败进入的轮次
   仍是 `Returned`，定时器/epoch 变化/超时都不被当作停止证明。
3. `completion_supply::settle(...)`
   （`completion_supply.rs:169-202`，生产调用 `signed_business.rs:2784-2798`）：
   在**原执行 CPU** 的 settlement scheduler gate 内按顺序调用：
   `confirm_dispatch_stopped`（校验精确 Dispatch）→ `begin_completion`（`begin`
   时刻不早于停止样本）→ `settle_dispatch`（业务回执，`finished_ns` 使用停止时
   抓取的 `stopped_ns`，不把等 gate 的时间折入原业务区间）→
   `complete_completion`（独立 PMU 实测的停止后结算工作）。业务债在业务结算前
   保持 `active()`；完成债在 `complete_completion` 前保留；两项实测分开计费。
   测量为 0 时 `complete_completion` 按原语义拒绝（保留未知回执）。
4. 结算 gate 重试只重试 `try_claim_settlement_scheduler()`（`signed_business.rs:2782`，
   `settlement.rs` 的既有 gate），用 `poll_later()` 让出，不重跑已停止业务体、
   不占 IRQ 屏蔽自旋。成功后镜像非配对路径的既有 post-settlement 决策：
   `settled.is_err() → retire`、`TURNS += 1`（`entered && !failed`）、
   `next == Exited → retire`、释放 permit 后继续循环
   （`signed_business.rs:2805-2820`）。配对路径不发布 mailbox；原三个
   `settlement::submit(request)` 调用点数量不变（默认/回退/Rt 仍走原邮箱）。
5. 预算再分配（候选 Profile，非已批准部署）：门开启且为普通 GENERAL 根时，
   `prepare()` 将根承诺从 `CPU_BUDGET_NS` 降为
   `CPU_BUDGET_NS - completion_supply::RESERVE_NS`（`signed_business.rs:1158-1161`）；
   `RESERVE_NS = 1_000_000`（1 ms）。`dispatch_with_completion_reserve` 的
   `completion_ns=1 ms` 同时记入物理行与 70 ms control 行，**没有新增可消费额度**：
   只是把 90 ms 根承诺中的 1 ms 划为独立预付的完成服务预留。根预算变为
   89 ms（业务 4 ms 片 + 1 ms 完成预留仍满足 90 ms 上限）。
   `can_prepay` 还核对：同一 CPU 承诺恰为 89 ms、线程数 = `BUSINESS_CORES`、
   窗口余量 ≥ `maximum_ns + RESERVE_NS`、物理余量扣预留后 ≥ `maximum_ns`、
   未承诺余量 ≥ `maximum_ns + RESERVE_NS`。默认 90 ms profile 因此总是回退旧路径。

### 2.3 未改动项

- `crates/prototype/src/domains/tasks/scheduler.rs`（L01）未改；
  `task_services/**`、`native_runtime*`、`parallel*` 未改；
  `signed_business/settlement.rs`、`settlement_finish.rs`、`settlement/mailbox.rs`
  未改（旧邮箱、CPU0 Recovery 代结算与 RT 结算路径保持不变）。
- 未新增用户 ABI、签名、授权、平台容量或默认启动路径。

## 3. RT 共存边界

- 同 CPU 有**任何**已准入 RT 合同（staged/active/blocked/revoked-retained）时，
  `dispatch_with_completion_reserve` 按 F02-01 规则返回 `Err(Unsupported)`。
  候选 `dispatch` 捕获 `Unsupported` 后回退原 `dispatch_with_window_headroom`，
  RT 仍按原 deadline/迟到/撤销路径结算，不用物理停止时刻替代结果发布期限。
- 反向顺序：配对业务/完成债存在时，scheduler 的 RT 准入返回 `Busy`，二者不共存。
- RT/`cyxia_business_realtime` profile 开启本构建门会在编译期报错，无法混用。
- 宿主测试 `admitted_rt_contract_falls_back_and_never_uses_paired_supply` 验证了
  RT 下配对接口 `Unsupported`、候选回退原 RT 派发且 `paired=None`。

## 4. 接口缺口（已在本树中确认，并如实保留）

1. **默认 90 ms 承诺零余量**：不改变 `Scheduler` 的承诺口径，配对 API 在任何
   现有原生 profile 都不能成功。本候选用门控的 89 ms + 1 ms 完成 Profile 作为
   候选，只证明机制可行，不代表部署 Profile 已批准。
2. **配对凭据不可取消/缩放**：`cancel_unstarted`/`resize_dispatch` 对配对派发返回
   `Busy`。原生原路径有“短尾取消”分支（`too_short`），所以候选必须用容量前置
   条件保证 `reserved_ns == maximum_ns`；不满足就完全回退旧路径。若将来要支持
   任意部分窗口的配对派发，需要 `Scheduler` 提供受保护的“未进入配对凭据零费用
   解除”协议或显式配对取消 API（涉及 L01 文件，本 lane 未改）。
3. **停止证明时间与结算时间分离**：`settlement::apply` 用 apply 时 `now_ns()` 作为
   `finished_ns`，与配对 API 对业务 finished 必须 ≤ 完成 turn 开始的要求冲突。
   配对候选因此在 worker 停止点抓 `stopped_ns` 并绕过旧 apply/mailbox；默认旧
   路径原样保留（仍用 apply 时 `now_ns()`）。把此时间语义带回邮箱/CPU0 Recovery
   路径需要改 `settlement.rs`（本 lane 未改，避免破坏既有提取式测试）。
4. **完成 turn 的实际 CPU 归属**：`begin_completion(execution_cpu, ...)` 只校验参数
   等于预留 CPU、不校验调用实际运行在哪个 CPU。配对候选只在原 CPU 内联执行
   settlement gate 工作，不把完成实际费用放到 CPU0 Recovery 上重复计费；若未来
   要允许 CPU0 Recovery 代结算配对请求，需要显式实际执行 CPU/重复计费防护。
5. **停止后“完成工作”范围**：本候选实测的是原 CPU 上停止后的结算记账工作
   （confirm + begin + settle_dispatch），不是通用恢复/完成服务；没有新增恢复
   grant、跨任务完成队列或 1/2/4 CPU、迁移、CPU0 业务准入。
6. **0 实测拒绝**：PMU/时钟返回 0 时 `complete_completion` 按原语义返回
   `NotReady` 并保留未结责任；候选没有为 QEMU/宿主时钟伪造非零费用。

## 5. 验证（宿主与编译；不是原生 PASS）

工具链 Rust 1.95.0；全部经由 `git cyx-run` 外置 target
（`/tmp/l09-target`），最小 PUBLIC 风格 catalog
`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l09-catalog`（仅含 `business-package.elf/sig`
与基础策略输入，无 RT/任务服务/文件/网络资产；catalog 仅是编译输入，未启动 Guest）。

| 验证 | 结果 |
| --- | --- |
| 默认（不设门）AArch64 kernel check，带 catalog | exit 0，`Finished dev profile ... in 4.61s`；旧 `dispatch_with_window_headroom` 路径编译通过 |
| 门开启 `CYXIA_COMPLETION_SUPPLY=1` AArch64 kernel check（同 catalog） | exit 0，`Finished dev profile ... in 8.88s`；`completion_supply.rs` + `signed_business.rs` 配对调用编译通过；build 脚本 output 含 `cargo:rustc-cfg=cyxia_completion_supply` |
| 默认（无 catalog）AArch64 kernel check | exit 0，`Finished ... in 1.06s`；build.rs 门改动不破坏无签名 catalog 默认构建 |
| `cargo fmt --all -- --check` | exit 0 |
| 新增 `tests/host/test_f02_completion_supply_native.py`（2 tests） | OK；提取真实 `Scheduler` 源码 + 真实 `completion_supply.rs` 的 Rust harness 10 passed（其中 6 个本 lane 用例）：配对预付与分开结算、默认 90 ms 无余量回退、RT 回退、NotEntered 零业务+付费完成、进入后零成本保留、短窗口不预付；另有调用点/默认可回退/构建门静态断言 |
| 受影响既有宿主源码提取套件（14 个模块，两批 19 + 22 tests） | OK；含 `test_signed_worker_dispatch`、`test_signed_scheduler_settlement`、`test_native_arena_admission`、`test_realtime_worker_settlement`、`test_native_legacy_recovery`、`test_settlement_wake_handshake`、`test_native_arena_retired`、`test_native_fork_*`、`test_realtime_publication`、`test_native_owner_*`、`test_signed_startup_wait` |
| `test_chromium_binding_freshness` | **FAIL（预期）**：`kernel/src/arch/aarch64/production/signed_business.rs` 的 SG-1 源码摘要已变化（工具报 `Native reference changed: ...signed_business.rs`）。本 lane 未刷新 Chromium 源码绑定；需要整合时由 SG-1 rebind 一并更新 `sandbox_profiles.json`/`upstream.lock.json`/profile candidates 及 `docs/design` 摘要。其他 lane 改 `scheduler.rs` 等绑定源同样需要此步 |
| QEMU/实体原生运行、停止/完成时序、1/2/4 CPU、CPU0 业务、迁移 | **NOT_RUN**（默认门关闭；候选也未在 QEMU 启动；不宣称 F02-01 关闭） |

## 6. 残余与状态

- **F02-01 / G3 仍 OPEN**；本 lane 只把“原生生产无调用者”降为“有默认关闭、
  编译通过、宿主验证的原生调用候选与完整调用序列”。
- 默认生产行为不变（门默认 0）；RT 共存边界由原 scheduler 互斥 + 候选回退 +
  编译期拒绝三层保持。
- 未做原生执行证据：不能宣称任何原生时延/停止证明/Rt 共存时序或容量结论；
  完成实际费用的 PMU 上界（1 ms 预留是否足够）需真实 AArch64/QEMU 观测后再定。
- 候选 89 ms + 1 ms 的根预算再分配是 **候选 Profile**，不是已批准部署配置；
  若要求严格保留 90 ms 根承诺，则只能停留在接口缺口资产，不能启用配对调用。
- 源码绑定：`signed_business.rs`（本 lane）及 `scheduler.rs`（L01）等绑定源变化，
  整合时需刷新 SG-1 `ports/chromium/...` 与 `docs/design/v0.30.3` 摘要，否则
  `test_chromium_binding_freshness` 会按规则失败。
- 本 lane 未 push。

## 7. I09 移植与 fb6e 基线复核（2026-12-19）

**来源与落地。** 将源分支 `work/v0303-f02-completion-caller-20261219` 的
`b711eaea`（feat）+ `ff31b59a`（test）按 diff 应用到
`work/a09-impl-09-completion-supply-20261219`（HEAD `fb6e0482`）；两次
`git apply` 均 exit 0（`signed_business.rs` hunks 有行号偏移，内容无冲突），未
cherry-pick、未 commit。候选 5 文件（`kernel/build.rs`、`signed_business.rs`、
新 `signed_business/completion_supply.rs`、新 `tests/host/test_f02_completion_supply_native.py`、
本文档）之外只有下述宿主测试 staging 兼容修复。未改 `docs/design`、
`contracts/g1`、`crates/prototype/src/domains/tasks/scheduler.rs`、
`settlement*`、`Cargo.toml`/`Cargo.lock` 或其他 worktree。`ff31b59a` 的 L01
`scheduler/profile.rs` staging 分支在 fb6e 上为 no-op（此树无该文件）。

**fb6e 基线差异与最小测试兼容修复。** 候选原基线 `a58d48a1` 在宿主测试中给
`scheduler.rs` 新增的 `mod completion_supply;` 做了路径 staging；fb6e 的
`scheduler.rs` 已声明该模块，但抽取式宿主 harness helper 还没有这一段，
导致新测试与受影响的旧套件 E0583。按 `a58d48a1` 同样的 3 行修复，为
`tests/host/test_native_arena_recovery.py::scheduler_source`（共享 helper，新测试
和多数套件使用）、`tests/host/test_signed_worker_dispatch.py::source`、
`tests/host/test_native_owner_runtime_lifecycle.py::wake_source` 补上
`#[path = ".../scheduler/completion_supply.rs"] mod completion_supply;`。
修复前新测试 exit 1（E0583），修复后 exit 0；只是宿主抽取兼容，不改生产路径。

另：fb6e 不含 `e4321f36`（L6 legacy recovery 中断缝测试模型修正），因此
`tests.host.test_native_legacy_recovery` 的
`test_actual_legacy_retirement_and_paid_recovery` 仍呈现 `TERMINAL_CALLS` 0 vs 1；
这是该基线既有的测试模型漂移，候选未改该 harness 或 `settlement*`，本次不夹带
无关修正。

**在 fb6e 工作树复测（全部经 `git cyx-run`；仅宿主/编译，不是 native/QEMU 证据）：**

| 命令（公共前缀省略） | 退出码 | 结果 |
| --- | --- | --- |
| `env -u CYXIA_COMPLETION_SUPPLY CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l09-catalog cargo check --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat` | 0 | 默认（不设门）带 catalog 编译通过；`-v` 的 rustc 参数无 `--cfg cyxia_completion_supply` |
| 同上但 `CYXIA_COMPLETION_SUPPLY=1` | 0 | 门开编译通过；`-v` 的 rustc 参数含 `--cfg cyxia_completion_supply`，配对调用模块实际参与编译 |
| `env -u CYXIA_COMPLETION_SUPPLY -u CYXIA_STARTUP_CATALOG_DIR cargo check ...`（无 catalog） | 0 | 无 catalog 默认 check 通过 |
| `python3 -B -m unittest tests.host.test_f02_completion_supply_native -v` | 0 | 2 tests OK；抽取真实 `Scheduler` + 新模块的 Rust harness 10 passed（6 候选用例 + 4 既有 scheduler/realtime 用例） |
| 16 个宿主模块合并（新测试 + scheduler/worker/settlement/arena/fork/realtime/owner/startup 相关，见日志） | 0 | Ran 47 tests，OK |
| `python3 -B -m unittest tests.host.test_native_legacy_recovery` | 1 | Ran 5 tests，1 failure：上述 fb6e 缺 `e4321f36` 的既有基线漂移 |
| `cargo fmt --all -- --check` | 1 | fb6e 既有 6 个 prototype 文件的 rustfmt 差异；候选新增 `completion_supply.rs` 与修改的 `kernel/build.rs` 单文件 `rustfmt --check` 均 exit 0 |
| `git diff --check` | 0 | clean |

**未运行/未刷新：** `test_chromium_binding_freshness`（`signed_business.rs` 摘要改变，
候选原记录预期 FAIL；本 lane 不改 `docs/design`/Chromium 绑定）、QEMU/实体、
1/2/4 CPU、CPU0 业务、迁移、全 workspace、Chromium。F02-01/G3 与 G1-IF-01 仍
OPEN/NOT_READY；该开关仍是默认关闭的候选，不是统一 CPU 或 G1 通过证据。
