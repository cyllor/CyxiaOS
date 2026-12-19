# F02 runtime-epoll CPU2 2 ms dispatch 预算超支（`ipc_first_stop`）只读诊断

2026-12-19 · L05 只读 follow-up（无产品改动，未改 timeout/断言）
分析基线：`a58d48a1`（本 lane worktree）；失败源树：run 50432094071 的 `fcbf724f`。
文中行号以失败源树对应的 gapfix/triage worktree 为准（`work-v0303-f02-gapfix-20261219` HEAD
`dd779909`、`work-v0303-f02-native-triage-20261219` HEAD `e44c89f2`；`git diff fcbf724f HEAD`
在 `signed_business.rs`、`scheduler.rs`、`settlement.rs`、`ipc.rs`、`arena.rs`、`parallel.rs`
上均为空）。本 lane worktree 的 `a58d48a1` 无 #387 的 L06 变更，相关函数行号略有偏移，
但同一预算公式与常量值一致。

> **后记（2026-12-19，本分支 `work/v0303-f02-epoll-reserve-20261219`）**：按 §6 A
> 落地最小修复：`TASK_SERVICE_STOP_RESERVE_NS = 750_000`，仅对
> `any(feature = "v0303-group-parallel-trial", feature = "v0303-dynamic-channel-trial")
> && !cyxia_business_realtime && !cyxia_resident_net` 的 dispatch `maximum_ns` 在原值上
> 叠加 reserve（hard cap 2.75 ms）；EL0 deadline 仍由
> `task_service_el0_basis(reserved)=min(reserved, MAX_SLICE_NS)` 推出
> `MAX_SLICE_NS − TASK_SERVICE_EXIT_MARGIN_NS`。覆盖 runtime-epoll / runtime-arena
> （group-arena 蕴含 group-parallel）、runtime-parallel / runtime-fork-vm
> （group-parallel）与 dynamic-epoll（dynamic-channel）；`cyxia_business_realtime`
> 签名 RT catalog 与 `cyxia_resident_net` 保持原保留不变。
> **不含纯 dynamic-runtime**（dynamic-sdk / dynamic-thread）：head b555cae9 上用更宽的
> `cyxia_business_task_services` gate 后 dynamic-sdk 从 937 的 107.9s PASS 退化为
> 119.9s timeout（extended 152.0s vs 108s，120s 时仅读 1326 vs 完整 7483），故按
> feature union 收窄；dynamic-epoll 同 head 已 PASS。
>
> 注意 runtime-epoll 等 cargo 构建带默认 feature `v0303-realtime`，原 `maximum_ns`
> 来自 `native_turn::DISPATCH_NS`（task services 时 = `MAX_SLICE_NS` = 2 ms），reserve
> 是在其选择之后叠加。`MAX_SLICE_NS`、timeout 与 `settle_dispatch` 的
> `actual_ns > reserved_ns` 判定均未改。
>
> head `937a0cb8` CI 捕获（`reserved=2,000,000`）：runtime-parallel CPU2 thread258
> seq279 window175 actual 2,605,167（excess 605,167；同 run CPU3 actor288 child
> 2,008,116，excess 8,116）；dynamic-epoll CPU2 thread258 actual 2,074,499
> （excess 74,499）。连同原 runtime-epoll 2,123,172，四者在 2.75 ms cap 下均通过
> （最小余量 runtime-parallel 144,833 ns）。
>
> head `b555cae9` 还确认了 reserve 修复后的下一独立缺陷并修复：runtime-parallel
> 不再有 Budget 拒绝（parallel_settlement_failure.recorded=false，child_failure=false，
> identity_rejects=0，runtime/jit/parallel reports 全部符合契约，app obs stage
> RUNTIME_AND_VM_RETIREMENT_COMPLETED），但 report `exit_code=125`。原因是 legacy
> CPU3 自然退休 tail 调用的 `legacy_retirement::request_retirement` 无条件
> `retain_arena_exit_error(125)`，把 root 已接受的 exit(0) 覆盖成 125。修复：把该
> latch 从 `legacy_retirement::request_retirement` 移到 `request_failed_dispatch`
> （真实 rejected dispatch 仍 latch 125；自然退休只 `request_owner_retirement`）。
> fork-vm 的正常 drain 不走 `retirement_requested`，arena 走自己的 `request_retirement`，
> 均未改。确定性 host 回归见 `tests/host/test_native_legacy_recovery.py` 新增
> `natural_cpu3_retirement_keeps_accepted_exit_zero` 与
> `failed_dispatch_still_latches_conservative_exit_125`。
> runtime-epoll b555 的 phase13 EL0 assertion 是 flake：b555 与 937 的 kernel SHA
> `0c1d23db…e6ca` 逐字节相同（937 PASS），无代码改动针对它。
> 实现与确定性 host 回归见 `tests/host/test_f02_epoll_dispatch_reserve.py`；下方行号
> 是修复前基线。

## 0. 结论（TL;DR）

1. 这次 2 ms 超支**不是 EL0 跑满 2 ms slice、也不是定时器到期后才停**。失败 turn 是 browser
   上下文（CPU2 / actor 258）在 phase 3 的第一次共享页访问上发生的**首次 page fault / first
   forced-stop turn**：`runtime_complete_context` → `parallel_fault` → `resume_parallel_fault`
   → `mutation_stop` → `view.fault`（`populate_data_page`）→ `mutation_resume`，这些 EL1 工作
   和 dispatcher 的 pre-entry 校验全部被同一个 2 ms `reserved_ns` 覆盖。
2. 量化：`reserved_ns=2,000,000`，`actual_ns=2,123,172`（超 **123,172 ns / 6.16%**）；
   `reserved − TASK_SERVICE_EXIT_MARGIN_NS(500,000) = 1,500,000`，而
   `actual − (reserved − margin) = 623,172`，比 exit margin 多 **123,172**。
   EL0 在该 turn 只执行了少量指令（fault 在 `shared_map` 之后第一条 `ldr` 处），
   所以超支来自**同一 turn 内 fault/stop 的 EL1 工作量**（pre-entry 校验 + stop fence +
   page populate + 收尾），而不是 "slice 太长/定时器晚到"。
3. **只调大 `TASK_SERVICE_EXIT_MARGIN_NS` 修不了这一次**：该 turn 在 timer deadline 之前
   就因 fault 返回，提前结束，deadline 根本没有约束到 fault 处理；`actual` 是整个 turn
   的 CPU（2.123 ms）超过整个 `reserved`（2 ms）。
   最小可行方向（二选一）：
   - **A（预算策略，推荐先评估）**：给 task-service/arena dispatch 增加**显式的 stop/fault
     reserve** 并把 `reserved_ns` 提到 ~2.5–2.75 ms（EL0 deadline 仍按 2 ms−
     `TASK_SERVICE_EXIT_MARGIN_NS` 计算，避免正常 slice 变长）；`settle_dispatch` 的
     `actual > reserved` 断言不动。以观测 2,123,172 计，2.75 ms 有 626,828 ns 余量。
   - **B（缩短 turn）**：把 `resume_parallel_fault` 拆成两个 paid turn：先完成
     `mutation_stop` 并保留 `parallel_faults[index]`，下一 paid turn 再 `view.fault` +
     `mutation_resume`（现有 `begin_execution_stop`/`poll_execution_stop` 已可跨 turn 重入）。
4. 证据缺口：现有 artifact **没有 CPU2 的分阶段 CPU 时间戳**（budget trace 只有 CPU0），
   所以无法把 2,123,172 精确拆成 "pre-entry / stop / populate / exit"；归因由
   `faults=1`、`syscalls=1`、`arena_progress.last_esr=0x92000005`、`last_x19=3` 与
   CPU2 唯一一次 lower-EL timer IRQ（42.109 s，晚于故障）推断。见 §7 的补测建议。

## 1. 观测证据

artifact：`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l17-native-triage-20261219/artifacts/runtime-epoll-art`
（run 50432094071，job `runtime-epoll` `155608026842`，artifact `17287176193`）。

`trial/guest/run.json` → `native_observations.ipc_first_stop`（`V0303_NATIVE_IPC_FIRST_STOP`，
`STOP_FIELDS` 20×u64）：

| 字段 | 值 |
| --- | --- |
| `origin` | 1 → `reason = FAILED_SETTLEMENT` |
| `cpu` / `actor_id` / `epoch` | 2 / 258 / 1 |
| `sequence` / `window` | 400 / 419 |
| `reserved_ns` | 2,000,000 |
| `started_ns` | 41,980,254,624 |
| `deadline_ns` | 41,981,756,232 |
| `finished_ns` | 41,996,259,936 |
| `actual_ns` | 2,123,172 |
| `state` / `entered` / `continued` | 0 (`RunState::Runnable`) / 1 / 0 |
| `domain_error` | 5 = `cyxia_prototype::domains::Error::Budget` |
| `over_budget` | true（`actual_ns > reserved_ns`） |

配套观测：

- `run.json.diagnostic`（`V0303_LINUX_PROCESS_DIAGNOSTIC`，`linux_process.rs:286-300`）：
  `reserved_ns=2,000,000, actual_ns=2,123,172, finished_ns=41,996,259,936, settled=2`;
  `continued=0`。
- `run.json.last_report`：`state=2, task_id=258, generation=1, syscalls=1, faults=1,
  pending_resumes=3, exit_code=125, request_id=1`。
- `run.json.native_observations.arena_progress`（at `41,996,248,496`，距 `finished_ns` 11.4 µs）：
  `sequence=28, last_context_slot=0, actor_id=258, context_phase=3(live), wait_kind=0,
  last_x8=222, last_x19=3, last_pc=0x58d401108, last_esr=0x92000005,
  last_far=0x2000000000, fault_root=0`
  → `0x92000005`: EC=0x24（lower-EL Data Abort）、IL=1、DFSC=0x05（L1 translation fault）。
- `run.json.terminal_failure`：`SECURE_DEGRADED` / `before_linux_retirement`；`exit_code=125`。

## 2. 预算算术

`dispatch.started_ns` 是 `dispatch_inner` 的 `now`（`scheduler.rs:1297`），worker 的
`started=timer::cpu_ticks()` 略早于它（`signed_business.rs:2315`，`operation_now_ns` 在
`:2321`）。同一 turn 的常量：`MAX_SLICE_NS=2_000_000`（`signed_business.rs:320`）、
`TASK_SERVICE_EXIT_MARGIN_NS=500_000`（`:325`）、`HEADROOM_NS=5_000_000`（`:326`）。

| 量 | 值 (ns) | 说明 |
| --- | ---: | --- |
| `reserved_ns` | 2,000,000 | 完整 dispatch 的 CPU 保留 |
| `reserved − margin` | 1,500,000 | 按代码意图，timer deadline 时刻应已消费的 CPU |
| `deadline_ns − started_ns` | 1,501,608 | 观测；= `reserved − margin + 1,608`（pre-work 小偏差） |
| `finished_ns − deadline_ns` | 14,503,704 | **墙钟**间隙；其中 PMU 未计入的墙钟约 13.9 ms |
| `finished_ns − started_ns` | 16,005,312 | 墙钟 |
| `actual_ns` | 2,123,172 | PMU 计费 CPU（当前 artifact 的权威成本） |
| `actual − (reserved − margin)` | **623,172** | 相对 `margin` 的"超期/收尾"CPU；`623,172 − 500,000 = 123,172` |
| `actual − reserved` | **123,172** | `settle_dispatch` 实际判超的差值（6.16%） |
| `actual / (finished − started)` | 13.27% | vCPU 在本 turn 大部分墙钟里未执行（host 调度/WFI，不被 PMU 计入） |

关键点：

- **`deadline_ns` 距 `started_ns` 只有 1.5016 ms**，比 `reserved` 少 0.5 ms（500k margin）；
  即 `reserved_ns` 的第 500 µs 本来就是留给"EL0 之后"的 exit/stop 开销。
- 观测到的 `actual − (reserved−margin) = 623,172 > 500,000`，超出恰好 = 123,172。
- 但这个 turn 并非走到 timer：见 §4。`actual`（2.123 ms）> `reserved`（2 ms）本身，
  意味着这次**同 turn 的 EL1 工作**已经吃满整个 2 ms，而不是 margin 被吃掉一半。

CPU2 的 IRQ 时序（`trial/guest/failure-irq-timing.bin`，`irq_timing::EvidenceRow`，
62.5 MHz，row 2）：

| 项 | 值 |
| --- | --- |
| `sequence` / `timer_samples` | 154 / 77 |
| `lower_el_samples` | **1**（整 run 只有 1 次 lower-EL IRQ，`Timer::acknowledged` 的 `kind==9`） |
| 该 lower-EL 样本 `entry` tick | 2,631,814,787 → **42.109 s**（晚于 41.996 s 的失败结算） |
| `max_compare_to_ack_ticks` | 234,600 ticks = **3.7536 ms**（整 run 最大值，不归属本次 turn） |
| `max_compare_ticks` | 245,053 ticks = 3.9208 ms |
| `max_handler_ticks` | 12,145 ticks = 194.3 µs |

结论：**失败 turn 不是被 timer 结束的**（CPU2 唯一的 lower-EL timer IRQ 在 42.109 s）。
`max_compare_to_ack=3.75 ms` 说明本平台上的 wall timer 并非硬 CPU 上界（host 调度或
IRQ 延迟可以很远），这是另一条**残余波动风险**，但不是本次 2,123,172 的直接原因。

## 3. 精确代码路径（file:line）

### 3.1 2 ms grant（`signed_business.rs` / `scheduler.rs`）

1. `signed_business.rs:2315` `let started = timer::cpu_ticks();`
2. `signed_business.rs:2321` `operation_now_ns = now_ns();` → 后续作为 `Dispatch.started_ns`
3. `signed_business.rs:2328-2329` `let maximum_ns = MAX_SLICE_NS;`（`:320` = 2,000,000）
4. `signed_business.rs:2341-2347` `scheduler.dispatch_with_window_headroom(slot, placement,
   operation_now_ns, maximum_ns, HEADROOM_NS)`；`dispatch_inner` 在 `scheduler.rs:1126`，
   `stop_at_ns = end − completion_ns`（`:1266`，completion_ns=0 → `stop_at_ns = 42,000,000,000`），
   `reserved = min(maximum_ns, stop_at−now, physical_remaining, budget_remaining, realtime)`
   （`:1267-1276`，本次全部非约束 → `reserved=2,000,000`），写 `Dispatch { started_ns: now,
   reserved_ns: reserved, stop_at_ns, window: 419, ... }`（`:1290-1302`）。
5. `signed_business.rs:2375-2395` `too_short`：本次是 group-arena（非 dynamic、非
   fork-vm-only 分支），仅 `grant.reserved_ns <= exit_margin` 检查；2 ms 通过。

### 3.2 worker 的 parallel turn 与 deadline（`signed_business.rs`）

1. `:2511` `if task_services::parallel::owns(dispatch.thread)`。
2. `:2512` `margin = TASK_SERVICE_EXIT_MARGIN_NS`（500,000）。
3. `:2513-2516` `remaining = dispatch.reserved_ns.saturating_sub(margin)
   .saturating_sub(timer::cpu_elapsed_ns(started))`。
4. `:2517-2522` `now=now_ns(); latest=stop_at_ns−margin; wall=min(remaining,
   latest−now); deadline_ns=now+wall; deadline=deadline_ns*freq/1e9`（ticks）。
5. `:2528-2536` `task_services::parallel::drive(slot, thread, context, ..., deadline,
   deadline_ns)`。
6. `:2547` `request.cost_ns = timer::cpu_elapsed_ns(started)` ← 这就是 `actual_ns`。
   `:2552` `request.deadline_ns = deadline_ns`；`:2553` `settlement::submit(request)`。

**要点**：`actual` 从 `started`（dispatch 前）量到 `parallel::drive` 返回之后，包含
dispatch 本身、pre-entry 校验、EL0、fault/stop 处理、context 归还；它覆盖的是整个
worker turn，而不仅仅是 `deadline` 约束的 EL0 段。

### 3.3 arena drive / enter / fault（`task_services/parallel/...`）

- `task_services/parallel/arena.rs:93-117` `drive(slot, object, ...)`：
  `runtime_context_key`/`runtime_take_context` → `drive_context`（`:124`）→
  `runtime_observe_arena_progress`（`:108`）→ `runtime_return_context`。
- `arena.rs:137-173` `drive_context` 的 pre-entry：`runtime_prepare_context`
  （`:137`；内含 `runtime_linux_resume`）、`resume_parallel_fault`（`:140`）、
  `runtime_context_space`、`validate_for_enter`（`:150-151`）、`observe_enter`（`:159-164`）
  ——这些都已计入 `actual`。
- `arena.rs:180` `enter_detached(...)` → `parallel.rs:448`：
  `:482 timer::arm(deadline)`、`:483 user::enter_owned_until_retired(...)`、
  `:484 cpu::disable_timer()`。返回后 `arena.rs:183-192` 立即做
  `runtime_select_key` + `runtime_vm_call(observe_stopped)` + `stop_requests::returned`
  + `REPORT[5]`，再 `arena.rs:195-198` 才进入 `runtime_complete_context`。
- **fault 分支**：`runtime_complete_context`（`native_runtime/arena.rs:1191-1208`）中
  `Return::TerminateTask if self.parallel_fault(context,root) => RunState::Runnable`（`:1203`）。
  - `parallel.rs:688-703` `parallel_fault(...)`：记录 `parallel_faults[index]=root`（`:699`），
    调 `resume_parallel_fault`。
  - `parallel.rs:706-741` `resume_parallel_fault(...)`：
    `vm.with_space(as_key, |view| { jit_allows_entry; view.mutation_stop()?  (724);
    view.fault(space, context) (728); view.mutation_resume()? (729); Ok(handled) })`；
    `handled=true` 时 `runtime_linux_mut().fault()`（`:740` → `faults=1`）。
  - `task_vm.rs:1447-1456` `mutation_stop` → `begin_execution_stop`（`:1479`）→
    `request_stop` + `poll_execution_stop`（`:1497-1520`）→ `stop_requests::start`
    （`stop_requests.rs:187-237`，按 CPU `entered_generation` 发 SGI13 并等目标 ACK）、
    `service_current`（`:1508`）、`completed`（`:1509`）。`stop_requests::start` 用
    `remote = targets & ~ack & ~(1<<current)`（`:228-232`）——本 run 只有 browser 一个
    process 进入过（`native-arena.bin browser_pid=258, entered_roles=1`），故无远端
    目标，此步应主要是本核写 ACK + 本地状态检查。
  - `task_vm.rs:2736-2750` `fault(...)`：校验 `EC=0x24`、`DFSC in 0x05..=0x07`、
    `fault_level == DFSC`；通过后 `populate_data_page(...)`（`:2761+`）做
    `usage_observing`（遍历 sparse states，`:2853-2859`）、`budget.preflight`、
    `states.insert`、`tables.prepare_range`（`:2915`，页表/帧分配）、`commit_frame`、
    `with_leaf` 等。这是本 turn 中可观的 EL1 工作。
  - `task_vm.rs:1461-1474` `mutation_resume` → `cancel_execution_stop`（`:1543-1552`）→
    `poll_execution_stop` → `execution.finish_stop(key)` → `stop_requests::finish`。

### 3.4 settlement → Budget → first_stop → 125

1. `settlement.rs:245-320` `apply(scheduler, request)`：
   `:246 finished_ns = now_ns()`；`:264 scheduler.settle_dispatch(request.dispatch,
   request.cost_ns, request.state, finished_ns, request.entered && !request.failed)`。
2. `crates/prototype/src/domains/tasks/scheduler.rs:1597` `settle_dispatch`：
   **`:1703 let overrun = actual_ns > d.reserved_ns;`**；`:1717-1722`（RT close）及
   `:1723-1734` 写 `quarantine_generation` / `recovery_after` / `stats.overruns` /
   `quarantine_mask |= 1<<cpu` 后 **`:1731 return Err(Error::Budget)`**。
3. `settlement.rs:288-311`：`if request.origin == Origin::Parallel && result.is_err()`：
   - `:291-306`（`#[cfg(feature="v0303-native-ipc-trial")]`）`ipc::settlement_failed(
     request.dispatch, error, request.cost_ns, finished_ns, request.deadline_ns, &Turn{...})`
   - `:307-310` 非 group-arena 走 `request_failed_dispatch`；group-arena 走
     `task_services::parallel::request_retirement(request.dispatch.core_generation)`。
4. `task_services/native_runtime/ipc.rs:160-189` `settlement_failed(...)` →
   `first_stop([...])`（`:146-157`）：`FIRST_STOP[0]` CAS 0→u64::MAX 后写 19 字段并置
   magic `0x4359584950533031`（`V0303_NATIVE_IPC_FIRST_STOP`，`:110-112`）。
   其中 `[0]=1,[1]=1(origin),[2]=cpu...` 与 §1 表一致；`worker_x8/esr/pc` 在 origin=1
   路径填 0（`ipc.rs:185-187`）。
5. `settlement.rs:310` → `parallel/arena.rs:15-25` `request_retirement(epoch)`：
   `linux_process::retain_arena_exit_error(125)`（`linux_process.rs:45-54`）→ `CUSTODY.close()`
   → `RETIREMENT` 置 REQUESTED；随后 `RECOVERY_EPOCH` 侧 `SECURE_DEGRADED` / `exit 125`。
6. `settlement_finish.rs:60-67` 调 `parallel::observe(...)` → `arena.rs:201-213`
   → `linux_process.observe_dispatch`（`linux_process.rs:286-300`）→ 写 §1 的
   `V0303_LINUX_PROCESS_DIAGNOSTIC`（`diagnostic` 的 `settled=2`、`reserved/actual/finished`）。

## 4. 为什么判定是"first-stop / fault turn"

1. `faults=1`（`REPORT[6]`，`linux_process.rs:282-284`）在 group-arena 下只有
   `parallel.rs:740` 一个写点：`resume_parallel_fault` 返回 `handled=true` 后执行
   `runtime_linux_mut().fault()`。因此本 run 确实走过 `view.fault(...)` 成功的路径。
2. `arena_progress.last_x19=3`、`last_x8=222`、`last_esr=0x92000005`、`last_far=0x2000000000`：
   与 fixture 的 phase 3（`tools/fixtures/v0303-native-epoll.S:188-193`：
   `phase 3; shared_map 4,3; ... ldr x9,[x25]`）一致——`shared_map` 调用 222 后，
   第一条访问共享页的 `ldr` 触发 L1 translation fault。ESR 的 `EC=0x24`、`DFSC=5`
   正是 `task_vm.rs:2736-2750` fault 处理接受的条件。
3. `last_report.syscalls=1`：仍停在 phase 3 的那次 mmap（`request_id=1`）；故障处理成功后
   guest 会继续到 phase 4 的 `call 59`（`v0303-native-epoll.S:196-198`），`syscalls`
   应变为 2。停在 1 → **stop 时上下文还没越过 phase 3 的首次 fault**。
4. `ipc_first_stop` 的 `entered=1, continued=0`：`continued=true` 的 pending-resume turn
   （`runtime_prepare_context` → `runtime_linux_resume`，`arena.rs:137` /
   `native_runtime/arena.rs:1184` 路径）返回 `entered=false`；`entered=1` 说明这是正常 EL0 进入并在
   EL0 中 fault 的 turn。
5. CPU2 全程只有 1 次 lower-EL timer IRQ（§2），且发生在 42.109 s > 41.996 s：本 turn
   不是 timer 结束，排除了"跑满 slice / 定时器晚到"作为主因。
6. `state=0`（`RunState::Runnable`）与 `parallel_fault` 成功（`resume_parallel_fault`
   返回 `Some(RunState::Runnable)`）一致。

综上：**失败 turn = browser（slot 0, actor 258, CPU2）在 `shared_map` 后首次 page fault
触发的 forced-stop turn**。

## 5. 归因：超支到底在哪一段（能与不能说的）

**能确定的：**

- 该 turn 的 EL0 指令极少：从上次 resume 返回到 phase 3 的 `ldr` 只有若干条。
  2,123,172 ns 中绝大部分是 **EL1**。
- `actual` 覆盖范围见 §3.2：包含 `dispatch_with_window_headroom` 内部、`arena::drive`
  的 pre-entry（`validate_for_enter`/`observe_enter`）、`mutation_stop`→`stop_requests`
  →`view.fault`→`populate_data_page`→`mutation_resume`、以及两段 `finish` 的
  `runtime_observe_arena_progress`/`runtime_return_context` 收尾。
- `reserved=2 ms` 里的 500 µs exit margin 按设计只覆盖 "EL0 之后"的收尾；但本 turn
  是 fault 提前返回，**没有走到 timer deadline**，`deadline` 不限制 fault 处理：即使把
  margin 调大（更早的 deadline），这次 `view.fault` 仍要花掉同样 CPU → 仍会
  `actual > reserved`。**margin-only 不是本次的修复。**
- 若按代码意图假设 EL0 用满到 deadline：`actual − (reserved−margin) = 623,172`，比
  margin 多 123,172；即 "post-deadline/收尾的 CPU" 至少需要 ~623 µs 才能匹配观测。
  但实际上 fault 早于 deadline，故更直接的说法是：**整个 turn 的 EL1/fault 工作在
  2 ms 预算内做了 2.123 ms。**

**不能从现有 artifact 唯一确定的：**

- 2,123,172 在 pre-entry（`validate_for_enter`）、`mutation_stop`（stop fence/ACK）、
  `view.fault`（`populate_data_page` 的 usage scan / 页表分配 / ledger / leaf 发布）、
  `mutation_resume`、收尾之间的精确 CPU 分配。CPU2 没有类似 CPU0 的 per-phase budget
  trace；`V0303_LINUX_PROCESS_DIAGNOSTIC` 的 `setup_ns=0`、`before_settle_ns=2123172`
  因为 arena 路径传的是 `[0, cost, continued]`（`arena.rs:207`），不能区分。
- IRQ timing 的 `max_compare_to_ack=3.75 ms` 是整 run 最大值，**不能确认**属于本次
  turn；但 CPU2 只有 1 次 lower-EL timer，而且发生在失败之后，因此它**不是**本 turn
  主因。它仍是"wall timer 不是硬 CPU 上界"的残余风险。
- `finished − deadline = 14.5 ms` 墙钟里约 13.9 ms 没被 PMU 计入。这是 host
  deschedule/WFI 等非执行墙钟，不能解释为 CPU 消费，也不能据此说 "turn 跑了 16 ms"。

## 6. 最小安全修复 / 预算策略建议

> 以下是给 gapfix/L06 的文件级建议；本报告不改产品代码，也不放松任何断言或 timeout。

### A. 预算策略：给 task-service/arena dispatch 显式 stop/fault reserve（推荐先评估）

- 现状：`reserved_ns = maximum_ns = MAX_SLICE_NS (2 ms)`；`remaining = reserved −
  TASK_SERVICE_EXIT_MARGIN_NS − elapsed`；`settle_dispatch` 硬判 `actual > reserved`
  （`scheduler.rs:1703/1731`）。也就是说 2 ms 是一个**含 EL0+EL1+stop** 的硬顶，
  而 F12 §5 的语义是"停止额外消费使用独立已预留的总体储备"。
- 建议：`signed_business.rs:2341` 的 `maximum_ns`（仅 `cyxia_business_task_services`
  或 group-arena/IPC 组合，或新增 `TASK_SERVICE_STOP_RESERVE_NS`）设为
  `MAX_SLICE_NS + TASK_SERVICE_STOP_RESERVE_NS`（示例 750,000 → `reserved=2,750,000`），
  同时 **EL0 deadline 仍按 `MAX_SLICE_NS − TASK_SERVICE_EXIT_MARGIN_NS − elapsed`
  计算**（即 `signed_business.rs:2513-2516` 用 `MAX_SLICE_NS` 而不是
  `dispatch.reserved_ns`），这样：
  - 正常 EL0 信封仍是 1.5 ms（不会让普通 turn 变长）；
  - hard cap 变成 2.75 ms；本次 `actual=2,123,172` 可过，余量 **626,828 ns**；
  - `settle_dispatch` 的 `actual > reserved` 判定不动，不静默截断、不豁免真实过耗。
- 需要同时核对：
  - `dispatch_inner` 的 `reserved = min(...)`（`scheduler.rs:1267-1276`）还有
    `stop_at_ns−now`（~19.7 ms）、`physical_remaining`、`t.spec.budget_ns−t.spent` 约束；
    2.75 ms 是否满足由 `task_services.rs:158` 的 `child_budget_ns` 范围
    `MAX_SLICE_NS..=CPU_BUDGET_NS−MAX_SLICE_NS` 与 fixture 的 grant 决定，需 host 校验。
  - `too_short`（`signed_business.rs:2375-2395`）：group-arena 只查
    `reserved <= exit_margin`，2.75 ms 无碍；但若把 `MAX_SLICE_NS` 直接调大，会改变
    dynamic/fork-vm 分支的 `reserved_ns < MAX_SLICE_NS` 门，**避免全局改常量**。
  - 可把额外 reserve 作为新的诊断/账本项而非普通业务承诺，以对齐 F12 §5 的 stop 储备。

### B. 缩短 first-stop turn：把 stop 与 fault/populate 拆成两个 paid turn

- `resume_parallel_fault`（`parallel.rs:706-741`）在 `mutation_stop()` 已返回 true 后，
  若当前 turn 的剩余 CPU 预算不足（需要把 `started`/剩余额度传入，现只传
  `deadline_ns` 墙钟），就保存状态并返回 `Some(RunState::Runnable)`：
  `parallel_faults[index]` 已经保留，`begin_execution_stop`/`poll_execution_stop` 对
  同一 `execution_stop` key 是可重入的（`task_vm.rs:1479-1494`, `1497-1520`）。
  下一 paid turn 的 `drive_context` 会先 `runtime_prepare_context`（无 pending）→
  `resume_parallel_fault`（`arena.rs:140`）继续 `view.fault` + `mutation_resume`。
- 优点：不增加每 turn 上限、更接近"一 turn 一项工作"。代价：stop gate 保持关闭期间
  `observe_enter` 等其他路径会 `Busy`，必须验证不会让其它 context 饿死/破坏
  stop 证明；需要新 host 测试与 native 复跑。
- 同类思路：把 `validate_for_enter` 等 pre-entry 工作或 `populate_data_page` 的
  `usage_observing` 折成前置 check；但改动面更大。

### C. 不建议/不足的做法

- **只调大 `TASK_SERVICE_EXIT_MARGIN_NS`**：本次 turn 没到 deadline，fault 处理无法
  被提前的 deadline 限制 → 不解决 2.123 ms。只对"EL0 跑满到 deadline"的 turn 有用。
- **只全局调大 `MAX_SLICE_NS`**：会影响 fork-vm/dynamic 的 `too_short` 门；并且
  正常 turn 若真跑满新 deadline，+0.62 ms 级 overhead 仍可能再超（除非同时处理
  margin/overhead 关系）。
- **调 `--timeout`**：无关；这里是 `settle_dispatch` 的 `Error::Budget`，不是 capture
  deadline。

## 7. 确定性测试 idea

1. **预算边界的 Scheduler 单测（deterministic，无墙钟/无 QEMU）**：可加进
   `tests/host/test_signed_worker_dispatch.py` 的既有 actual-scheduler 抽取 harness，或
   `crates/prototype/src/domains/tasks/scheduler.rs` 的 `#[cfg(test)]`。
   - 用 `Scheduler::new()` + `register_group` + `admit(ThreadSpec{cpu:2, allowed_mask:1<<2,
     ...})`；
   - `dispatch_with_window_headroom(2, layout, 41_980_254_624, 2_000_000, 5_000_000)` →
     断言 `Dispatch{ reserved_ns: 2_000_000, window: 419, started_ns: 41_980_254_624,
     stop_at_ns: 42_000_000_000 }`；
   - `settle_dispatch(d, 2_123_172, RunState::Runnable, 41_996_259_936, true)` →
     **`Err(Error::Budget)`**，`stats().overruns == 1`，`stats().quarantine_mask & (1<<2) != 0`；
   - 对照（修复 A）：`maximum_ns = 2_750_000` 的 grant（同参数）→ 同一
     `actual=2_123_172` 结算 `Ok(())`，无 quarantine；边界 `actual == reserved` 通过、
     `reserved+1` 返回 Budget。
   - 这会把 `actual = reserved + 123,172 → Budget` 与 "2.75 ms reserve → Ok" 两个语义
     钉成机器可判定回归，且不依赖 VM/host 时间。
2. **deadline/预算算术 pin**（同一 harness 或新 `tests/host/test_parallel_dispatch_margin.py`）：
   从 `signed_business.rs` 抽 parallel 分支的 `remaining/deadline_ns` 计算：
   对 `reserved=2_000_000, margin=500_000, started/now` 断言
   `deadline_ns − started ≈ reserved − margin`（观测 1,501,608，差 1,608 为 pre-work）；
   并断言 `actual − (reserved − margin) = 623,172 > margin` → 说明 500 µs margin 对
   "EL0 用满 + 本次收尾"不足。该测试应失败于"仅调 timeout"类改动（因为量的是 CPU
   预算，不是 capture deadline）。
3. **可选的下一次原生诊断（给 lane17/06，不改变判定）**：在 `ipc::settlement_failed`
   （origin=1）里，把当前恒为 0 的 3 个词用于**相对 `started` 的 CPU tick 样本**
   （如 `el0_enter_cpu`、`fault_return_cpu`、`drive_return_cpu`），或另加一个并列的
   `V0303_NATIVE_PARALLEL_TURN_SPLIT` 小记录；这样下一次 `ipc_first_stop` 就能把
   2,123,172 直接拆成 pre-entry / EL0 / fault-stop / exit。host 测试可断言 20-word
   `STOP_FIELDS` 严格不变（origin=2 原字段语义不变），拆测只作只读诊断。

## 8. 残余与必须的远端原生重跑

- 本次是**只读诊断**，未改产品代码、未动 timeout/断言；无产品 SHA 提交（本报告单独
  commit 在本 lane `work-v0303-f02-forkvm-retire-20261219`）。
- 任何 A/B 修复落地后，需在 `Native owner executors` 重跑：
  - **必须**：`runtime-epoll`（同 runner 类），验收：
    `run.json.native_observations.ipc_first_stop` 不存在或
    `over_budget=false`；`last_report.state=4`、`exit_code=0`；
    `terminal_failure` 不存在；serial 中无 `V020_SIGNED_RESIDENT_COORD_OVERRUN` /
    `SECURE_DEGRADED`；`settle_dispatch` 的 `stats.overruns` 不再触发 quarantine。
  - **若改的是全局 `MAX_SLICE_NS`/margin**：加跑 `runtime-arena`、`runtime-fork-vm`、
    `runtime-parallel`（共同走 parallel/task-service branch），并复核它们的 `too_short`/
    `reserved` 分布。
  - 建议至少 2 次重复，记录每次 `ipc_first_stop.actual_ns` 与 CPU2 `failure-irq-timing`
    （特别是 `lower_el_samples` / `max_compare_to_ack_ticks`），确认 2.5–2.75 ms reserve
    的余量不是偶然。
- 注意：run 50432094071 的终止 UART 事实仍是 CPU0 `COORD_OVERRUN`（window 419，L17
  报告已证）；本 2 ms dispatch 超支是**并发的独立预算线**，修 L06 的 CPU0 gap 不会消除它，
  反之亦然。两者需要同时收敛后 `runtime-epoll` 才可能 PASS。
