# V0.4.0 F04.CompletionPoll / F04.CancelWait — 第15轮 owner decision packet（2026-12-26）

## Owner 裁决（2026-12-26，第16轮）

> 本段为当前状态；下文第15轮 §4 的“本轮无签字”与 Q1–Q4 推荐原文保留为当时快照。依据
> `v040-owner-decisions-20261226.md` D2（C4）；完整汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

- **Q1=确认**：确认 §2/§2.4——现有 19 个 syscall、现有 flags 与现有 0x50 子协议均不能
  合法沿用；`F04.CompletionPoll`（R2-ICD-016）与 `F04.CancelWait`（R2-ICD-017）保持
  `Proposed / UNBOUND`。
- **Q2=暂缓**：本轮不选 C1/C2/C3；不新增 syscall 号、不改 0x31 flags、不扩 0x50 子协议，
  也不预占空号。
- **Q3=G1/F04 owner 冻结**：新合同的 EL0 `wait_ref`/`wait_generation`/poll cursor、
  `outcome`、CancelWait `reason` 枚举及授权/容量/分页等语义，由 F04 owner 随 G1 一起冻结。
- **Q4=是**：F02 ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 的真实 owner
  握手与证据，是这两行从 `UNBOUND` 改为任何实现状态的前置；之后才再选 C1/C2/C3。

此裁决**不改变** ledger 行（两行仍 UNBOUND / NOT_RUN）、`verification_matrix` 527 行
`NOT_RUN`、设计 `Proposed`、`runtime_status=NOT_RUN`、`formal_verdict=false`。

---

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
  沿用已有未提交改动，本轮未 revert / commit。
- 设计仍 `Proposed` / `runtime_status=NOT_RUN` / `formal_verdict=false`；未提升任何 gate。
- 问题：第14轮闭合审计 R-06 指出 F04.CompletionPoll（R2-ICD-016）与 F04.CancelWait
  （R2-ICD-017）仍 `UNBOUND`、无 ABI/枚举入口，只有 host 候选
  `WaitModel::poll`（`crates/kernel-core/src/security/ipc_wait_v040.rs:651`）/
  `WaitModel::cancel`（`:510`）。本轮调查现有 19 个 syscall 与现有 flags 能否合法承接。

## 0. 结论

**不能合法接。** 现有 19 个原生 syscall、其现有 flag 位和现有 0x50 子协议中，没有
一条能在不改变既有语义的前提下承接 F04.CompletionPoll 或 F04.CancelWait：
没有已冻结的完成事实分页/游标输出，也没有用户可见的 wait generation 或取消原因
合同。两者继续保持 `Proposed / UNBOUND`；本轮**没有新增 syscall 号、flag、ABI、生产
入口或绑定台账变更**，也没有 `BOUND` / PASS 声明。

## 1. 当前状态（本轮开始时的树）

| 接口 | interface_catalog | implementation ledger | candidate coverage |
|---|---|---|---|
| F04.CompletionPoll | `docs/design/v0.4/r7.10/interface_catalog.csv:17`：`Proposed / UNBOUND`、`implementation_symbol=UNBOUND` | `docs/implementation/r710_implementation_binding.csv:17`：`UNBOUND`、`NOT_RUN` | `docs/implementation/r710_candidate_coverage.csv:17`：`CANDIDATE_UNBOUND`，`WaitModel::poll;CompletionPoll`，notes `no producer/ABI wiring` |
| F04.CancelWait | `interface_catalog.csv:18`：`Proposed / UNBOUND`、`implementation_symbol=UNBOUND` | `r710_implementation_binding.csv:18`：`UNBOUND`、`NOT_RUN` | `r710_candidate_coverage.csv:18`：`CANDIDATE_UNBOUND`，`WaitModel::cancel;CancelWaitResult`，notes 同上 |

相邻的 `F04.WaitEnroll`（`:16`）与 `F04.ResultAck`（`:19`）已有窄 `BOUND`
（`Objects::receive`，且 verification 仍 `NOT_RUN`）；它们不覆盖 poll/cancel，
不能被借用来声称本次两个接口。

## 2. 为什么不能复用现有合同

### 2.1 ABI 闭包确实是 19 项

- `crates/kernel-core/src/security/syscall.rs:9-29` 的 `Syscall` 枚举只有 19 个
  变体；`:30-54` 的 `decode_syscall` 只接受这 19 个号，未命中一律
  `Error::Invalid`。
- 设计 `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md:221` 明确：保留 19 个既有
  原生 syscall，新增调用号与结构需独立 G1 登记。
- 新增 host guard
  `crates/kernel-core/tests/v040_f04_poll_cancel_contract.rs:22`
  扫描 `0..=0xffff` 的 `decode_syscall`，确认恰好仍为 19 个已登记号（含
  `0x33`/`0x34` 等空缺均被拒绝）。它不是运行证据，只是防止“顺手占空号”的源级闸。

### 2.2 现有 flags 没有空位

| 入口 | 已冻结 flags 语义 | 证据 |
|---|---|---|
| `0x20 vm_reserve` | 仅 args[2] bit0；其余 0 | `syscall_v3.rs:223-229` |
| `0x21 map_owned_pages` | args[3] 仅 `1` 或 `2` | `syscall_v3.rs:230-237` |
| `0x30 ipc_send` | args[5] 仅 bit0（非阻塞）；其余 0 | `syscall_v3.rs:246-253`；设计 v0.30.3 F04:63 |
| `0x31 ipc_recv` | args[4] 仅 bit0（非阻塞）/bit1（ACK）；其余 0 | `syscall_v3.rs:254-265`；设计 v0.30.3 F04:64 |
| `0x32 svc_submitv` | 头/项 flags=0；op 仅白名单，不是扩展枚举通道 | 设计 v0.30.3 F04:78,126,301 |

`0x31` 的 `flags=2` 是专用 ACK 形状：preflight 同时要求 `x1==x2==x3==0`
（`syscall_v3.rs:258-259`），`Objects::receive` 也只在 `args[4] == 2` 时进入 ACK
分支（`kernel/src/arch/aarch64/production/signed_syscalls.rs:317-341`）。它不能
藏额外的 poll/cancel 位；其 native 语义是确认 DONE 后清接收槽、释放完成
credit、推进 retired（`ipc_receive_v3.rs:453-479`），而 F04.CancelWait 明确
“不代业务撤回，保留迟到结果”（`F04_ABI_IPC.md:28`）。`flags=0` 是阻塞重试，
`flags=1` 是非阻塞接收，都会消费消息/槽，不是只读的完成事实分页。

新增 `0x30`/`0x31` 位会直接改变已冻结 wire 语义；当前 `decode_v3` 会先拒绝
这类输入（`cargo test ... v040_ipc_blocking` 原有断言也覆盖 flags=3/4）。
新 guard `v040_f04_poll_cancel_contract.rs:36` 枚举 `0x30`/`0x31` 的
`0..=0xffff` flag 值：这两个入口只有 flags 0/1 可通过接收/发送参数形状，`0x31`
只有专用 ACK 形状 `x4==2` 可另通过。因此“拿一个未定义位当 poll/cancel flag”
在本树会被 preflight 拒绝，也不能作为 default-off candidate 悄悄启用。

### 2.3 等待身份尚未暴露给 EL0，无法构成合同

- `WaitModel::poll`（`ipc_wait_v040.rs:651`）的输入是
  `endpoint_generation, cursor, max_count`，返回 `CompletionPoll`；输出项
  `Completion` 含 `endpoint_generation/completion_seq/outcome/order/acked/
  released_wait`（`:107-114`）。`WaitModel::cancel`（`:510`）的输入是
  `wait_ref, wait_generation`，输出 `CancelWaitResult`。
- native bridge 自己 mint `wait_ref`（`ipc_wait_bridge_v040.rs:213-236`），
  `wait_generation` 只在 `WaitModel`/`RecvWait` 内部。`signed_syscalls.rs:373-383`
  只检查 `wait.state == Enrolled` 后返回内部 `BLOCKED`，从未把
  wait_ref、wait_generation、outcome、order、cursor 等写回 EL0。
- 现有 0x31 唯一可用的身份是 `recv_seq`（`signed_syscalls.rs:351-356`）；
  它既是 native 接收序号，又被候选桥用作 `expected_completion_seq`，但**不是**
  `wait_generation`，也不是 `CompletionPoll` 的 cursor。没有输入字段可以
  合法表达“cancel 第 N 代 wait”或“从 cursor 之后列完成事实”。
- `RecvWaitBridge::cancel`（`ipc_wait_bridge_v040.rs:318-325`）只有 host 包装，
  catalog signed 路径没有调用；`signed_syscalls.rs` 也没有 `.poll(` / `.cancel(`。
  guard `v040_f04_poll_cancel_contract.rs:67` 直接读
  `signed_syscalls.rs` 断言这一点。`WaitModel` 仍是调用者串行化的纯模型，
  无 F02 park/notify、F09 deadline timer、F12 completion 真握手、通知 latch 或
  memory-order 证明（文件头 `ipc_wait_v040.rs:33-39` 自述）。

### 2.4 逐入口排查（19 项全部覆盖）

| 入口 | 现有语义 | 不能等价承接的原因 |
|---|---|---|
| `0x01/0x02/0x04/0x10/0x11/0x20–0x22` | exit/yield/clock/spawn/task_query/VM | 与等待完成事实无关 |
| `0x03 sleep_until`、`0x13 task_join` | 绝对期限等待 / join 等待 | 没有 wait_ref/wait_generation，也没有可取消的等待终态；join 超时不销毁任务 |
| `0x12 cap_revoke` | 能力撤销 | 不是单次等待取消，也不返回 `wait_terminal`；不能把等待取消等同权限撤销 |
| `0x30 ipc_send` | 发送，bit0 非阻塞 | 发送/背压语义，不产生或查询 completion fact |
| `0x31 flags=0/1` | 阻塞重试 / 非阻塞接收 | 会复制并消费保留槽；无 cursor、max_count、分页、无只读查询；`recv_seq` ≠ wait_generation |
| `0x31 flags=2` | 仅 DONE 后的 ACK | 要求 DONE；清槽、退 credit、推进 retired；CancelWait 必须保留迟到结果，二者冲突 |
| `0x32 svc_submitv` | 旧向量 v2，op 仅 FILE_STAT_BY_CAP/TASK_QUERY_BY_CAP，flags=0 | 关闭白名单；新增枚举/分页必须走独立登记协议（F04 v0.30.3:126） |
| `0x40 read_snapshot` | SnapshotReply v3 固定字段 16..27，头 flags=0 | 没有 wait/completion 字段；不能复用旧 v3 字段改义（F04 v0.30.3:66,80） |
| `0x41/0x42/0x43` | plan 提交/查询/执行回执 | 0x42 只按 PlanKey 查 PlanQueryReply，与 F04 等待无关 |
| `0x50 service_call` | 按登记端点的子协议分发 | 既有冻结子协议只有 FILE_SERVICE/FILE_AUTH/CONTROL_DECISION_REGISTER/SIGN_HANDSHAKE/NET_ECHO 及 ControlRPC v1 ops 1–12；没有 wait poll/cancel；旧 op/保留字节不得改义（F04 v0.30.3:82；`control_rpc_v1.rs:37-84`） |

另外，Linux 的 epoll/futex 属于独立兼容 ABI，且 F04 明说一次 waiter 与 epoll
长期订阅分开（`F04_ABI_IPC.md:33,79`）：它既不在 19 个原生 syscall 内，也不
提供本模型所需的 wait generation 单终态。不能拿它绕过原生 ABI 闭包。

## 3. 给 owner 的候选变更（均未实现、未分配号）

> 下表所有 flag 位/调用号都只是待裁的**候选名字**，不是已登记值。本文不预占
> 任何未登记调用号（例如空缺的 0x33 等仍是 `Invalid`），也不把候选位写进
> `syscall_v3.rs` 的任何可构建路径。

| 候选 | 变更与语义 | 冲突 / 前提 |
|---|---|---|
| **C1：新增 wait syscall**（最直接的语义对应） | 新增一或两个登记号，分别表达 CompletionPoll（授权队列 + cursor + max_count/max_ns → 有界完成事实数组 + next cursor）与 CancelWait（wait_ref + wait_generation + reason → 该代唯一 terminal） | 需要 G1 登记新调用号、参数/输出结构、错误映射、容量与权限；`F04_ABI_IPC.md:221`；本轮的“不新增 syscall 号/ABI”不允许我们自行落号。还需先暴露 wait generation 并修 F02/F09/F12 握手 |
| **C2：给 0x31 新增 flags 位** | 候选：新增一个 CompletionPoll 位和一个 CancelWait 位；可保留既有 `ipc_recv` 的 endpoint/recv_seq 语义 | 与已冻结“bit0 非阻塞、bit1 ACK、其余 0”直接冲突；现有 6 个 reg 无 cursor/max_count/max_ns/输出数组/wait_generation 的字段，ACK 形状还要求 x1–x3=0；preflight 现在会拒绝。会改写旧入口语义，仍等于 ABI 变更，需要 G1 + owner 明确重签 F04:64 与接收状态机 |
| **C3：给 0x50 新增 wait 子协议/端点** | 不新增 syscall 号；以现有 service_call 按一个登记端点 + 静态 op + 有界 schema 承载 poll/cancel，把输入输出当受保护副本校验 | 现有子协议列表没有 wait owner 端点或 wait poll/cancel op；ControlRPC 的 op1–12 是各角色控制面语义，不能重解释；新增端点 capability、opcode、schema、权限矩阵、容量/credit 必须由 F04/F11/G1 登记（F04 v0.30.3:82）|
| **C4：保持 UNBOUND（本轮建议）** | 不新增入口；保留 `WaitModel::poll/cancel` 为 `CANDIDATE_UNBOUND`，等 owner 裁定 | 无数值/安全风险最低；仍不能宣称 F04.CompletionPoll/CancelWait 绑定或验证 |

不建议再把上述操作压到 `sleep_until`、`task_join`、`cap_revoke`、`query_plan`
或 0x32 的新 op 上：§2.4 已说明它们或没有字段、或语义相反；其中 0x32 的枚举
扩展还被“独立分页协议登记”条款禁止。

## 4. 请 owner 裁定（本轮无签字，不改变任何行）

1. 确认 §2/§2.4 的结论：现有 19 个 syscall、现有 flags 和现有 0x50 子协议都
   不能沿用；本轮把 CompletionPoll/CancelWait 保持 `Proposed / UNBOUND`。
2. 若后续要补入口，选 C1（新 syscall）、C2（0x31 新增 flags 位）还是 C3
   （0x50 新子协议/端点）；由谁在 02/F04 的 G1 登记表中冻结号/位、参数与输出
   布局、错误映射、权限和容量。决定前不得实现其中任何一条。
3. 新合同必须回答：EL0 如何命名 `wait_ref`、`wait_generation` 与 poll 的
   cursor？谁 mint / 校验这些身份？`outcome` 是否保持 opaque u64？CancelWait
   的 `reason` 枚举是什么？poll 的“已授权队列”由哪个 cap/对象代际授权，
   max_count/max_ns 上限及满表/分页/EFAULT 语义是什么？
4. 是否把 F02 ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 的真实
   owner 握手和证据，设为这两行从 `UNBOUND` 改成任何实现状态的前置？当前
   `WaitModel` 只是顺序模型，host 测试不构成并发/内存序或运行证据。

建议回复：Q1=确认（维持 UNBOUND）；Q2=暂缓、不在第15轮扩 ABI；Q3=由 F04 owner
随 G1 一起冻结；Q4=是（先依赖握手，后 ABI）。

## 5. 本轮改动

- 新增 `crates/kernel-core/tests/v040_f04_poll_cancel_contract.rs`（3 个 host guard）：
  19 项 syscall 闭包、0x30/0x31 flags 无空位、signed path 无 poll/cancel 调用。
- `crates/kernel-core/tests/v040_ipc_wait.rs`：新增
  `every_completion_cancel_timeout_order_keeps_one_terminal_and_the_late_fact`
  （完成/取消/到期三者的 6 种顺序）；每个顺序验证单终态、晚到 completion 事实
  保留、poll 幂等且无副作用、取消失败不覆盖已完成终态、超时/取消不占 seq。
- 新增本文件。
- **未改** `ipc_wait_v040.rs` / `ipc_wait_bridge_v040.rs` 生产代码、
  `signed_syscalls.rs`、`docs/design/**`、interface catalog、ledger、manifest、
  r710 dependency manifest、syscall 号/flag。`ipc_wait_v040.rs` 的旧注释仍说
  “no production caller”，本轮为了不改变已记 sha 的 BOUND 依赖，未改该注释；
  它仍是注释漂移，不是行为问题。

## 6. 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0，`git cyx-run`）

| 命令 | exit | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --test v040_ipc_blocking --locked --offline` | 0 | 20+12+4+6 = **42 passed**（`v040_ipc_wait` 19→20） |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_f04_poll_cancel_contract --locked --offline` | 0 | **3 passed** |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | **1032 passed** |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `rustfmt --edition 2024 --check`（3 个改/新增 Rust 文件） | 0 | 通过 |
| `git diff --check` | 0 | 无输出；另对新文件做了 rustfmt/空白检查 |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；coverage=89/89、tests_files=33 不变 |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | 静态检查通过 |
| `python3 -B tools/verify_r710_implementation_binding.py` | **1** | `STATIC_BINDING_GUARD_FAIL`；仅 `R2-ICD-015/018` 的依赖 `kernel/Cargo.toml` sha256 不匹配（manifest 期望 `772fa3a2…`，当前树 `5298370f…`）。本轮未改该文件；计数仍 `bound=2 / unbound=87 / dependency_entries=12`，verification 仍 `NOT_RUN`、formal false。这是本次工作树中的并发/未纳入本轮写集的依赖哈希不一致，需由 lead 在最终树重算确认；不能把它读成完成或 PASS。 |

未运行：QEMU / EL0 / AArch64 native 运行、完整 workspace cargo、任何正式 gate；
`verification_matrix` 的 NOT_RUN 未改变。上述 host 测试只覆盖顺序模型的回归与
源级不变量，不是并发协议或运行证据。
