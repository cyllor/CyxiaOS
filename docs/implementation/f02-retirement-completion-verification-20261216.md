# F02-S6 动态进程退场完成核验：并行 RETIRED 发布顺序

基线为 `58448207e3a717a8840534f4f48f69b36a0b0118`（work/f02-l6-retirement）。
本件只做退场完成核验的归因复核与并行发布顺序的有界修复，不改预算、成功判据、
额度或 Recovery 供给；不以 state4、全 CPU stop ACK 或宿主测试冒充原生业务成功。

## 结论

- CI run `49384996488`（dynamic-epoll，tree `50949c33…`，与本地 `7bb6a02` 同源）
  的 `state4/exit125/CPU2 RETIRED 未置位` 属**串行**退场路径：dynamic-epoll 的
  feature 闭包 `v0303-dynamic-channel-trial` 不含 `v0303-group-parallel-trial`
  （见 `kernel/Cargo.toml` feature 依赖与 F02-03 文档"标准 dynamic-sdk 和
  dynamic-epoll 工作流排除 group-parallel"）。该串行发布顺序缺陷已由 F02-03
  提交 `4dbf14fc` 修复（动态快照先于 Linux state4）。
- **具体失败的动态 guard 及其现场操作数仍为 UNKNOWN**：CI 实际 ELF 的 fatal 冷块
  `0xffffffc0404f2a64` 有 96 条显式入边，保存的 LR 只能限定到 `retire` 内的共享
  fatal 调用，不能唯一归因到某一行；软件 stop 读取旧 ELR_EL1，ELR 映射到 WFI 后
  指令，不能当作 fatal 调用点。本件不猜测、不补造调用链。
- **并行 retained-finalizer 路径存在可证的发布顺序缺陷并已修复**：
  `parallel/legacy_retirement.rs::recover_retirement` 的 `WORKER_RETURNED` 分支原先
  先调 `runtime_legacy_publish_retirement()`（发布 child terminal、native state4、
  application retirement 观测、drain phase=Published），后调
  `finish_linux_retirement()`（其中 `dynamic_retirement_snapshot` 才核验动态责任）。
  即终态先于动态责任核验发布。现已重排为先核验动态责任与 Linux 义务、再发布终态。

## 归因边界：已证 / UNKNOWN

### 已证（绑定 CI 原件与当前源码）

| 事实 | 证据 |
| --- | --- |
| CI 串口到 BUSINESS_READY，首条 resident-fence 为 Coordination，增量 3,617 ns | ci-analysis/review.md、coordination-replay.md |
| 末窗 kernel Coordination 1,997,617 + 3,617 = 2,001,234 ns，超 2 ms 门 1,234 ns，crossed=false | coordination-replay.json |
| CPU0 fence 在先，CPU3/CPU2/CPU1 loop_epoch CLOSED 在后，随后 PANIC_STOP | review.json ordered_observations |
| Linux report state=4/task_id=258/gen=1/exit=125/syscalls=0/faults=0/pending_resumes=0/vm_live_pages=0 | review.json last_linux_report |
| dynamic report phase=1/pending=1/read_calls=0/map_calls=0/first_pc=loader_entry=app_entry=0/live_fds=3 | review.json dynamic_report |
| retired_mask=2（CPU1 已置位，CPU2 RETIRED 未置位） | review.json |
| fatal reason=0x53420001=BUSINESS_FAULT，kind16=SOFTWARE_STOP_KIND；共享 fatal 冷块 96 显式入边 | review.json terminal_symbolization、fatal-block-incoming.txt |
| CI era `finish_linux_retirement` 先 `linux.finish_retirement`（state4 @0x…3568）后动态检查，成功才发布 dynamic phase4/255（@0x…37d8）再 RETIRED | retire-disassembly.txt、7bb6a02 源码 |
| dynamic-epoll feature 闭包不含 group-parallel → 串行路径 | kernel/Cargo.toml、F02-03 文档 |
| F02-03 `4dbf14fc` 已把串行 `dynamic_retirement_snapshot` 置于 Linux state4 之前，并在串行 `retire()` 首个清理动作前加预检 | git show 4dbf14fc |

### UNKNOWN（不猜测、不伪造）

- 具体失败的动态退场 guard 与其现场操作数：共享 fatal 冷块 96 入边无法唯一归因；
  128 B 原始栈不是完整 backtrace，未解释数据不补造调用链。
- CPU0 Coordination 总消耗的 PMU/时序起源；末段 3,617 ns 小增量叠加将满账目，
  不能证明 CPU0 fence 必然导致 CPU2 退场故障。
- 串口 lost=1/corrupt=64，不能用缺失普通文本否定某个内核动作。
- 不能以 state4 或全 CPU stop ACK（expected=confirmed=15）宣称业务成功；
  零 syscall/fault/request 不建立实际 EL0 动态业务执行成功。

## 并行发布顺序缺陷与修复

并行（group-parallel + dynamic-runtime，非 arena）退场由 CPU0 的独立付费
Recovery 供给驱动 `recover_retirement`，状态机
`OPEN→REQUESTED→DRAINED→SETTLED→WORKER_RETURNED→PUBLISHING→PUBLISHED`。
物理 drain 的 `Dynamic` 相（`dynamic_finalizer_step`）通常在到达 `Done`
前把动态责任兑现到 stage=9；`WORKER_RETURNED` 发布转合再复核。因此本缺陷是
**发布顺序/核验边界**问题：即便正常 drain 已兑现动态责任，发布转合本身仍须
"先核验、后存储"，与 F02-03 串行修复同一原则；不能依赖上游 drain 的兑现作为
终态存储的唯一保证。

缺陷：`WORKER_RETURNED` 分支原顺序为

```rust
group.runtime_legacy_publish_retirement();  // 先发布 child terminal / native state4 / application retirement / phase=Published
group.finish_linux_retirement();            // 后做 dynamic_retirement_snapshot 动态责任核验
```

`runtime_legacy_publish_retirement` 在 `if group` 下发布 `report(2,4)`（native
state4）、child terminal receipt 与 `publish_application_retirement(2)`，这些终态
存储发生在 `finish_linux_retirement` 的动态责任核验**之前**。一旦动态责任未兑现，
终态已被发布而 RETIRED 未置位——与 CI 的 state4/RETIRED-clear 同类。

修复（仅重排本 lane 拥有的调用点，`parallel/legacy_retirement.rs`）：

```rust
group.finish_linux_retirement();            // 先核验动态快照+Linux 注册/VM，发布 state4 与 dynamic phase
group.runtime_legacy_publish_retirement();  // 兑现后才发布 child terminal / native report / application retirement
```

- 动态责任未兑现时 `dynamic_retirement_snapshot` fail-stop（0x5344/0x5346），
  终态与 RETIRED 均不发布；保留原请求键/owner/receipt，不释放未证停止的资源。
- 独立 Recovery 供给、paid turn 数与预算不变；`PUBLISHING` 不可重试语义不变。
- child-only（`CHILD_STATE==SETTLED`）分支只发布 child terminal、不发布 group
  state4，无此顺序问题，未改动。
- `runtime_legacy_publish_retirement`/`runtime_legacy_effects_retired` 属 L4
  （native_runtime/），本件未编辑，仅重排其调用点。

## 宿主测试与负控

新增 `tests/host/test_native_parallel_retirement_publication.py` 与
`native_parallel_retirement_publication_harness.rs.in`：从生产源码原样抽取
`WORKER_RETURNED` 发布序列、`dynamic_retirement_snapshot`、
`dynamic_finish_retirement`、`finish_linux_retirement`、`linux.finish_retirement`、
`runtime_legacy_publish_retirement`，VM/FILE/scheduler 为宿主 seam。

- 正例：动态责任兑现（stage=9、exit 记录、FILE 排空）后发布终态；未兑现
  （phase1/pending 类）或 FILE custody 未清时 fail-stop 且不发布任何终态。
- 负控：`reversed` 变异把两个终态调用顺序颠倒，未兑现即发布终态必须被拒绝
  （测试返回 101）。

### 实际运行结果（本树，外置 target）

`tests.host.test_native_parallel_retirement_publication`：**2 个 Python 方法 OK**。
正例内 harness **3 passed / 0 failed / 0 ignored**
（`fulfilled_dynamic_responsibility_publishes_terminal`、
`unfulfilled_dynamic_responsibility_must_not_publish_terminal`、
`live_file_custody_blocks_terminal_publication`）。
负控 `reversed` 按预期 **returncode 101**，stderr 含
"no terminal state may be published"，即"未兑现即发布终态"被拒绝。
包装方法、harness 正例与负控不重复相加。

串行回归 `tests.host.test_native_dynamic_exit_boundary`：**5 个 Python 方法 OK**。
正例 harness **18 passed / 0 failed / 0 ignored**；4 个原有变异控制
（inline / repeat_thread / early_exit / replace_code）均按预期 **returncode 101**。
其中 inline 负控首跑因 Gatekeeper 假性超时 ERROR，重签后复跑通过，属环境性、
非行为回归。本件改动仅在 `parallel/legacy_retirement.rs` 调用点，串行测试抽取的
`dynamic_runtime.rs`/`task_services.rs`/`linux_process.rs` 方法体未改动。
两个宿主测试合计 7 个 Python 方法（2+5），未与 harness 内方法重复相加。

## 验证命令与结果

```bash
export RUSTC="$(command -v rustc)" PYTHONPATH=tools:tests/host:.
python3 -B -m unittest -v tests.host.test_native_parallel_retirement_publication
python3 -B -m unittest -v tests.host.test_native_dynamic_exit_boundary   # 串行回归
cargo fmt --all -- --check
```

- `cargo fmt --all -- --check`：**exit 0**。
- 并行+动态配置编译核对：**exit 0**，`Finished release profile … in 52.42s`
  （75 条为既有警告，非本改动引入）。签名启动目录夹具取自
  `f02-03-retained-finalizer-20261214/compile-inputs.tar.xz` 的
  `compile-inputs/dynamic`，控制面 off：

```bash
CYXIA_STARTUP_CATALOG_DIR=<compile-inputs/dynamic> CYXIA_CONTROL_PLANE=off \
cargo check --locked --offline --release -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat \
  --features v0303-dynamic-channel-trial,v0303-group-parallel-trial
```

### 本机构建环境说明（非生产改动）

- 指定缓存卷 `/Volumes/CyxiaOS-v0303-Cache` 由 VirtualHost 上的
  `CargoCache.sparsebundle` 支撑，随机 I/O 极慢（实测 KB/s 级），build-script
  长时间阻塞；本 lane 将 `target` 符号链接改指向 MacData 外置卷
  `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/lane-6-target`（仍为外置、非系统盘，
  `git cyx-run` 校验通过），未回退主目录/系统 tmp/工作区实体 target。
- 本机 macOS quarantine/Gatekeeper 会拦截外置卷上新链接的未签名二进制
  （build-script、宿主测试二进制），表现为假性超时/挂起。以
  `xattr -c` + `codesign -f -s -` 重签 build-script 与测试二进制后恢复；
  两个宿主测试的 `execute()` 加入了该重签步骤（宿主环境适配，不改生产语义）。
- `cyxia-posix` 顶层 rlib 与 deps 哈希产物一度非硬链接导致
  `native_runtime_file_support.library()` 的唯一性校验失败，重建硬链接后恢复。

## 未尽

- 具体 CI 动态 guard 仍 UNKNOWN；原生 guest 取证交 L7/L9，本件不运行新 Guest。
- 串行强制退出后的独立付费恢复仍待接入，E02-01 未关闭（沿用 F02-03 边界）。
- 本件不宣称动态 epoll 原生 PASS；旧失败原件保留。
