# CyxiaOS V0.30.3 F02 缺口回归清单（G1–G8）

- 基线提交：`a58d48a1d9a3de0e92074f1e567804df4a60a16d`（`a58d48a1`）
- 分支：`work/v0303-f02-gap-evidence-20261219`
- 日期：2026-12-19
- 范围：F02 CPU 调度与进程管理（联动 F09/F11/F12/F13/F14/F15）
- 性质：**静态防漂移清单与回归入口，不是缺口已修复的证据**

本文件把 2026-12-19 对基线 `a58d48a1` 的 F02 缺口复核 G1–G8 固化为可复现入口：
当前证据、状态、关闭条件，以及一个只读静态工具
[`tools/check_f02_gap_regressions.py`](../../tools/check_f02_gap_regressions.py)
和对应测试
[`tests/host/test_f02_gap_regressions.py`](../../tests/host/test_f02_gap_regressions.py)。
12 月 19 日的初版只新增上述三个文件。12 月 20 日的代码、工作流及运行结果见[任务 1–5 联合验证](f02-g3-g8-20261220.md)。

后续的 [G4 与 G6 六项诊断](f02-diag-six-20261220.md)记录 F04、F15 默认开启 Linux 兼容后的变更。下文保留原始基线和正式关闭条件。新扫描对分层实现同时核对 VM 枚举、进程分类、授权顺序、处理函数与拒绝分支。实时入口拆分后还检查生产模块、准入、结算和签名目录选择。删除实现或仅移动自测代码不能通过这些检查。

> **不要把本工具当成问题已修复的证据。** `STATIC_CLEAR` 只表示没有命中列出的旧模式；
> 它不能替代原生 QEMU、目标硬件、GitHub Actions 或独立复核证据。G1–G8 的关闭必须按
> 本文件逐项“关闭条件”提供证据，并由独立复核确认。基线 `a58d48a1` 上 **G1–G8 全部 OPEN**。

## 1. 判定口径

工具只做标准库静态扫描（不执行 cargo、不访问网络、不写被扫描目录），输入是当前工作树的
源码、`Cargo.toml` 特性表、F02 设计册锚点、已提交的 CI 读回账本及 G5 专项回执（如有）。
仓库根默认取**脚本所在目录的父目录**（`Path(__file__).resolve().parent.parent`），因此从任意
当前工作目录运行都扫描同一棵树；`--root PATH` 可显式覆盖（测试使用合成 fixture 时使用）。

三种结果：

| 状态 | 含义 | `--strict` 行为 |
| --- | --- | --- |
| `OPEN` | 至少一条静态规则命中旧模式，或 G5 缺少有效的绿色关闭回执；`checks[].status == "open"` | 非零退出（1） |
| `UNVERIFIED` | 扫描输入缺失/无法解析（例如文件或 `Cargo.toml` 缺失），不能判定为已清；`checks[].status == "unverified"` | 非零退出（1） |
| `STATIC_CLEAR` | 该缺口全部规则未命中，且对应设计锚点存在；`checks[].status == "clear"` | 仍须按“关闭条件”提交原生证据后才可宣告关闭 |

- **普通报告模式**（无 `--strict`）：成功扫描即退出 0，即使缺口仍存在。
- **`--strict` 模式**：任一缺口为 `OPEN`/`UNVERIFIED`，或任一设计锚点缺失时退出 1；全部 `STATIC_CLEAR`
  且 8/8 设计锚点存在时才退出 0。非法 `--root` 等入口错误退出 2。
- `--json` 输出机器可读报告（schema：`cyxiaos.f02-gap-regressions.v1`），包含
  `summary`、`gaps[].checks[].status/evidence` 与 `design_anchors[]`；默认是文本报告，`--verbose`
  会在文本中同时列出 `clear` 的规则。
- 设计锚点：每个缺口从
  [F02 设计册](../design/v0.30.3/分册/F02_CPU调度与进程管理.md)
  取一句原文短语；若设计册删掉该要求，工具会报锚点缺失并使 `--strict` 失败，防止通过删设计要求
  “消除”缺口。

### 1.1 命令

```bash
# 在要检查的版本工作树内执行
cd "$(git rev-parse --show-toplevel)"

# 普通报告：文本，退出 0
python3 -B tools/check_f02_gap_regressions.py

# 机器可读 JSON，退出 0（报告模式）
python3 -B tools/check_f02_gap_regressions.py --json

# 缺口仍存在时非零；全清才 0
python3 -B tools/check_f02_gap_regressions.py --strict

# 宿主回归测试（12 月 19 日基线 18 项，12 月 20 日工作树 21 项）
python3 -B -m unittest tests.host.test_f02_gap_regressions
```

### 1.2 基线 `a58d48a1` 复现结果（2026-12-19）

- 普通报告：退出 **0**；`SUMMARY: gaps OPEN=8 UNVERIFIED=0 STATIC_CLEAR=0; checks OPEN=27 CLEAR=0 UNVERIFIED=0; anchors missing=0`。
- `--strict`：退出 **1**（8 个缺口仍为 `OPEN`，27/27 条规则命中）。
- 测试：`Ran 18 tests ... OK`（覆盖 27 条检测、逐缺口合成修复、全部修复后 `--strict` 0、
  设计锚点缺失、缺失输入、G5 回执复用失败 run id 等反例）。
- 该结果只说明**旧模式仍存在、防漂移入口有效**；不是“缺口关闭”的反面或正面验收结论。
  工具在基线以后合入真实修复时应重新运行，届时 `STATIC_CLEAR` 仍必须搭配原生证据和独立复核。

## 2. 总览

| ID | 级别 | 缺口主题 | 基线状态 | 规则数 | 规则 ID 前缀 |
| --- | --- | --- | --- | --- | --- |
| G1 | 阻断 | 默认签名生产仍是固定控制/业务核，统一 CPU 池未落地 | **OPEN** | 5 | `g1.*` |
| G2 | 阻断 | CPU 预算与容量仍硬编码每核旧参考值，未成为 Profile 驱动的跨核聚合账 | **OPEN** | 6 | `g2.*` |
| G3 | 高 | 独立完成/恢复供给只在模型层，原生调用者缺失且与 RT 互斥 | **OPEN** | 2 | `g3.*` |
| G4 | 高 | Linux 进程/线程/派生语义只在实验特性中局部存在，默认生产未接入 | **OPEN** | 4 | `g4.*` |
| G5 | 高 | 动态原生进程退出/资源退休在实际 CI 中仍失败，生命周期可靠性未闭合 | **OPEN** | 2 | `g5.*` |
| G6 | 高/阶段性 | RT_STRICT 仅自测门控且无受保护生产准入/原生调用路径 | **OPEN** | 3 | `g6.*` |
| G7 | 中 | 迁移、热插拔、DRAINING、稀疏/大规模拓扑未接入默认生产 | **OPEN** | 2 | `g7.*` |
| G8 | 中 | D02 策略侧未接入签名控制，D01 仅单组小闭环 | **OPEN** | 3 | `g8.*` |

合计 27 条静态规则；基线 27/27 命中（`open`），`unverified` 为 0，设计锚点 8/8 存在。

---

## 3. G1–G8 明细

### G1【阻断】默认签名生产仍是固定控制/业务核，统一 CPU 池未落地

**基线状态**：`OPEN`（5/5 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[统一 CPU 调度与逻辑保护域](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L68-L70)
要求 `A = online ∩ healthy ∩ admitted`，CPU ID 是不透明定位标识、不要求连续或从 0 开始，
**“不存在控制核集合 C 或业务核集合 B”**，CPU0 引导结束后按普通合格 CPU 调度；F02 §8.1
反馈/验收要求 CPU0 及其他合格 CPU 均可运行业务、合法角色可迁移。

**当前证据（a58d48a1）**：

- [signed_business.rs:305](../../kernel/src/arch/aarch64/production/signed_business.rs#L305)
  定义 `pub(super) const BUSINESS_CORES: usize = 3;`；业务上下文/根页表/调度记录数组、
  `1..=BUSINESS_CORES` 槽位边界与 `slot == 0` 控制边界见同文件 `:93,97,167,992`（另见 `:1288,1375,1392,1459`）。
- [cpu0_v0199.rs:27-31](../../crates/kernel-core/src/control_plane/cpu0_v0199.rs#L27-L31)
  仍定义 `ONLINE=0b1111`、`CONTROL_CPU=0`、`CONTROL_MASK=0b0001`、`BUSINESS_MASK=0b1110`、
  `ALL_BUSINESS_COUNT=3`；`:42-44` 的 `fixed_masks` 校验固定四核；`:48-61` 的 `permits_business`
  以 `cpu == 0` 拒绝 CPU0 业务。文件头 `:9-19` 注释自述默认签名入口尚未改写为 CPU0 业务/迁移/1/2/4 CPU 统一放置。
- [process.rs:88-101](../../crates/kernel-core/src/security/process.rs#L88-L101)
  `authorize_business_core` 中 `if cpu == 0 { return Err(Error::Unauthorized); }` 仍直接拒绝 CPU0 普通业务。
- 固定角色 CPU：`network_worker.rs:23` `CPU=1`；
  [task_services.rs:92](../../kernel/src/arch/aarch64/production/signed_business/task_services.rs#L92) `GROUP_CPU=2`；
  [execution_bridge.rs:15](../../kernel/src/arch/aarch64/production/signed_business/file_owner/execution_bridge.rs#L15) `RUNTIME_CPU=GROUP_CPU`。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g1.signed_business_cores_fixed` | `signed_business.rs` 存在 `const BUSINESS_CORES: usize = N;` |
| `g1.fixed_control_business_masks` | `cpu0_v0199.rs` 仍定义 `ONLINE`/`CONTROL_CPU`/`CONTROL_MASK`/`BUSINESS_MASK`/`ALL_BUSINESS_COUNT` 常量 |
| `g1.cpu0_business_rejected` | `authorize_business_core` 函数体出现 `cpu == 0` 拒绝 |
| `g1.cpu0_guard_in_permits_business` | `permits_business` 函数体出现 `cpu == 0` 拒绝 |
| `g1.fixed_role_cpus` | `network_worker::CPU`、`GROUP_CPU`、`RUNTIME_CPU` 任一固定常量仍存在 |

**关闭条件**：新的原生组合删除控制/业务核掩码及其授权入口，把可调度集合变成
`A = online ∩ healthy ∩ admitted` 再叠加 affinity/ISA 特性/partition；普通签名任务、文件、网络、
控制角色都可在 CPU0 及其他合格 CPU 实际派发；至少覆盖单 CPU、多核、稀疏/非零启动 CPU、CPU0 业务
与角色迁移的原生 QEMU/目标硬件证据。**仅模型测试、仅新增统一 CPU 类型、改名或改常量数字都不算关闭**
（若统一 CPU 资格候选未改写默认 signed 生产路径，本组规则仍保持 `OPEN`）。

---

### G2【阻断】CPU 预算与容量仍硬编码每核旧参考值，未成为 Profile 驱动的跨核聚合账

**基线状态**：`OPEN`（6/6 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[统一调度 §4.1](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L74-L88)
要求预留、上限、周期、并行度来自 `DeploymentProfile`/`Budget` 合同，
**“窗口和比例来自 DeploymentProfile”**，不得按每核复制 90 ms/100 ms 承诺；F02 `:707` 明确
REF-A53-QEMU-4 的旧 900 milli 单核承诺仅为旧容量参考。

**当前证据（a58d48a1）**：

- [scheduler.rs:19-26](../../crates/prototype/src/domains/tasks/scheduler.rs#L19-L26)：
  `IRQ_MAINTENANCE_RESERVE_NS = WINDOW_NS / 10`、`CPU_BUDGET_NS = WINDOW_NS - IRQ_MAINTENANCE_RESERVE_NS`、
  `CONTROL_BUDGET_NS = WINDOW_NS * 7 / 10`；`:2471-2479` 测试固定断言
  `WINDOW_NS == 100_000_000`、`CPU_BUDGET_NS == 90_000_000`、`IRQ_MAINTENANCE_RESERVE_NS == 10_000_000`。
- [governance.rs:24](../../crates/prototype/src/learning/governance.rs#L24)：`pub const WINDOW_NS: u64 = 100_000_000;`。
- [tasks.rs:16-17](../../crates/prototype/src/domains/tasks.rs#L16-L17)：`MAX_GROUPS=16`、`MAX_THREADS=64` 固定容量。
- [d02_owner_v0199.rs:12-14,18-19,23,27,30](../../crates/kernel-core/src/control_plane/d02_owner_v0199.rs#L12-L30)：
  D02 `MAX_THREADS=64`、`MAX_PENDING=64`、`WINDOW=100_000_000`、`GROUPS=16`、`MAX_GROUP_THREADS=8`、
  `MAX_RETAINED_RECEIPTS=128` 等数字字面量；`cpu0_v0199.rs:36-37` 另有 `CONTROL_BUDGET_NS=70_000_000`、
  `CONTROL_WINDOW_NS=100_000_000`（相关硬编码证据，不作为独立规则重复计数）。
- 调度器模块与 D02 owner 尚未出现 `SchedulingProfile`/`BudgetProfile`、`D02Limits`/`D02Profile` 类型消费。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g2.scheduler_per_core_budget_formula` | `scheduler.rs` 仍由 `WINDOW_NS/10`、`WINDOW_NS-预留`、`WINDOW_NS*7/10` 推导每核预算 |
| `g2.scheduler_window_100ms_literal` | `crates/prototype/src` 下出现 `WINDOW_NS: u64 = 100_000_000` 或 `assert_eq!(WINDOW_NS, 100_000_000)` |
| `g2.prototype_capacity_constants` | `tasks.rs` 仍定义数字字面量 `MAX_GROUPS`/`MAX_THREADS` |
| `g2.d02_literal_capacity_constants` | `d02_owner_v0199.rs` 仍以数字字面量定义线程/待创建/窗口/组/收据等容量常量 |
| `g2.scheduler_profile_not_consumed` | scheduler 模块（`scheduler.rs` + `scheduler/*.rs`）未出现 `SchedulingProfile`/`SchedulingBudgetProfile`/`BudgetProfile` |
| `g2.d02_profile_not_consumed` | `d02_owner_v0199.rs` 未出现 `D02Limits`/`D02Profile`/`D02CapacityProfile` |

**关闭条件**：调度热路径消费受保护的 `Profile`/`BudgetGrant`/分片委托，不再从 `WINDOW_NS/10`
推算每核硬承诺；同一父 `JobKey` 的 `S+U+F=Q` 跨核守恒并有实际计量；线程/组/队列容量由有限配置计账；
不同周期、并发、限额、单核/多核与层级父域有独立运行反例；D02 创建令牌/线程/收据容量同样由配置与
真实资源派生。仅把常量改大、仅把 Profile 类型做成未消费的模型，或只改测试断言，都不算关闭。

---

### G3【高】独立完成/恢复供给只在模型层，原生调用者缺失且与 RT 互斥

**基线状态**：`OPEN`（2/2 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[§3/完成与恢复供给](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L59)
要求**“普通额度耗尽时，必要完成与恢复仍有独立供给”**；已受理/停止/恢复的真实完成不能依赖耗尽的
普通资源、普通票或被恢复者队列，RT 与 GENERAL 共享调度时仍须保留必要完成/恢复进度。

**当前证据（a58d48a1）**：

- 模型层 API 定义存在于 [scheduler.rs:445,478,516,1072](../../crates/prototype/src/domains/tasks/scheduler.rs#L1072)
  与 [completion_supply.rs:51](../../crates/prototype/src/domains/tasks/scheduler/completion_supply.rs#L51)
  （`CompletionSupply`、`dispatch_with_completion_reserve`、`confirm_dispatch_stopped`、`begin_completion`、`complete_completion`）。
- [scheduler.rs:1116-1117](../../crates/prototype/src/domains/tasks/scheduler.rs#L1116-L1117)：
  `if completion_ns != 0 && self.cpu_has_admitted_realtime(cpu) { return Err(Error::Unsupported); }`；
  `completion_supply.rs:56-58` 注释同述 GENERAL-only、存在任一已准入 RT 合同即 `Unsupported`。
- 全仓静态扫描 `kernel/src/arch/aarch64/production` 下 **105 个 `.rs` 文件，0 处**完成供给 API 调用；
  定义/测试集中在 `crates/prototype` 与 `crates/kernel-core/tests`。
- [f02-01-stopped-completion-supply-20261214.md:6](../../docs/implementation/f02-01-stopped-completion-supply-20261214.md#L6)
  仍记录“F02-01 整体保持 OPEN；新接口尚无原生调用者”；`:131` 新接口 QEMU/实体运行 `NOT_RUN`。
  [f02-bottleneck-analysis-20261216.md:163-166](../../docs/implementation/f02-bottleneck-analysis-20261216.md#L163-L166) 同样记录整体 OPEN。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g3.completion_api_no_kernel_production_caller` | `kernel/src/arch/aarch64/production/**/*.rs`（去注释后）未出现 `CompletionSupply::*` 或 `dispatch_with_completion_reserve`/`confirm_dispatch_stopped`/`begin_completion`/`complete_completion` 的 `.`/`::` 调用 |
| `g3.completion_realtime_exclusive` | `scheduler.rs` 仍存在 `completion_ns != 0 && self.cpu_has_admitted_realtime(cpu) { return Err(Error::Unsupported); }` |

**关闭条件**：原生派发/停止/结算调用成对消费完成供给接口，并给出可执行的原生调用图；
GENERAL、RT_SOFT、不同时释放、停止 ACK 缺失/迟到、预算耗尽下都有独立完成 credit/队列推进；
1/2/4 CPU 与冷 OFF 原生验证通过；RT 共存不再返回 `Unsupported`（未证明前必须保持明确不可声明）。
**模型层守恒性质、宿主测试或仅新增调用者的空壳都不能代替原生接线。**

---

### G4【高】Linux 进程/线程/派生语义只在实验特性中局部存在，默认生产未接入

**基线状态**：`OPEN`（4/4 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[§8.2 增量 C](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L441-L445)
要求 LAC L2 的 **“clone/fork/vfork、exec/wait、信号返回、TLS、futex”** 等语义按配置闭环；
原生配置与 Linux 配置分开声明，未冻结/未启用不得冒充支持。默认生产目前只有 Native ABI v3 与静态签名包。

**当前证据（a58d48a1）**：

- [kernel/Cargo.toml:19](../../kernel/Cargo.toml#L19)：默认只有 `v0199-local-native`、`v020-production`、
  `v0303-realtime`；`:99-101` 的 `v0303-linux-process-trial` 注释明确 “absent from every default configuration”；
  `:111` 的 `v0303-dynamic-runtime-trial` 等均为显式 `v0303-*-trial`/`browser-profile` 特性。
- [syscall_binding.rs:298-302](../../crates/kernel-core/src/security/syscall_binding.rs#L298-L302)：
  `#[cfg(not(feature = "v0303-linux-process-trial"))] Personality::LinuxAarch64 => Ok(Dispatch::Return(-38))`（ENOSYS）；
  只有启用该试验特性才走 `dispatch_linux`。
- [linux_vm.rs:193-218](../../crates/kernel-core/src/security/linux_vm.rs#L193-L218)：`pub enum Call`
  仅 `Mmap`/`Munmap`/`Mprotect`/`ReclaimPrivate`（外加 `dispatch_linux` 直处理 exit/exit_group），
  无 fork/clone/vfork/execve/wait4/kill/rt_sigaction/futex/read/write 等进程语义。
- [crates/posix/Cargo.toml:43](../../crates/posix/Cargo.toml#L43)：`linux-elf = []` 为 opt-in，`[features]`
  无 `default`；`crates/posix/src/native_process.rs` 自述 native owner trial，不拥有调度/VM/能力/文件系统。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g4.default_features_exclude_linux_process_trial` | `kernel/Cargo.toml` 的 `default` 特性传递闭包不包含 `v0303-linux-process-trial` |
| `g4.syscall_binding_default_enosys` | `syscall_binding.rs` 仍存在 `cfg(not(feature = "v0303-linux-process-trial"))` 的 `LinuxAarch64 => Dispatch::Return(-38)` |
| `g4.posix_linux_elf_opt_in` | `crates/posix/Cargo.toml` 的 `default` 特性闭包不包含 `linux-elf` |
| `g4.linux_vm_process_semantics_incomplete` | `linux_vm.rs` 的 `enum Call` 缺少 `Clone/Fork/Vfork/Execve/Wait4/Kill/RtSigaction/Futex/Read/Write` 中任一项 |

**关闭条件**：按 `LA64-STATIC-v1 → L2 进程/VM/文件闭环 → LA64-CLI-v1 → 网络/桌面/浏览器`
分阶段取得真实原生证据；冻结 RuntimeBundle/loader/libc/glibc 快照并验证完整启动调用链；
clone/fork/vfork/exec/wait/线程/信号/futex/TLS/COW/FD 共享和失败回滚在启用配置闭环；
每项声明绑定具体工作流与 Profile，不用旧桌面路径或解码器覆盖表代替。

---

### G5【高】动态原生进程退出/资源退休在实际 CI 中仍失败，生命周期可靠性未闭合

**基线状态**：`OPEN`（2/2 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[task_exit 顺序](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L709)
要求禁止新能力/调度 → 停止正在运行的所有者并确认 → 撤销/完成 IPC → 完成 TLB/DMA 依赖 → 可回收，
**“超时不能假装退出”**；超时、退出、旧代际不能释放未知资源。

**当前证据（a58d48a1）**：已提交的只读读回账本
[v0301-parallel-work.json:9747-9774](../../docs/implementation/v0301-parallel-work.json#L9747-L9774)
`r419_new_l1_dispatch_readback.public_ci` 记录：

| workflow | run | conclusion | 记录摘要 |
| --- | --- | --- | --- |
| `dynamic` | 50297769878 | **failure** | SDK capture deadline observed; product-only attribution not established; epoll job success |
| `linux_process` | 50297769869 | **failure** | Guest failure；`stopped_uart_capture` SECURE_DEGRADED |
| `native_owner` | 50297769930 | **failure** | 10 SECURE_DEGRADED cases, one capture deadline case |

`development` run 50297769889 为 success，但只覆盖其自身工作流断言，不能覆盖上述三个专项失败。
G5 的关闭必须在最新合并基线上重新运行适用的 dynamic SDK / native owner / Linux process 工作流并保留原失败记录。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g5.recorded_ci_failures_unsuperseded` | 读回账本任一 `public_ci` 记录中 `dynamic`/`linux_process`/`native_owner` 结论非 `success`，且没有覆盖三者的新绿回执（或回执复用失败 run id） |
| `g5.native_ci_closure_receipt_missing` | 缺少结构有效的 G5 关闭回执 `docs/implementation/evidence/f02-gap-closure-20261219/g5-native-ci.json` |

**G5 关闭回执契约（只记录实际通过的新运行）**

- 路径：`docs/implementation/evidence/f02-gap-closure-20261219/g5-native-ci.json`
- `schema` 必须为 `cyxiaos.f02.g5-native-ci.v1`
- `head` 必须是 40 位小写十六进制提交号（应与被验证的基线/合并提交一致）
- `runs` 必须为列表，覆盖 `dynamic`、`linux_process`、`native_owner` 三个 workflow，每个条目含
  正整数 `run_id` 与 `"conclusion": "success"`；这些 `run_id` 必须**不同于**账本中记录的失败 run id
- 工具只校验回执存在与结构，不访问 GitHub；回执真实性、run 与提交的绑定、原始日志和是否满足关闭条件
  必须由独立复核确认。**禁止复用旧 run、只加超时、跳过用例或把结果标 NOT_RUN 来关闭 G5。**

**2026-12-20 复验**。[合并基线回执](evidence/f02-gap-closure-20261219/g5-native-ci.json)
绑定提交 `1508a7a955540b52eb1d7f7c820678156295eb67` 和树 `74a713d12093ebf86f7fed104f9455178d3cfa5b`。
合入后的三项 push 工作流共 20 个作业成功。逐项比对 14 个原生作业的输出记录和 GitHub 制品元数据。
下表列出每项的原生作业数，另有 6 个输入、宿主或汇总作业。

| 工作流 | 原生作业 | 日志核对项 |
| --- | ---: | --- |
| [动态 SDK](https://github.com/cyllor/CyxiaOS/actions/runs/50629604143) | 2 | dynamic-sdk 与 dynamic-epoll 各自的 source_commit、source_tree、guest_result_status |
| [Linux 进程](https://github.com/cyllor/CyxiaOS/actions/runs/50629604354) | 1 | checkout、expected-commit、驱动输出 PASS 与 trial/summary.json 路径 |
| [原生执行器](https://github.com/cyllor/CyxiaOS/actions/runs/50629604144) | 11 | 每个 case 的 source_commit、source_tree、guest_result_status |

回执采用各作业上传的结果包 ID、字节数和摘要，排除复用的输入包。结构检查拒绝重复工作流、
重复 run ID 以及已提供的 head_sha 或运行链接与回执不符的情况。旧失败仍在原账本。该回执只支持上述合并基线的
G5 静态复验。后续源码仍须单独运行，退出、迟到 ACK 与资源守恒还需按下述条件独立复核。

**关闭条件**：修复失败原因并使适用的动态 SDK、native owner、Linux process 原生工作流在最新合并基线
重跑通过；保留原失败记录并绑定新提交/新 run；证明退出/取消/超时/迟到 ACK 下唯一终态、无提前复用、
无泄露且预算/完成 credit 守恒。

---

### G6【高/阶段性】RT_STRICT 仅自测门控且无受保护生产准入/原生调用路径

**基线状态**：`OPEN`（3/3 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[实时保障](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L44)
规定普通任务保持 GENERAL，**“签名与配置明确选择后才受理 RT_SOFT 或 RT_STRICT”**；
RT_STRICT 必须具备实体硬件 WCET、IRQ/共享资源干扰、停止与迁移证据，并从自测进入受保护生产签发与原生调度。

**当前证据（a58d48a1）**：

- [smp/realtime.rs:4-6](../../kernel/src/arch/aarch64/smp/realtime.rs#L4-L6)：
  `#[cfg(feature = "v0303-realtime-strict-selftest")] mod strict;`；
  `:376-379`：`#[cfg(feature = ...strict-selftest)] strict::run();`，否则 `#[cfg(not(...))] run_soft()`。
- [kernel/Cargo.toml:86-90](../../kernel/Cargo.toml#L86-L90)：默认只有 `v0303-realtime`；
  `v0303-realtime-strict-selftest = ["v0303-realtime-selftest"]`（仅自测）。
- [scheduler/realtime.rs:215-217](../../crates/prototype/src/domains/tasks/scheduler/realtime.rs#L215-L217)：
  `prepare_admission_realtime` 注释明确 “This API cannot qualify RT_STRICT”。
- `kernel/src/arch/aarch64/production/**` 105 个 `.rs` 中 0 处 `Mode::Production`/
  `StrictProduction`/`strict::production` 生产准入调用；`signed_business.rs` 的原生 RT 绑定仍限既有根位/单 CPU。
- [v0303-realtime-strict.md:5](../../docs/implementation/v0303-realtime-strict.md#L5)：范围为一颗指定 CPU 的
  `SERIAL_V1` 自检，实体硬件 RT-P3 未验收。`crates/kernel-core` 中即使新增严格生产准入模型/类型，
  只要没有原生生产调用者，本组规则仍为 `OPEN`。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g6.strict_selftest_cfg_gate` | `smp/realtime.rs` 的 `mod strict` / `strict::run()` 仍受 `cfg(feature = "v0303-realtime-strict-selftest")` 门控 |
| `g6.soft_path_is_default` | `smp/realtime.rs` 仍存在 `cfg(not(feature = "v0303-realtime-strict-selftest"))` 默认软实时分支 |
| `g6.rt_strict_production_caller_absent` | `kernel/src/arch/aarch64/production/**/*.rs` 未出现 `Mode::Production`/`StrictProduction`/`strict::production` 等受保护生产准入符号 |

**关闭条件**：分别绑定配置/任务集/平台：实体硬件 WCET、IRQ 与共享资源干扰、稳定 PMU/时基、
停止与迁移/重配过渡证据；RT_STRICT 从自测进入受保护生产签发与原生调度；`PARALLEL_DAG_V1` 需有限静态图、
逐节点/依赖/供给与停止储备分析及实际联合准入；设备阶段需单独 `WorkflowContract` 与完成证据。
仅改枚举名、仅加模型 gate、QEMU 自测或声明“阶段性”都不能算 RT_STRICT 生产关闭。

---

### G7【中】迁移、热插拔、DRAINING、稀疏/大规模拓扑未接入默认生产

**基线状态**：`OPEN`（2/2 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[时间预算、准入与迁移](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L74-L88)
要求**“系统服务与业务均可迁移”**、CPU ID 可稀疏、容量/拓扑由能力发现和 Profile 表达；
`:719` 要求 CPU DRAIN 与 spawn/迁移并行时重验健康/资格/代际。

**当前证据（a58d48a1）**：

- `crates/prototype/src/domains/tasks/scheduler.rs:1703,1732,1816` 提供模型级
  `recover_cpu`/`bind_affinity`/`relocate`，但 `kernel/src/arch/aarch64/production/**` 105 个 `.rs` 中
  0 处 `.relocate(`/`.recover_cpu(`/`.bind_affinity(` 调用；`relocate` 仅同布局且无在途，RT 返回 Unsupported。
- [memory.rs:218](../../crates/kernel-core/src/security/memory.rs#L218)：`pub const MAX_CPUS: u8 = 4;` 仍固定参考四核；
  `CpuLayout`/业务掩码为 u64（`scheduler.rs:47-56`、`cpu0_v0199.rs:27-31`）。
- [tlb_requests.rs:289-290](../../kernel/src/arch/aarch64/production/signed_business/task_services/tlb_requests.rs#L289-L290)
  注释明确当前启动内 CPU incarnation 与 owner_context 固定，“No hotplug or incarnation reset is hidden here”。
- G1 所述固定 `BUSINESS_CORES=3` 与 `GROUP_CPU`/网络/文件 owner 固定槽位（见 G1 证据）也限制拓扑范围。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g7.no_production_relocation_calls` | `kernel/src/arch/aarch64/production/**/*.rs`（去注释后）未发现 `.relocate(`/`.recover_cpu(`/`.bind_affinity(` |
| `g7.max_cpus_fixed_four` | `crates/kernel-core/src/security/memory.rs` 仍定义 `pub const MAX_CPUS: u8 = 4;` |

**关闭条件**：原生任务/线程在健康 CPU 间按受保护交接协议迁移，RT 迁移走独立重新准入/过渡证明；
热增/计划下线/硬故障路径有真实 ACPI/DT/平台后端；任务、IRQ、定时器、TLB、DMA、预算持有的
DRAINING 对账完成；CPU ID 表示与容量上界由版本化 Schema/Profile 支持，并通过参考与扩展配置验证。

---

### G8【中】D02 策略侧未接入签名控制，D01 仅单组小闭环

**基线状态**：`OPEN`（3/3 规则命中）。

**设计要求（设计锚点）**：F02 设计册
[D02 token 与启动任务](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L708-L717)
要求**“D02 token 收紧与已启动任务”**只影响新创建；F11 要求全部领域同等 AI 接入，观测—建议—独立裁决—
发布—真实 APPLY 闭环，缺 AI/控制面 OFF 时本地规则继续运行。

**当前证据（a58d48a1）**：

- [signed_control/native.rs:61](../../kernel/src/arch/aarch64/production/signed_control/native.rs#L61)：
  `const DOMAIN: u16 = 1;`；签名控制只服务 D01。
- [signed_control/native/apply.rs:68-74](../../kernel/src/arch/aarch64/production/signed_control/native/apply.rs#L68-L74)：
  APPLY 分支只 `self.desired.accept(...)` 调 `signed_d01::apply(...)`；`signed_control` 目录未出现
  `signed_d02`/DOMAIN2 分发。
- [signed_d01.rs:46-57](../../kernel/src/arch/aarch64/production/signed_d01.rs#L46-L57)：
  `target(epoch)` 固定 `domain: 1`、`BUSINESS_THREAD_ID_BASE` 单一业务组与 owner。
- D02 owner 自身支持 `accept`/`verify_report`/`report`/`exited`，生产已有 `submit/start_one/complete_started`/
  `exited` 等生命周期调用，但 `kernel/src/arch/aarch64/production` 未发现 `d02.accept` 或 `verify_report`
  的生产调用；D02 仍是本地固定令牌准入与生命周期 custody，不是已接入签名策略发布/执行回读的闭环。

**静态防漂移规则**：

| 规则 ID | 触发（`open`）条件 |
| --- | --- |
| `g8.signed_control_single_domain` | `signed_control/native.rs` 仍声明 `const DOMAIN: u16 = 1;` |
| `g8.d02_apply_not_dispatched` | `signed_control/**/*.rs`（去注释后）未出现 `signed_d02::`/`DOMAIN2`/`domain == 2` 等 D02 分发 |
| `g8.d01_single_group_target` | `signed_d01::target` 函数体仍引用 `BUSINESS_THREAD_ID_BASE` 或 `domain: 1` |

**关闭条件**：按 `ControlBinding`/scope/对象代际补全 D01 多组和 D02 策略动作的原生签发、接受、应用、
回读与拒绝路径；凭真实端点/会话区分来源，OFF 时本地规则继续；覆盖合法 ASSISTED 采纳、敏感域拒绝、
同键幂等、旧代际/模型切换和实际执行效果证据。应先解决 G1/G2，否则只是把旧固定组接口包装成新闭环。
D02 策略模块存在但未接 `signed_control` 分发时，本组规则保持 `OPEN`。

---

## 4. 证据边界（不得误报）

- 设计册 F02 中的许多“实现/五轮验证”段落是历史提交上的证据（如 RT 原型、严格自测），**不是当前
  `a58d48a1` 的重新运行通过**。当前 L1 最近一次 development checks 绿色只覆盖其工作流断言；
  已提交读回账本中的 native dynamic SDK、native owner executors、Linux process 专项仍为 `failure`，
  不能以主干绿色覆盖（见 G5 表）。
- 默认签名构建、运行时接线、模型/宿主测试、正式 QEMU/实体验收分别记账；本清单与工具不提升任何门
  （设计册仍记录 `G0 REVIEW_PENDING`、`G1 NOT_READY`、`G2/G3/G4-QEMU/G5-ARCH NOT_RUN`）。
- 已经存在且可复用的实现不应抹去：D01 权重原生 APPLY、D02 本地令牌与收据 custody、调度器宿主层完成
  信用预留/RT 软约束/权重/迁移模型、POSIX 信号/futex/epoll/OFD/进程身份库、RT 合同/严格分析器/
  原型自检等，都是继续集成的有效输入；缺口在于它们尚未统一接到默认原生生产合同，且缺少关闭门所需
  的真实组合证据。
- `STATIC_CLEAR` 的取得条件仅是“旧模式未命中 + 设计锚点存在 + 静态关闭标记/回执存在”，**不等价于
  G1–G8 任一项关闭**。要关闭某个 G，必须单独提交对应关闭条件要求的原生 QEMU/实体/CI 证据与独立复核。

## 5. 更新与维护

1. 修改产品修复后，先跑 `python3 -B tools/check_f02_gap_regressions.py --json` 记录规则状态；
   不要为了让工具清零而删除设计锚点、放宽规则、改测试断言或伪造 G5 回执。
2. 若规则因真实设计变更需要调整，应在同一变更中更新本清单、工具规则与合成测试（测试必须覆盖
   “修好即不再报错”和“重新引入旧模式即再次报错”）。
3. G5 关闭回执只能引用实际在最新合并基线上通过的新 run；保留 `v0301-parallel-work.json` 的原始失败
   记录，并按回执契约独立核对 GitHub Actions 原始日志。
4. 本分支的并行 lane 修复候选不在本工作树内；若将任一候选合入，重跑工具并结合该 lane 的原生证据与
   独立复核更新本清单。**在默认 signed 生产路径与原生证据未闭合前，不得用模型/宿主测试或文档声明
   将对应 G 改为已关闭。**
