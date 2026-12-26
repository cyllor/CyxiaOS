# V0.4.0 / R7.10 F04.WaitEnroll — 默认路径 source-level evidence（2026-12-26）

> **第16轮 owner 裁决后补（2026-12-26）：** owner 在
> `v040-owner-decisions-20261226.md` D1 中回答 Q1–Q5（Q1 接受当前 default-enabled 状态、
> 不 revert；Q2=`Objects::receive`；Q3=窄 scope；Q4=host/feature 证据门槛；Q5=lead 记录）。
> 下文“无 owner Q1–Q4 签字记录”为当时快照；签字不改变本文件的 source-level 证据边界，
> 也不改变任何 `NOT_RUN`；真实 `Objects::receive` 路径证据仍欠。汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
- 设计仍 **Proposed / NOT_RUN**，`verification_status` 仍 `NOT_RUN`，无正式 case PASS。
- 本 slice 只新增 host test 与本文件；不改 `docs/design/**`、Rust 源码、
  `kernel/Cargo.toml` 或 `r710_implementation_binding.csv`。

## 新增 guard

`tests/host/test_r710_f04_waitenroll_binding.py`（6 个 static unittest）钉住：

1. **默认 feature**：`kernel/Cargo.toml` 的 `default` 含且仅含一次
   `v040-ipc-wait-bridge-trial`；feature 定义为空列表，无别的 feature 间接启用它；
   其余 `v040-*` trial（`v040-time-quality-candidate`、`v040-f03-shared-ro-map-trial`）
   仍不在 `default`。
2. **cfg 归属**：`kernel/src` 中 feature 字面量只出现在 `signed_syscalls.rs`；该文件
   里所有出现都在 `#[cfg(feature = "...")]` 属性内（写入时 9 处），不是注释/字符串
   里的 mention（断言前先遮蔽注释与字符串）。
3. **真实调用**：`Objects::receive` 存在；函数体内 `enroll_blocking_recv`、
   `complete_recv`、`acknowledge_and_retire`、`timeout_blocking_recv` 各有真实调用
   （经 `route.wait`），且调用点落在该 feature 的 `#[cfg]` 所附块内（简单 brace
   扫描，不是完整 cfg 求值器）。写入时对应原文件 :375 / :418 / :338 / :392。
4. **模块图**：`mod signed_syscalls` 只出现在 `production/authorized.rs`；
   `smp.rs` 只在 `#[cfg(cyxia_startup_catalog)]` 分支把 `production` 指到
   `authorized.rs`；非 catalog 默认分支仍选 `production/resident.rs`，它不含
   `signed_syscalls`。其它引用只在 `signed_resident.rs` 且都在
   `cyxia_startup_catalog` cfg 内。`build/startup_catalog.rs` 由
   `CYXIA_STARTUP_CATALOG_DIR` 环境变量产生该 cfg。**所以 feature 在 default
   只影响 catalog signed 构建；默认 non-catalog 构建不编译 `signed_syscalls.rs`。**
5. **sha pin**：读 ledger 的 R2-ICD-015 行，把 `source_sha256` 与当前
   `signed_syscalls.rs` 的 sha256 现算值比较（**不硬编码 sha**）。写入时一致：
   `cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`。只改源码
   不改 ledger 的并发改动会让测试失败（有意 pin）；ledger 本轮未改。
6. 证据文档存在，且文本中写明 static boundary。

## 证据边界（不可外推）

- 这是 **source-level / 文本静态** 证据，不构建、不运行 kernel；未跑 QEMU/EL0，
  没有真实 `Objects::receive` 运行时路径、syscall 观测或 native 证据。
- “默认路径”只指：默认 feature 集的 **catalog signed 构建**会编译到这条分支；
  无 `CYXIA_STARTUP_CATALOG_DIR` 的默认构建仍选 `production/resident.rs`。
- 只覆盖 blocking-empty enroll 窄段；不验证 bridge/WaitModel 语义，也不覆盖
  F02 park、F09 timer、CompletionPoll / CancelWait / ResultAck 或任何 ABI/syscall。
- guard 是正则/括号启发式，不是 Rust parser，也不做 cfg 布尔求值；若实现重构
  （换块形式、重命名、换属性写法）导致失败，应视为需重新审阅的 drift。
- sha 只钉 `signed_syscalls.rs`；`ipc_wait_bridge_v040.rs`、`ipc_wait_v040.rs`、
  `kernel/Cargo.toml` 等不在 ledger sha 内（此前审计的该项缺口未在本 slice 补齐）。
- 默认启用是工程决策，owner 可 revert：从 default 删 feature、撤调用或改模块图
  都会让 guard 失败。无 owner Q1–Q4 签字记录；不改变任何 `NOT_RUN`。

## 验证（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B -m unittest tests.host.test_r710_f04_waitenroll_binding` | 0 | 6 tests OK |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`，runtime `NOT_RUN`，formal false；写入时 counts bound=2 / unbound=87（并发 ResultAck 行落账后；本 slice 未改 ledger） |
| `git diff --check` | 0 | 无输出；新文件未跟踪不在该命令范围，另查新文件无行尾空白 |

仍未运行：cargo check/test、QEMU/EL0、任何运行时门或验证矩阵状态变更。
