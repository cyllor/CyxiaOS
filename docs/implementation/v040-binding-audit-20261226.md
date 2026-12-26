# V0.4.0 / R7.10 F04.WaitEnroll BOUND 审计（2026-12-26）

> **第16轮 owner 裁决后补（2026-12-26）：** `v040-owner-decisions-20261226.md` D1
> 已回答 Q1–Q5（Q1 接受当前 default-enabled 状态、不 revert；Q2=`Objects::receive`；
> Q3=窄 scope；Q4=host/feature 证据门槛；Q5=lead 记录），本审计“无 owner 签字”的治理
> 缺口因此补记；真实 feature 开/关 `Objects::receive` 路径证据仍缺，所有 `NOT_RUN` 与
> `formal_verdict=false` 不变。审计时点结论保留；汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`（未提交工作树）。
- 审计时点：2026-12-26 00:20–00:26 CST。对象：`interface_catalog.csv` R2-ICD-015 与
  `r710_selection_contract`、`r710_implementation_binding.csv`、`manifest.json`、
  `tests/host/test_r710_implementation_binding.py`、`v040-f04-waitenroll-binding-20261225.md`；
  对照 `r710-binding-readiness-20261225.md` / `r710-owner-decision-packet-20261225.md`。
- 只改 `docs/implementation` 与测试断言。**未改 `docs/design/**`、ledger 数值、Rust 或门。**
- **审计期间并发事实变化：** 00:20 时 `v040-ipc-wait-bridge-trial` 仍在 default 集合外；
  00:22:50 的 default-enable slice 把 `kernel/Cargo.toml:19` 的 default 加上
  `v040-ipc-wait-bridge-trial`，并同步改 ledger 第 16 行 evidence/notes、binding 文档以及
  6 处 tests/tools 的 default-feature 断言（`crates/kernel-core/Cargo.toml` 另增
  `v040-cap-validate-bridge-trial`，与本审计无关）。以下结论按审计结束时的真实树。

## 结论

| 审计问题 | 结论 |
|---|---|
| 静态字段是否自洽 | **是**：guard exit 0；`bound=1 / unbound=88`；catalog symbol、ledger symbol、`r710_selection_contract.actual_symbol` 三者一致 |
| sha 是否与真实源文件一致 | **是**：ledger `cf042de0…` = 当前 `signed_syscalls.rs` sha256；manifest 的 `interface_catalog.csv` sha/bytes 也是实际值 |
| implementation_symbol 是否存在、是否实际入口 | **存在，是实际 signed dispatch 入口**（`:158 IpcRecv → :313 fn receive`），但 WaitEnroll 只是其中带 cfg 的 blocking-empty 子段，不是独立 WaitEnroll 入口/ABI |
| 是否被“未完成的 trial 默认关闭”削弱 | **审计开始时是（feature 默认关）；结束时已反转为 default-enabled**，只在 `cyxia_startup_catalog` signed 构建实际编译；这与 owner packet Q1 的“feature 仍默认关”相反 |
| `verification_status=NOT_RUN` / `formal_verdict=false` 是否正确 | **正确**：89/89 ledger `NOT_RUN`、527/527 matrix `NOT_RUN`、`runtime_status=NOT_RUN`、`formal_verdict=false`、接口 case 均 NOT_RUN |
| 是否过度声明 | **有风险（治理级）**：接口级 `BOUND` 只覆盖一个窄子段；owner packet §7 的 owner 签字与真实 `Objects::receive` 路径补证前置均未满足 |
| 是否自洽 / 可否读作已实现 | 字段自洽，但只能读作**默认启用后的窄静态锚点**；不是 F04.WaitEnroll 全接口实现，更不是运行 PASS |

## 逐项核验

### 1. 符号、入口与 feature gate

- `signed_syscalls.rs:158` `Syscall::IpcRecv => self.receive(...)`，`:313` `fn receive(...)` →
  `:375` `.enroll_blocking_recv(generation, seq, args[3], now)`；`:368` 起该段在
  `#[cfg(feature = "v040-ipc-wait-bridge-trial")]` 内。bridge `ipc_wait_bridge_v040.rs:170`，
  WaitModel `ipc_wait_v040.rs:357`。binding 文档原引的 `:353` 已改为 `:357`。
- `kernel/Cargo.toml:335` `v040-ipc-wait-bridge-trial = []`；**`:19` 的 default 现含它**，
  `:332` 注释为 “Default-enabled ... (catalog signed builds only; owner may revert)”。
  `kernel/src/arch/aarch64/smp.rs` 只有 `#[cfg(cyxia_startup_catalog)]` 才编译
  `production/authorized.rs` → `signed_syscalls.rs`；所以不是所有 default 构建都执行该段，
  但每个 catalog signed 构建都会编译。无 feature 的 blocking 仍是旧 `BLOCKED`→PC 回退重试
  （`signed_resident.rs:2065`）。
- 结论：`Objects::receive` 是真实 signed 入口；`WaitEnroll` 不是 syscall/ABI 名，只是该
  handler 内的窄分支。没有 WaitEnroll syscall、park token、F02 park/notify、F09 timer，
  也没有 CompletionPoll/CancelWait/ResultAck 接线。

### 2. sha / manifest

- ledger `source_sha256=cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`
  重算一致（`signed_syscalls.rs`）；`interface_catalog.csv` 仍为
  `3091f3f6468caa92868a050aa9630015bda5db6117e240c6519beaab1ac5d1a6` / 449493 bytes，
  manifest 一致；34 个 manifest files sha/bytes **0 失配**。
- 只有 `signed_syscalls.rs` 被 sha 绑定；实际语义还依赖
  `ipc_wait_bridge_v040.rs`（`c87c4432…`）、`ipc_wait_v040.rs`（`a33af80c…`）、
  `ipc_receive_v3.rs`（`adc78ea5…`）、`kernel/Cargo.toml`（`e5e67f67…`），这些不在台账
  sha 内。它们改动不会令 BOUND guard 失效；这是可追溯性缺口（建议后续绑定，不是本轮改项）。
- ledger 第 16 行 evidence 在 00:23 起还引用
  `docs/implementation/v040-f04-wait-default-enable-20261226.md`；截至审计结束**该文件尚未
  出现**，是一处悬空证据指针（见风险 R4）。默认启用期间 `signed_syscalls.rs` sha 仍匹配。

### 3. selection contract / verification

- `r710_selection_contract` 只改 `actual_symbol=Objects::receive` 与 `binding=BOUND`；19 个
  `mandatory_on_selected_case_semantics` 未变；`freeze_status=UNBOUND`（冻结是另一件事），
  `status=Proposed / BOUND`。`r79_selection_contract` 仍是 `actual_symbol=null` /
  `binding=UNBOUND`，按设计 README 属历史追溯列，未改是对的。
- `verification_matrix` 527 行仍全部 `NOT_RUN`（非空状态值均为 NOT_RUN）；R2-ICD-015-N/E/C
  均 NOT_RUN；`manifest.runtime_status=NOT_RUN`、`formal_verdict=false`。**未发现任何把
  BOUND 变成 PASS 的改动**。
- `verify_r710_implementation_binding.py` 不检查 `r710_selection_contract` 的 symbol/binding
  一致性；本轮在测试里加断言补齐（见 §4）。

### 4. 证据强度（为什么仍不宜读成“已实现”）

- ledger evidence 指向的 `v040_ipc_wait_wiring.rs` 是 **4** 个 `#[test]`（原 binding 文写
  “5”，已改）；其文件头明言 host protocol model，“does not compile or run the kernel
  wiring”，且**不经过 `Objects::receive`**。其余 12+19+5 也是 host 模型。`cargo check` 只
  证明编译代入，不证明该路径行为。
- owner packet §4/§7 的最低门槛是：**Q1–Q4 owner 签字，且 feature 开/关各一的真实
  `Objects::receive` 路径证据先落地，否则任何一行都不要改**。树中没有 owner 回复记录
  （无 `Q1=A` 等）；也没有新增真实路径测试/观测。故当前 BOUND 是“工程决策推定”，不是
  owner 已签、也未被证据前置满足；文档自己也这么写（`v040-f04-waitenroll-binding:10-13,45`）。
- 即使 feature 现在 default-enabled，窄 scope 仍成立：只覆盖 blocking-empty enroll 子段；
  不声明 F04.WaitEnroll 的全部输入/输出/错误类/park token。

## 问题 / 风险

- **R1（P1，治理/过度声明）**：owner packet §7 的前置未满足（无 owner Q1–Q4 签字；无 feature
  开/关真实 `Objects::receive` 路径证据），就把接口级 `binding_status=BOUND`、
  `r710_selection_contract.binding=BOUND`、`implementation_symbol=Objects::receive` 落账。
  “BOUND”枚举没有 scope 字段，窄 scope 只在自由文本 evidence/notes/文档里；易被下游读成
  “F04.WaitEnroll 已实现”。建议：要么由 owner 正式签 Q1–Q4 并补真实路径证据；要么回退
  design/ledger 的 BOUND 字段（本轮未改，留给 lead/owner 决策）。
- **R2（P1，默认启用越过 Q1）**：owner packet Q1 明确以“feature 仍默认关”为条件；00:22:50
  的并发 slice 已把它加入 default（并同步改 6 处 tests/tools 断言）。这是与 Q1 相反的行为
  变化；若没有新的 owner 授权，应 revert default 项及相关断言。是否接受属 lead/owner 决策。
  现在不能再写“default-off”；凡仍写“默认关闭”的 00:18 前文档都只能读作快照。
- **R3（P2）**：sha 只钉 `signed_syscalls.rs`；bridge/model/receive/Cargo 依赖无 sha 绑定，
  任意其一变化后 static guard 仍 PASS。
- **R4（P2）**：ledger 第 16 行 evidence 指向的 `v040-f04-wait-default-enable-20261226.md`
  在审计结束时不存在（悬空指针）；`r710_implementation_binding.csv` 自身没有能被 guard
  校验的 evidence 路径存在性检查。
- **R5（P3，文档）**：`v040-f04-waitenroll-binding` 原把 wiring 测试写成 5（实为 4）、
  `WaitModel::enroll` 写成 `:353`（实为 `:357`）；已改。owner packet / audit E 的
  `bound=0` 正文缺时点标签，已加。guard doc 的“所有既有正向声明计数必须为 0 才能通过”
  在第一次 BOUND 后不再精确，已改为“建账时为 0；现唯一 positive 是
  `catalog_implementation_symbol=1`，有 BOUND 支撑”。
- 未发现尚未更新的**非历史**测试仍断言 `bound=0`；`test_r710_implementation_binding.py`
  已按 bound=1 断言，并通过（19 tests）。
- 仍写的 `bound=0` 均为轮次历史快照（round6/7/8、audit C/D/E、readiness 等）或 `r79_*`
  历史列；本轮未大改，只给 owner packet、audit E 等加时点标签。

## 本轮纠正 / 交付

- 新本文件 `docs/implementation/v040-binding-audit-20261226.md`（问题/风险/纠正）。
- `v040-f04-waitenroll-binding-20261225.md`：`ipc_wait_v040.rs:353→357`；wiring 测试
  `5→4` 并标为 host-only 不经过 `Objects::receive`；补审计结论与 owner 签字前置缺口。
- `tests/host/test_r710_implementation_binding.py`：新增
  `test_waitenroll_binding_is_narrow_feature_gated_and_not_a_runtime_claim`
  （R2-ICD-015 `r710_selection_contract` symbol/binding、19 个 mandatory 未改、
  `freeze_status=UNBOUND`、历史 `r79` 仍 UNBOUND、ledger NOT_RUN、evidence/notes 窄 scope、
  feature 声明存在且 default 含该 feature），18 → **19 tests**。
- `r710-owner-decision-packet-20261225.md` / `v040-candidate-model-audit-e-20261225.md`：
  加“执行前/00:16 快照”时点标签；`r710-implementation-binding-guard-20261225.md`：修正
  positive 计数表述并注明 19 tests；`v040-r710-gap-closure-round10`: 加审计跟进。
- 未改 design / ledger 数值 / Rust（`kernel/Cargo.toml` 的 default 变化不是本轮改的，
  是 00:22:50 并发 default-enable slice）。

## 验证（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 **bound=1 unbound=88**；verification_rows=527；runtime=NOT_RUN formal_verdict=false |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS`，runtime NOT_RUN，formal false |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | **Ran 19 tests，OK** |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；89/89 covered，0 no_model（附带验证） |
| manifest files sha256/bytes 自检（脚本） | 0 | 34 files，0 失配 |

未重新运行 cargo check / QEMU / EL0：本轮只做静态审计与 Python 验证；cargo check 的
引用来自既有文档，未作为本审计的新证据。**static guard 只证明静态声明自洽，不是语义
正确性或运行 PASS。**

**后补（2026-12-26，第13轮）：** R3/R4 已在静态守卫层加固（不改 R1/R2，也不改 design 或
ledger BOUND 行）：新增 `docs/implementation/r710_binding_dependencies.json` 钉住两个 BOUND
行的 6 个依赖文件 sha；guard 要求 BOUND 行有清单条目、依赖存在且 sha 匹配、source_path 在
列，并校验 evidence 中 repo 相对路径 token 存在（BOUND 至少 1 个）。真实树 guard exit 0，
`bound=2 / unbound=87`，`dependency_entries=12`；unittest 20 → 30。审计时点
`ipc_wait_bridge_v040.rs` 摘要为 `c87c4432…`，现（00:28:33 修改后）为 `0d4f6444…` 并已入
清单；审计时悬空的 `v040-f04-wait-default-enable-20261226.md` 现已存在（mtime 00:28:56）
并被校验。详见 `v040-binding-guard-round13-20261226.md`。上表 `bound=1 / unbound=88`、
19 tests 及审计结论保留为审计时点快照。

**后补（2026-12-26，第14轮收口审计后）：** 最新状态见
`v040-current-state-index-20261226.md`，第14轮汇总与合并验证见
`v040-r710-gap-closure-round14-20261226.md`。第14轮未改 BOUND/ledger（仍
`bound=2 / unbound=87`）；上面 R1–R4 与审计时点数字保持原样。
