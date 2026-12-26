# V0.4.0 / R7.10 候选模型覆盖清单（2026-12-25）

工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
分支：`work/v0.4.0-20261225`
起点：`695dc371e8b98b13ff14e7531ee19feabd9ebafa`

本清单是**候选模型覆盖**，不是实现 binding，也不提升任何门。R7.10 设计仍为
Proposed；`docs/implementation/r710_implementation_binding.csv` 89 行仍是
`UNBOUND` / `NOT_RUN`，`manifest.runtime_status=NOT_RUN`、`formal_verdict=false`。
**后补（2026-12-26）：** 该台账现为 `bound=1 / unbound=88`（R2-ICD-015 F04.WaitEnroll，
见 `v040-f04-waitenroll-binding-20261225.md` 与 `v040-r710-gap-closure-round10-20261225.md`）；
下文的 `bound=0 / unbound=89`、`UNBOUND` 数字是 23:31 候选覆盖快照，候选覆盖状态未变。
**后补（2026-12-26，F04.ResultAck 窄绑定后）：** 该台账现为 `bound=2 / unbound=87`
（再增 R2-ICD-018 F04.ResultAck，仅窄 scope；见
`v040-f04-resultack-binding-20261226.md`）；其余 87 个接口仍 UNBOUND，候选覆盖状态未变。

**后补（2026-12-26，第14轮收口审计后）：** 最新 R-01..R-16 状态与 8 份收口审计见
`v040-current-state-index-20261226.md`，汇总与合并验证见
`v040-r710-gap-closure-round14-20261226.md`。ledger 仍 `bound=2 / unbound=87`（第14轮
未新增 BOUND）；下文的候选覆盖快照数字不变。

## 交付物

| 文件 | 作用 |
|---|---|
| `docs/implementation/r710_candidate_coverage.csv` | 89 行，逐 `interface_id` 记录 owner、candidate_interface、candidate_status、候选模型路径/符号/测试、notes |
| `tools/verify_r710_candidate_coverage.py` | 候选覆盖守卫；exit 0 = `COVERAGE_ONLY_PASS` |
| `tests/host/test_r710_candidate_coverage.py` | 14 个静态单测；含缺 ID、假 path、BOUND 假装等负向用例 |
| `.github/workflows/v0303-preparation.yml` | r710 step 追加一行 coverage guard 运行入口（产物 `r710-candidate-coverage-check.json`） |

## 口径（guard 强制）

- `candidate_status` 只允许 `CANDIDATE_UNBOUND` 或 `NO_MODEL`。CSV 表头固定 8 列
  （`interface_id,owner,candidate_interface,candidate_status,candidate_path,candidate_symbols,candidate_tests,notes`），
  **不带** `implementation_symbol` / `binding_status` / `verification_status` / `source_sha256`；
  guard 会拒绝这些列，也会拒绝把 candidate_status 写成 BOUND/IMPLEMENTED 的行。
- `CANDIDATE_UNBOUND`：存在可定位的**未接线候选纯模型**。`candidate_path` 必须是
  仓库内存在的文件；`candidate_symbols` 的每个 `Type::method` 片段必须作为标识符
  实际出现在该文件里；写出的每个 `candidate_tests` 路径必须存在。
- `NO_MODEL`：没有能准确对应此接口的候选模型；path/symbols/tests 必须为空，
  notes 必须写明原因。
- 守卫 exit 0 只表示「89 个 interface_id 都有唯一覆盖行且路径/符号/测试指针存在」，
  不表示任何 interface 已实现，也不产生运行结论（`coverage_only=true`、
  `implementation_binding=NOT_CLAIMED`、`runtime=NOT_RUN`、`formal_verdict=false`）。

## 统计（本树实测）

- interface_id = 89，覆盖行 = 89（唯一、无缺、无多）
- covered = 86（`CANDIDATE_UNBOUND`）
- no_model = 3
- tests files = 30（去重后的 `candidate_tests` 路径）
- 按 owner 的 covered/total：F01 4/4，F02 12/12，F03 6/7，F04 4/6，F05 8/8，
  F06 6/6，F07 4/4，F08 7/7，F09 4/4，F10 6/6，F11 5/5，F12 7/7，F13 5/5，
  F14 5/5，F15 3/3。

## NO_MODEL（3）

| interface_id | interface | 原因 |
|---|---|---|
| R2-ICD-013 | F03.ReclaimRequest | `memory_cold` 只是冷匿名回填 K/W 记账，不是压力回收请求 |
| R2-ICD-014 | F04.SubmitAsync | F04 等待模型只覆盖 WaitEnroll/CompletionPoll/CancelWait/ResultAck；bridge 也未覆盖 SubmitAsync |
| R3-ICD-005 | F04.BufferTransfer | `stream_window` 是 F07.StreamSubmit，不是 F04.BufferTransfer |

## 映射口径与边界

- 用脚本扫描 2026-12-25 近期候选模型文件（`*_v040.rs`、`*_v1.rs`、`memory.rs`、
  `timer.rs` 等）以及候选测试，按模型文件文档头显式命名的 interface 或同名方法
  建立映射；不按名称相似度外推。
- 本轮新模型已纳入映射：`cap_validate_bridge_v040`（F13.CapabilityValidate）、
  `device_submit_v040`（F08.Submit/QueryCompletion/CancelDrain）、
  `resource_bundle_v040`（F12.Delegate/BundlePrepare/BundleFinalize/PressureView，
  含 BindAdmission 的 bundle 绑定）。
- 大多数候选是未接默认路径的 host/纯状态模型；`cyxia-kernel-core` / `cyxia-prototype` /
  `cyxia-ai-fs` 的候选模块已由无条件 `pub mod` 编入默认 AArch64 的依赖 crate 编译图，
  但没有 production caller。例外是 F04 blocking signed path（仅 `cyxia_startup_catalog`）
  与 F12 signed business profile 的构造点（仅 catalog + business package）；F09 timer
  只有 host 模型，其 `domain_platform` 接线文件不在编译图。没有新 syscall、
  没有 R7-* 正式 case PASS，也未运行 QEMU / native / EL0。
- 覆盖是**局部**的：`window_ledger` 只覆盖窗口容量账
  （`R_close` / `S+U+F_new<=C_W^lo`），不是 F12 完整多维账本或主体配额；
  F12.Reserve/Settle 行的 notes 标注 `window-account model only`。
  `candidate_symbols` 只证明对应文件和符号存在，不证明接口语义正确或已完成。
- `candidate_tests` 指向模型单测；`crates/ai-fs/src/output_object.rs` 的
  OutputObjects 单测是内联 `#[cfg(test)]`，所以该文件同时是 candidate_path 和
  candidate_tests。
- 本轮没有改动 `docs/design`；`r710_implementation_binding.csv` 与
  `r710_implementation_binding.py` 保持原语义。

## 校验（本工作树）

| 命令 | 退出码 | 摘要 |
|---|---:|---|
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；covered=86 / no_model=3 / tests_files=30 |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 14 passed |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS` / runtime=NOT_RUN |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；bound=0 / unbound=89 |
| `ruby -ryaml -e 'YAML.load_file(".github/workflows/v0303-preparation.yml")'` | 0 | YAML 可解析 |

未运行：QEMU / 真实 EL0 / AArch64 native 运行 / cargo 全量回归（本切片只新增
静态 CSV、守卫、单测与一行 CI 入口，不改 Rust 代码）。

## 仍缺（实现 binding 仍全部 UNBOUND）

- 89 个 interface 的 `implementation_symbol` 全部仍是 `UNBOUND`；候选覆盖
  不等于 binding。
- 上表 3 个 NO_MODEL 接口尚无任何候选模型。
- 除 F04 blocking signed syscall 适配外，已覆盖的候选模型都没有接入默认 owner 门、
  真实 ABI/syscall、F12/F13/F14 真门、持久化，也没有运行证据。
