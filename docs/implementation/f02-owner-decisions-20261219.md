# F02 2026-12-19 owner 决策（O1–O4）：设计同步、提交与验证证据

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-ow04-design-docs`
- 分支：`work/v0303-f02-ow04-design-docs`；起点：`741e5c9d0da8d979acadebcd8d52149d1b300c9e`（含 OW01 `a5edcac8`、OW02 `eb7d1a16`、OW03 `741e5c9d`；再前的集成基线为 `cc8e3ceb6bbb0ace95566d9b0694400343fea114`）
- 性质：owner 已批准 4 项决策（O1–O4）的设计册/实施文档同步与汇总。OW04 只改文档与 `docs/design/v0.30.3/manifest.json`、`SHA256SUMS.txt`；不改代码、测试阈值、verifier 或机器验收输入；不 push。
- 正式状态：`version=V0.30.3`、`revision=consolidated-r1`、`status=Proposed`、`formal_gates={G0: REVIEW_PENDING, G1: NOT_READY, G2: NOT_RUN, G3: NOT_RUN, G4-QEMU: NOT_RUN, G5-ARCH: NOT_RUN}`、`formal_MODEL_CHECK=NOT_RUN`、`runtime_tests_executed=false`。未提升任何正式门，未把旧失败或 QEMU 观察改为通过。

## 1. Owner 决策与已执行范围

| 项 | 2026-12-19 owner 决策 | 边界 / 保持语义 |
| --- | --- | --- |
| O1 启动期 Decision headroom | 仅在 staged cold-start 的 `await_deterministic_control` 启动范围内，把 Decision 域上限设为 **1.5 ms/100 ms**；稳态保持 `DECISION_DOMAIN_LIMIT_NS = 500_000` ns。 | 不全局放宽、不改其他 class/role/窗口；退出该范围（含所有返回/错误路径）恢复 500 µs；结算/超支拒绝不变。旧 a4 观测 `685,344 / 510,963 / 546,721 ns` 仍按稳态 500 µs 为超支，不重判；1.5 ms 约为最大观测的 2.19×，是 owner 批准的运行余量，不是硬件 WCET。 |
| O2 RT 观测容量 | 每 CPU `RECORDS` 从 **128→192**（覆盖 D3 实测总事件 ≈175 / D4 ≈128）。 | 事件/帧格式、`RT_TRACE_LOST` 严格 FAIL 与 fail-closed 语义不变；重算 metadata 账：`Trace<192>` 6,184 B、`TRACES` 24,736 B、`TRACE_BYTES` 24,812 B，比 128 时 +8,192 B。 |
| O3 90 s timeout 与失败分类 | 保持 `TIMEOUT_SECONDS=90`、`runs_per_case=1`，不续期、不重试；新增结构化**非 PASS** `failure_class`。 | `status` 仍 `FAIL`；保留原 error、timeout、失败证据与一次冷启动；`TIMEOUT_INCONCLUSIVE`、`TRACE_LOSS`、`GUEST_CONTRACT`、`EVIDENCE_INCONCLUSIVE`、`HOST_OR_VERIFIER_FAILURE`，混合为 `MULTIPLE_NON_PASS_CAUSES`；`host_telemetry` 是既有 host-phase runner-speed 诊断入口，不参与判定；不删失败、不改失败分母。 |
| O4 trace loss（历史：2026-12-19 第一批严格规则，已被同日 OW07 有界 trace-loss 修订取代，见 §7） | `RT_TRACE_LOST` 保持严格 FAIL 与 fail-closed。 | 不降级、不移出 `RT_LABELS`、不改 `check()`/`try_deliver`、不删标签/失败、不以可恢复前缀或截断制造 PASS；仅新增 `failure_class=TRACE_LOSS` 便于分类。 |

## 2. 已执行的代码提交与文件

基线 `741e5c9d` 已包含 O1–O4 的实现；本表列出实际提交与主要文件（完整清单见各提交与 OW01/OW02 报告）。

| 项 | 提交 | 代码/测试文件（主要） | 摘要 |
| --- | --- | --- | --- |
| O1 | `a5edcac85f53878a02782f9c8890acf70da62616`（7 files，+988/−41） | `crates/kernel-core/src/control_plane/role_budget_v0199.rs`；`kernel/src/arch/aarch64/production/signed_resident.rs`；`tests/host/test_f02_startup_decision_budget.py`；`tests/host/test_signed_recovery_admission.py`；`tests/host/test_signed_control_snapshot.py`；`tools/test_v19_native_security_source.py`；[OW01 报告](f02-ow01-startup-decision-headroom-20261219.md) | `STARTUP_DECISION_DOMAIN_LIMIT_NS=1_500_000`；`Cpu0BudgetLedger` 默认关闭的 startup headroom 状态与 `decision_limit_ns()`；`StartupDecisionHeadroom` RAII 仅在 `is_staged_epoch` 的 `await_deterministic_control` 内启用、Drop 在全部返回/错误路径恢复；`decision_credit`/reserve/settle/settle_measured/`minimum_decision_grant`/`fresh_domain` 使用同一生效 limit。 |
| O2 | `eb7d1a163956d305d36362949ba5e059fd419446`（3 files，+233/−5） | `kernel/src/arch/aarch64/production/signed_business/realtime.rs`；`tests/host/test_realtime_observation.py`；[OW02 报告](f02-rt-trace-capacity-20261219.md) | `RECORDS 128→192`；`TRACE_BYTES` 24,812 B；新增 192/6,184/24,736/24,812 布局 pin 与“第 193 条触发 `RT_TRACE_LOST`、sticky loss 保留原序前缀”等行为回归。 |
| O3/O4 | `741e5c9d0da8d979acadebcd8d52149d1b300c9e`（2 files，+461/−36） | `tools/verify_v0303_realtime_default.py`；`tests/host/test_v0303_realtime_default.py` | 非 PASS `failure_class` 分类与非 PASS 顶层汇总；`TIMEOUT_INCONCLUSIVE` 等常量与 `host_telemetry` 入口；`status=FAIL`、90 s、runs=1 与 `RT_TRACE_LOST` fail-closed 的 pin 测试。 |

## 3. 本次设计/实施文档同步（OW04，一个原子提交）

| 文件 | 变更 |
| --- | --- |
| [`docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md`](../design/v0.30.3/分册/F02_CPU调度与进程管理.md) | `:149` 每 CPU 128→192 条；`:154` 补 staged cold-start/`await_deterministic_control` 的 Decision 1.5 ms/100 ms、观测最大 685,344 ns、稳态 500 µs、退出恢复、超支完整保留，并链接本文。 |
| [`docs/design/v0.30.3/分册/F11_AI控制平面与策略闭环.md`](../design/v0.30.3/分册/F11_AI控制平面与策略闭环.md) | `:154` 单次预算行注明稳态 ≤0.5 ms；仅 staged cold-start 按 F02 的 1.5 ms/100 ms 例外，退出恢复稳态 0.5 ms。 |
| [`docs/design/v0.30.3/分册/F13_统一安全底座与审计.md`](../design/v0.30.3/分册/F13_统一安全底座与审计.md) | `:557` `resource.decision_slot_us` 注明 REF 500 us 为稳态；owner 2026-12-19 批准仅 staged cold-start 启动期例外 1.5 ms/100 ms，退出恢复 500 us。 |
| [`docs/design/v0.30.3/03_需求与验收追溯矩阵.md`](../design/v0.30.3/03_需求与验收追溯矩阵.md) | 在 RT 矩阵表末新增 RT-T36/T37 注：每 CPU 192 条与启动 headroom 属 owner 批准的设计修订，不删失败、不改重试/失败分母，其它判据保持。RT 行文字不改，以保持与 RT CSV/证据计划逐字一致。 |
| [`docs/design/v0.30.3/04_实施阶段与开放事项.md`](../design/v0.30.3/04_实施阶段与开放事项.md) | 新增 `### 2026-12-19 owner 决策（O1–O4）` 记录及边界；正式门状态不变。 |
| [`docs/implementation/v0303-realtime-default.md`](v0303-realtime-default.md) | `:59` 每 CPU 128→192 条。 |
| 本文件 | 汇总决策、提交/文件、测试证据、残余与文档不一致。 |
| [`docs/implementation/f02-startup-decision-budget-20261219.md`](f02-startup-decision-budget-20261219.md)、[`docs/implementation/f02-rt-default-diagnosis-fixes-20261219.md`](f02-rt-default-diagnosis-fixes-20261219.md) | 末尾追加简短 Addendum 指向已执行决策；历史失败/旧观测/红线原文不改写。 |

`docs/design/v0.30.3/manifest.json` 与 `SHA256SUMS.txt` 仅由 `python3 -B tools/verify_v0303_consolidated.py --refresh` 重新生成：只有变动设计文档条目（F02、F11、F13、03、04）的 `bytes`/`sha256` 及 manifest 自身摘要变化；`version`、`revision=consolidated-r1`、`status=Proposed`、`formal_gates`、`formal_MODEL_CHECK`、`runtime_tests_executed` 不变。

## 4. 测试与验证证据

### 4.1 OW04 复跑（本工作树，2026-12-19）

| 命令（工作树内） | 退出码 | 结果摘要 |
| --- | ---: | --- |
| `git cyx-run env RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_f02_startup_decision_budget tests.host.test_realtime_observation tests.host.test_v0303_realtime_default` | 0 | 56 tests OK（6 + 2 + 48） |
| `git cyx-run env RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_signed_recovery_admission tests.host.test_signed_control_snapshot tools.test_v19_native_security_source` | 0 | 62 tests OK（8.0 s；含 7 + 18 项 Rust harness） |
| `git cyx-run env RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v <rt-default workflow 的 16 个 host 模块>` | 0 | 112 tests OK（40.4 s）；含 `test_chromium_window_maintenance`、`test_realtime_catalog_inputs`、`test_realtime_worker_settlement`、`test_realtime_publication`、`test_signed_startup_wait`、`test_realtime_observation`、`test_v0303_realtime_default`、`test_f02_rt_default_capture_replay`、`test_f02_rt_evidence_drain`、`test_f02_coordination_pacing`、`test_f02_rt_media_topup_recovery`、`test_f02_startup_decision_budget`、`test_signed_worker_dispatch`、`test_signed_scheduler_settlement`、`test_native_arena_recovery`、`test_signed_startup_packages` |
| `git cyx-run python3 -B tools/verify_v0303_consolidated.py --refresh` | 0 | 文档 20、machine_inputs 25、local_links 787；`formal_gates` 保持 G0 REVIEW_PENDING / G1 NOT_READY / G2/G3/G4-QEMU/G5-ARCH NOT_RUN |
| `git cyx-run python3 -B tools/verify_v0303_consolidated.py --self-test` | 0 | 通过，negative_controls 16 |
| `git cyx-run python3 -B tools/design_archive.py --check` | 0 | 521 files verified；SHA-256 `b6e60c21e4a07d820829abdb0a98fd5f05956789ff774f2573cba6fdcbb6a5fc` |
| `git cyx-run python3 -B tools/verify_v0303_sync.py --self-test` | 0 | 设计同步/历史重建静态变异自测通过 |
| `git cyx-run python3 -B tools/verify_linux_app_compatibility.py --self-test` | 0 | 静态校验器自测通过（非 Linux/原生运行证据） |
| `git cyx-run python3 -B tools/check_f02_gap_regressions.py --json` | 0 | report 模式：8/8 设计锚点仍在，8/8 缺口仍 OPEN（非关闭证据） |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tools.test_design_archive tests.host.test_f02_gap_regressions` | 0 | 24 tests OK（6.7 s） |
| `git diff --check` | 0 | 无空白错误 |
| manifest 结构核对（对比 `HEAD:docs/design/v0.30.3/manifest.json`） | 0 | 仅预期 5 个文档条目的 `bytes`/`sha256` 与 manifest 自身摘要变化；顶层 `version`/`revision`/`status`/`formal_gates`/`formal_MODEL_CHECK`/`runtime_tests_executed` 全部相同 |

### 4.2 既往 lane 的实现证据（来自提交与 OW01/OW02 报告，OW04 未重跑全部 cargo 套件）

- **OW01**（[报告](f02-ow01-startup-decision-headroom-20261219.md)）：`cargo test -p cyxia-kernel-core --lib role_budget_v0199::tests` 23 passed；`cargo test -p cyxia-kernel-core` 58 suites / 1,294 passed；`--features v0303-realtime-trial --test realtime --test realtime_strict` 36 passed；control on/off 的 aarch64 `cargo check` 通过；`test_f02_startup_decision_budget` 6 tests OK 且内置 Rust ledger harness 8 passed；`test_signed_recovery_admission`、`test_signed_control_snapshot`、`tools.test_v19_native_security_source` 62 tests OK（OW04 复跑同为 62 tests OK）。新测试覆盖稳态 500 µs 拒绝 500,001 ns、启动期允许 600,000 与精确 1,500,000 ns、拒绝 1,500,001 ns、退出/下一窗口恢复 500 µs，以及 settle/settle_measured 使用生效 limit。
- **OW02**（[报告](f02-rt-trace-capacity-20261219.md)）：`test_realtime_observation` 2 passed、realtime host batch 45 passed、signed batch 16 passed、`cargo test ... realtime` 17 passed；aarch64 dev 构建的实际 `kernel_metadata_charge`：默认 RT **105,412**、browser-capacity+RT **513,462**、jit-tombstone+RT **517,254**、group-parallel+RT **366,022**、native-fork-vm（无 RT 资产）**502,346**、group-arena（无 RT 资产）**513,227**，均 ≤ 524,288；5 份带 report ELF 通过宿主 `check_charges`。
- **OW03 / O3–O4**（提交 `741e5c9d`）：本次 OW04 复跑的 `test_v0303_realtime_default` 48 tests OK；覆盖 `status=FAIL`、`TIMEOUT_SECONDS=90`、`runs_per_case=1`、`host_telemetry` 诊断入口与 `RT_TRACE_LOST` 严格 FAIL；PASS verdict 不携带 `failure_class`。

## 5. 残余、未运行与 owner note

- **未跑 native QEMU**：O1–O4 与本次设计同步均未做 lifecycle 签名、未重跑 `rt-default` 三 case；没有新 QEMU/native 身份证据，旧 a4 失败记录（含 `RT_TRACE_LOST`、Decision 超支、90 s timeout）原样保留。宿主测试/编译期账本不是时序 oracle，不能替代 RT-P2/RT-P3 或正式门证据。
- **owner note — O2 合成混合元数据超界**：把 RT 资产合成进 `v0303-native-fork-vm-trial` catalog 时，192 下 `kernel_metadata_charge` 为 **527,150 B**，超过 524,288 B 行 **2,862 B**（128 时为 518,958 B，可容纳）；编译期 `const assert` 会直接拒绝该组合，且当前 CI/RT fixture 不组合这两类资产。`v0303-group-arena-trial` + RT 为 538,031 B（128 时已超 5,551 B），不是本改动回归。若未来要让 RT 与该混合组合共存，须另行 owner 裁决容量或回收字节，不能只改 `RECORDS`。
- **O1 数值范围**：685,344 ns 是锁定 QEMU/PMU 补丁下的一次宿主线程 CPU 时间观测，不是物理 WCET；1.5 ms 是 owner 对既有最大观测的选择，不代表正式时序证明。
- **O3/U1**：`failure_class` 只增加非 PASS 分类；a3 budget-off 的 90 s QMP timeout 机制仍有 U1 残余（既有证据指向 evidence/drain starvation，未完成新 native 复现），分类不把它改为 PASS，也未声称已修复。
- **OW01b 消费者**：`tools/v0199_budget_trace.py` 与 `tools/verify_v0301_d01_startup.py` 的 startup Decision quota 区分由后续 OW01b/task-42 另行跟进；OW04 未改这些 verifier/工具。
- **SG-1 来源绑定**：OW01 改动后的 `signed_resident.rs` sha256 `409c4564…` 与 OW02 改动后的 `realtime.rs` sha256 `fe61adb0…` 尚未重绑到 `ports/chromium/sandbox_profiles.json`（仍为旧值）；`tests.host.test_chromium_binding_freshness` 当前失败（7 errors + 2 failures，首个报错 `Native reference changed: .../realtime.rs`）。这属既有 SG-1 待办，OW04 按授权只改文档/manifest，未改 Chromium 绑定。
- **正式门**：仍 `Proposed`；`G0=REVIEW_PENDING`、`G1=NOT_READY`、`G2/G3/G4-QEMU/G5-ARCH=NOT_RUN`、`formal_MODEL_CHECK=NOT_RUN`、`runtime_tests_executed=false`；`RF-T02` 与 `RT-T36/37/38` 仍 `NOT_RUN`。

## 6. 文档不一致 / 观察（OW04 未越权修改）

1. **F02 源行号锚点漂移（既有）**：`F02:154` 的 `minimum_decision_grant` 链接仍为 `signed_resident.rs#L1644`，但当前源码函数定义在 `signed_resident.rs:1972`（在 OW01 前已是 `:1974`）；同段的 `window_path.rs#L228` 也不是四索引检查的当前起点（`validate_links` 在 `:229`，四索引分支在 `:238` 之后）。OW04 按“仅授权编辑”未重锚，建议单独以当前源码重锚所有 `file:line` 引用。
2. **`docs/implementation/v0303-realtime-default.md` 的冷启动段落未同步**：`:59` 已按任务改为 192，但 `:64` 的冷启动 mirror 仍只写“让这个阶段等到原有 Decision 额度完整可用再开始”，未包含 F02:154 新增的 1.5 ms/100 ms staged headroom；其 `minimum_decision_grant` 链接 `#L1580` 也早于当前源码行号。OW04 未在任务列出的行之外改动该文件。
3. **历史报告中的旧值保留**：`f02-rt-default-a3-qmp-timeout-triage-20261219.md` 的 `RECORDS=128` / `Trace<128>` 是旧 artifact 的实测记录；`f02-startup-decision-budget-20261219.md` 的 500 µs 选项与 `f02-rt-default-diagnosis-fixes-20261219.md` 的 O1–O4 裁决前映射均保留为历史，已在两份文件末尾加 Addendum 指向已执行决策，不回写旧结论。
4. **验证器/工具仍使用旧值**：`tools/v0199_budget_trace.py` 与 `tools/verify_v0301_d01_startup.py` 的 startup quota 区分（OW01b）尚未在本次提交内；`tests.host.test_chromium_binding_freshness` 的 SG-1 重绑仍待集成。二者不属于 OW04 授权写集。

## 7. 同日后续 owner 修订（OW05–OW07）与 OW08 设计同步

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-ow08-design-bounded-loss`
- 分支：`work/v0303-f02-ow08-design-bounded-loss`；起点：`8cb108567ce4384633f3998a17686d0e824c1c58`（含 OW05 `9de8ca53` + `16f42208`、OW06 `86ace8b3`、OW07 `8cb10856` 及 SG-1 rebind `3cce43ad`；基线 `e8eebe17793b532a7dcd42b11abd457774b07b94`）
- 性质：owner 同日后续修订的**文档同步**（OW08）与汇总。OW08 只改文档与 `docs/design/v0.30.3/manifest.json`、`SHA256SUMS.txt`；不改代码、测试阈值、verifier；不 push。
- 正式状态与上文一致：`version=V0.30.3`、`revision=consolidated-r1`、`status=Proposed`、`formal_gates={G0: REVIEW_PENDING, G1: NOT_READY, G2: NOT_RUN, G3: NOT_RUN, G4-QEMU: NOT_RUN, G5-ARCH: NOT_RUN}`、`formal_MODEL_CHECK=NOT_RUN`、`runtime_tests_executed=false`；未提升任何正式门。

**修订声明：O4 2026-12-19 第一批严格规则已被同日 owner 后续修订（OW07 有界 trace-loss）取代。** 上文 §1 的 O4 行、§3 的 OW04 记录以及 `f02-rt-default-diagnosis-fixes-20261219.md` 中 O4 的旧映射均作为历史保留，不篡改、不重写旧 e8 严格裁决与当时失败记录；自 OW07 起，verifier 按以下有界 trace-loss 语义判定。

### 7.1 OW05–OW07 修订、提交与报告

| 项 | 提交 | 报告 | 修订与边界 |
| --- | --- | --- | --- |
| OW05 慢 cadence fair-drain | `9de8ca5331920720b231019cc4457f6d0b645138` + `16f42208eee4787d350ff7b15bcc1694310976d4` | [OW05 报告](f02-ow05-evidence-fairness-20261219.md) | 仅 `cyxia_business_realtime` 编译：每个 progress/Budget/Business 证据帧为有界 `DrainFairness` 补充 1 个 credit（上限 3），due Roles turn 以 credit 排水 recovery report 与 RT trace（recovery 取第一个 slot，两者 pending 时交替）；每次 console turn 仍最多一帧，无 DF04 in-turn loop/refill；非 RT 保持原 schedule；不改 O1/O2、console quota、预算/阈值/记录格式，fast cadence 行为不变。 |
| OW06 settlement Recovery headroom | `86ace8b3f27751bbd1524d64ee29894be7d5a898` | [OW06 报告](f02-settlement-recovery-headroom-20261219.md) | `SETTLEMENT_CPU_NS` 100,000→250,000 ns（观测最大 119,381 的约 2.09×；111,724/119,381 均被接纳；半额 checkpoint 125,000 仍高于观测最大；占 Recovery 8 ms/100 ms 的 3.125%）。`SETTLEMENT_WALL_NS=2,000,000` 与结算/超支 fail-closed 规则不变：实际 > grant 仍 `Fault::Budget`、照实入账不截断不豁免、每次仍最多一个 grant、不增加 turn 内工作。**不是 console quota** 调整；旧 100 µs 下 111,724/119,381 的 `V020_SIGNED_RESIDENT_OVERRUN ... c=100000` 失败记录保留、不改判。 |
| OW07 有界 trace-loss（修订 O4） | `8cb108567ce4384633f3998a17686d0e824c1c58` | [OW07 报告](f02-ow07-bounded-trace-loss-20261219.md) | 观测丢失仍必须显式报告且不得删除；仅 periodic（RT owner slot2）当 `1 <= lost <= 192`、不饱和（`c=0`）、丢失计数非递减，且最后一次 `RT_TRACE_LOST` 之后的下一个 `RT_RELEASE` 起至少 3 个周期作业完整闭合（`RT_COMPLETE`，末尾 `current is None`）时，才可依据该后段完整调度事实 PASS 并保留 `trace_loss` 证据；budget 用例、丢失超界/饱和、缺失/未闭合、STOP/TAIL、任何 fault 或报告 loss 仍 FAIL；此前 completed 不计入，关键义务不得由丢失补足。`RECORDS=192`、`TIMEOUT_SECONDS=90`、O1/O2/O5/O6 不变。 |

**SG-1 绑定残余（既有，未由 OW08 处理）**：起点中的 `3cce43ad` 曾把 OW05 `9de8ca53` + OW06 `86ace8b3` 后的 `signed_resident.rs` 重绑为 `4f895cf0…`（前值 `409c4564…`）；但随后的 OW05 follow-up `16f42208` 又修改了该文件，当前 SHA-256 为 `db0853b1…`，而 `ports/chromium/sandbox_profiles.json` 仍 pin `4f895cf0…`（`signed_business/realtime.rs` 的 `fe61adb0…` 仍与 pin 一致）。OW08 在起点复核 `tests.host.test_chromium_binding_freshness` 仍失败（9 tests：2 failures + 7 errors，首个 `Native reference changed: kernel/src/arch/aarch64/production/signed_resident.rs`）；按授权 OW08 只改文档/manifest，未改 Chromium 绑定，需 lead 后续统一 rebind。`f02-ow05-evidence-fairness-20261219.md` 与 `f02-settlement-recovery-headroom-20261219.md` 中各自“实施时未 rebind/未 native 复跑”的记载仍是当时事实。上述三项均未做 native QEMU 复跑，未关闭 O2 合成混合元数据超界、O3/U1 或任何正式门；本次同步不把旧失败改判为通过。

### 7.2 设计册与实施文档同步（OW08）

| 文件 | 变更 |
| --- | --- |
| [F02_CPU调度与进程管理.md](../design/v0.30.3/分册/F02_CPU调度与进程管理.md) | `:149` 将“丢失观测会使验证失败。”替换为上述有界 trace-loss 语义；保留 52,432 字节/每 CPU 192 条等其余文字。 |
| [03_需求与验收追溯矩阵.md](../design/v0.30.3/03_需求与验收追溯矩阵.md) | 在既有 2026-12-19 owner 注后追加“后续修订注（RT-T36 有界 trace-loss）”：明确按最后 loss 之后 ≥3 个完整闭合判定、否则 FAIL；不删失败、不改重试/失败分母。RT-T36 行文字不改，保持与 RT CSV/证据计划逐字一致。 |
| [04_实施阶段与开放事项.md](../design/v0.30.3/04_实施阶段与开放事项.md) | 在 O1–O4 owner 表后新增“后续 owner 修订（OW05–OW07）”小节；O4 行标注历史；记录 OW05/OW06、旧 e8 严格裁决保留历史、正式门不变。 |
| 本文件 | O4 行标注历史；追加 §7 修订声明、OW05–OW07 提交/报告、有界 trace-loss 语义、同步清单与验证证据。 |
| [f02-ow07-bounded-trace-loss-20261219.md](f02-ow07-bounded-trace-loss-20261219.md) | 将“设计同步由 lead 处理”的说明更新为已由 OW08 同步到 F02/03/04 与本文件 §7；历史失败与未运行项保持。 |

`docs/design/v0.30.3/manifest.json` 与 `SHA256SUMS.txt` 仅由 `python3 -B tools/verify_v0303_consolidated.py --refresh` 重新生成：只有变动设计文档条目（F02、03、04）的 `bytes`/`sha256` 及 manifest 自身摘要变化；`version`、`revision=consolidated-r1`、`status=Proposed`、`formal_gates`、`formal_MODEL_CHECK`、`runtime_tests_executed` 不变（diff 核对见 §7.3）。

### 7.3 OW08 验证证据（本工作树，2026-12-19）

| 命令（工作树内） | 退出码 | 结果摘要 |
| --- | ---: | --- |
| `python3 -B tools/verify_v0303_consolidated.py --refresh` | 0 | documents 20、machine_inputs 25、local_links 793（原 787，+6 为新增 owner/报告链接）；`formal_gates` 保持 G0 REVIEW_PENDING / G1 NOT_READY / G2、G3、G4-QEMU、G5-ARCH NOT_RUN |
| `python3 -B tools/verify_v0303_consolidated.py --self-test` | 0 | 通过，negative_controls 16 |
| `python3 -B tools/design_archive.py --check` | 0 | 521 files verified；SHA-256 `b6e60c21e4a07d820829abdb0a98fd5f05956789ff774f2573cba6fdcbb6a5fc` |
| `git diff --check` | 0 | 无空白错误 |
| `python3 -B tools/verify_v0303_sync.py --self-test`、`python3 -B tools/verify_linux_app_compatibility.py --self-test` | 0 | 既有设计同步与 Linux 应用兼容静态校验自测通过（非运行证据） |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tools.test_design_archive tests.host.test_f02_gap_regressions` | 0 | 24 tests OK（20.5 s；设计归档与 F02 静态锚点检查） |

manifest 结构核对（对比 `HEAD:docs/design/v0.30.3/manifest.json`）：仅 F02（`119480→120195` bytes，sha `89cb39cc…→91de3157…`）、03（`214737→215788`，`0470aead…→8f8ba6bd…`）、04（`35150→37856`，`a9425f53…→05a91946…`）三条及 manifest 自身摘要（`1a47413e…→26e5ab5a…`）变化；`SHA256SUMS.txt` 对应 4 行变化；顶层 `version`/`revision`/`status`/`formal_gates`/`formal_MODEL_CHECK`/`runtime_tests_executed` 全部相同。

附带既有 SG-1 复核（非本次改动、非必需门）：`git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_chromium_binding_freshness -v` 退出码 1，9 tests：2 failures + 7 errors，均因 `signed_resident.rs` 当前 `db0853b1…` 与 `sandbox_profiles.json` 的 `4f895cf0…` 不符；详见 §7.1 的 SG-1 说明。

未运行：QEMU/native RT trial、GitHub Actions 重跑、cargo 全量测试。本同步仅为文档/契约与静态校验，不构成运行或正式门证据。
