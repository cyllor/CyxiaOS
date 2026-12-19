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
| O4 trace loss | `RT_TRACE_LOST` 保持严格 FAIL 与 fail-closed。 | 不降级、不移出 `RT_LABELS`、不改 `check()`/`try_deliver`、不删标签/失败、不以可恢复前缀或截断制造 PASS；仅新增 `failure_class=TRACE_LOSS` 便于分类。 |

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
