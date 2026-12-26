# V0.4.0 / R7.10 缺口补齐 — 第十四轮（2026-12-26，8 路收口审计）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN / formal false；未改 `docs/design/**`、未新增 syscall/ABI、
未提升正式门。本轮 8 路逐条独立审计原 2026-12-25 复核报告的 R-01..R-16，并补了少量
缺失回归测试；8 份审计报告与 1 份新 README 计数测试。

## 收口审计结论（R-01..R-16）

| R | 状态 | 依据 / 残余 |
|---|---|---|
| R-01 | PARTIAL_OWNER_BLOCKED | 2 个 F04 窄 BOUND、87 UNBOUND、527 NOT_RUN；guard+12 依赖 sha 有效；owner Q1–Q4/真实路径证据缺 |
| R-02 | PARTIAL_OWNER_BLOCKED | `DeploymentSchedulingBudget` 已接 signed profile，4×90≠父域/迁核等有测试；仍 90/360 候选、无真实 DeploymentProfile 权威 |
| R-03 | PARTIAL_OWNER_BLOCKED | WindowLedger 生命周期/8-10-6/质量未知/跨窗测试齐；非完整统一账本，无 signed attach/C_W^lo 来源；新增 shrink 保留 P/A/Q 回归 |
| R-04 | PARTIAL_OWNER_BLOCKED | F13 family/衰减委托/创建授权/审计/native view gate 候选皆有测试；默认关闭、CPU0 内存态、不持久/不线性化 |
| R-05 | CLOSED | 最新代 CRC 失败不再回退旧槽，QEMU 6/6；残余只读诊断/槽 parity 属 owner |
| R-06 | PARTIAL_OWNER_BLOCKED | flags=0 blocking/E_TIMEOUT/WaitEnroll/ResultAck 窄 BOUND；CompletionPoll/CancelWait 无 ABI 入口、无 F02 park/F09 timer 真握手 |
| R-07 | PARTIAL_OWNER_BLOCKED | F14/F15 89 接口候选覆盖与测试存在，全部 UNBOUND；无真实消费/TestRegistry/Judge |
| R-08 | PARTIAL_OWNER_BLOCKED | F03 驻留/AIBuffer/共享只读候选有测试；native shared map 仍只 helper、无迁移、元数据字段不全 |
| R-09 | PARTIAL_OWNER_BLOCKED | F05/F06 候选模型与 round13 reclaim 测试通过；无生产 caller、snapshot 单卷、跨 owner 水位自证 |
| R-10 | PARTIAL_OWNER_BLOCKED | F07/F08 候选（连接池/流窗口/deadline/DeviceQuery 等）+12 round13/14 修有测试；ABI/IOMMU/IRQ/授权仍阻断 |
| R-11 | PARTIAL_OWNER_BLOCKED | F09/F10 timer 代数/close/wrap + time_quality/cost/energy 模型有测试；domain_platform 不在编译图，无真实 sensor/clock |
| R-12 | PARTIAL_OWNER_BLOCKED | `ControlCpuMembership` 候选 + 测试；默认仍 CPU0，boot/loader/signed_control 未接 |
| R-13 | **NOT_CLOSED** | `domain_tasks.rs:1999-2013` 仍 `mask.count_ones()*business_budget_ns()`（3 核 2700 milli-core），域未在默认编译图、无集成测试。round1 修正未覆盖真正 field20 |
| R-14 | CLOSED | README 498/65/103 与 CSV 一致；新 host 计数测试 3 条；verify_r710 严格 token 断言；manifest 34/34 匹配 |
| R-15 | NOT_CLOSED / OWNER_BLOCKED | verify_r710 无 R7.9 解包时 historical_preservation=NOT_CHECKED；树内/git 历史无 R7.9 输入，CI 未接 |
| R-16 | PARTIAL_OWNER_BLOCKED | host witness 构造器 `#[cfg(test)]`、守卫 3 条；生产 witness 适配器/差分/真实 TLS/DMA 未做 |

## 本轮补测 / 文档

- 新 8 份：`v040-closure-audit-01-14-20261226.md` … `v040-closure-audit-12-13-20261226.md`。
- 新 `tests/host/test_r710_readme_counts.py`（3）；`window_ledger` 12→13；`cap_creation_audit_v1` 9→11；
  `v040_ipc_blocking` 5→6；`stream_window_v040` 13→14；`timer` lib 58→59；`model_cache_v040` 13→14；
  `r13_business_commit_ratio_gap_guard` 2（显式记录 R-13 缺口，非验收）；r12 守卫 +3 断言。
- 未改 `docs/design/**`；未新增 BOUND；未提升任何门。

## 合并验证（最终树，round14 后）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test --workspace --locked --offline` | 0 | **4186 passed, 1 ignored, 0 failed**；357 binaries |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --test cap_validate_bridge_v040 --test media_staging --locked --offline` | 0 | 1037 + 7 + 15 passed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=2 / unbound=87 / dependency_entries=12 |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | 静态通过；historical_preservation=NOT_CHECKED |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | covered 89/89 |
| `python3 -B -m unittest` 四个 r710 host 模块 | 0 | 57 passed |
| `git cyx-run cargo fmt --all -- --check` / `git diff --check` | 0 | 通过 |

## 仍未完成

- 只差 **R-13（业务承诺比例的真实容量/区间积分）** 尚未关闭；R-15 及多数 PARTIAL 项需 owner 签字、
  R7.9 输入、真实 ABI/IOMMU/IRQ/时钟/设备 owner，本树只能给候选并保留阻断记录。
- 89 接口仍仅 2 个窄 BOUND；verification_matrix 527 NOT_RUN；formal false。
- 下一轮先关闭 R-13，再形成全 R-01..R-16 的最终 closure matrix 与 owner 待决清单。
