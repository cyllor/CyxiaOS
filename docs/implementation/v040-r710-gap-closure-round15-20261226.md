# V0.4.0 / R7.10 缺口补齐 — 第十五轮（2026-12-26，8 路收口）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN / formal false。本轮处理第14轮审计唯一无 owner 阻断的
R-13 与 R-15，顺手清掉 F13 ValidatedUse、case 镜像、F12 共享页去重、F04 poll/cancel 与
文档一致性缺口。

## 本轮 8 路

| 路 | 结果 |
|---|---|
| R-13 业务承诺比例 | 新 `BusinessCapacityLedger`（按 aligned window 对健康/在线 CPU 容量的 checked u128 时间积分；窗界清零、topology epoch 改变→Missing、0 容量→Missing 且禁止新承诺）；`domain_tasks.common_metrics` 的旧 `mask.count_ones()*business_budget_ns()` 已删。**仍不编译**：domain_tasks 不在默认编译图；RawFeatures.common 无 per-field present；准入未接。状态从 NOT_CLOSED→PARTIAL_OWNER_BLOCKED |
| R-15 历史保留 | 确认全树/git 对象/外置卷无 R7.9 输入；`verify_r710.py` 不再自相矛盾：输出 `HISTORICAL_UNAVAILABLE` + `OWNER_BLOCKED_R7_9_...`，`--require-historical` exit 2；manifest/static_evidence 对齐、CI 分支过滤加入本分支。OWNER_BLOCKED，未见伪 PASS |
| R-01 case 镜像 | `cross_module_cases.csv` 40 条（WaitEnroll 19 + ResultAck 21）的 case 级 actual_symbol/binding 与接口级 BOUND 同步；guard 新增镜像/双射检查（32 tests，原 30）；`required_when_case_selected` 全 true |
| R-04 ValidatedUse | `ValidatedUse` 保存 validate 时整份 FamilyRecord，admit 重比整份 record（parent/depth/object_kind 等均不可改）；cap_family 10→12 tests |
| F13 默认门 | `v040-cap-validate-native-gate-trial` 加入 kernel default（默认 catalog signed 构建会运行门）；7 处 hardcoded-default 测试更新；用含 business-package 的 F02 fixture 确认 `signed_control/native.rs` 实编；依赖清单 sha 已刷新；仍 default 外语义缺口（持久/跨 CPU 等） |
| F12 共享资源去重 | 新 no_std `SharedItemLedger` + `SharedBackingKey`/`ResourceItemKey`：两个 owner 引用同 backing 只计一次，重复引用幂等，异 digest/amount/instance 冲突，scope/generation 隔离；6 tests。独立候选，未接 Bundle/WindowLedger |
| F04 Poll/Cancel | 核实现有 19 syscall/flags 无合法等价入口；保持 UNBOUND，新增 4 条 source/race tests + owner decision packet（C1–C4）。不能擅自扩 ABI |
| 文档一致性 | `persistent-storage.md` 的 QEMU NOT_RUN 旧句加后补指针；新 `v040-current-state-index-20261226.md`；当前状态文档加 round14/15 指针；README 计数 tests 3 |

## 合并验证（最终树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test --workspace --locked --offline` | 0 | **4215 passed, 1 ignored, 0 failed**；360 binaries |
| 受影响 host tests 11 个模块（r710 binding/coverage/waitenroll/readme/historical + a09 + realtime default + 2 tool） | 0 | 217 passed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=2 / unbound=87 / dependency_entries=12 |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | STATIC_DESIGN_SELF_CHECK_PASS；`HISTORICAL_UNAVAILABLE`；formal false |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py --require-historical` | 2（设计如此） | 缺 R7.9 输入，拒绝声称历史保留 |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | covered 89/89 |
| `git cyx-run cargo fmt --all -- --check` / `git diff --check` | 0 | 通过 |
| legacy-desktop 1-vCPU storage QEMU 最终树重跑 | 0 | **PASS 6/6**；ELF `37629749…845cc6d7`，证据 `storage-evidence-legacy-r15-final` |

## 最终收口

- 第14轮审计的 16 项现全部有明确 disposition：2 CLOSED、13 PARTIAL_OWNER_BLOCKED、1 OWNER_BLOCKED；
  没有“NOT_CLOSED 且无 owner 阻断”的条目。详见
  `docs/implementation/v040-r710-review-closure-matrix-20261226.md`。
- 89 接口仍 2 个窄 BOUND，87 UNBOUND；verification_matrix 527 NOT_RUN，formal_verdict=false。
- 所有剩余项均有可复现候选测试/局部实现 + owner 阻断（ABI/真实 DeploymentProfile、R7.9 输入、
  F13 持久/跨 CPU、F07/F08 设备/IOMMU/IRQ、F09/F10 真实时钟/传感器、F12 唯一账本等）。
- 未提交 commit，未提升任何正式门。
