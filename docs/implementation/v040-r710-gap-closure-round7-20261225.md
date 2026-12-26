# V0.4.0 / R7.10 缺口补齐 — 第七轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / NOT_RUN。本轮把 **候选覆盖补齐到 89/89**，并修复了 3 个待议缺口与
默认路径声明错误；仍无正式 PASS、无新增 syscall 号、未提升门。

## 本轮 8 路

| 路 | 结果 | 验证 |
|---|---|---:|
| F03.ReclaimRequest 模型 | 新 `prototype::domains::tasks::reclaim_v040`：domain/category/byte_limit 选择、pin/lease/must_keep/stop proof 保留、proof 绑定、幂等/旧 domain Stale、retained 上界 | 14 |
| F04.SubmitAsync 模型 | 新 `security::submit_async_v040`：StableRef 不可变、owner 状态、stream seq/digest/chunk 一致性、admission 与 delivery 分离、幂等/Conflict | 21 |
| F04.BufferTransfer 模型 | 新 `security::buffer_transfer_v040`：lease/view/scope/digest/domain/gate 全验证、credit 单次、ACK ≠ 停止、Unknown 一次性解决、copy 不脱标 | 12 |
| B-02 修复 | `recovery_obligation_v040` 新增 `OwnerProofRef` + `rebind_after_restart`：升代后旧义务仍 query 可见，新代 owner 可带 proof 重绑旧 key；旧 token Stale、未证停仍 Blocked、不能删义务 | 17 |
| F04 timeout 对齐 | `ipc_wait_v040` 的 TimedOut 只结束该 wait_generation，不消灭 completion/seq；新 deadline → 新 wait_generation，旧 gen Stale；bridge 新增 `timeout_blocking_recv`；native Timeout 非终态对齐 | v040_ipc_wait 16 / bridge 10 / blocking 5 |
| F12 默认接线（无行为变化） | `signed_business::SIGNED_PROFILE` 改为 `SchedulingProfile::new_with_parent_budget(100ms, Budget(10ms,70ms), 360ms)`；与原 REFERENCE 逐字段相等 const 断言；默认路径经过显式父域构造入口；仍不是 F12 最终账本 | f02_parent_budget 5 |
| 审计 C | 修 C-01：coverage guard 把注释/字符串里的 token 当声明符号（AgentBind 仅注释）→ 改为剥离注释/字符串并要求声明；R2-ICD-005 symbol 改 `BindingRef`；C-02 CI 补 coverage unittest 与 paths | 15 coverage tests |
| 默认路径影响审计 | 校正此前误称：`domain_platform.rs` 不在任何 kernel 默认编译图（F09 仅 host model/测试），F04 blocking 只在 `cyxia_startup_catalog` signed 路径生效；默认依赖库确实编译候选（无 caller）；f12 signed profile 构造已接入 | 文档 `v040-default-path-effect-audit-20261225.md` |

**候选覆盖** 从 86/3 → **89/89 covered, 0 NO_MODEL**（`r710_candidate_coverage.csv`，`COVERAGE_ONLY_PASS`）；
`implementation_symbol` 仍 89/89 UNBOUND，binding guard bound=0。

## 合并验证

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test submit_async_v040 --test buffer_transfer_v040 --test recovery_obligation_v040 --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_blocking --locked --offline` | 0 | 21/12/17/16/10/5 passed |
| `git cyx-run cargo test -p cyxia-prototype --test reclaim_v040 --test f02_parent_budget --locked --offline` | 0 | 14 + 5 passed |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 15 passed |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | 89/89 covered, 0 no_model |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=0, unbound=89, runtime NOT_RUN |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 本轮全部改动后全量通过 |

## 仍未补齐（不能称完成）

- 候选覆盖率 100% 只是**有候选模型**，不是 implementation binding；89 interface 仍 UNBOUND。
- 默认编译*确实*编译了大量候选模型（kernel-core/prototype/ai-fs），但**无 production caller**；
  仅 F04 blocking（catalog signed 路径）与 F12 signed profile 构造是真实路径。
- `domain_platform` F09 timer delivery/close 不在任何 default kernel 编译图——此前文档错误已更正；
  F09 仍只是 host model。
- F12 仍未接 `DeploymentProfile` 真实预算、F12 单一账本、S+U+F=Q 或 window_ledger；
  `new_with_parent_budget` 保留 360ms/90ms 旧参考值，不算最终权威。
- F04 WaitModel/bridge 仍未接 native，无 F02 park/notify/timer/credit；timeout 语义已对齐。
- F03/F05/F06/F07/F08/F10/F11/F13/F14/F15 候选模型未接真实 owner/门/持久化。
- B-02 已修（同 owner 当前代可 rebind），跨 owner custody transfer 仍不支持。
- 未运行 QEMU / 真实 EL0 / native；未提升任何正式门。
