# V0.4.0 / R7.10 缺口补齐 — 第十六轮（2026-12-26，owner 裁决后 8 路）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
用户授权“按你的建议裁决”。本轮以 lead 的 owner 裁决记录为第 1 路，加 7 路并行落账/实施：
设计仍 **Proposed / runtime NOT_RUN / formal_verdict=false**，verification 527 仍 NOT_RUN，
未提交 commit。

## 本轮 8 路

| 路 | 结果 |
|---|---|
| Owner 裁决（lead） | 新 `v040-owner-decisions-20261226.md` D1–D10：接受两个 F04 窄 BOUND/默认启用；F04 Poll/Cancel 采 C4 保持 UNBOUND；F12 接受 100/10/90/70/360 为分支参考候选；授权 F13 窄 BOUND；R-12 online_mask 成员资格；其余维持阻断，R-15 接受 HISTORICAL_UNAVAILABLE |
| F13.CapabilityValidate BOUND | R2-ICD-053 窄 scope BOUND：implementation_symbol=`NativeViewCandidateGate`，source=`cap_validate_bridge_v040.rs`（sha `511a7031…`），native read_snapshot validate/admit；79 条 case 镜像同步。bound=2→**3**，dep=12→**21**；verification 仍 NOT_RUN；通用 cap/持久化/跨 CPU/reissue/审计不在此 scope |
| F12 owner 接受 | `v040-f12-owner-acceptance-round16-20261226.md`；6 个 F12 文档+audit+current index+closure matrix 加后补，`SIGNED_DEPLOYMENT_BUDGET` 标为 owner-approved reference candidate only；数值/行为未改，R-02/R-03 仍未闭合 |
| F04 owner 裁决落账 | `v040-f04-owner-signoff-round16-20261226.md`；WaitEnroll owner packet 顶部 Q1–Q5、Poll/Cancel packet Q1–Q4；Q1 接受当前 default-enabled；C4 保持两项 UNBOUND；不改 verification |
| R-12 默认成员资格 | 默认 `validate_inventory` 由 `manifest.online_mask` 派生 `ControlCpuMembership`（`LifecycleBinding::new` 同源）；候选测试含 CPU0/CPU1/多 bit/离线；默认 4-vCPU production-diagnostic QEMU PASS。boot manifest/loader/signed_control 仍 CPU0 单写者，CPU1-3 dispatch 仍 Denied，R-12 仍 PARTIAL_OWNER_BLOCKED |
| R-13 编译图尝试 | 临时恢复退役 `unified-runtime` 22 个模块声明/feature/build probe 后 `cargo check` 101：102 errors/9 files（缺 learning_replay、旧 API 名等），已全部回滚；证明需撤回 3d8c367e 退役决策，非安全窄接线。报告 `v040-r13-compile-round16-20261226.md` |
| F13 注释同步 | default-enabled 后 stale `default-off` 注释清理（native.rs、cap_validate_bridge、cap_family、cap_record、security/mod.rs、3 tests、kernel-core Cargo 注释）；未改行为；catalog check 0 |
| 决策一致性复核 | `v040-owner-decision-consistency-round16-20261226.md`：D2/D3/D6/D7/D8/D10 可执行；D1/D5/D9 须补条件；对 F13 79 条镜像声明“不是语义 PASS/需注意过度声明”；指出 R-16/R-05 残余等无 owner 决策 |

## 合并验证（最终树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test --workspace --locked --offline` | 0 | **4216 passed, 1 ignored, 0 failed**；360 binaries |
| r710 host 测试（5 个模块） | 0 | 66 passed（binding 33、coverage、waitenroll、readme、historical） |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=3 / unbound=86 / dependency_entries=21；runtime NOT_RUN |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | STATIC_DESIGN_SELF_CHECK_PASS；HISTORICAL_UNAVAILABLE；formal false |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | covered 89/89 |
| `git cyx-run cargo fmt --all -- --check` / `git diff --check` | 0 | 通过 |

## 结果

- 最终接口绑定计数更新为 **3/89 BOUND（F04.WaitEnroll、F04.ResultAck、F13.CapabilityValidate 窄 scope）**；
  `verification_matrix` 仍 527 NOT_RUN、`formal_verdict=false`。
- 16 项复核项状态与残余见更新后的 [v040-r710-review-closure-matrix-20261226.md](v040-r710-review-closure-matrix-20261226.md)。
- Owner 裁决只解除治理阻断，不伪造运行结果；F13 79 条 case 镜像、F12 候选预算、R-13 候选账本均不得读作正式通过。
