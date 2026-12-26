# V0.4.0 / R7.10 F14 RecoveryLedger 代际重绑（B-02 复核与补强，2026-12-26）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
- 分支 / HEAD：`work/v0.4.0-20261225` / `695dc371e8b98b13ff14e7531ee19feabd9ebafa`
- 设计状态：`Proposed` / 运行 `NOT_RUN`。本轮只补未链接的候选 host
  模型、回归与记录；不提升门、不新增 syscall/ABI、不提交 commit。
- 写范围：只改 `crates/kernel-core/src/security/recovery_obligation_v040.rs`、
  `crates/kernel-core/tests/recovery_obligation_v040.rs` 和本文档；未改
  `docs/design/**`，未动其它 lane 文件。

## 结论

- `docs/implementation/v040-candidate-model-audit-b-20261225.md:81-95` 的
  **B-02 是旧快照**：它记录的是 round7 之前的源码。round7 已加入
  `OwnerProofRef` + `RecoveryLedger::rebind_after_restart`
  （`v040-r710-gap-closure-round7-20261225.md:14`），随后候选模型审计 D
  复核该修复“未发现确认问题”
  （`v040-candidate-model-audit-d-20261225.md:20,100-108`）。
- 本轮不放宽为“不 rebind 也可由当前 owner settlement”。保留显式
  `rebind_after_restart` 语义，并补上代际绑定：`OwnerProofRef` 现在同时
  携带 `proof_ref` 与 `generation`；`rebind_after_restart` 要求该
  `generation` 等于当前 ledger generation，否则 `Stale`。因此旧代 owner
  proof 不能在下一代重放。
- 重绑只恢复“当前代 token 可以按原 key 寻址”的资格；不改变原 key /
  generation / state / stop proof，不自行结算，也不发放 attempt。之后仍需
  该 key 的 bound stop proof 才能 `coordinate` 发 attempt，并由非零
  settlement ref 才可 `Resolved`。旧代 token 在 rebind 前后始终 `Stale`。
- 旧义务不会被静默丢弃：`advance_generation` 后 query 仍返回原 key 与
  generation，`total`/`unfinished` 仍计入。新增 3 个回归（17→20），覆盖
  Pending/Unknown/Unresolved 旧义务经 rebind + stop proof 的全路径、
  各 token 操作的 stale 拒绝、以及旧代/零值 OwnerProofRef 拒绝。
- 仍只是候选 host 模型：未链接、无持久化/冷启重放，无法验证真实 owner
  证明。不是正式 F14 实现或 PASS。

## 合同映射

| 设计出处 | 条款（行号） | 本模型对应 |
|---|---|---|
| `docs/design/v0.4/r7.10/modules/F14_Observability_Recovery.md` | :26 `F14.RecoveryCoordinate` 边界：专业 owner 提供真实停止和授权 | stop/owner/settlement 引用均为 opaque 非零值；本模型不制造权限或停止证据 |
| 同上 | :27 `F14.ObligationQuery`：关联原键与授权域 → 未决责任清单 | 按 scope/owner/generation 授权；原 key、state、stop proof 与有界分页 |
| 同上 | :35 故障顺序：保留原义务→按 owner fencing/停止/对账→独立确认实际义务终态；未证旧 owner fencing 禁止接管；尝试失败≠义务失败 | 升代保留原记录；仅当前 owner + 当前代 proof 重绑；`coordinate` 无 stop proof 为 `BlockedNoStopProof`；仅 owner settlement 置 `Resolved` |
| 同上 | :142 未知状态只查询真实 owner；由实际 owner 决定结果，F14 不合成新终态 | 模型不自动 settle、不自动重绑；状态改变必须持当前 token 并给出非零引用 |
| 同上 | :149 冷 OFF / F14 重启从持久真实义务清单恢复；不据诊断日志释放；期限外保守保管，不得删除 | `advance_generation` 不清 slots；query 仍展示旧代 key；仅显式 re-bind 开当前代寻址，不删除/不隐式终结 |
| 同上 | :202 `V04-LLD-F14-T02`：旧 owner 未证停/重复恢复时原责任保留，未 fence 不接管 | 旧义务在重绑/结算前仍 unfinished；无 stop proof 不发 attempt |
| `docs/design/v0.4/r7.10/18_ICD.md` | :153-154 F14 只关联/协调，不制造权限或专业停止证据；停止/持久证明由专业 owner 持 | 所有 proof 仅作引用；`OwnerProofRef`/`StopProofRef` 不提升为可验证授权 |
| `docs/design/v0.4/r7.10/interface_cases.csv` | :179-184 R2-ICD-060/061 的 N/E/C 行（含“真实旧义务可查询”“拒绝过期代际”） | 旧代 query 仍可读；stale token/旧代 proof 拒绝，不返回越权信息 |
| `docs/design/v0.4/r7.10/interface_catalog.csv` | :61-62 `F14.RecoveryCoordinate` / `F14.ObligationQuery`：`Proposed / UNBOUND`，原键去重、唯一 owner 门，`NO_NEW_PUBLIC_API` | 只改 host 模型，不加 ABI；scope/owner 交叉一律拒绝 |
| `docs/design/v0.4/r7.10/cross_module_cases.csv` | :265-266 R6-F14-D3-T01/T02；:422-423 R7-F14-D3-T01-RECOVERY-SETTLE / T02-NO-STOP-PROOF（only proved items settle；quarantine remains） | 仅实际 stop proof + owner settlement 才完成；Repeat 幂等、超时保留 |
| `docs/design/v0.4/r7.10/17_Common_Contracts.md` | :61 “旧权限…不可复活”；:75 “旧授权只解释历史事实，新的执行必须当前授权” | 旧代 token 不因 rebind 复活；旧代 OwnerProofRef 被 `Stale` 拒绝 |

## 旧 / 新语义

**B-02 描述的旧行为（round7 之前）**

- `advance_generation` 把 ledger 代际推进后，旧义务仍在 `slots` 中并由
  current-generation query 计为 `unfinished`；但 `authorized_slot_index`
  在没有 rebind 时只认 `original.generation == current` 的 key，旧 key
  的所有状态修改
  都 `Stale`，没有 re-bind / 迁移 API，义务永远清不了。

**当前行为（round7 显式 rebind + 本轮证明代际绑定）**

1. `RecoveryLedger::new` 设 scope 与 generation；`admit` 只接受当前代
   original（`RecoveryError::Stale` 拒绝旧代 admission）。
2. `advance_generation(next)` 只接受严格更大的非零 generation；slots 与
   `original` 字段完全不动。旧代 token 因 `authorize` 的
   `token.generation != self.generation` 在所有入口 `Stale`。current
   token 的 query 仍列出旧 key（`key.generation` 仍为旧值），`total` /
   `unfinished` 不丢。
3. 当前代同 owner token 对旧 key 直接 `coordinate` /
   `attach_stop_proof` / `settle_by_owner` / `record_*` / `attempts`
   都 `Stale`。错 owner 的 current token 是 `Unauthorized`。
4. 唯一解锁方式：同 owner 的 current token + 旧 key +
   `OwnerProofRef { proof_ref != 0, generation == 当前 generation }` 调用
   `rebind_after_restart`。zero `proof_ref` 或 zero generation →
   `InvalidProof`；generation 不等于当前 → `Stale`；当前代 key 或
   重复但不同 proof → `Conflict`；同 proof 同代重复 → 幂等 `Ok`。
5. re-bind 只写 `Slot.rebound_generation` / `rebind_proof`。原 key
   （含旧 generation）不变，state 不变，stop proof 不变，不发 attempt。
   随后 `is_bound_to(current)` 对该 slot 为真；其它旧 slot 仍各自需要
   re-bind。说明：已绑定到原 key 的旧代 stop proof 是原义务证据，不随
   代际失效；rebind 前它仍不能解锁任何操作，rebind 后可沿用（round7
   回归 `rebind_after_restart_is_bound_to_one_generation_and_keeps_prior_attempts`
   固定）。它本身不是授权，不能替代 current token 或 OwnerProofRef。
6. re-bind 后：无该 key 的 stop proof 时 `coordinate` 返回
   `BlockedNoStopProof` 且不产生 attempt；`attach_stop_proof` 后
   `coordinate` 才可 `AttemptIssued`（仍受 attempt budget 约束）。
   `settle_by_owner` 必须非零 settlement ref，置 `Resolved` 后 query
   `total` 不变、`unfinished` 减一，原 key 仍带旧 generation。
7. 下一次 `advance_generation` 让上一代 rebind 失效；再 re-bind 必须用
   新 generation 的 `OwnerProofRef`。旧代 token / 旧代 OwnerProofRef
   都不会因前一次成功 rebind 而获得任何权限。
8. 记录从不删除、不隐式 `Resolved`；未证停仍保留并计入 unfinished。

## 实现位置（file:line）

- `crates/kernel-core/src/security/recovery_obligation_v040.rs:252-280`
  `OwnerProofRef { proof_ref, generation }` 与 `new(proof_ref, generation)`。
- 同文件 `:549-555` `Slot.rebound_generation` / `rebind_proof`；
  `:616-633` `advance_generation`；`:635-689` `rebind_after_restart`
  （`:670-675` 零值与代际检查）。
- 同文件 `:1071-1082` `authorize`（旧 token 在此即 `Stale`）；
  `:1084-1101` `authorized_slot_index`（owner + `is_bound_to` 检查）；
  `:1114-1116` `is_bound_to`（原代或本代 rebind）。
- 同文件 `:832-875` `coordinate`（`:859` bound 检查，`:886-888`
  stop proof 缺失 → `BlockedNoStopProof`）；`:733-755`
  `attach_stop_proof`；`:792-813` `settle_by_owner`；`:987-1069`
  owner-scoped 有界 query。
- 现有回归：`crates/kernel-core/tests/recovery_obligation_v040.rs:492`
  `generation_advance_is_strict_and_old_generation_is_stale`；
  `:552` `old_generation_obligation_is_rebound_by_the_current_owner_with_new_proof`；
  `:690` `rebind_after_restart_is_bound_to_one_generation_and_keeps_prior_attempts`。
- 本轮新增回归：同文件 `:775`
  `advance_generation_keeps_unfinished_states_and_rebind_settles_them_with_stop_proofs`；
  `:888` `stale_generation_token_cannot_mutate_or_read_an_old_obligation`；
  `:989` `owner_proof_generation_must_match_before_rebind`。

## 回归断言

| 回归 | 覆盖 |
|---|---|
| `advance_generation_keeps_unfinished_states_and_rebind_settles_them_with_stop_proofs` | 升代后 Pending/Unknown/Unresolved 三态仍 `unfinished`（total=3, unfinished=3）且原 key.generation 不变；current token 无 rebind 时 coordinate/attach 为 `Stale`，旧代 OwnerProofRef 为 `Stale`；合法 current-gen OwnerProofRef re-bind 后无 stop proof → `BlockedNoStopProof` 且 0 attempt；attach 后 `AttemptIssued`；旧 token settle 仍 `Stale`，current owner settle → `Resolved`，total 3 / unfinished 0，len=3，原 key/generation 保持 |
| `stale_generation_token_cannot_mutate_or_read_an_old_obligation` | 升代后旧 token 的 query / attempts / coordinate / attach_stop_proof / record_owner_unknown / mark_unresolved / record_attempt_failed / record_attempt_timed_out / settle_by_owner / rebind_after_restart 全部 `Stale`；current token 无 rebind 时 attempts / record_* 仍 `Stale`；失败尝试不改变 obligation（Pending、attempt 仍 Issued）、记录仍在；rebind 后可看 attempt |
| `owner_proof_generation_must_match_before_rebind` | `OwnerProofRef::new` 拒绝 0 ref / 0 generation（`None`），结构体零值为 `InvalidProof`；非零但旧代 proof 为 `Stale`；错 owner 为 `Unauthorized`；当前代 key re-bind 为 `Conflict`；再 advance 后上一代 proof 仍 `Stale`、必须用新代 proof |

（以上 3 个新增 + 原有 17 个 = 20 个测试；原有覆盖还包括 exact key/owner
stop-proof 绑定、append-only、重试/attempt budget、owner settlement 的唯一
终态、容量边界与 owner/scope 隔离。）

## 实际验证（cwd 均为工作树；测试经 `git cyx-run`，rustfmt 直接调用）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test recovery_obligation_v040 --locked --offline` | 0 | `running 20 tests`，`20 passed; 0 failed; 0 ignored` |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | `1026 passed; 0 failed; 0 ignored` |
| `rustfmt --edition 2024 --check crates/kernel-core/src/security/recovery_obligation_v040.rs crates/kernel-core/tests/recovery_obligation_v040.rs` | 0 | Rust 文件格式通过 |

## 残余风险 / 未运行

- 仍为候选 host 模型：未接入任何默认路径/调度器/持久存储，无冷 OFF
  自动重放；不能把本报告当作 F14 运行证据。设计仍 `Proposed`，所有正式
  门 `NOT_RUN`，不宣称 PASS。
- `OwnerProofRef` / `StopProofRef` / settlement ref 都是调用者给的 opaque
  非零值；模型只校验非零与（对 owner proof）generation 相等，**无法验证**
  真实 proof 存在、真实 owner 授权或 fencing。`OwnerProofRef.generation`
  也是调用者断言，不是由 F13 等真实 owner 验证的。`proof_ref` 可被伪造
  的代际字段仍属候选模型的验证边界。
- 仅同 owner 重绑；跨 owner custody transfer / 换 owner 不建模（F14 设计
  要求实际 owner 清结，未做新所有权转移）。
- 没有自动 rebind；旧代未完成义务在显式 rebind 前只能被查询，不能被
  current token 修改（这是有意 fail-closed；需要调用者先用当前代 owner
  proof）。无证停/无 settlement 的旧义务会一直保留并占容量，未做期限隔离
  的真实实现。
- 未运行 QEMU / AArch64 native / 真实 EL0 / 全量 workspace；本轮只跑
  `recovery_obligation_v040` 与 `cyxia-kernel-core --lib` 及 rustfmt。
- 审计 B 正文（`:29,54,81-95`）仍是历史“待确认/未修”表述，未被本 lane
  修改；以 round7 记录、audit D 复核和本文档为准。
