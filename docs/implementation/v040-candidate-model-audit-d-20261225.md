# V0.4.0 / R7.10 候选模型独立审计 D（reclaim / submit_async / buffer_transfer / recovery rebind / wait timeout / signed profile / coverage guard，2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
- 分支 / HEAD：`work/v0.4.0-20261225` / `695dc371e8b98b13ff14e7531ee19feabd9ebafa`
- 设计状态：Proposed / independent review pending；runtime `NOT_RUN`。本审计未改
  `docs/design/**`，未提升门，未新增 syscall/ABI，未提交 commit。
- 审计时间：2026-12-25 23:40 起（Asia/Shanghai）。审计期间有其他 lane 在
  `ipc_wait_bridge_v040.rs` / `signed_syscalls.rs` 增加 default-off
  `v040-ipc-wait-bridge-trial` 接线；该接线不在本报告范围，本报告只评价
  `WaitModel`/桥的 timeout 语义。bridge 文件头因该接线更新而改变，但本报告
  检查的是更新后的 `timeout_blocking_recv` / `enroll_blocking_recv` 实现。

## 范围与结论

| 范围 | 候选 / 改动 | 对应测试 | 结论 |
|---|---|---|---:|
| F03.ReclaimRequest | `crates/prototype/src/domains/tasks/reclaim_v040.rs` | `prototype --test reclaim_v040`（14） | 未发现确认问题 |
| F04.SubmitAsync | `crates/kernel-core/src/security/submit_async_v040.rs` | `submit_async_v040`（21） | 未发现确认问题 |
| F04.BufferTransfer | `crates/kernel-core/src/security/buffer_transfer_v040.rs` | `buffer_transfer_v040`（12→13） | **D-01 已修** |
| F14 RecoveryCoordinate | `recovery_obligation_v040.rs` `rebind_after_restart` | `recovery_obligation_v040`（17） | 未发现确认问题 |
| F04 wait timeout | `ipc_wait_v040.rs`、`ipc_wait_bridge_v040.rs` | `v040_ipc_wait`（16）、`v040_ipc_wait_bridge`（10）、`v040_ipc_blocking`（5） | 未发现确认问题 |
| F12 signed profile | `signed_business.rs` `SIGNED_PROFILE`、`profile.rs` | `f02_parent_budget`（5）、AArch64 catalog `cargo check` | 与 `REFERENCE` 相等 |
| Coverage guard | `tools/verify_r710_candidate_coverage.py` | guard（exit 0）、coverage unittest（15→16） | **D-02 已修** |

审计方式：逐个通读源码、内置文档与测试，按旧代/stale token、无证事实、容量边界、
单次终态、重放与授权分层做对抗性走查，并对每条修复加回归断言。未运行 QEMU /
真实 EL0 / native 运行；这些不是本报告的正向证据。

## 已修问题

### D-01（已修，模型内确认漏洞）：Unknown→Cancelled/Failed 后错误暴露“已交付引用”

- 位置（修前）：`crates/kernel-core/src/security/buffer_transfer_v040.rs` 的
  `delivered_reference` 只排除 `Submitted/InFlight/Unknown`，其余状态返回
  `record.reference`。`mark_unknown` 在 `InFlight` 时先保存了 reference 快照
  （注释明确它“不是交付事实”）；`resolve_unknown(Cancelled|Failed)` 后状态为
  `Cancelled`/`Failed` 且 `reference` 仍为 `Some`，于是
  `delivered_reference` 返回了从未被确认交付的引用。例如
  `submit→start→mark_unknown→resolve_unknown(Cancelled)` 后返回 `Some(...)`。
- 冲突：`delivered_reference` 的文档承诺 “only after a confirmed delivery”；
  `mark_unknown` 也承诺参考快照不成为交付。把 Unknown 的否定解决结果当成交付会
  让调用者错误启动复制/读取。
- 修复：给 `TransferRecord` 增加 `delivered: bool`（`buffer_transfer_v040.rs:332-336`），
  只在 `deliver` 成功（`:1080-1081`）或 `resolve_unknown(Delivered)`（`:1211-1212`）
  置真；`delivered_reference` 按该事实返回（`:511-513`）。Unknown 快照继续保留
  以便 Delivered 解决，但不等于交付；delivered 后 cancel/timeout 仍能读到已交付
  引用。ACK / business / stop 的独立语义未改。
- 回归：`crates/kernel-core/tests/buffer_transfer_v040.rs:975`
  `unknown_resolved_without_delivery_does_not_expose_a_delivered_reference`
  覆盖 Unknown→Cancelled 与 Unknown→Failed 均须 `None`、再 resolve 仍为 `None`、
  `copy_reference` 被拒，并覆盖 Unknown→Delivered 的正例。**修前该测试 exit 101**
  （`left: Some(...) right: None`）；修后 `buffer_transfer_v040` 13/13 通过，exit 0。

### D-02（已修，守卫过宽）：`Type::method` 可被任意同名 `fn`/其他 impl 满足

- 位置（修前）：`tools/verify_r710_candidate_coverage.py` 的 `symbol_in_text`
  对两段符号只独立检查“某处声明了 `struct/enum/... Type`”和“任意 `fn method`”，
  不要求该 `fn` 位于这个类型的 `impl` 中。实测如下文本会让
  `DemoModel::query` 与 `DemoModel::publish` 都通过：
  `pub struct DemoModel; pub struct OtherModel; impl OtherModel { fn query() {} } pub fn publish() {}`。
  这样清单可把别的类型的方法或自由函数冒充成候选接口符号。
- 修复：新增 `_method_impl_in_text`（`tools/verify_r710_candidate_coverage.py:201-223`），
  只接受行首 `impl`（含泛型/`unsafe`/trait impl）头部含该类型、块体含该 `fn`；
  `symbol_in_text:198` 改用它。注释/字符串剥离与单段符号声明检查不变。现有 89 行
  全部仍通过（`COVERAGE_ONLY_PASS`，89 covered / 0 no_model）。
- 回归：`tests/host/test_r710_candidate_coverage.py:309`
  `test_qualified_symbol_requires_an_impl_for_that_type` 用上述反例断言两符号均
  报 `not found`。覆盖单测 15→16，全部通过 exit 0。

## 逐项核对（未发现确认问题）

- **Reclaim**：`reclaim_eligible`（`reclaim_v040.rs:604-614`）要求 resident、非
  pin、`active_leases==0`、非 must_keep、`stop_proof` 为 `Stopped{evidence!=0}`；
  `Unknown`/`Required`/无 `trusted_backup` 的 `Checkpointed` 均 false。候选只从请求
  categories 与该 domain 的 resident 页生成；`page.bytes <= remaining` 后才减额
  （`:538`），`checked_add`/`retained.push`/proof/容量/代际溢出均在第一次状态变更
  之前返回；`retained_refs` 满或表满不部分释放；按 Rebuildable→Checkpointed→页号
  排序；代际仅在实际释放字节后 +1；同 request 重放走原结果。未找到越额或绕过
  pin/lease/UNKNOWN/stop-proof 的路径。调用者事实无法验证本身是已声明的模型边界。
- **SubmitAsync**：访问门是 `check_access`（`:646-665`）的
  `authorized_caller == Some(caller)` + endpoint id/generation + data_policy；
  `OwnerState::Accepted` 只在 `owner_reply`（`:734-760`）被当作 owner 的受理事实
  组成 reply，不是权限；撤销 caller 后 replay 在 `submit` 入口仍经过
  `check_access`（`:566-585`）而被拒。流路径校验 `(stream_generation,
  binding, seq, digest, immutable_chunk)`：generation→Stale、binding→Conflict、
  已发布 seq→同摘要返回原引用/异摘要 Conflict、跳号 Conflict、terminal Closed、
  seal 不匹配 Conflict（`:690-722`），`accept_next_chunk`（`:763-809`）先查 credit
  与容量再扣费；未发现 seq/digest/chunk 绕过。`bind_stream`/owner 输入是可信
  caller 输入，模型文档已将其列为边界，不构成“自报 Accepted 即授权”。
- **BufferTransfer**：`validate`（`:728` 起）逐项重查 endpoint generation/closed、
  view version/digest/published/retired、policy id/version/domain/revoked、scope
  generation/endpoint/domain、lease generation/scope/view/digest/policy/expiry/
  revoked；`now >= deadline|lease.expires_at|gate.expires_at` 拒绝，gate 的
  source/destination/domain/所有 VersionRef 也要精确相等；submit 要求 lease/gate
  未消耗，start/deliver 要求 `consumed_by == Some(transfer_ref)`；gate 仅跨域必需、
  同域带 gate 反而 Invalid。`ack`（`:1097`）只置 Acked 并单次返还 credit，不写
  business/stop；`mark_physical_stop_proven`/`record_business_outcome` 独立。Unknown
  只能 `resolve_unknown` 一次（`:1190-1215`），cancel/timeout/fail/ack 均不能越过；
  超时或取消后仍保留已交付 reference。除 D-01 外未发现确认问题。
- **Recovery rebind**：`rebind_after_restart`（`recovery_obligation_v040.rs:642`）
  先 `authorize`（当前 scope + `token.generation == self.generation`），再要求
  `original.owner == token.owner`、非零 `OwnerProofRef`；旧 token 在
  `advance_generation` 后 authorize 即 Stale（仍有测试固定）。重绑只写
  `rebound_generation`/`rebind_proof`，不改 original key/状态/stop_proof，也不发
  attempt；`is_bound_to`（`:1097`）仅当前代或本代重绑有效，下一代会失效。随后
  `coordinate` 仍必须 `original.stop_proof.is_some()`（`:869`）才可能发 attempt，
  因此 rebind 不绕过 stop proof，也不会复活旧 token；测试覆盖同 proof 幂等、
  异 proof Conflict、重绑后无 stop proof 为 `BlockedNoStopProof`。未发现确认问题。
- **Wait timeout / A02**：`expire`/`expire_wait` 只把 `Enrolled` 置 `TimedOut`；
  `complete` 只从匹配的 `Enrolled` 选 `Completed`；`cancel` 只在 `Enrolled` 时改
  终态，否则返回已选终态。`TimedOut` 时 `delivery=None`，不产生 completion；
  迟到 completion 的 `released_wait=None`。同 `wait_ref` 的新 deadline 只有对
  TimedOut/Cancelled 通过 `install_wait` 分配新的 `wait_generation`（递增、溢出
  检查）；旧 generation 的 cancel/expire_wait 返回 Stale，新 wait 只能消费一次
  completion（`released_wait` 保护）。故“同 wait_generation 至多一个终态”保持，
  未假造 completion。桥的 `timeout_blocking_recv` 只调 `expire_wait` 后 retire
  wait 并清 mapping，不创建 completion，不丢 seq；旧 wait_ref 因单调 next_wait_ref
  永不复用，late `complete_recv` 仍创建 sticky fact，随后 fresh wait 可 claim。
  未发现确认问题。
- **Signed profile**：`SIGNED_PROFILE`（`signed_business.rs:617-630`）用
  `new_with_parent_budget(WINDOW_NS, BudgetProfile::new(10ms,70ms), 360ms)`；
  `SchedulingProfile` 只有 window/budget(reserve,control)/pool 这 5 个标量字段，
  const assert（`:631-635`）逐一固定且与 `REFERENCE` 的构造逐字段相同；
  `f02_parent_budget.rs:91-94` 的 `assert_eq!(explicit, REFERENCE)` 通过（5/5）。
  catalog 条件下 AArch64 `cargo check` 也 exit 0（build-script output 含
  `cyxia_business_package`）。不是最终 F12 权威/单一账本，此边界未被本报告提升。
- **Coverage guard**：除 D-02 修复外，注释/字符串剥离（嵌套块注释、raw/byte
  string、char literal、lifetime）逐类检查；声明需真实关键字（`fn/struct/enum/
  trait/type/const/static/mod/union/macro_rules!`），单段符号按词边界匹配。
  89 行均通过收紧后的 impl 关联检查；未发现其他可确认的过度放行。残留的词法
  边界是本题已有性质（非 Rust 编译器/类型检查器），不作为 binding 证明。

## 验证命令与退出码

cwd 均为 `/Volumes/MacData/CyxiaOS/v0.4.0`；Rust 命令经 `git cyx-run`。

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test buffer_transfer_v040 --locked --offline` | 0 | 13 passed（含 D-01 新测试）；修前新测试 exit 101 |
| `git cyx-run cargo test -p cyxia-kernel-core --test submit_async_v040 --test recovery_obligation_v040 --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_blocking --locked --offline` | 0 | 21 / 17 / 16 / 10 / 5 passed |
| `git cyx-run cargo test -p cyxia-prototype --test reclaim_v040 --test f02_parent_budget --locked --offline` | 0 | 14 / 5 passed |
| `git cyx-run rustfmt --check --edition 2024 crates/kernel-core/src/security/buffer_transfer_v040.rs crates/kernel-core/tests/buffer_transfer_v040.rs` | 0 | 两个改动 Rust 文件格式通过 |
| `git cyx-run env CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/F02-DIAG-6-20261220/native/periodic-off/fixture/catalog CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-f12-wire-target cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；含 `cyxia_business_package`（23 warnings） |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；89/89 covered，0 no_model |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 16 passed（含 D-02 新测试） |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；bound=0 / unbound=89，runtime NOT_RUN |

未运行：QEMU / AArch64 native / 真实 EL0 / 全量 workspace。全仓
`cargo fmt --all -- --check` 曾 exit 1，唯一 diff 在范围外且被其他 lane 改动的
`crates/kernel-core/src/control_plane/role_manifest_v0199.rs:935`；本报告改动的
两个 Rust 文件单独 `rustfmt --check` exit 0。候选覆盖 89/89 仍只是
`CANDIDATE_UNBOUND` 清单，不是 implementation binding 或运行 PASS。
