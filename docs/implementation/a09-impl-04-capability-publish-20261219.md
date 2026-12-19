# A09 I04 capability/publish gate: CPU0-identity-free candidate (default off)

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-04-capability-publish-20261219`，
分支 `work/a09-impl-04-capability-publish-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`。未提交 commit。

> **状态：CANDIDATE_ONLY / default-off / 无生产调用者。** G1-IF-01 仍是 `NOT_READY`，
> 8 个 gap 全部 `OPEN`，正式门未改；未修改 `docs/design` 或 `contracts/g1`。默认构建行为、
> `BUSINESS_MASK`、CPU0 拒绝、`StaticControlCaps::lookup*`、`can_publish_fixed`、
> `can_publish_cpu0_v0199` 均未改变；没有把任何旧断言替换或删除。

## 1. 改动边界

新增默认关闭的 Cargo feature `unified-cpu-pool = ["v0303-realtime"]`（显式开启时会传递启用 `v0303-realtime`），只门控一个新的纯决策模块：

- `crates/kernel-core/src/security/unified_cap_publish.rs`（新，`cfg(feature)`）——
  `AuthorityGrant` / `UseObservation` / `AuthorityEpoch` / `RevocationState` /
  `CpuEligibility` / `CpuPlacement` 类型，`decide_authority`、`decide_capability_use`、
  `grant_from_cap_record`、`decide_placement` 纯函数及 8 个宿主单元测试。
- `crates/kernel-core/tests/v0303_unified_cpu_cap_publish.rs`（新，
  `#![cfg(feature = "unified-cpu-pool")]`）——公共 API 的 3 个宿主测试。

最小接线：`security/mod.rs` 增加 feature 门控 `pub mod unified_cap_publish;`；
`kernel-core/Cargo.toml` 增加 `unified-cpu-pool = ["v0303-realtime"]`（`default = ["v0303-realtime"]` 不变；显式开启该 feature 时会传递启用 `v0303-realtime`）；
`cap_record_v3.rs` 只增加只读 `CapRecordV3::is_valid()`（调用既有 `valid()`，不改任何规则、
不改变编码）。没有新增生产调用者，没有改任何控制面、scheduler、resident、settlement 或
role manifest 文件。

## 2. 审计基线（行号为当前工作树，`fb6e0482` 后新增 `is_valid` 使 cap_record 行号 +7）

| 位置 | 事实 | 候选为何不能只删条件 |
| --- | --- | --- |
| `security/cap_record_v3.rs:443` | `lookup` 开头 `if cpu != rm::CONTROL_CPU || !holder.valid()` | CPU 位置与 holder 校验混在一起；holder 校验必须保留并扩大为 identity + generation。 |
| `security/cap_record_v3.rs:403` | `issue_checked` 调 `manifest.can_act(role, r.holder, authority, 0)` | 把 CPU0 硬编码进 manifest 权限；该层属于 role-manifest 授权解耦。 |
| `security/cap_record_v3.rs:490` | `lookup_current` 把实际 `cpu` 传给 `manifest.can_act` | `role_manifest_v0199::can_act_validated` 仍有 `cpu != CONTROL_CPU` 拒绝，换 CPU 仍会被拒。 |
| `security/syscall.rs:171-172` | `can_publish_fixed` 要求 `executing_cpu == CONTROL_CPU` 且 `control_mask == CONTROL_MASK` | 发布资格与 CPU 位置绑定。 |
| `security/syscall.rs:188-189` | `can_publish_cpu0_v0199` 同样要求 CPU0 与单 bit control mask | 同上；不能直接删除，否则会把 CPU 位置变成授权。 |
| `security/syscall.rs:154-158` | `can_publish` 仅比较 caller==publisher（identity+generation）且非零 | 已有 holder 身份校验，但完全没有 cap/object generation、authority epoch、current revocation 输入。 |
| `security/syscall.rs:141-143` | `ProtectedRole` 只有私有 `identity`、`generation` | 现有发布门没有 cap/object generation 字段；候选只能要求未来受保护 adapter 提供。 |
| `security/cap_record_v3.rs:65-79` | `CapRecordV3` 有 `holder`（id/generation）、`record_generation`、`target.generation`、`state`、`deny_generation` | 没有 `authority_epoch` 字段；128 字节编码不改。`state` 1=live，2/3=fenced/retired；`deny_generation` 只在 v0301 family gate 一带有 revoke 计数语义。 |
| `security/cap_record_v3.rs:343-349` | `StaticControlCaps` 是单张 `&mut self` issue/fence 表 | 没有跨 CPU 共享读 / 当前撤销线性化的证明；纯 helper 不能替代同步设计。 |

结论：CPU 条件分散在 manifest、cap lookup 与 publish 三处。本 lane 只交付**纯决策候选**，
不接生产路径；`StaticControlCaps` 的 CPU 参数、`can_act` 与 `can_publish_*` 的 CPU0 条件都
保持原样，直到 G1-IF-01 与同批（B2）授权解耦有冻结规范。

## 3. 候选决策规则

- 权威决定（`decide_authority`）只接受 `AuthorityGrant` 与 `UseObservation`，**没有 CPU ID、
  mask、placement 参数**。依次拒绝：非法/为零的 holder；holder id 不符（`HolderMismatch`）；
  holder generation 不符（`StaleHolderGeneration`）；cap generation 为零或不符
  （`StaleCapabilityGeneration`）；object generation 为零或不符
  （`StaleObjectGeneration`）；epoch 为零（`InvalidAuthorityEpoch`）；当前 epoch 与授予 epoch
  不等（`StaleAuthorityEpoch`）；记录已 fence/retired 或当前观察为 revoked（`Revoked`）；
  当前撤销状态未知（`RevocationUnknown`）。仅 `RevocationState::Live` 且全部匹配才返回
  `AuthorizedUse`。
- `decide_capability_use(record, grant_epoch, observation)` 先用 `is_valid()` 校验规范记录
  并取 `record.holder`、`record.record_generation`、`record.target.generation` 作为 grant 事实，
  再走同一规则；`record.state != 1` 拒绝。记录无效返回 `InvalidCapabilityRecord`。
- 发布门复用同一 `decide_authority`：`AuthorityGrant.holder` 是受保护 publisher 的
  identity/generation，`UseObservation.holder` 是已认证 caller 的 identity/generation；
  publisher 与 caller 相等是现有 `can_publish` 语义的延续，另外还必须满足 cap/object
  generation、authority epoch、current revocation。
- 放置决定（`decide_placement`）在权威通过之后单独进行，仅取 `CpuPlacement { cpu, eligibility }`；
  `Eligible` 才算放置成功，`Ineligible`/`Unknown` fail-closed。`cpu` 只被保存，不参与任何比较；
  CPU0、CPU1、CPU3、7 与 `u32::MAX` 走同一路径。
- `AuthorityDenial::as_error()` / `PlacementDenial::as_error()` 只是宿主侧到既有
  `security::Error` 的便利映射，不是新 wire 错误码或验收身份。

## 4. 未证明的字段与开放 gap（本次没有闭合任何 G1-IF-01 gap）

| 项 | 现状 / 缺口 |
| --- | --- |
| `authority_epoch` | 不是 `CapRecordV3`/`ProtectedRole` 字段，没有冻结语义、签发者、编码或受保护 adapter；本候选只取非零且相等这一 fail-closed 规则。 |
| current revocation | 是调用者提供的观察值；没有跨 CPU 共享读/撤销线性化实现。`StaticControlCaps` 仍是唯一可变表（`&mut self` fence），不能把 `&self` lookup 当作撤销证明。`Unknown` 一律拒绝。 |
| publish 的 cap/object generation | 当前 `can_publish*` 完全没有这两个输入；候选将其声明为未来 adapter 必须提供的候选事实，没有 native 来源。 |
| eligibility | `CpuEligibility` 由外部 unified eligibility 决策提供；本模块不计算/认证 `online ∩ healthy ∩ admitted ∩ affinity ∩ feature ∩ partition`。 |
| 兼容/编码 | 无 wire/ABI/Schema 改动；不改 `CapRecordV3` 的 128 字节；没有冻结哈希或黄金向量。 |
| 证据等级 | 只有 host 单元/集成模型测试，不是 native/QEMU/实体 A53 证据，不是正式 TestRegistry 通过，也没有独立 oracle。 |

对应 G1-IF-01 八项（`semantic_fields` / `authority` / `lifecycle_and_linearization` /
`encoding_and_compatibility` / `finite_capacity` / `positive_negative_vectors` /
`independent_oracle` / `migration_and_retirement`）全部保持 `OPEN`。本候选是输入材料，
不声称任何 gap 已闭合。

## 5. 验证记录（工作树内 `git cyx-run`）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run cargo check --locked --offline -p cyxia-kernel-core --lib`（改动前基线） | 0 | Finished，基线可编译 |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool unified_cap_publish` | 0 | 8 passed / 0 failed |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool security::` | 0 | 664 passed / 0 failed（含新 8 个，旧断言全部保留） |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --lib security::`（默认 feature） | 0 | 656 passed / 0 failed（仅少 8 个 feature-gated 新测试） |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --test v0303_unified_cpu_cap_publish --features unified-cpu-pool` | 0 | 3 passed / 0 failed |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --test v0303_unified_cpu_cap_publish`（默认 feature） | 0 | 0 tests（`#![cfg(feature)]` 编译掉，确认默认关闭） |
| `git cyx-run cargo clippy --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool --message-format short` | 0 | Finished；33 条既有 warning，`unified_cap_publish` 无 warning |
| `git cyx-run rustfmt --edition 2024 --check <two new files>` | 0 | 新文件格式干净 |
| `git cyx-run cargo fmt --all -- --check` | 非 0（既有无关文件） | 28 处既有 fmt 差异，均不在本 lane 文件；未改其它既有文件格式 |
| `git diff --check` | 0 | clean |

首次新测试草稿因 fixture 用了 holder generation 0（落到 `InvalidHolder` 而非期望码）退出
101；已把 fixture 改为 generation 2 后重跑，上表为最终结果。

未运行（NOT_RUN）：QEMU、实体 A53、Chromium、全 workspace 测试、native/signed resident 启动、
1/2/4 CPU 运行、正式 G1/G2/G3/G4/G5 门、独立 oracle。本 lane 没有改动或冻结
`docs/design`、`contracts/g1`，也没有 commit。

## 6. 补充：REV-10 / REV-11 settlement caller 修正（2026-12-19）

本节记录对 `fb6e0482` 上 83 项集成候选状态的后续审核修正；不改设计/合同/G1 门状态，
不改变默认 feature 集、默认 CPU0 settlement 路径或 `recover` 的 CPU0 检查。

- **REV-11（ineligible CPU 不 fault）**：`settlement::recover_admitted` 把
  `!admitted(executing)` 从 `Err(Unauthorized)` 改为 `Ok(None)`：不 claim、不 apply、
  mailbox 保持 PENDING；缺失执行槽、零/外来 supply 和 claim identity 不一致仍然是
  `Unauthorized`。`settle_pending_business` 在非 CPU0 尝试预留前调用同一谓词，false 时
  直接返回 `Ok(())`，不预留 grant、不结算、不 fault/fence。
- **REV-10（host 假账本与生产一致）**：`native_scheduler_settlement_harness.rs.in` 的
  `Ledger` 现在与真实 `Cpu0BudgetLedger::reserve_kernel_with_wall` 的 CPU0-only 契约一致：
  `cpu != 0` 返回 `Denied`。删除依赖假 CPU1 成功 admission 的 caller 用例，新增/改写用例
  断言 predicate=false → `Ok(())`、mailbox 仍 PENDING、active/spent 不变且
  ledger `issued/settlements == 0`；predicate=true 的 CPU1 在 admitted 消费者之前被
  CPU0-only 账本拒绝（谓词只调用一次，`admitted` 未进入）。`kernel-core` 单测用真实
  `Cpu0BudgetLedger` 断言 CPU1/2/3/MAX 均 `Denied` 且账本未变，CPU0 正例可预留。
  绑定源摘要与 `upstream.lock.json` 的 profile digest 已同步；未提升门状态。

### 本轮实际命令（均在本 worktree 内）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_scheduler_settlement -v` | 0 | 6 tests OK；默认/feature host Rust cases 全通过（含新增/改写 REV-10、REV-11 用例） |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --features unified-cpu-pool --locked --offline role_budget_v0199::tests::recovery_reservation_rejects_every_non_cpu0_and_keeps_the_cpu0_control` | 0 | 1 passed / 0 failed（1002 filtered out） |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire tests.host.test_chromium_binding_freshness -v` | 0 | 19 tests OK（默认边界与源摘要绑定保持） |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_recovery_admission tests.host.test_settlement_wake_handshake tests.host.test_realtime_worker_settlement -v` | 0 | 6 tests OK |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_console_retry -v` | 0 | 1 test OK（编译执行了新的 `settle_pending_business`） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 默认构建通过，31 warnings（并发构建写满外置卷曾 exit 101；空间恢复后重试 exit 0） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features unified-cpu-pool --locked --offline` | 0 | feature 构建通过，31 warnings |
| `git diff --check` | 0 | clean |
| `git cyx-run cargo fmt --all -- --check` | 1 | 30 处既有无关候选文件 fmt 差异，均不含本次改动路径；未格式化其它既有文件 |

未运行（本轮）：QEMU、实体 A53、全 workspace 测试、Chromium、native signed resident 运行、
正式 G1/G2/G3/G4/G5 门。未 commit。
