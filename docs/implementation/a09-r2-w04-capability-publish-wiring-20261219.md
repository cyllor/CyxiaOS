# A09 R2 W04 capability/publish wiring (default off)

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w04-capability-publish-20261219`，
分支 `work/a09-r2-w04-capability-publish-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`，并带有从
`work-a09-int-20261219` 复制的 51 项默认关闭候选改动。未 commit。

> **状态：CANDIDATE_ONLY / default-off。** G1-IF-01 仍 `NOT_READY`，8 个 gap
> 仍 `OPEN`；未修改 `docs/design`、`contracts/g1` 或正式门状态。默认路径、
> `BUSINESS_MASK`、CPU0 拒绝和默认 `Cpu0BudgetLedger` 均未改变。

## 1. 本次接线（相对十路集成基线的增量）

- `crates/kernel-core/src/security/cap_record_v3.rs`
  - 新增 feature 门控的 `UnifiedLookupContext`：明确携带候选
    `grant_authority_epoch` / `current_authority_epoch`、当前撤销观察和
    `CpuPlacement`。这些是候选输入，不是冻结的 G1 wire 字段。
  - 新增 feature 门控 `StaticControlCaps::lookup_current_unified` 与内部
    `lookup_unified`：由 `unified_cap_publish::decide_capability_use` 决定
    授权（holder identity/generation、capability generation、object
    generation、authority epoch、撤销），再由 `decide_placement` 用显式
    `CpuPlacement` 决定放置；`cpu` 不进入授权决定。
  - **真实 call site**：`StaticControlCaps::lookup_current` 在
    `#[cfg(feature = "unified-cpu-pool")]` 下改走
    `lookup_current_unified`。上下文的 epoch 来自已确认的
    `self.boot` / `policy.boot_epoch()`；撤销观察来自当前记录的
    `state == 1`；放置输入暂时保留旧 CPU0 判定
    （`cpu == rm::CONTROL_CPU` 才 `Eligible`），因此启用 feature
    也不会扩大默认可授权 CPU 集合。`#[cfg(not(...))]` 分支保留原有
    `check_policy + lookup + manifest.can_act(..., cpu)` 路径，默认构建
    编译语义不变。
  - `lookup_unified` 保留候选谓词没有覆盖的精确 `target.id` 比较，
    仍验证 holder、两类代际、epoch、fenced/revoked 状态和 label；它只
    在全部授权检查通过后才调用原 `verify_live` 回调。
- `crates/kernel-core/src/control_plane/role_manifest_v0199.rs`
  - 仅为 feature 路径新增 `ValidatedRoleManifest::can_act_authority`：
    从既有 `can_act_validated` 拆出 role / actor identity+generation /
    capability-bit 授权检查，不再内置 CPU0；放置由上层候选另行决定。
    旧 `can_act`、`can_act_validated` 与默认 manifest 校验保持原样。
- 窄 host/编译测试（feature 下编译；默认构建不编译这些新测试）：
  - `unified_lookup_decides_authority_without_cpu_and_places_separately`：
    CPU 0/1/3/7/`u32::MAX` 在 `Eligible` 时共享授权；同一授权在
    `Ineligible`/`Unknown` 放置下统一拒绝。
  - `unified_lookup_rechecks_holder_object_epoch_and_revocation`：
    holder identity/generation、cap/object generation、精确 target id、
    过期/零 authority epoch、`Revoked`/`Unknown` 撤销与 fenced 记录全部拒绝。
  - `unified_lookup_current_placement_keeps_legacy_cpu0_gate`：feature 下现有
    `lookup_current` 使用的 placement 仍只把 CPU0 标为 `Eligible`，其余拒绝。
  - `unified_authority_check_does_not_encode_cpu0_placement`：旧
    `can_act` 仍拒绝 CPU1，而候选 authority 检查不带 CPU0；stale actor
    generation / 非授权 cap 仍拒绝。

## 2. 未闭合的 gap（未冒充冻结或通过）

- `authority_epoch` 没有冻结字段/签发者；现有 `lookup_current` 使用
  已确认 boot epoch 作为候选值。显式上下文接口允许调用者提交
  grant/current 两个不同值，测试覆盖不匹配拒绝，但没有生产 epoch
  源或跨 CPU 同步线性化。
- 撤销仍是当前 `CapRecordV3.state`（以及调用者观察值），没有跨 CPU
  共享 revocation gate 或线性化证明。
- 放置没有接入 `unified_cpu` 资格快照：现有 `lookup_current` 仍以
  旧 CPU0 谓词作为 placement 输入，`lookup_current_unified` 的
  `Eligible` 只是调用者提供的候选事实，不是新的生产资格源。
- `issue_checked` / `issue_root` 仍使用旧 `manifest.can_act(..., 0)`；
  `syscall::{can_publish, can_publish_fixed, can_publish_cpu0_v0199}`、
  默认控制面 manager 和 resident/business 路径未改。无新 ABI 或 wire
  编码，`CapRecordV3` 的 128 字节布局不变。
- 本次只有 host/编译证据，不是 native/QEMU/实体 A53 证据；没有全
  workspace、Chromium 或正式 TestRegistry/oracle。

## 3. 实际运行的窄验证（工作树内 `git cyx-run`）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `cargo check --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool` | 0 | 通过（无本改动 warning） |
| `cargo check --locked --offline -p cyxia-kernel-core --lib` | 0 | 默认构建通过 |
| `cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool unified_lookup` | 0 | 3 passed |
| `cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool unified_authority_check` | 0 | 1 passed |
| `cargo test --locked --offline -p cyxia-kernel-core --test v0303_unified_cpu_cap_publish --features unified-cpu-pool` | 0 | 3 passed |
| `cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool security::cap_record_v3::tests::` | 0 | 6 passed |
| `cargo test --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool control_plane::role_manifest_v0199::tests::` | 0 | 9 passed |
| `cargo test --locked --offline -p cyxia-kernel-core --test media_staging --features unified-cpu-pool signed_startup_requires_authority_before_io_and_binds_exact_committed_state -- --exact` | 0 | 1 passed（feature `lookup_current` 路径） |
| `cargo test --locked --offline -p cyxia-kernel-core --lib security::cap_record_v3::tests::` | 0 | 3 passed（默认旧路径） |
| `cargo test --locked --offline -p cyxia-kernel-core --test media_staging signed_startup_requires_authority_before_io_and_binds_exact_committed_state -- --exact` | 0 | 1 passed（默认旧路径） |
| `cargo clippy --locked --offline -p cyxia-kernel-core --lib --features unified-cpu-pool --message-format short` | 0 | 既有 warning；本改动文件无 warning |
| `git diff --check` | 0 | clean |

未运行（NOT_RUN）：QEMU、实体 A53、Chromium、全 workspace、native signed
resident/signed_business 启动、1/2/4 CPU 与 CPU0 业务实跑、正式 G1/G2/G3/G4/G5
门、独立 oracle。未 commit。
