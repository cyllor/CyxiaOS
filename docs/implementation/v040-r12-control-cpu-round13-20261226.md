# V0.4.0 / R-12 控制 CPU 成员资格候选 — 第 13 轮（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 `Proposed` / `NOT_RUN` / `formal_verdict=false`。**本轮未提升门、未改默认路径、未新增
syscall 号 / ABI / 权限位、未改 `docs/design/**`。**

## 结论

第 8 轮只在 manifest 层加了「单个显式控制 CPU」（`ControlCpuEligibility`）：所有成员的
`cpu_mask` 仍必须等于同一个单比特。本轮把候选推进到 **显式成员资格 mask**：

- 新 `ControlCpuMembership`（非空、必须是 manifest `online_mask` 的子集）与
  `*_with_control_membership` inventory/validated 入口；每个成员的 `cpu_mask` 必须是其**非空
  子集**，不同角色可以有不同的合法 CPU 成员集合。
- 只有在 `ValidatedRoleManifest` / `LifecycleBinding` 的成员资格校验通过后，
  `cpu_permits_mask` 才按成员自己的多比特 mask 判定放置；`can_act`、`endpoint_holder`
  （`check_aux`/`check_snapshot_view` 的底层）和 `LifecycleBinding::authenticate_binding`
  都由该 mask 判定，不再有全局单 CPU 假定（候选路径内）。
- **默认入口原样保留 `LEGACY_CPU0`**：`validate`/`validated`/`validated_lifecycle`、
  `LifecycleBinding::new` 仍要求全部 `cpu_mask == CONTROL_MASK`（CPU0 单比特）。没有把 CPU1
  设为默认，没有把 candidate 接到 boot/control 默认路径。
- `role_loader.rs` / `signed_control.rs` **本轮只审计、未改**：它们仍以 `CONTROL_MASK` /
  `CONTROL_CPU` / `cpu::slot() != 0` 固定 CPU0（见下「调用点审计」），这是明确剩余的阻断。

## 改动（file:line）

| 文件 | 改动 |
|---|---|
| `crates/kernel-core/src/control_plane/role_manifest_v0199.rs:88-121` | 新 `ControlCpuMembership`：`from_mask(online, mask)` 拒绝空/离線/越界 mask；`admits(member_mask)` 要求成员 mask 非空且为其子集；`LEGACY_CPU0 = CONTROL_MASK`。placement 输入，不是授权。 |
| 同文件 `:126-128` | `cpu_permits_mask` 从「必须单比特」改为「非空 mask 包含该 CPU」；只有 validated manifest / `LifecycleBinding` 的已校验 mask 才进入该谓词（默认 validated 仍只可能 CPU0 单比特）。 |
| 同文件 `:334-354`（原 `new_with_control_cpu` 改走它）, `:408-432`（Linux candidate 同样） | 新 `LifecycleBinding::new_with_control_membership` / `linux_candidate_with_control_membership`；原 `new`、`new_with_control_cpu`、`linux_candidate*` 仍以 `LEGACY_CPU0` / 单 CPU eligibility 调它（单比特语义不变）。 |
| 同文件 `:491-497` | `ValidatedRoleManifest::control_cpu_membership()` 返回已校验成员 mask 的并集；`control_cpu_eligibility()` 仍要求全员同一单比特。 |
| 同文件 `:603-664` | 新 `validate_with_control_membership` / `validated_with_control_membership` / `validated_lifecycle_with_control_membership`；内部 `validate_inventory_with_control_membership` 用 `membership.mask() & !online_mask == 0` + `membership.admits(entry.cpu_mask)` 取代 `cpu_mask == control_cpu.mask()`。第 8 轮 `*_with_control_cpu` 转调此函数，单 CPU 语义 = 原语义。 |
| 同文件 `:1080-1416`（6 个新单测） | CPU0 / CPU1-3 合法；逐角色不同 mask；offline、空 mask、越界在线 mask、旧 CPU0 mask 与新 membership 互斥负例；多 CPU 成员 binding 认证；lifecycle manifest 成员资格。 |
| 同文件 `:1785-1816`（`v0302-candidate`） | Linux candidate membership binding 测试：CPU2/3 通过、CPU0/1 拒绝、不匹配 membership 拒绝。 |
| `crates/kernel-core/tests/r12_control_cpu_membership.rs`（新，136 行） | 外部 API 的 host 测试 + 源码守卫：boot/control 文件不得引用 `with_control_membership`/`with_control_cpu`；`role_loader.rs` 仍 `cpu_mask: profile::CONTROL_MASK` + `LifecycleBinding::new(...)`；`signed_control.rs` 仍 `member.cpu_mask != CONTROL_MASK`；默认入口仍 CPU0-only，显式 membership 才接受 CPU1-3。 |

只改了上述两个文件并新增该测试与本文档；未改权限位 / ABI / syscall，未改
`role_authority_candidate.rs`（不需要；其 placement 候选与 CPU 号无关，本轮无改动）。

## 语义与不变量

- membership 输入**只做 placement**：不授角色、capability 或对象权；`can_act` 仍要求
  role/actor/cap 完全一致，`check_aux` / `check_snapshot_view` 的 owner/endpoint/cap 检查
  原样，`check_aux` 等仍先用已验证 manifest（内存中可能被改就重新 validate）。
- 合法上界 = manifest 自己的 `online_mask`（当前仍强制 `== REQUIRED_ONLINE_MASK` 0b1111）。
  `from_mask` 先拒空、拒 offline 位，validation 再拒 `membership & !online_mask != 0`；成员
  `cpu_mask == 0`、含离线位、跨出 membership 都 `Denied`。绝不接受「把旧 CPU0 mask 套给
  CPU1 membership」或反之。
- 默认 `validate_inventory`/`LifecycleBinding::new` 仍经 `ControlCpuMembership::LEGACY_CPU0`
  （mask 1）校验，因此默认 validated manifest 只可能有 CPU0 单比特；默认鉴权不降级。
- 候选 API 均未接任何 boot/control 调用者（下方守卫测试固定之），只能由新显式调用者启用。

## 调用点审计（本轮只审计，不改）

全部改为调用默认入口、仍 CPU0-only（机器检查见守卫测试）：

- boot manifest 构造：`kernel/src/arch/aarch64/production.rs:1388`（`cpu_mask: profile::CONTROL_MASK`）、
  `:1288` / `:1400` `.validate()`；
- `signed_resident.rs:2784, 3851, 5183, 5249` 全部 `validated_lifecycle()`；
- `snapshot_catalog.rs:329`、`observations.rs:210`、`frames/dense.rs:179`、`file_durable.rs:215`、
  `file_read.rs:283`、`file_receipt.rs:153` 的 `manifest.validate()`；
- `v0199_control_bringup.rs:1368,1494,1710,1739` `validated()`；`v0199_advice_e2e.rs:802`、
  `v0199_role_selftest.rs:116` `validate()`。

仍硬编码 CPU0 的 **剩余阻断**（本轮未动，属 write scope 外或本轮不安全的改默认）：

- `role_loader.rs:387,613,656,704` 四处 `registered_slot()/cpu == CONTROL_CPU`；`:531`
  `cpu_mask: profile::CONTROL_MASK`；`:537` `LifecycleBinding::new`；loader 的单写者
  page-table/登记表 SAFETY 仍以 CPU0 为唯一 owner。
- `signed_control.rs:87` `member.cpu_mask != CONTROL_MASK`；`:163,183,210,239` 四处
  `cpu::slot() != 0`（`with_rpc` 的 `CONTROL_RPC` / `AUDIT_TRANSPORT` 静态表为单核所有）。
- `production` 目录仍有 36 处 `cpu::slot() != 0` / `== 0`、8 处 `CONTROL_*` 常量引用
  （含 `production.rs:1388` 的 manifest 构造）；`signed_resident` 的 role turn loop 仍以 CPU0
  为唯一调度/记账上下文。
- kernel-core 邻接层仍 CPU0：`control_plane/role_budget_v0199.rs` 11 处 `CONTROL_CPU/MASK`
  （如 `:226,250,365,440,601,635,690,708,836,938`）；`security/cap_record_v3.rs:582`；
  `security/syscall.rs:171-172,188-189`；`control_plane/cpu0_v0199.rs:31,93-94,118`；
  `control_plane/fixed.rs:23`（`valid_layout`）；`control_plane/cores.rs:212-241`
  （`new_fixed`）；`kernel/src/runtime/tasks/domain_tasks.rs:1465,1485`。
- 无部署配置来源可提供 membership：没有 DeploymentProfile / CpuSet 的 owner 裁决把实际
  在线 mask 变成控制成员资格输入；本轮只提供显式入参候选，不应从「online=4」擅自推成默认。
- 以上任一未接之前，不能在 CPU1-3 真实执行控制角色；无 QEMU/native 证据、无 R7.10 正式 PASS。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0，命令均 `git cyx-run ... --locked --offline`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `cargo test -p cyxia-kernel-core --lib role_manifest_v0199` | 0 | 17 passed（原 11 + 新 6），0 failed |
| `cargo test -p cyxia-kernel-core --features v0302-candidate --lib role_manifest_v0199` | 0 | 21 passed（默认 17 + v0302-candidate 的 4 个 linux 测试，其中新 1），0 failed |
| `cargo test -p cyxia-kernel-core --lib` | 0 | 1032 passed, 0 failed |
| `cargo test -p cyxia-kernel-core --features unified-cpu-pool --lib` | 0 | 1071 passed, 0 failed |
| `cargo test -p cyxia-kernel-core --features v0302-candidate --lib` | 0 | 1089 passed, 0 failed |
| `cargo test -p cyxia-kernel-core --test r12_control_cpu_membership` | 0 | 2 passed, 0 failed |
| `cargo check -p cyxia-kernel-core --lib` | 0 | Finished（无新 warning） |
| `cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat` | 0 | 默认 features，见下 |
| `cargo fmt --all -- --check` / `git diff --check` | 0 | 见下 |

## 未运行 / 仍缺

- 未运行 QEMU/实体机；未验证任何非 CPU0 控制角色可真实调度（调用链仍有上面的 CPU0 阻断）。
- 未把 membership 接进 `role_loader` / `signed_control` / `signed_resident`；未改设计中
  「无永久控制核」条款的实现/证据，设计仍 `Proposed`、运行 `NOT_RUN`。
- 未改 `docs/design/**` 与 binding ledger；89 接口绑定/verification 状态不受本轮影响。
