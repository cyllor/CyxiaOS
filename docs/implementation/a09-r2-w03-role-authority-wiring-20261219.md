# A09 round-2 W03 role authority wiring（默认关闭候选切片）

- 日期：2026-12-19。
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w03-role-authority-20261219`。
- 分支 / 起点：`work/a09-r2-w03-role-authority-20261219` / `fb6e0482`（含上一轮十路集成的 51 个未提交候选改动，与 `work-a09-int-20261219` 相同；本轮在该基线上增量修改）。
- 状态：**CANDIDATE / DEFAULT_OFF / PARTIAL**。仅 `cyxia-kernel-core` 的 `unified-cpu-pool` feature 下生效。
  G0 `REVIEW_PENDING`、G1 `NOT_READY`、G1-IF-01 八个 gap 全部保持 OPEN；未修改
  `docs/design`、`docs/design/v0.30.3/contracts/g1` 正式状态，未 commit。

## 接线

真实 role manifest 授权边界是 `StaticControlCaps::lookup_current`（`security/cap_record_v3.rs`）对
`ValidatedRoleManifest::can_act(role, holder, authority, cpu)` 的调用；其上游是
`security/ipc_receive_v3.rs::svc::{send,receive}::authorize`（native SVC64 IPC 适配边界）。

`unified-cpu-pool` 下：

- `security/cap_record_v3.rs:648` `authorize_cap_use`：由受保护 `CapRecordV3` / 已校验 manifest 构造
  `RoleAuthorityGrant` 与 `RoleAuthoritySnapshot`，调用 `role_authority_candidate::authorize_role`
  （holder identity+generation、capability id+record generation、object identity+generation、
  capability state（1/2/3 → Live/Fenced/Retired）、holder fence、authority_epoch / boot_epoch、
  manifest role/endpoint/cap 位），再单独调用 `placement_permits(Placement)`。
  **CPU 编号不进入授权输入**；`endpoint_id` 取自已校验 manifest 条目（该 lookup 边界原本没有独立
  endpoint 选择器，这一点见“剩余缺口”）。
- `security/cap_record_v3.rs:520` `lookup_current_authorized`：保留旧 `check_policy`、handle 高 32 位
  record-generation、holder/target/label/verify_live 检查及
  `policy.service_generation(role) == holder.generation`；保留 `StaticControlCaps` 的 holder fence。
  把旧 `manifest.can_act(..., cpu)` 换成上面的候选授权 + 独立 placement。
  `authority_epoch` 由调用者呈递，当前 scope epoch 暂由 `ConfirmedBootPolicy::boot_epoch()` 绑定
  （**候选占位，不是冻结的 F11 语义**）。
- `security/ipc_receive_v3.rs` `svc::Caller`（仅 feature 下）新增 `authority_epoch` 与
  `placement: Placement`；`svc::authorize` 在 feature 下校验 `placement.cpu == caller.cpu`
  后调用 `lookup_current_authorized`，默认分支原样调用 `lookup_current`。
- 默认路径：`lookup` 的 CPU0 检查、`lookup_current` 的 `manifest.can_act(..., cpu)`、
  `can_act_validated`、`endpoint_holder`、`validate_inventory`、`CONTROL_CPU`/`CONTROL_MASK`/
  `BUSINESS_MASK` 均未改。为复用检查把原 `lookup` 的公共部分抽成 `lookup_record`，保留原判断顺序
  （含 `require_live` 与错误码）；`lookup` 仍先拒 `cpu != CONTROL_CPU`。

## 测试（均 `git cyx-run`，退出码 0）

| 命令 | 结果 |
| --- | --- |
| `cargo test --locked --offline -p cyxia-kernel-core --features unified-cpu-pool --test role_authority_wiring` | 3 passed（CPU0/1/3/7/u64::MAX placement；入资格 CPU0 拒绝；holder generation、authority_epoch 过期、fence、capability state 2/3；旧 `can_act(...,0)` Ok / `...,1` Denied） |
| `cargo test --locked --offline -p cyxia-kernel-core --features unified-cpu-pool --test role_authority_candidate` | 8 passed（上一轮候选回归） |
| `cargo test --locked --offline -p cyxia-kernel-core --features unified-cpu-pool --test media_staging signed_startup_requires_authority_before_io_and_binds_exact_committed_state` | 1 passed（真实 `ConfirmedBootPolicy` + `StaticControlCaps` + `svc::send` 边界；feature 下额外断言 eligible 非 CPU0 通过、ineligible CPU0 拒绝、stale epoch / handle generation / wrong holder / fence 拒绝） |
| `cargo test --locked --offline -p cyxia-kernel-core --lib control_plane::role_manifest_v0199` | 8 passed（默认 feature，旧 manifest 检查不变） |
| `cargo test --locked --offline -p cyxia-kernel-core --lib security::cap_record_v3` | 3 passed（默认 feature） |
| `cargo test --locked --offline -p cyxia-kernel-core --test media_staging signed_startup_requires_authority_before_io_and_binds_exact_committed_state` | 1 passed（默认 feature，旧检查原样） |
| `cargo test --locked --offline -p cyxia-kernel-core --no-default-features --features unified-cpu-pool --test role_authority_wiring` | 3 passed（候选 feature 可独立编译） |
| `cargo check --locked --offline -p cyxia-kernel-core --features unified-cpu-pool --tests` | 0 |
| `rustfmt --edition 2024 --check`（4 个改动/新增 `.rs`）与 `git diff --check` | 0 |

## 剩余缺口（本切片未关闭）

- `role_manifest_v0199.rs:552` `can_act_validated`、`:433` `endpoint_holder`、`:279`
  `LifecycleBinding::authenticate_binding` 仍是 CPU0-only；`:358/:377` `validate_inventory` 仍要求
  `online_mask == REQUIRED_ONLINE_MASK` 且每个 `cpu_mask == CONTROL_MASK`。候选 `authorize_role`
  仍调用旧 `validated()`，所以 manifest 仍须是 CPU0 形态；没有放松 inventory。
- `signed_resident.rs` 的 `validated_lifecycle()` 调用（:2489/:3356/:4401/:4467）和
  `role_loader.rs:594` `registered_role_binding` 的 `cpu != profile::CONTROL_CPU` 未改。它们是
  CPU0 placement/装载/生命周期门，需要 F01/F02 冻结的 CPU inventory/generation 资格源与
  role_loader 多核所有权模型同批处理，本切片未碰。
- `authority_epoch` 无独立冻结生产来源：本候选把当前 scope epoch 绑定到 confirmed
  `boot_epoch()`；capability grant 里仍无独立 epoch 字段。需 F11 冻结。
- `Placement.eligible` 无生产资格源：当前由候选 `Caller` 传入（测试给 verdict），未接
  `security::unified_cpu` 的真实 inventory/qualification 源（F01/F02）。
- 本 lookup 边界没有独立 endpoint 选择器，grant 的 `endpoint_id` 来自已校验 manifest 条目；
  `endpoint_holder` 的 live endpoint 绑定仍未在候选路径上证明。
- 未运行 QEMU、实体、全 workspace、Chromium、native 启动；未改任何设计合同或正式门状态。
