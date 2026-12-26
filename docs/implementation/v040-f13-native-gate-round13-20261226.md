# V0.4 F13 CapabilityValidate — NativeControl per-view 候选 watermark 门（第13轮，2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计 `docs/design/v0.4/r7.10` 仍 **Proposed / NOT_RUN**。本轮沿用工作树既有的未提交
改动，未回滚、未 commit；未改 `docs/design/**`，未新增 syscall 编号、wire 字段、
权限位或角色权限。

## 路径选择（B）

保持 `NativeControl.views: [Option<CapRecordV3>; ROLE_COUNT]` 原样，在
`NativeControl` 里新增按 view 的候选 root watermark（`view_gates`），把真实
native `read_snapshot` 门接上 `cap_family_v1` 的 `validate_use` / `admit_use`；
`retire_role` 的 view 退役路径 bump 该 watermark。全部在默认关闭的 kernel feature
`v040-cap-validate-native-gate-trial` 下（转发 kernel-core 的
`v040-cap-validate-bridge-trial`）。默认构建没有新字段、没有新调用。

这是**候选接入**，不是 F13 完成：watermark 仍是 CPU0 单所有者、内存态（
`static mut NATIVE` 的受保护控制块，`with_control` 串行化），不持久、不跨 CPU
线性化，无 reissue、无 descendant delegation、无审计投影；也仍没有 QEMU/native
EL0 证据。只加检查、不放权：原有 `check_snapshot_view`、参数/target 检查、
`read_protected_into` 的 `ViewGrant` 检查全部原样保留，新 gate 只可能拒绝。

## 改动

| 位置 | 内容 |
|---|---|
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:222-264` | 把原 `bridge_static_root` 的形状检查抽成私有 `bridge_snapshot_record`；`bridge_static_root` 的顺序/返回值不变（handle 高 32 位比较仍在 `is_well_formed` 之前）。 |
| `cap_validate_bridge_v040.rs:290-308` | feature 下新增 `bridge_native_snapshot_view(record,label,watermark)`：native view 没有 `StaticControlCaps` handle（`record_generation` 是 boot epoch，selector 是 `cap_id`），所以复用同一形状检查、跳过 `handle>>32==record_generation` 比较。 |
| `cap_validate_bridge_v040.rs:311-407` | feature 下新增 `NativeViewCandidateGate`（`new` / `watermark` / `is_closed` / `root_record` / `revoke` / `validate` / `admit`）。`validate`/`admit` 每次用当前 `CapRecordV3`+label 重新 bridge 并和绑定时记录比较（变化→`StaleObservation`），再走 `validate_use`/`admit_use`（撤销后旧 permit → `Family(StaleGeneration)`）。`watermark = u64::MAX` 时 `revoke` 关闭 root，不回绕。 |
| `kernel/Cargo.toml:344-349` | 新默认关闭 feature `v040-cap-validate-native-gate-trial = ["cyxia-kernel-core/v040-cap-validate-bridge-trial"]`；默认 feature 列表未变。 |
| `kernel/src/arch/aarch64/production/signed_control/native.rs:148-156` | `NativeControl` 新增 `#[cfg(feature=...)] view_gates: [Option<NativeViewCandidateGate>; ROLE_COUNT]`；`:185` 的 `empty()` 初始化。 |
| `native.rs:242-250` | `snapshot_label(role)` 把三个 snapshot 角色映射到 `Label::{OperationsView,SecurityView,ControllerView}`。 |
| `native.rs:305-334` | `bind_view` 在 `register_protected_view` 之前用该 view 的 record 建 gate（失败 fail-closed）；`retire_role` 留下的 watermark 会被下一次 bind 继承（`:311-319`），不回到 1。 |
| `native.rs:474-484` | `retire_role` 在 `snapshots.revoke_view` 之后、清 `views[index]` 之前 bump 该 view watermark（`gate.revoke()`；水位耗尽时 root 已 closed）。 |
| `native.rs:917-947` | `read_snapshot`：legacy `check_snapshot_view` 全部通过后，在本 view 的 gate/record 上 `validate`（缺失 gate → `RpcError::Auth`）。 |
| `native.rs:957-968` | 在唯一产出 snapshot 的 `read_protected_into` 之前再次从表里取 gate 做 `admit`（验证水位/记录仍相符）；`BridgeDenial::as_error()` → `security_error` 映射。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:61-68,48-60`；`cap_family_v1.rs:7-14` | 模块文档补 native feature 候选路径与仍缺项，明确默认构建不变、非 F13 完成。 |
| `crates/kernel-core/tests/cap_validate_bridge_v040.rs:340-595` | feature 下 3 个新测试（下面是覆盖点）。 |

新增测试覆盖：
1. `native_view_gate_round_trips_and_rechecks_the_current_watermark`（`:370`）：
   native 形状 record（`record_generation=7`、`cap_id=selector`、`source_role=6`）
   bridge → gate → validate → admit；`revoke` 后旧 permit 的 admit 与再次 validate
   都 `StaleGeneration`；以上一 watermark 重绑的新 gate 拒绝旧 permit
   （`InvalidRequest`）且能接受新 watermark 的 permit。
2. `native_view_gate_rejects_changed_rows_wrong_use_and_bad_shapes`（`:438`）：
   改 record generation/cap id/holder generation → `StaleObservation`；错 holder /
   target / required_rights → 家族拒绝；非 snapshot 形状/owner_group → `Unsupported`；
   fenced state → `StaleGeneration`；watermark 0 → `InvalidRecord`。
3. `native_view_gate_closes_at_watermark_exhaustion`（`:563`）：
   `u64::MAX` 时 revoke 返回 `Exhausted` 并关闭，之后 validate/admit 都 `RootClosed`。

## 测试 / 命令 / 结果

cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`，均经 `git cyx-run`（日志在
`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/r13-f13native-logs/`）。

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_validate_bridge_v040 --locked --offline` | 0 | **7 passed**（4 旧 + 3 新） |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | **1037 passed**（本轮前为 1031；期间其他并发改动增加了测试数） |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test media_staging --locked --offline` | 0 | **15 passed** |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_family_v1 --test cap_creation_audit_v1 --locked --offline` | 0 | 10 + 9 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test cap_validate_bridge_v040 --test cap_family_v1 --test cap_creation_audit_v1 --test media_staging --locked --offline` | 0 | 4 + 10 + 9 + 15 passed（默认 feature off） |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | **1032 passed**（默认 feature off） |
| `git cyx-run cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --tests --locked --offline` | 0 | Finished |
| `git cyx-run cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial,unified-cpu-pool --tests --locked --offline` | 0 | Finished |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v040-cap-validate-native-gate-trial --locked --offline` | 0 | Finished；23 warnings；`cyxia_business_package` 下 native.rs 新块被真实 typecheck |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；46 warnings；默认（feature off）不变 |
| `PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_signed_control_snapshot tests.host.test_signed_control_token_route tests.host.test_signed_control_off` | 0 | Ran 4 tests，OK（复用 native.rs 片段的主机 harness 仍过） |
| `rustfmt --edition 2024 --check`（本轮 4 个 .rs 文件） | 0 | 格式通过 |
| `git diff --check` | 0 | 通过 |

本轮日志还记录：`cargo test ... --features ... --lib` 曾因并发未提交的
`crates/prototype/src/domains/tasks/scheduler/profile.rs:177` const fn 内
`u64::from(cpu_count)`（E0658）暂时失败（不是本轮文件，未改）；该文件之后被其
所有者修复，以上重跑通过。

## 未运行 / 剩余阻断

- 未运行 QEMU / 真实 EL0/aarch64 链接镜像 / workspace 全量测试 / 正式 MODEL_CHECK；设计门仍
  Proposed / `NOT_RUN`。本轮的 native 证据只有 `cargo check`，不能作为门提升证据。
- watermark 是候选单一所有者、内存态、`&mut NativeControl` 的 CPU0 串行状态；
  无持久化、无跨 CPU 线性化、无 record reissue；初始水位是约定值 1，
  `restore_role` 重绑继承上一个 gate 的水位（不回到 1）。没有 `check_policy`/
  `ValidatedRoleManifest::can_act`/placement/`verify_live` 的额外输入（native 侧
  继续复用既有 `check_snapshot_view` 与上层 dispatcher 检查）。
- 新检查默认不启用（kernel feature off 时 `read_snapshot` 与之前完全相同），
  所以 F13 默认门接线仍未完成；仍缺 descendant delegation、创建授权、审计
  `AuditProjection` 与原子化的不可逆动作证明。
- `lookup_current_authorized` / `lookup_current_unified` 仍未加候选 wrap（本轮
  选 B，不做该 fallback）；native 的 `NativeControl` 没有纳入
  `StaticControlCaps`（路径 A 未选）。
