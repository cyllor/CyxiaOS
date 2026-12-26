# V0.4.0 F13 capability lookup — unified 路径 snapshot-view candidate gate（第17轮，2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
- 设计仍 **Proposed / runtime NOT_RUN / formal_verdict=false**；F13.CapabilityValidate
  仍是第16轮 owner D4 的窄 scope BOUND，`verification_status=NOT_RUN`。79 条 case 镜像
  不是语义覆盖；本轮没有提升任何门。
- 沿用工作树已有未提交改动，未 revert、未 commit；未改 docs/design、ledger、guard、
  dependency、Cargo/feature/ABI、其它 lane。

## 结论

第16轮后只有 `lookup_current` 的 `not(feature = "unified-cpu-pool")` 分支在三个
snapshot-view label 的成功路径上接入了候选 `StaticRootCandidateGate`；
`lookup_current_unified` 与 `lookup_current_authorized` 都还没有这一步。

本轮抽出共享的 feature-gated 私有 helper `recheck_current_snapshot_view`：它重读
当前表行和表持有的 watermark，执行
`static_root_gate_current` → `validate_static_root_current(..., SNAPSHOT_READ)` →
`admit_static_root_current`，把 `BridgeDenial` 映射为既有 `security::Error`，只返回
`()`（不返回 permit、不授予新用途）。`lookup_current`（非 unified）、
`lookup_current_unified`、`lookup_current_authorized` 都只在原有检查**全部通过后**，
对三个 snapshot-view label 调用它。旧检查、feature 关闭时的行为和其它 label 不变；
这仍是窄候选检查，不是 F13 完成或运行 PASS。

## 改动

| 文件:行（改后） | 改动 |
|---|---|
| `crates/kernel-core/src/security/cap_record_v3.rs:593-603` | 同步 `lookup_current` 文档：非 unified 分支及两条 unified 成功路径共用同一候选 wrap。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:644-650` | `lookup_current` 非 unified 成功分支改为调用共享 helper，行为/顺序与既有内联块一致。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:654-680` | 新增 `#[cfg(feature = "v040-cap-validate-bridge-trial")]` 私有 `recheck_current_snapshot_view`：gate → validate → admit，三类 denial 经 `BridgeDenial::as_error`，只可能追加拒绝。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:699-728` | `lookup_current_unified`：保留原 `lookup_unified` 及闭包中的 service_generation、`can_act_authority`、`verify_live` 检查并取 `record` 后，若 label 是三个 snapshot-view label 且 feature 开启，再走 helper；成功仍返回原 `record`。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:745-809` | `lookup_current_authorized`：在 `authorize_cap_use`、`verify_live` 均成功后，对三个 snapshot-view label 加同一 helper；成功仍返回原 `record`。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:932-943` | 更新 `current_static_root_observation` 的非测试 caller 说明（非 unified 与两条 unified 成功路径）。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:19-29,43-46,177-180` | 仅注释：调用路径补充两条 unified 成功路径；仍声明候选检查只可拒绝、F13 仍 NOT_RUN。 |
| `crates/kernel-core/tests/media_staging.rs:1748-1947` | 新增 `unified-cpu-pool` 特有表 fixture 测试块：真实 `ConfirmedBootPolicy` / `ValidatedRoleManifest` 上 `issue_root` 三个 snapshot-view root，覆盖两条 unified 入口。 |
| `docs/implementation/v040-f13-lookup-coverage-round17-20261226.md` | 本报告。 |

## 覆盖（host 测试断言）

- **有 gate 时通过**：`unified-cpu-pool + v040-cap-validate-bridge-trial` 下，
  `OperationsView` / `SecurityView` / `ControllerView` 三个 label 在
  `lookup_current_authorized` 与 `lookup_current_unified` 上都返回 `Ok(record)`；
  fixture 用真实 `ConfirmedBootPolicy`、manifest、`issue_root` 和真实表行。
- **revoked / 旧 watermark 拒绝**：`revoke_static_root_current` 把某个 snapshot-view
  root 的 watermark 从 1 升到 2 后（行仍 live、handle/record 均未变），两条入口都返回
  `Err(Error::Stale)`；同表兄弟 snapshot root 仍通过，随后各自 revoke 也返回 Stale。
  既有 `cap_record_v3` / bridge 单元测试继续覆盖旧 permit 在 admit 时被拒的
  validate/admit 语义。
- **非 snapshot label 不受影响**：新增 AdviceSend 单行表；feature 全开时两条 unified
  入口成功；对该表 `revoke_static_root_current` 后仍成功（该 label 不走窄 gate）。
- **feature 关旧行为不变**：只开 `unified-cpu-pool` 时同一三个 snapshot-view label
  的两条入口仍成功；只开 `v040-cap-validate-bridge-trial` 时既有
  `lookup_current` 真实表用例（media_staging）和 7 个 bridge 用例通过；默认 feature
  （两者都不开）下 4 个 bridge / 12 个 family / 15 个 media_staging 用例通过。

## 命令 / 退出码（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`，均经 `git cyx-run`）

日志目录 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/r17-f13lookup-logs/`。

| 命令 | exit | 结果 |
|---|---:|---|
| `cargo test -p cyxia-kernel-core --lib --test cap_validate_bridge_v040 --test cap_family_v1 --test media_staging --locked --offline` | 0 | 1034 lib + 4 + 12 + 15 passed |
| 同上 `--features v040-cap-validate-bridge-trial` | 0 | 1039 lib + 7 + 12 + 15 passed |
| 同上 `--features unified-cpu-pool` | 0 | 1073 lib + 4 + 12 + 15 passed |
| 同上 `--features v040-cap-validate-bridge-trial,unified-cpu-pool` | 0 | 1078 lib + 7 + 12 + 15 passed |
| `cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial,unified-cpu-pool --tests --locked --offline` | 0 | Finished；全部测试目标可编译 |
| `cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；46 warnings（沿用基线计数） |
| `rustfmt --edition 2024 --check`（本轮 3 个 .rs 文件） | 0 | 无输出 |
| `git diff --check` | 0 | 无空白错误 |
| `python3 -B tools/verify_r710_implementation_binding.py` | 1 | **仅剩 sha 失配**：R2-ICD-053 的 ledger `source_sha256`（`cap_validate_bridge_v040.rs`）+ dependency manifest 的 `cap_validate_bridge_v040.rs`、`cap_record_v3.rs`；另有并发 lane 的 `signed_control.rs` 失配。`bound=3 / unbound=86 / dependency_entries=21` 等计数未变。 |

本轮按写范围未改 ledger/guard/dependency，因此未刷新上述 F13 sha；需由 lead 在统一的
sha 刷新 lane 中重 pin 后复跑 guard。guard 报错中没有字段、计数或 case 语义错误。
`verify_r710_implementation_binding.py` 的 `STATIC_BINDING_GUARD_FAIL` 只是静态清单
sha 失配，不代表语义或运行结论。

现算 SHA-256（供 lead 刷新）：`cap_validate_bridge_v040.rs`
`da010863e58e64aa9b35a2ebb6f9aea900bcb85f92e073ada984599282e66538`；
`cap_record_v3.rs`
`8758e6c5c4906e01044605cb52668b044e6ebc574ce16fd204ecaae9dcb0be79`。

## 仍缺 / 边界

- 无 QEMU、真实 EL0/aarch64 运行镜像、全 workspace 测试或正式 MODEL_CHECK；
  `verification_status=NOT_RUN`、`formal_verdict=false` 均未变。上述 cargo 结果为
  host 测试/编译证据，不是 native 门。
- 候选 gate 仍是内存态、单所有者 watermark，CPU0 单主、不持久、不跨 CPU 线性化；
  无 reissue/delegation/审计；通用对象 cap、其它 label、`check_policy` 之外的
  持久状态等仍不在该窄绑定内。79 条 case 镜像不得读作语义覆盖。
- 第16轮的 F13 BOUND 仍依赖现有 9 条 dependency 的 sha；本轮源码改动后这些
  sha 已陈旧（见上），lead 刷新前 guard 不应被描述为通过。
