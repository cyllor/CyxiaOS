# V0.4 F13 CapabilityValidate — 注释同步（第16轮，2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`；未 commit。
- 设计 `docs/design/v0.4/r7.10` 仍 **Proposed / runtime NOT_RUN / formal_verdict=false**。
- 本轮只同步第15轮 default 启用后已失实的 F13 注释/rustdoc 与说明文档；不改行为、签名、
  feature 值、ABI/wire、`docs/design/**`、BOUND CSV、ledger 或 guard；未新增 syscall。

## 背景

第15轮已把 `v040-cap-validate-native-gate-trial` 加入 `kernel/Cargo.toml:19` 的 `default`
（catalog signed builds only），并转发 `cyxia-kernel-core/v040-cap-validate-bridge-trial`。
因此 “default-off F13 candidate / default build has no caller / default lookup path unchanged”
一类注释已失实。本轮改为：kernel default 已启用（catalog signed builds only）；候选 gate
只在既有检查之后追加拒绝，不放权；设计仍 Proposed、F13 仍 NOT_RUN。

## 改动（全部为注释/rustdoc）

| file:line（改后） | 更新 |
|---|---|
| `kernel/src/arch/aarch64/production/signed_control/native.rs:151-153` | `view_gates` 字段：Default-off → Default-enabled（catalog signed builds only）。 |
| `kernel/src/arch/aarch64/production/signed_control/native.rs:305-308` | `bind_view` 前注释：同上。 |
| `kernel/src/arch/aarch64/production/signed_control/native.rs:929-931` | `read_snapshot` validate 前注释：同上。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:19-31` | 去掉 “changes no default decision / no default syscall … calls it / default build is unchanged”；改为 “grants no new authority / only adds a refusal”，并写明 kernel default 启用 native-gate（catalog signed builds only）及其转发的两个候选检查点。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:40-42` | “helpers add no default-build lookup path or syscall caller” → 门控内 helpers 只由 snapshot-view `lookup_current` 调用。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:65-72` | `NativeViewCandidateGate` 段：default-off → default-enabled（catalog signed builds only）；保留 CPU0 单主/内存态/不持久/不线性化限定。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:172-175,293-294,406` | “no syscall or dispatcher calls it” → 唯一 caller 是 feature-gated `lookup_current`；“not a default-build authorization” → “not an authorization”；“Without the default-off bridge feature” → “Without the bridge feature”。 |
| `crates/kernel-core/src/security/cap_family_v1.rs:7-14` | 去掉 “default-off … / default build is unchanged”；改为 kernel default 经 native-gate 启用 feature 的两处候选 recheck；候选检查只能拒绝；F13 仍 NOT_RUN。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:386-387,436-438,639-644` | `StaticRootRevocationState`、`root_revocations` 字段与 feature wrap 的 Default-off → Default-enabled（catalog signed builds only）。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:593-600` | `lookup_current` 文档：feature 说明改为 kernel default 经 native-gate 启用（catalog signed builds only），删除 “default build is unchanged”。 |
| `crates/kernel-core/src/security/cap_record_v3.rs:891-897` | `current_static_root_observation` 文档：删 “Enabled only by the default-off … / no default lookup calls it”，改为 kernel default 启用及唯一非测试 caller 为 snapshot-view `lookup_current`。 |
| `crates/kernel-core/src/security/mod.rs:66-75` | 两处 `pub mod` 注释：删 “No gate or syscall uses it / default build has no caller”，改为 default-enabled kernel feature 经 bridge 的 snapshot-view 候选 recheck 到达。 |
| `crates/kernel-core/tests/cap_validate_bridge_v040.rs:3-8` | 测试头注释：删 “Nothing in the default build calls the bridge”，改为 feature 由 kernel default 启用（catalog signed builds only）。 |
| `crates/kernel-core/tests/cap_family_v1.rs:1-5` | 测试头注释：删 “unlinked / Nothing in the default build calls the model”。 |
| `crates/kernel-core/tests/media_staging.rs:1667-1672` | 测试注释：Default-off F13 candidate wrap → Default-enabled（catalog signed builds only）。 |
| `crates/kernel-core/Cargo.toml:14-17` | 仅 feature 注释：kernel-core 自身 default 不含该 feature；kernel default 经 `v040-cap-validate-native-gate-trial` 转发启用（catalog signed builds only）。`v040-cap-validate-bridge-trial = []` 值未改。 |
| `docs/implementation/v040-f13-default-enable-round15-20261226.md`（文末后补） | 增加“第16轮后补”指向本文；正文历史记录不改。 |

语义边界：只改“是否默认启用/是否有 caller”的事实描述，不把候选检查说成更广的 F13 门，
也不称正式通过；watermark 的 CPU0 单主、内存态、不持久、不跨 CPU 线性化限定保持原样。

## 未改

- 未改 `v040-f13-native-gate-round13-20261226.md` 等历史快照；未改 `docs/design/**`、
  BOUND CSV、`r710_binding_dependencies.json`、任何 guard/ledger。
- 未改任何行为/签名/feature 值；`kernel/Cargo.toml` 默认 feature 列表及
  `crates/kernel-core/Cargo.toml` 的 `default` 值保持原样。
- 未运行全 workspace、QEMU/EL0、正式 MODEL_CHECK。

## grep 残余

- F13 相关 Rust 源码：`grep -rn --include='*.rs' -iE 'default-off|default off' . |
  grep -v '^./target/' | grep -iE 'F13|cap_validate|cap-validate|capabilityvalidate'` → 0。
- 仍存的 default-off 命中属于其他 feature（`unified-cpu-pool` / A09 / F09 / F03 等）或历史
  文档快照，未改：`docs/implementation/v040-f13-default-enable-round15-20261226.md:42,119-122`
  （原文 + 文末后补）、`v040-selection-case-round15-20261226.md:59`、
  `v040-f13-capability-binding-round16-20261226.md:120`（另一 lane 的时点记录）等。
- 本轮新文档引用 “default-off” 旧措辞，不算源码残留。

## 验证

cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`；cargo 均经 `git cyx-run ... --locked --offline`；
日志在 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/r16-f13comments-logs/`。

| 命令 | exit | 结果 |
|---|---:|---|
| `git cyx-run cargo check -p cyxia-kernel-core --locked --offline` | 0 | Finished dev；无 error。 |
| `git cyx-run cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --locked --offline` | 0 | Finished dev；无 error。 |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；46 warnings（round15 同基线）。 |
| `CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/F02-DIAG-6-20261220/native/cpu0-rt/fixture/catalog git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline --message-format=json` | 0 | 23 warnings；artifact features 含 `v040-cap-validate-native-gate-trial`；build-script cfgs 含 `cyxia_business_package`；最新 `.d`（`target/aarch64-unknown-none-softfloat/debug/deps/cyxia_kernel-0ca015694caa0590.d`）含 `signed_control/native.rs` 3 次（门块实编）。 |
| `rustfmt --edition 2024 --check`（上表 8 个改动的 `.rs` 文件） | 0 | 无输出。 |
| `git diff --check` | 0 | 无输出。 |
| `python3` 读取两个 Cargo.toml | 0 | `kernel-core default` 仍 `["v0303-realtime","v0303-linux-process-trial"]`；bridge feature 仍 `[]`；kernel default 仍含 F13 gate。 |
