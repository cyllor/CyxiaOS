# V0.4 F13 CapabilityValidate — native 快照门默认启用评估（第15轮，2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 设计 `docs/design/v0.4/r7.10` 仍 **Proposed / runtime NOT_RUN / formal_verdict=false**。
- 未新增 syscall 编号、wire 字段、权限位或角色权限，未改 ABI；未改 `docs/design/**`
  或 BOUND CSV / ledger 语义；未 commit；沿用并保留工作树既有未提交改动。
- 本轮只做默认启用与对应断言/证据：新文件本文；`kernel/Cargo.toml`、7 个
  hardcoded-default 断言 tests/tools；经 lead 明确授权的
  `docs/implementation/r710_binding_dependencies.json` 两条 `kernel/Cargo.toml` sha 刷新。

## 结论

**已 default-enabled，无回退。** `kernel/Cargo.toml:19` 的 `default` 追加
`v040-cap-validate-native-gate-trial`（`:344-349` 注释同步为 Default-enabled，
“catalog signed builds only; owner may revert”）。该 feature 转发
`cyxia-kernel-core/v040-cap-validate-bridge-trial`，于是在默认 signed startup catalog +
business package 构建中：`NativeControl` 按 view 保存 `NativeViewCandidateGate`，
`read_snapshot` 在全部旧检查之后 `validate`、在唯一产出 snapshot 的
`read_protected_into` 之前再次 `admit`，`retire_role` bump 该 view 的 watermark。
**只加检查不放权**：原 `check_snapshot_view`、`authorized`、`ViewGrant`、`VerifiedSpan`
与 sample scope 检查全部原样保留，新 gate 只可能拒绝；没有改任何 check/cap 权限、ABI 或 wire。

**第13轮 catalog 证据口径修正：** round13 使用的 `target/tmp/ipc-check-catalog` 只有
6 个 policy 文件，没有 `business-package.elf/sig`；该次 check 的 build-script cfgs 只有
`cyxia_startup_catalog`、`cyxia_signed_resident`，没有 `cyxia_business_package`。
`native.rs` 的 `mod native` 仅在 `cyxia_business_package` 下编译，所以那次 cargo check
**没有 typecheck native.rs 的门块**。本轮改用
`/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/F02-DIAG-6-20261220/native/cpu0-rt/fixture/catalog`
（含 `business-package.elf` + `.sig`，business-package.elf sha256
`aade17d581e6250e5e3b7a0c36731f64f50cb16ec9dccafd1fb23280be3113f4`）重跑默认 catalog
check，build-script cfgs 含 `cyxia_business_package`，`.d` 含
`signed_control/native.rs`，exit 0。这才证明门块进入默认 catalog signed 编译图。
（F13 的 watermark 仍为 CPU0 单主、内存态、不持久、不跨 CPU 线性化；无 reissue。
本轮不改这些语义，也**不是 F13 完成或门提升**。）

## 改动

| file:line | 内容 |
|---|---|
| `kernel/Cargo.toml:19` | `default` 追加 `v040-cap-validate-native-gate-trial`。 |
| `kernel/Cargo.toml:344-349` | 注释由 Default-off 改为 Default-enabled（catalog signed only / owner may revert）；feature 定义未变：`["cyxia-kernel-core/v040-cap-validate-bridge-trial"]`。 |
| `tests/host/test_a09_impl_08_wake_route.py:68` | 精确 default feature 字符串断言追加 F13 feature。 |
| `tests/host/test_a09_r2_w08_wake_route_wiring.py:50` | 同上。 |
| `tests/host/test_a09_r2_w09_completion_unified.py:203` | 同上。 |
| `tests/host/test_v0303_realtime_default.py:1203` | synthetic cargo artifact features 列表追加 F13 feature。 |
| `tools/linux_process_native_ci.py:41` | `DEFAULT_BOARD_FEATURES` 追加 F13 feature。 |
| `tools/test_v19_native_security_source.py:611,623` | expected default 列表追加/断言 enabled。 |
| `tools/verify_v0303_realtime_default.py:100` | `REQUIRED_FEATURES` 追加 F13 feature。 |
| `docs/implementation/r710_binding_dependencies.json:29,57` | 经 lead 授权，仅刷新 `kernel/Cargo.toml` 的 sha256 `772fa3a2…→5298370f…`（两条同值）；不改 CSV/BOUND 状态/dependency set。 |

未改 `docs/design/**`、BOUND CSV 或其它 ledger；未改 `native.rs` 源码或 ABIs。

## 启用后的检查路径（使用 round13 已存在代码，本轮未改）

- `native.rs:154-155,184-185`：feature 下 `NativeControl.view_gates` 初始为 `[None; ROLE_COUNT]`。
- `native.rs:242-249`：snapshot 角色映射 `OperationsView/SecurityView/ControllerView`。
- `native.rs:305-334`：`bind_view` 先用该 view 的 record 建 gate（形状不满足即 fail-closed）；
  watermark 首次为 1，重绑继承旧值；旧 `register_protected_view` 检查仍在。
- `native.rs:927-947`：`read_snapshot` 在旧 `check_snapshot_view` 等检查都通过后
  `gate.validate(...)`；`native.rs:957-968` 在 `read_protected_into` 之前 `gate.admit(...)`。
- `native.rs:477-484`：`retire_role` 在 `revoke_view` 后 `gate.revoke()`（bump watermark）。
- bridge 实现在 `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:297-408`
  （`bridge_native_snapshot_view`、`NativeViewCandidateGate`），门模型测试在
  `crates/kernel-core/tests/cap_validate_bridge_v040.rs:370,438,563`。
- 旧 `check_snapshot_view`（`native.rs:918-927`）、`authorized` closure（`:323-329`）与
  `read_protected_into` 的 `ViewGrant` 检查均未删改；新 gate 只可能追加拒绝。

## 验证

cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`；cargo 命令均经 `git cyx-run ... --locked --offline`。
日志在 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/r15-f13default-logs/`。

| 命令 | exit | 结果 |
|---|---:|---|
| `cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat`（default，无 catalog env） | 0 | Finished；**46 warnings**；默认非 catalog 路径不变。 |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog cargo check …`（同一 target） | 0 | 23 warnings；kernel artifact features 含 F13 feature；但 cfgs 只有 startup_catalog/signed_resident（**无 business_package，不编译 native.rs**）。 |
| `CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/F02-DIAG-6-20261220/native/cpu0-rt/fixture/catalog cargo check … --message-format=json` | 0 | 23 warnings；features 含 F13 feature；cfgs 含 `cyxia_business_package`；`.d` 含 `signed_control/native.rs`（门块实编）。 |
| `cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_validate_bridge_v040 --test cap_family_v1 --test cap_creation_audit_v1 --test media_staging` | 0 | 7 + 12 + 11 + 15 passed。 |
| 同上但**不带** feature | 0 | 4 + 12 + 11 + 15 passed。 |
| `cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib` | 0 | **1037 passed**。 |
| `cargo test -p cyxia-kernel-core --lib` | 0 | **1032 passed**。 |
| `cargo test --workspace` | 0 | rerun：**4215 passed, 0 failed, 1 ignored**（360 test targets incl. doc-tests，exit 0）。 |
| 相关 host：`PYTHONPATH=tools:tests/host:. python3 -B -m unittest` 8 个 module（`test_a09_impl_08_wake_route`、`test_a09_r2_w08_wake_route_wiring`、`test_a09_r2_w09_completion_unified`、`test_v0303_realtime_default`、`test_linux_process_native_ci`、`test_f02_linux_default`、`test_f02_gap_regressions`、`tools.test_v19_native_security_source`） | 1 | 185 tests，**3 条预存无关失败**（见下）；本轮改的 5 条默认断言 test 单独重跑全过。 |
| 更新的 default 断言单独重跑（5 个 test，`-v`） | 0 | Ran 5 tests，OK。 |
| `python3 -B tools/verify_r710_implementation_binding.py`（刷新 sha 前） | 1 | 预期：两条 `dependency manifest … sha256 does not match kernel/Cargo.toml`。 |
| `python3 -B tools/verify_r710_implementation_binding.py`（刷新后） | 0 | `STATIC_BINDING_GUARD_PASS`，bound=2/unbound=87/dependency_entries=12。 |
| `tests.host.test_r710_implementation_binding`（刷新后） | 0 | Ran 32 tests，OK。 |
| `python3 -m py_compile`（7 个改的 .py 文件）与 `git diff --check` | 0 | 通过。 |

说明：本轮没有改 `.rs`，所以没有需重跑的 rustfmt diff；round13 对 native.rs gate
块的 rustfmt 检查保持不动。所有 cargo check 的 warnings 数与 round13 基线一致
（default 46 / catalog 23），未出现新 warning/error。

### 未留红的说明与过程失败

- 第一次 `cargo test --workspace` 曾 exit 101：仅 `cyxia-prototype --test
  r13_business_capacity_ledger` 6 failed（当时该文件被并行 lane 正在改；8 tests）。
  其他二进制全部通过。该 lane 停后同命令单跑 **9 passed, exit 0**，随后整份
  workspace rerun **exit 0 / 4215 passed**。与本轮 default 改动无关。
- 相关 host targeted 的 3 条失败是**预存**的 wake-route 源码字面断言：
  `test_a09_impl_08_wake_route.py` 的
  `test_legacy_wake_constants_and_slot_registration_are_unchanged`、
  `test_wake_validation_keeps_legacy_cpu0_consumer_and_worker_sender`，以及
  `test_a09_r2_w08_wake_route_wiring.py` 的
  `test_candidate_route_keeps_fixed_sgi_enable_and_receiver_constraints`。原因是
  `kernel/src/arch/aarch64/production/signed_business.rs`（mtime 04:31:07，早于本轮
  05:15 的改动）被别的 lane 改了换行/W08 candidate 注释，测试仍断言旧单行源码。
  本轮未改该源文件，也未越界改这些断言。updated default 断言本身 5/5 通过。

## BOUND / 风险 / 未运行

- **不改 BOUND ledger，也不将本轮称为窄 BOUND 候选**：无 owner 决策、无 QEMU/EL0
  运行证据；watermark 仍是 CPU0 单主内存态、无持久/跨 CPU 线性化/reissue/审计。
  当前证据只到 AArch64 typecheck + host 模型测试，design 仍 Proposed / NOT_RUN。
- 未运行/未完成：QEMU/真实 EL0 signed boot、正式 MODEL_CHECK、完整 CI matrix；
  完整 host discovery 本轮启动后约 14 分钟仍未跑完即停止，**不作为证据**（已跑的
  targeted host 见上）；未提升任何设计/运行门。
- 源码注释漂移（不在本轮写范围，未改）：`native.rs:305,928` 仍写
  “Default-off F13 candidate”，`cap_family_v1.rs:12-14`、
  `cap_validate_bridge_v040.rs:24,66,312` 仍写 default-off kernel feature。语义应以
  本文 + `kernel/Cargo.toml:19` 为准，建议后续 owner 清理这些注释。
- 回退方式：从 `kernel/Cargo.toml:19` 的 default 列表移除该 feature（恢复
  `772fa3a2…` 的 sha 钉也需同步）；本轮未回退。

## 第16轮后补（2026-12-26）

上面的“源码注释漂移”已在第16轮仅以注释/rustdoc 同步处理：`native.rs`、
`cap_family_v1.rs`、`cap_validate_bridge_v040.rs`、`cap_record_v3.rs`、`security/mod.rs`、
3 个 F13 测试注释及 `crates/kernel-core/Cargo.toml` feature 注释改为“kernel default 已启用
（catalog signed builds only）”；未改行为、签名、feature 值、ABI、设计或 ledger。详见
`docs/implementation/v040-f13-comment-sync-round16-20261226.md`。设计仍 Proposed / NOT_RUN。
