# V0.4.0 / R7.10 候选模型独立审计 E（R-05 / R-12 / R-16 / F12 window / F04 wait bridge / F13 cap bridge / coverage guard，2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 设计：`docs/design/v0.4/r7.10` 仍 Proposed / runtime `NOT_RUN`；`formal_verdict=false`。本审计未改
  `docs/design/**`，未提升门、未新增 syscall/ABI、未提交 commit、未 revert。
- 审计时间：2026-12-26 00:01–00:16（Asia/Shanghai）。期间另有并行 lane 修改了
  `ipc_wait_bridge_v040.rs`/`ipc_wait_v040.rs`/`signed_syscalls.rs`（ACK 后按 completion 退休）、
  `cap_validate_bridge_v040.rs`/`cap_record_v3.rs`（表持有撤销水位）和 `window_admission.rs` 文档。
  本报告以 00:16 当前树为准；这些并行修复不计作本审计的发现，但已重读并重跑相关测试。
- **时点：** 本报告止于 00:16；F04.WaitEnroll 窄 BOUND 随后于 00:18 落账（ledger
  `bound=1 / unbound=88`）。下文 `bound=0 / unbound=89` 验证表是该 00:16 快照；
  当前状态见 `v040-f04-waitenroll-binding-20261225.md` 与
  `v040-binding-audit-20261226.md`。

## 范围与结论

| 范围 | 当前证据 | 结论 |
|---|---|---:|
| R-05 snapshot / storage fail-closed | `crates/driver-virtio/src/snapshot.rs:119-165`；`kernel/src/desktop/storage.rs:179,379,540`；`shell.rs:133,184`；`os.rs:188,289` | 未发现确认问题 |
| R-12 `ControlCpuEligibility` | `role_manifest_v0199.rs:42,480-505`；默认 11 个测试 | 未发现确认问题（默认仍 CPU0） |
| R-16 witness `cfg(test)` 边界 | `security/network.rs:91`、`security/device.rs:40,59,89`；`tests/v040_witness_boundary.rs` 2 tests | 未发现确认问题 |
| F12 `WindowAdmission` / scheduler | `scheduler/window_admission.rs:40-80`；`scheduler.rs:1338`；feature 7 tests | 未发现确认问题（默认 None） |
| F04 wait bridge trial | `ipc_wait_bridge_v040.rs:300`；`ipc_wait_v040.rs:727`；wait tests 5/19/12/4 | 并发修复后未发现新问题 |
| F13 cap validate bridge trial | `cap_record_v3.rs:397,871,945`；`cap_validate_bridge_v040.rs`；cap tests 4、feature lib 1031 passed | 未发现确认问题 |
| Coverage guard D-02 | `tools/verify_r710_candidate_coverage.py:201-284`；coverage unittest 16→18 | **E-01 已修** |

## 已修问题

### E-01（已修，守卫仍可误放行）：D-02 只要求 impl 头部任意位置出现类型名，且不限定 fn 属于 impl 顶层

- 位置（修前）：`tools/verify_r710_candidate_coverage.py:201-223` 的 `_method_impl_in_text` 用
  `type_word.search(header)` 判断 impl 属于该类型，并在整个 impl 体搜索 `fn method`。因此以下
  两种无效文本都能让 `DemoModel::query` 通过（修前探针 `symbol_in_text(...) == True`）：
  - `impl AsRef<DemoModel> for OtherModel { fn query() {} }`：`DemoModel` 只是 trait 泛型实参，
    impl 目标其实是 `OtherModel`。
  - `impl DemoModel { fn helper() { impl OtherModel { fn query() {} } } }`：同名 `fn` 在方法体内
    的另一个 impl 中，不是 `DemoModel` impl 的顶层方法。
- 修复：`_method_impl_in_text`（`:201-234`）改用 `_impl_header_targets_type`（`:252-263`）
  在去除 `<...>` 和 `where` 后只取顶层 `for` 右侧的 impl 目标类型；用
  `_top_level_fn_in_text`（`:266-286`）只在 impl 体花括号深度 0 的文本中找 `fn`。
  `_strip_angle_groups`（`:237-249`）为上述判断去除泛型实参。当前 89 行、97 个限定符号仍
  全部通过（`COVERAGE_ONLY_PASS`）。
- 回归：`tests/host/test_r710_candidate_coverage.py:328-379` 新增 2 个测试（共 18）：两种
  绕过都必须 `candidate symbol 'DemoModel::query' not found`；`impl<T> DemoQuery for
  DemoModel<T> where T: Clone` 的正例仍接受。
- 验证：`python3 -B -m unittest tests.host.test_r710_candidate_coverage` exit 0，18 passed；
  `python3 -B tools/verify_r710_candidate_coverage.py` exit 0，89/89 covered，0 no_model。

## 逐项核对（未发现确认问题）

- **R-05 choose**：`classify` 只在相邻双 valid（两种槽位顺序）或“单 valid + 对侧 header 全零”
  时给 `Candidate`（`snapshot.rs:129-154`）；同代、跨代、非空白无效 header、双 None 非空白
  均为 `RecoveryRequired`。首次保存仍可恢复；`Choice::validated(false)` 转 RecoveryRequired
  （`:158-165`），不会清 header 回选旧槽。`storage.rs:379` 是唯一 header 选择点（`preferred`
  全仓无引用）。
- **R-05 halt / uncertain**：payload CRC 或 restore 失败都 `require_recovery`（`storage.rs:179`），
  `RecoveryRequired` 在 `step` 入口直接返回；`recovery_required()`（`:540`）覆盖
  `RecoveryRequired|Failed`。ARM shell 在恢复循环后、`banner` 前 halt（`shell.rs:133`），每轮
  poll 后也 halt（`:184`）；x86 两处同（`os.rs:188,289`）。`checkpoint_complete`/`start_checkpoint`
  返回 `Errno::Io`。`uncertain_generation` 的赋值点集合与 HEAD 相同（`:161,285,362,574,607`），
  `uncertain_active_header` 和新失败路径只更严格；未改原语义。host harness 2 tests / 7 harness
  passed（16 次 poll 后 `requests/writes/flushes` 不变）。
- **R-12**：默认 `validate_inventory` 仍以 `LEGACY_CPU0` 调用（`role_manifest_v0199.rs:503-505`）；
  `can_act_validated`/`endpoint_holder` 从固定 CPU0 改为 `cpu_permits_mask(entry.cpu_mask, cpu)`，
  但默认验证仍要求所有 `cpu_mask == CONTROL_MASK`，因此默认字节级语义不变。CPU2 只能经显式
  `*_with_control_cpu` 生效；11 个单测通过（含“默认入口拒绝 CPU2 manifest”负例）。
- **R-16**：`VerifiedTls::from_native_tls`、`RateLimiter::new/Default`、`device::Queue::new`、
  `CompletionProof::from_driver`、`ReliableReset::from_driver` 均为 `#[cfg(test)]`；全树 `.rs`
  扫描未发现非测试调用（`in integration_tests.rs` 也是 `cfg(test)` 单元测试）。该守卫是
  `include_str!`+子串的结构守卫，不是 Rust 语义证明；当前没有生产路径把 host witness 当证据。
  **未确认观察**：`device.rs:350` 的 `FlushProof::from_driver` 仍未 `#[cfg(test)]`，但它不在
  R-16 已钉扎的 witness 列表内，全仓仅 device.rs 单测使用、无生产 caller；若 R-16 要覆盖全部
  host 证据，需 owner 明确是否纳入守卫。
- **F12**：`window_admission` 字段与 gate 全部 `#[cfg(feature = "unified-cpu-pool")]` 且默认
  `None`；默认 constructors 不变、`admit_inner` 旧检查全在前，gate 仅在有空槽后调用
  （`scheduler.rs:1338`）并在写入线程表前失败则不产生线程。`accounting_snapshot` 虽 clone gate
  （`:582`），但 preflight 只走 settle/relocate、不调用 `admit`，未发现重复计费。单窗 ledger
  的 U 只增、`remove`/rollover/dispatch 不同步，已由 `window_admission.rs:20-27` 和
  `v040-f12-signed-window-ledger-trial` 明示，是已披露的未接线边界，不是新确认缺陷。
- **F04**：当前树已由并行 lane 将 ACK 后整桥 `new` 改为
  `acknowledge_and_retire`/`retire_acked_completion`：只删已 ACK 的 completion 与该 seq 的
  terminal wait，mapping 清空后同一桥继续服务下一 seq；`next_wait_ref`/`wait_generation` 不重置，
  旧 seq/wait Stale（`ipc_wait_bridge_v040.rs:300`；`ipc_wait_v040.rs:727-760`）。`<1,1>` 槽位
  被释放，未发现容量耗尽或 ACK 重置残留；重跑 5/19/12/4 通过。feature 下 AArch64
  `cargo check` exit 0。
- **F13**：当前树也已由并行 lane 增加表持有 `StaticRootRevocationState`
  （`cap_record_v3.rs:397,871,945`）：`validate/admit_static_root_current` 每次重读 record、label
  和 state；`record_watermark != watermark` 或 gate 旧水位均 StaleGeneration；默认 `lookup` 未改。
  未发现 feature 对默认 `StaticControlCaps` 行为的改变（feature off 无字段/方法变体；feature on
  仅多水位字段并由新 helper 读取）。默认 4 + feature lib 1031 通过。
- **Coverage guard 其余**：注释/字符串剥离、声明类型 + impl 关联、无绑定列等检查不变；本轮
  只收紧 E-01，未改 CSV/design。

## 验证命令与退出码（cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | exit | 结果 |
|---|---:|---|
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 18 passed（新增 2） |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | COVERAGE_ONLY_PASS；89/89 covered |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=0 / unbound=89；runtime NOT_RUN |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | 1031 passed |
| `git cyx-run cargo test -p cyxia-driver-virtio snapshot --locked --offline` | 0 | 11 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait_wiring --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_blocking --locked --offline` | 0 | 5 / 19 / 12 / 4 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test cap_validate_bridge_v040 --locked --offline` | 0 | 4 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_witness_boundary --locked --offline` | 0 | 2 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 7 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib control_plane::role_manifest_v0199 --locked --offline` | 0 | 11 passed |
| `python3 -B -m unittest tests.host.test_checkpoint_reuse` | 0 | 2 outer tests；harness 7 passed |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v040-ipc-wait-bridge-trial --locked --offline` | 0 | Finished |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished（46 warnings） |

未运行：QEMU / 真实 EL0 / native / 全量 workspace。仍为候选覆盖，不是 implementation binding 或
运行 PASS。E-01 仅修本地 Python 守卫与测试，未改 Rust 候选行为、设计文档或正式门。
