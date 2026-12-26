# V0.4.0 / R7.10 缺口补齐 — 第八轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / NOT_RUN。本轮首次处理复核报告 R-05/R-12/R-16，并加入 3 个默认关闭的
feature-gated trial 接线。**未提升门、未新增 syscall 号、无运行 PASS。**

## 本轮 8 路

| 路 | 结果 | 验证 |
|---|---|---:|
| R-05 checkpoint fail-closed | `crates/driver-virtio/src/snapshot.rs:119` 新 `Choice{Empty,Candidate,RecoveryRequired}` + `classify(headers,blank)`；`storage.rs:179` 新 Phase::RecoveryRequired：最新代 CRC/restore 失败不再回退旧槽；只允许相邻双 valid 或单 valid+blank；shell/os halt 不进入正常服务、checkpoint 返回 EIO；`verify_storage.py:113` 与 host harness 断言改 fail-closed；更新 implementation doc 与 cdcf-policy hash | driver-virtio snapshot 11；checkpoint_reuse 6；cargo check AArch64/x86_64 0 |
| R-12 控制 CPU 通化 | `role_manifest_v0199.rs` 新 `ControlCpuEligibility`（单 CPU 0..63）；候选 `validate_with_control_cpu`/`validated_with_control_cpu`/`LifecycleBinding::new_with_control_cpu`；按传入 mask 校验 `endpoint_holder`/`can_act_validated`。**默认 validate/LifecycleBinding 仍固定 CPU0**，其余 89 处 CPU0 硬编码未改 | role_manifest tests 11（feature 下 15），kernel-core lib 1026 |
| R-16 witness 边界 | `network.rs`/`device.rs` 的 VerifiedTls/device::Queue/ReliableReset 等构造器 `#[cfg(test)]` + rustdoc host-only；新 `tests/v040_witness_boundary.rs` 守卫生产路径不得引用 host witness。**不做假的 production bridge**：生产 TLS/admission 与 driver-virtio queue/reset 是另一套、无共享 token | witness_boundary 2；security lib 684；net tls tests |
| F12 window 接线（opt-in） | `scheduler/window_admission.rs` 新 `WindowAdmission`；scheduler 新增 feature(unified-cpu-pool) 可选 `WindowLedger`：`new_with_window_ledger`/`attach_window_ledger`，admit 走 `C_lo` 下界+容量/R_close；默认 None → 旧行为不变；真实 signed path 未挂（无真实 C_lo 来源，不编号） | f12_window_admission 7；原 scheduler 22；unified-cpu-pool lib 1137 |
| F04 wait 接线（trial） | `kernel/Cargo.toml` 新 feature `v040-ipc-wait-bridge-trial`；signed_syscalls 每 Route 加 `RecvWaitBridge<1,1>`，blocking 空队列 enroll、成功 copyout+finish_copy 才 complete、Timeout→timeout_blocking_recv、ACK→重建 bridge；`signed_resident` PC 回退重试不变。**默认关闭**，仍无 WaitEnroll syscall/park/timer/credit 接线；ACK 重建会丢 sticky completion 是默认启用前 blocker | 4 host wire tests；feature 下 catalog signed cargo check 0 |
| F13 capability 桥接线（trial） | kernel-core 新 feature `v040-cap-validate-bridge-trial`；`cap_record_v3` 新 `current_static_root_observation(handle)` 从当前表读 record/label；`cap_validate_bridge_v040` 新 validate/admit_static_root_current 每次重读水位；默认 lookup 路径不变；没有生产 caller / 持久 revocation | feature tests 6；kernel-core lib feature 1029；默认 lib 1026 |
| 审计 D | 修 **D-01** `BufferTransferModel` 的 delivered_reference 经 Unknown→Cancelled/Failed 还返回快照：新增 delivered bool；修 **D-02** coverage guard 的 `Type::method` 声明检测（要求同名 impl 内的 fn，不再任意同名 fn）；回归新增 | buffer_transfer 13；coverage unittest 16 |
| Binding 就绪度 | 新 `r710-binding-readiness-20261225.md`：**0 个可立即 BOUND**，45 个 M1 优先接口全否；候选覆盖 89/89 只是指针，缺真实 owner/参数/证据；给出下一步最小接线与需要 owner 决定项 | 两个 guard 0；未改 ledger |

## 关键剩余/阻断

- **F04 trial 的 ACK 后整桥重建**会重置 wait_ref/wait_generation 并丢 sticky completion：
  默认启用前需要 owner 裁定；仍无 F02 park/notify、F09 timer、WaitEnroll/CancelWait/CompletionPoll ABI。
- **F13 trial** 的 revocation watermark 仍由调用方 gate 持有；未接 check_policy/manifest/placement/
  verify_live/最终原子 admission；无 persistent/cross-CPU revocation。
- **F12 window opt-in** 仅镜像 admission，不接 dispatch/complete/carry/rollover；无真实 C_lo/
  WindowKey 来源；signed path 未挂，不能宣称 F12 闭合。
- **R-12** 只有候选 API；默认路径仍固定 CPU0，89 处引用未改。
- **R-05** 已改 fail-closed，但真实 QEMU 未跑，保护性只读诊断/离线重建尚未实现；`docs/design`
  没改（仍 Proposed）。
- R-16 只是 host witness 边界守卫，未统一 production 证据；实际 TLS/DMA native 仍 NOT_RUN。
- 89 interface `implementation_symbol` 仍 UNBOUND，verification 全 NOT_RUN。

## 合并验证

见下节最终命令记录（本轮结束前在工作树执行并核对）。

## 合并验证

| 命令（cwd=/Volumes/MacData/CyxiaOS/v0.4.0） | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed |
| `git cyx-run cargo test -p cyxia-driver-virtio --lib snapshot --locked --offline` | 0 | 11 passed |
| `git cyx-run python3 -m unittest tests.host.test_checkpoint_reuse` | 0 | 6 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_witness_boundary --locked --offline` | 0 | 2 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | 1029 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait_wiring --locked --offline` | 0 | 4 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 7 passed |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 16 passed |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished (pre-existing warnings) |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 本轮最终重跑通过 |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
