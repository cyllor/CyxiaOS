# V0.4.0 / R7.10 缺口补齐 — 第十七轮（2026-12-26，8 路）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN / formal false。本轮按 owner 已授权方向，继续补 8 个
仍为 PARTIAL 的候选/接线缺口；未提交 commit。

## 本轮 8 路

| 路 | 结果 |
|---|---|
| F13 lookup 全覆盖 | `lookup_current_authorized` / `lookup_current_unified` 成功路径追加同一 snapshot-view gate（validate/admit；仅拒不放权）；撤销/旧 watermark→Stale，非 snapshot label 不受影响；四 feature 组合 lib 1034/1039/1073/1078 通过 |
| F12 window rotation | 新 `WindowAdmission::rotate` / `Scheduler::rotate_window_ledger`：只在旧窗结束、下一窗相邻、scheduler 空闲且旧 U/active/custody=0 时换窗；旧 S 封存到 `SealedWindow`，不折进新窗；无新 supply 伪造；旧 U>0 拒绝。未接 signed/carry |
| F03 ticket 回收 | ResidencyTicket 终态槽可回收（只 Denied/Retired；Granted/Finalized 不回收；旧 lease Stale、新 lease/gen 递增）；回收忘旧 key 的幂等权衡入文档；residency 15→18 tests |
| F05 receipt 退休 | `EffectReceiptStore::retire_terminal`：仅 Done/Partial 可退，Prepared/Bound/Unknown→NotTerminal；身份/digest/view 校验；retired 围栏 8 槽；旧 handle/key→Stale；effect_receipt 7→11 tests |
| F07 submit_id/UNKNOWN | StreamWindow 的 submit 加 `submit_id`：同绑定幂等、异绑定/seq Conflict；`mark_unknown`/`UnknownReceipt`：UNKNOWN 不清 credit、不可重试、计入 drain，terminal 前 poll；stream_window 14→17 tests |
| F09 time quality | `TimeRead::bounds_interval_with`；`role_loader::read_clock_quality_v3` 接入 default-off feature 的实际 meter 观察；quality Unknown→unmeasured，不伪造 in-budget；time_quality 12→15 tests |
| R-12 boot 门 | 候选 `control_cpu_admitted`（membership.admits_cpu）+ role_loader CPU 门用 `REQUIRED_ONLINE.admits_cpu`；默认 CPU0 路径原样，单写者安全门未动；kernel-core lib 1034、unified 1073 |
| F04 路径证据 | 实跑抽取的真实 `Objects::receive` + `WaitModel`/`RecvWaitBridge`（mock 仅外围）：feature on 12、off 6 个 Rust 测试。空队列只 enroll 一次、timeout 不耗 seq/credit、finish_copy 成功才 complete、ACK 后退 retire；旧 static guard 保留 |

## 合并修正与验证

- 编译/测试期间刷新 F13 依赖清单与 ledger source sha（`cap_validate_bridge_v040.rs`、
  `cap_record_v3.rs`、`signed_control.rs`）；F04 evidence 加入新路径。
- 修复 D5 后两类旧 host tripwire：`test_a09_impl_10_default_boundary_tripwire` 4 条、
  `test_a09_07_dispatch_integration_preflight` 1 组；用 online-mask membership 边界替换旧
  CPU0 字面量（不会删除断言）。
- `git cyx-run cargo test --workspace --locked --offline` → **4231 passed, 1 ignored, 0 failed**
- 相关 host tests 87 passed（F04 path 3、waitenroll 6、binding 33、coverage、readme、
  historical、a09 boundary 10、a09 preflight 8 + F04 harness 内部 rust tests）
- `python3 -B tools/verify_r710_implementation_binding.py` → bound=3 / unbound=86 /
  dependency_entries=21；`verify_r710.py` → 0（HISTORICAL_UNAVAILABLE）；coverage 89/89
- `cargo fmt --all -- --check` / `git diff --check` → 0

## 仍缺（不提升门）

- F12 仍未接 signed/C_W^lo 真源、无 carry/per-thread 映射；F13 仍单所有者内存态；
  F03/F05/F07 仍是 unlinked 候选；F04 无 QEMU/EL0、无 F02/F09/F12 真实握手；
  R-12 的 role_loader/signed_control/signed_resident 仍有 CPU0 单写者；
  R-13 domain_tasks 仍不在编译图（上一轮已试 102 errors 回滚）；F07/F08 无 ABI/IOMMU/IRQ。
- 527 条 verification 仍 NOT_RUN，formal_verdict=false，89 接口中 3 窄 BOUND。
