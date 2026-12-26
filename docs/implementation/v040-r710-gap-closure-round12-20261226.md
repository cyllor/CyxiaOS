# V0.4.0 / R7.10 缺口补齐 — 第十二轮（2026-12-26，8 路并行）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN / formal false。本轮共 8 路：前 4 路是前一组的续作，
后 4 路是在合并树上的新候选/接线修复。本轮将 F04.ResultAck 追加为第二个窄绑定，
第一次取得 R-05 的 QEMU 真实运行证据，并补上 F12/F14/F09/F02 四个候选模型缺口。

## 本轮 8 路

| 路 | 结果 |
|---|---|
| F04.ResultAck 窄绑定 | R2-ICD-018 `implementation_symbol=Objects::receive`、`binding=BOUND`、`status=Proposed / BOUND`；ledger BOUND（sha `cf042de0…`）；manifest 更新；test 改为 **bound=2/unbound=87**；新增 `v040-f04-resultack-binding-20261226.md`。**仅 0x31 flags=2 非 stream 单槽 recv ACK**；不覆盖 stream_*/retained_refs/永久幂等/ACK-OLD/业务收据 |
| WaitEnroll 默认路径证据 | 新 `tests/host/test_r710_f04_waitenroll_binding.py`（6 static tests）：default 含 feature、cfg 只在 signed_syscalls.rs、Objects::receive 的 enroll/complete/timeout/ack 调用点存在、仅 cyxia_startup_catalog 编译 signed_syscalls、ledger sha 动态匹配；新 `v040-f04-waitenroll-evidence-20261226.md` |
| F13 默认门调用点 | `lookup_current`（feature v040-cap-validate-bridge-trial）在旧检查全部通过后对 3 个 snapshot-view label 追加 static_root_gate_current → validate/admit；**只可能拒，不放权；default off**。`media_staging.rs` 真实 StaticControlCaps 表路径测试验证 revoke→lookup_current Stale。仍非 native 真门（native Control views 无 handle/水位） |
| R-05 QEMU 实际运行 | QEMU 10.2.2 legacy-desktop 1-vCPU，`--no-default-features --features v0199-local-native` build + `tools/verify_storage.py --elf …` → exit 0，**6/6 checks PASS**；recovery-required serial 含 `STORAGE_RECOVERY_REQUIRED reason=payload_crc EIO normal_service=blocked` 且无 prompt。证据 `/Volumes/MacData/cyxia-par11-qemu.SKwcXC/storage-evidence-legacy/`。默认 features 的 production image 不适用 verify_storage（4-vCPU 要求/入口不同）；未覆盖 production 4-vCPU/x86 |
| F12 WindowAdmission 生命周期 | 在 optional `unified-cpu-pool` gate 内接通 `admit→activate→consume→complete/cancel`：dispatch 将线程承诺 `P→A`，settle 用真实 actual 增 `S`/退休/退回未用 active，未启动 remove 用 cancel 释放，resize 只移动差量；新增 `WindowLedger::{release_active_unconsumed,charge_overrun}`；RT admission 明确绕过普通窗口账。**默认 constructors / signed_business 仍未 attach**；单窗无 rollover/carry，`charge_overrun` 为新候选语义。`v040-f12-window-lifecycle-20261226.md` |
| F14 恢复义务代际 | audit B-02 是旧快照（round7 已有 `rebind_after_restart`）；本轮补强 `OwnerProofRef` 的 proof+generation 绑定与回归：旧义务经显式 rebind、合法 owner+stop proof 才能 coordinate/attach/settle→Resolved，原 key/generation 不变；旧 token、错 owner、旧代 proof 全部拒绝、零副作用。未放宽为自动 settlement，无持久化。`v040-f14-recovery-generation-20261226.md` |
| F09 timer close 原子性 | `Timers::close` 不再在 `backend.cancel` 前设 `rearm_closed`；cancel Err 时 Armed/arm/generation/rearm 全保留并可重试/rearm/poll。新增 cancel-Err 与 wrapper 源码结构回归（wrapper 不在默认编译图，未做 native 行为证明）。`v040-f09-timer-close-20261226.md` |
| F02 GraphAdmit 去重 | 同 pending `(graph,graph_version)`、同序 nodes/edges 的重复 admit 幂等返回原 ticket，不再 mint 第二个；同键异摘要 `Conflict`；发布后仍 `VersionNotMonotonic`；不改 owner/容量/竞争发布规则。新增显式边快照比较（无 hash/堆）；7 tests。`v040-f02-graph-admit-20261226.md` |

## 合并验证（最终树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test --workspace --locked --offline` | 0 | **4153 passed, 1 ignored, 0 failed**；354 个 test binaries |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | 1031 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test media_staging --locked --offline` | 0 | 15 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 13 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test recovery_obligation_v040 --test window_ledger --locked --offline` | 0 | 20 + 12 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_agent_graph_v040 --test domain_platform --locked --offline` | 0 | 7 + 30 passed |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | STATIC_DESIGN_SELF_CHECK_PASS / runtime NOT_RUN |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=2 / unbound=87; runtime NOT_RUN |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | covered=89 / no_model=0 / coverage_only |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding tests.host.test_r710_candidate_coverage tests.host.test_r710_f04_waitenroll_binding` | 0 | 44 passed |
| `git cyx-run cargo fmt --all -- --check` / `git diff --check` | 0 | 通过 |
| `tools/verify_storage.py --elf …`（legacy desktop 1-vCPU，最终树重跑） | 0 | **6/6 PASS** |

## 最终树 QEMU 复跑

8 路改动全部合入后，用同一 legacy-desktop 1-vCPU profile 重新 build（6.15s，
ELF SHA-256 `4e81c476792e41c20837ddc7ef4f3c6467fb18809ba2be065370899c1b783d75`）
并运行 `tools/verify_storage.py` → exit 0、status=PASS、6/6 checks、disk SHA-256
`ca7c0e36127c17c4f956911682b0f70af50019bfdaf776bc6e8f69d2a0a67739`。
证据目录 `/Volumes/MacData/cyxia-par11-qemu.SKwcXC/storage-evidence-legacy-final/`。
之前 `storage-evidence-legacy-latest` 的 PASS 是第二批 4 路改动前的结果，此处用最终树补跑取代其“最终树”措辞。

## 剩余

- 89 接口中仅 2 个窄 BOUND（F04.WaitEnroll / F04.ResultAck），87 仍 UNBOUND；
  verification_matrix 527 仍 NOT_RUN，formal_verdict=false；没有任何 R7-* 正式 PASS。
- `F13` 只有 feature-gated `lookup_current` wrap，不是 native gate；native `read_snapshot` 的
  CapRecordV3 无 watermark/handle。需要 owner 选择统一受保护表或 views+watermark 适配层。
- R-05 QEMU 只跑了 legacy-desktop 1-vCPU storage profile，其他 profile 未跑；保护性只读诊断/
  离线重建尚未实现。
- F12 window 仍未接 signed_business（缺真实 C_W^lo/WindowKey），单窗无 rollover/carry；
  F03 shared map、F09 time quality、F14/F15 等仍候选或 feature-only，无 QEMU/原生其它证据。
- F14 rebind 依赖调用者提供的 opaque proof/generation；F09 close wrapper 无 native 行为证据；
  F02 去重是 pending-only 的结构比较，不是 wire digest。
