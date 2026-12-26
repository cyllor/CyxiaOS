# V0.4.0 / R7.10 缺口补齐 — 第十三轮（2026-12-26，8 路并行）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN / formal false。本轮 8 路推进原复核剩余的
R-02/R-03/R-04/R-08/R-09/R-10/R-11/R-12 及 R-01 绑定追溯性；无新 syscall/ABI、
无正式门提升。8 路都有具体代码或工具改动与测试，不只是继续造模型。

**后补（2026-12-26，第14轮收口审计后）：** 本文是第13轮时点快照。第14轮 8 路收口审计与
最终树合并验证见 `v040-current-state-index-20261226.md` /
`v040-r710-gap-closure-round14-20261226.md`；第14轮未新增 BOUND，设计仍 Proposed /
runtime NOT_RUN / formal_verdict=false。以下数字与结论保留为第13轮原记录。

## 本轮 8 路

| 路 | 结果 |
|---|---|
| F12 预算来源 | 新 `DeploymentSchedulingBudget`（父域总额、per-CPU supply、window/reserve、CPU 数/parallel 一次 checked）→ `SchedulingProfile` 入口；`SIGNED_PROFILE` 改为经它派生，五个数值/默认行为不变。负例证明 REF-A53 70ms/17.5ms 部署不能表达为现有 90ms-per-CPU profile 形状。R-02/R-03 仍未闭合（不是最终权值） |
| F13 原生快照门 | 默认关闭 kernel feature `v040-cap-validate-native-gate-trial`：`NativeControl.views` 的 per-view 候选 watermark/gate；真实 `read_snapshot` 先 validate、读前重新 admit；`retire_role` 撤销。只加检查不放权；CPU0 单主内存态、不持久/不线性化，默认构建不变 |
| F03 驻留回收 | `residency_v040` 的 `AIBufferRetire` 后终态槽可被新 view 回收（只回收 Retired，Prepared/HoldUnknown 不动）；旧 BufferView/token 仍 Stale；4 次 retire 后不再永久 Capacity。新增 2 回归 |
| F05/F06 工作区/检查点 | 三条真实接线（Workspace↔FileSystem、CutCollect↔snapshot、EffectReceiptBind↔receipt 查询）因缺等价 owner 字段明确保留阻断；修 `ModelCache::reclaim_stale`：回收零读者且已被超越的旧 build/reader 条目，旧 key 仍 Stale 不复活；新增 3 测试 |
| F07/F08 网络设备 | 真实 ABI/授权/IOMMU/IRQ 接线仍被阻断（file:line 已记）；修 `StreamWindow::open_checked`（开流前重读 pool，撤销→Stale）与 `StreamSubmit` 绝对 deadline（到期原子拒绝、不可用晚 deadline 重试刷新）；新增 3 测试 |
| F09/F10 时间能耗 | 补 F09 `TIMER-WRAP` 代际耗尽：`arm` 在 backend.arm 前 Overflow 不改状态、旧回调按旧代 drain；修 `register` 不再给耗尽代际空槽。3 个 lib 单测；F10/F11 其余未动 |
| R-12 控制 CPU | 新 `ControlCpuMembership`（非空且在线子集）+ `*_with_control_membership` 入口；候选路径可按每角色合法多 CPU mask 判定，不再全局单 CPU 假定。**默认入口仍 LEGACY_CPU0**；role_loader/signed_control 仍硬编码 CPU0，未接 boot |
| 绑定守卫追溯性 | 新 `r710_binding_dependencies.json`：两个 BOUND 接口各 6 个直接依赖及 SHA，guard 校验依赖/证据路径存在且 sha 匹配；负向 tests 20→30。bound=2/unbound=87/dependency_entries=12；仍只是静态自洽 |

## 合并验证（最终树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test --workspace --locked --offline` | 0 | **4177 passed, 1 ignored, 0 failed**；356 test binaries |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | 1037 passed |
| 同上 `--test cap_validate_bridge_v040 --test cap_family_v1 --test cap_creation_audit_v1 --test media_staging` | 0 | 7 + 10 + 9 + 15 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_deployment_budget --test f12_window_admission --locked --offline` | 0 | 6 + 13 passed |
| AArch64 default `cargo check -p cyxia-kernel --target aarch64-unknown-none-softfloat` | 0 | Finished，46 warnings（既有） |
| catalog + `--features v040-cap-validate-native-gate-trial` AArch64 `cargo check` | 0 | Finished，23 warnings；native.rs 新块实编 |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=2 / unbound=87 / dependency_entries=12 |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding tests.host.test_r710_candidate_coverage tests.host.test_r710_f04_waitenroll_binding` | 0 | 54 passed |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` / coverage guard | 0 | 通过 |
| `git cyx-run cargo fmt --all -- --check` / `git diff --check` | 0 | 通过 |
| `tools/verify_storage.py --elf …`（legacy desktop 1-vCPU，最终树重跑） | 0 | **6/6 PASS** |

最终树 QEMU：ELF SHA-256 `376297491ea9ff527fbf8debae5437517f3433b9d8acb24ce301bb4f845cc6d7`，
disk SHA `ca7c0e36…6739`，证据 `/Volumes/MacData/cyxia-par11-qemu.SKwcXC/storage-evidence-legacy-r13-final/`。
仅 legacy-desktop 1-vCPU storage profile；不代表 production 4-vCPU/x86 或 F13/F12 运行验证。

## 仍未闭合（不能称完成）

- 89 接口仍仅 2 个窄 BOUND，87 UNBOUND；verification_matrix 527 仍 NOT_RUN，formal false。
- R-02/R-03：数值仍是 90ms/360ms 候选；未接真实 REF-A53/DeploymentProfile、C_W^lo/WindowKey、
  唯一多维账本或 signed_business window gate；`v0303-domain-budget-trial` 仍独立 profile。
- R-04：native gate 默认关闭、CPU0 单主、内存态；无持久/线性化/跨 CPU 撤销/reissue；
  `lookup_current_authorized`/`unified` 未 wrap；无 native EL0/QEMU 证据。
- R-06：F04 blocking/WaitEnroll 已 default-enabled 且窄 BOUND，但 CompletionPoll/CancelWait
  无 ABI 入口、F02 park/F09 timer 真实握手未接。R-07 F14/F15 仍候选。
- R-08/R-09/R-10/R-11/R-12：本轮是候选/局部修复；真正 owner 接线、ABI/IOMMU/IRQ、跨 owner
  checkpoint、真实时钟/设备/控制 CPU 默认路径仍未完成。每条报告有 file:line 阻断。
- 绑定依赖清单是当前树快照；任何依赖源码改动须重算，不能替代 owner 签字或运行证据。
