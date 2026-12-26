# V0.4.0 第16轮 Owner 决策一致性只读复核（2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
  复核快照约 2026-12-26 07:30 CST（工作树有并发 lane 写入；以下以快照中文件为准）。
- 写范围：只新增本文件。未改代码、设计、ledger、测试或其他 lane 文件；未运行写文件命令。
- 复核对象：`v040-owner-decisions-20261226.md:1-47`（D1–D10）、
  `v040-r710-review-closure-matrix-20261226.md:1-41`、F04/F12/F13/R12/R13/R15 相关
  owner packet/验收记录及 `v040-closure-audit-*.md` 第14轮审计。
- 设计态未变：Proposed / `runtime_status=NOT_RUN` / `formal_verdict=false`；
  verification_matrix 527 行 `NOT_RUN`。本快照 `python3 -B tools/verify_r710_implementation_binding.py`
  exit 0：`bound=3 / unbound=86 / dependency_entries=21`（第16轮 F13 绑定已落）、
  `python3 -B -m unittest tests.host.test_r710_implementation_binding` 33 passed。
- 总判断：**没有 D 的正文直接写“已实现/正式通过”**；限定条件总体写得克制。但后续落账有三处越界：
  D1 以已签字追认未满足 Q4 前置的既有 BOUND；D4 把条件性窄候选执行成接口级 BOUND 并把
  79 个 mandatory case 镜像为 BOUND；顶层 closure matrix/计数未跟随第16轮 F13 BOUND 更新。
  D3 冲突与 D10 不可用状态则仍诚实。

## 逐条结论

| D | 结论 | 依据与说明 |
|---|---|---|
| D1 F04 窄 BOUND | **须补条件** | owner packet 的明确前置是“Q1–Q4 签字且 §4 真实路径补证先落地，否则任何一行都不要改”（`r710-owner-decision-packet-20261225.md:243`）。新 signoff 自认 Q4 门槛未满足、真实 `Objects::receive` 路径证据仍是欠项（`v040-f04-owner-signoff-round16-20261226.md:27,69-70`）；现有 host wire tests 不经过 `Objects::receive`，cargo check 也不是路径证据（`v040-binding-audit-20261226.md:82-95`；`v040-closure-audit-01-14-20261226.md:46-49`）。D1 可接受窄 scope、default-enabled 现状（Q1 的“默认关闭”被显式取代）和 host/feature 门槛，但不能让既有 `interface_catalog.csv:16,19` / ledger `:16,19` 的 BOUND 变成已满足门槛。真实路径 + feature 关回归落地前，BOUND 须标条件性或回退。 |
| D2 F04 Poll/Cancel | **可执行** | C4 保持两行 `Proposed / UNBOUND`，不新增 syscall 号、不改 0x31 flags、不扩 0x50；前置 F02 ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 真握手与 G1 登记（`v040-owner-decisions:15-18`；`v040-f04-poll-cancel-round15-20261226.md:110-143`）。未发现与设计冲突。 |
| D3 F12 signed 预算 | **可执行（仅候选接受）** | 90ms/360ms/70ms control 与 REF-A53 的 70ms total、17.5ms per-CPU 的冲突已被诚实记录：`v040-f12-budget-round13-20261226.md:32-38,94-102`、`v040-f12-owner-acceptance-round16-20261226.md:69-74`；测试可执行地证明 REF-A53 形状被 `DeploymentSchedulingBudget` 以 `Range` 拒绝（`crates/prototype/tests/f12_deployment_budget.rs:185-225`）。但 D3 正文只写“不是 REF-A53 唯一值”而未点出两套数值，后续引用必须保留“两套候选”明示；不得用 D3 关闭 R-02/R-03，`C_W^lo`/WindowKey、唯一多维账本、window gate 接入仍缺。 |
| D4 F13 CapabilityValidate 窄绑定 | **不建议（当前落地形式越界）；D4 文本本身须补条件** | D4 是附条件的候选（`v040-owner-decisions:24-28`），但第16轮已落 `interface_catalog.csv:54` `Proposed / BOUND`、`implementation_symbol=NativeViewCandidateGate`、ledger `:54` BOUND，并把 **79 条** F13 mandatory case 的 `selected_required_semantics` 机械改为 `actual_symbol=NativeViewCandidateGate / binding=BOUND`（`v040-f13-capability-binding-round16-20261226.md:12-16,43-44,63-73`）。这些 case 含 TOCTOU、撤销、审计、设备/网络、KOP 等（例：`cross_module_cases.csv:409,415,257`），多数不是 snapshot-view 校验；文档自己也承认“79 条镜像不是 79 个 case 的语义覆盖”。真实证据只有 host 模型与 default catalog `cargo check`，无 QEMU/EL0/native 路径测试（同文件 `:14-24,54-61`；`v040-f13-default-enable-round15-20261226.md:76-84`）；`validate/admit` 只检 record 形状/holder/target/rights/水位，无 `check_policy`、`can_act`、placement、`verify_live`、F12 admission marker（`v040-f13-native-gate-round13-20261226.md:79-93`；`v040-f13-gate-wiring-20261225.md:112-116`）；而接口 boundary 要求数据源/用途/范围/recipient/当前撤权（`interface_catalog.csv:54`；`F13_Security_Isolation.md:172-176`）。`verify_r710_implementation_binding.py` 只查静态 symbol/sha/双射，不检查“边界”（其文件头说明）。建议回退 R2-ICD-053 catalog/ledger 与 79 条镜像；如坚持窄绑定，须先让设计能表达 scope（接口级 BOUND 无 scope 字段）或由 owner 明示接受该结构性过度声明风险。 |
| D5 R-12 控制 CPU | **须补条件（先补设计/部署来源）** | `NativeRoleManifest.online_mask` 当前被强制等于编译期常量 `REQUIRED_ONLINE_MASK=0b1111`（`crates/kernel-core/src/control_plane/role_manifest_v0199.rs:646-647`），boot 用 `profile::ONLINE`（`kernel/src/arch/aarch64/production.rs:1394`，该别名即 `REQUIRED_ONLINE_MASK`，`cpu0_v0199.rs:16-17`），不是 F01 BootFact 的“实际发布”或部署事实；代码仍是每成员 `cpu_mask: profile::CONTROL_MASK`（`production.rs:1388`、`role_loader.rs:531`）、loader/signed_control 多处 CPU0 硬编码，round13 已列为阻断（`v040-r12-control-cpu-round13-20261226.md:81-83`）。设计只在 F01 定义 BootFact 的 `online_mask`（`F01_HAL.md:135`）并说“无永久控制核/CPU0 与其他在线核同资格”（`:157`），没有定义 `manifest.online_mask → ControlCpuMembership`、online 是否等于控制成员资格、每角色 mask 的部署输入。因此“确认的 online_mask”目前不存在、且 online 不是控制资格；须先有设计/owner 对真实 BootFact/DeploymentProfile 来源与 membership 语义的约束并改 boot/loader，否则保持 LEGACY_CPU0。 |
| D6 F07/F08 | **可执行** | 只确认本周期不扩 ABI、无 F13 网络授权/C_W^lo/IOMMU/IRQ 前维持 UNBOUND，不把候选当生产门（`v040-owner-decisions:32-33`；`v040-closure-audit-10-11-20261226.md:51-57`；closure matrix `:23`）。这是暂缓，不是绑定/通过。 |
| D7 F09/F10 | **可执行** | 无真实 sensor/校准时接受 `TimeQuality::Unknown` 与 `NOT_MEASURABLE` 并禁止补造数据，符合设计（`F10_Energy_Background.md:223`；`F09_Time_Deadline.md:44,58`）。不据此提升 F09/F10 绑定；真实 timer/clock/sensor owner 与 `domain_platform` 编译图仍缺（`v040-closure-audit-10-11-20261226.md:63-77`）。 |
| D8 F03/F05/F06/F14/F15 | **可执行** | 维持既有候选测试与 owner 阻断、保持 UNBOUND，不改门（`v040-owner-decisions:36-37`；closure matrix `:21-22,29-35`）。没有把候选读成生产证据；但也未解决这些项的 owner 缺口。 |
| D9 R-13 | **须补条件** | D9 明写 domain_tasks 编译图/missing presence/准入接线仍未闭合（`v040-owner-decisions:38-39`），没有忽略：round15 记录 `unified-runtime` 已退役、domain_tasks 不在默认 AArch64 编译图、`RawFeatures.common` 无 per-field present、准入未接（`v040-r13-metric-round15-20261226.md:71-90`）。接受 `BusinessCapacityLedger` 的窗口积分/零分母 `Missing` 只是 field20 候选定义，不能把 R-13 记 CLOSED；必须先由 owner 决定恢复/替换已退役 producer 图、缺失字段通道与准入 gate。当前树复查仍无 domain_tasks 默认接入。 |
| D10 R-15 | **可执行（诚实终态）** | 本快照 `verify_r710.py` 仍输出 `historical_preservation=HISTORICAL_UNAVAILABLE`、`historical_blocker=OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED`，`--require-historical` exit 2；manifest/static evidence 一致（`v040-r15-historical-round15-20261226.md:12-19,74-79`）。owner 接受该不可用状态为诚实终态不产生 `ALL_HISTORICAL`；R-15 仍 OWNER_BLOCKED，不得读成 CLOSED/通过；将来提供固定解包再重跑。 |

## 仍无 owner 决策或证据的复核项

1. **R-16（host witness 边界）没有任何 D 覆盖。** closure matrix `:35` 仍写
   “无生产 witness 适配器/差分等价测试；真实 TLS/DMA 运行未证”，需要 owner 接受
   host-only 边界或另立生产适配器；D6 只讲 F07/F08 ABI 阻断，不能当作 R-16 的决定。
2. **R-05 CLOSED 的残余没有 owner 裁决。** 只读诊断/离线重建未实现、单 valid + blank peer
   的首次保存例外与槽 parity 待定（`v040-closure-audit-05-15-20261226.md:34-35,82-84`；
   closure matrix `:24`）；不因原 fail-open 已 CLOSED 而消失。
3. **F04.SubmitAsync / F04.BufferTransfer 没有 owner 决定。** 两行仍
   `Proposed / UNBOUND`（`interface_catalog.csv:15,79`），readiness 说它们需先有 F04
   stream/version/lease 协议（`r710-binding-readiness-20261225.md:176`）；D1/D2 都未提及。
4. **F01/F02 CPU 接口绑定仍无决定/证据。** closure matrix `:20` 仍列“M1 CPU 接口未绑定”；
   D3 只接受 F12 signed 预算候选，未覆盖 F01/F02。
5. **F12 D12 的对象/证明映射与 window gate 生产路径仍未决。** D3 只把它们保留为未闭合项
   （`r710-binding-readiness-20261225.md:129-140`），没有 owner 对 `BindAdmission` 映射、
   `Settle` 证明或 window gate 是否生产路径的裁定。

## 当前树的一致性问题（须先修）

- F13 第16轮 BOUND 已使 ledger/catalog 为 `bound=3 / unbound=86`、dependency_entries=21，
  但 `v040-r710-review-closure-matrix-20261226.md:20,41` 仍写 bound=2/unbound=87、
  “2 个 F04 窄 BOUND”、dep=12、40 case 镜像；`v040-current-state-index-20261226.md`
  亦未反映 F13 BOUND。顶层 summary 必须重算并对齐，否则“最终 closure matrix”与树自相矛盾。
- D4 执行文件 `v040-f13-capability-binding-round16-20261226.md` 自己把 79 条 case
  镜像标为“不得读作语义覆盖”，而 `interface_catalog.csv:54` 与 ledger `:54` 已写
  BOUND；`freeze_status` 仍 UNBOUND、所有 case/verification 仍 NOT_RUN。这是当前最明确的
  证据外推点，建议 lead 在第16轮汇总中明确列为阻断或回退，而不是只依赖 notes 文字免责。
- 复核时验证：binding guard exit 0（33 host tests OK）、design verify exit 0（R-15 仍
  HISTORICAL_UNAVAILABLE）、`--require-historical` exit 2。未运行 QEMU/EL0/cargo；
  不改变任何正式门。
