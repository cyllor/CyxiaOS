# V0.4.0 / R7.10 复核缺口最终 Closure Matrix（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 **Proposed / runtime NOT_RUN / formal_verdict=false**。本表是复核发现的处置记录，
不是正式验收，不提升门、不产生 R7-* PASS。

> **Owner 裁决（2026-12-26，第16轮）**：用户授权“按你的建议裁决”，D1–D10 见
> [v040-owner-decisions-20261226.md](v040-owner-decisions-20261226.md)。本轮将
> F13.CapabilityValidate 窄 scope 记 BOUND，并修复 R-12 默认在线成员资格；仍未提升正式门。
>
> **Owner 接受（2026-12-26，后补）**：owner 决策 D3 仅把 F12 signed 的
> `DeploymentSchedulingBudget` 100/10/90/70/360 ms 接受为**本分支参考部署候选**
> （经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）。本表 R-02/R-03 仍为
> `PARTIAL_OWNER_BLOCKED`，**不关闭、不提升门**。见
> [v040-f12-owner-acceptance-round16-20261226.md](v040-f12-owner-acceptance-round16-20261226.md)。

状态口径：
- **CLOSED**：原缺陷有当前树可复现的修复与测试/证据。
- **PARTIAL_OWNER_BLOCKED**：有可复现候选模型/局部修复或绑定，实质缺口已精确定位为 owner 决策/ABI 缺口。
- **OWNER_BLOCKED**：验证需要 owner 提供缺失输入，无法在本树安全补齐；不得据此称通过。

| R | 状态 | 当前证据 / 可复现结果 | 仍缺 / owner 决定 |
|---|---|---|---|
| R-01 | PARTIAL_OWNER_BLOCKED | **3 个窄 BOUND**（F04.WaitEnroll、F04.ResultAck、F13.CapabilityValidate）；86 UNBOUND、60 WP UNBOUND、527 NOT_RUN；binding guard+21 依赖 sha+119 case 镜像；`test_r710_*` 33 tests | owner Q1–Q4 已签（D1 记录）；真实 Objects::receive 路径证据与 M1 CPU 接口绑定仍缺；F13 79 条 case 镜像不得读作语义 PASS |
| R-02 | PARTIAL_OWNER_BLOCKED | owner D3 接受 checked `DeploymentSchedulingBudget` 100/10/90/70/360 为本分支参考候选；4×90≠父域、迁核、跨窗、2×900>Q 等价测试；signed 路径已编译 | 仍是候选（非冻结、非 REF-A53 唯一值）；无真实父域 grant、默认 window=None |
| R-03 | PARTIAL_OWNER_BLOCKED | WindowLedger 下界/质量未知/8-10-6/跨窗/收缩/生命周期测试；F12 共享 backing 去重候选 6 tests；`window_admission` optional gate | 非唯一多维账本；无 canonical `(kind,instance,unit,item_key)` 全局映射、C_W^lo/WindowKey 源、signed attach |
| R-04 | PARTIAL_OWNER_BLOCKED | F13 family/衰减委托/创建授权/审计/watermark、native view gate 默认启用及测试；`ValidatedUse` 全 record 快照防 reparent/改 kind；**F13.CapabilityValidate 窄 BOUND (D4)**（`NativeViewCandidateGate`，仅 snapshot-view）；1037 feature lib 等 | watermark CPU0 单主、内存态、不持久/不线性化；`lookup_current_authorized`/`unified` 未 wrap；无 reissue；79 case 镜像≠语义覆盖 |
| R-05 | **CLOSED** | 最新代 CRC 失败→RECOVERY_REQUIRED/EIO、无旧槽回退/无 prompt；snapshot/harness 回归；QEMU 最终树 6/6 PASS | 只读诊断/离线重建与槽 parity 属 owner（不是原 fail-open 复发） |
| R-06 | PARTIAL_OWNER_BLOCKED | flags=0 blocking/E_TIMEOUT + WaitEnroll/ResultAck 窄 BOUND；`v040_ipc_wait*`/blocking/source 测试；owner D2 选 C4（不扩 ABI） | CompletionPoll/CancelWait 保持 UNBOUND；无 F02 park/F09 timer 真正握手 |
| R-07 | PARTIAL_OWNER_BLOCKED | F14/F15 89 接口全有候选覆盖和测试（trace/recovery/edge/F15 evidence history 等） | 全部 UNBOUND；无 production caller、formal TestRegistry/Judge、持久 owner 证据 |
| R-08 | PARTIAL_OWNER_BLOCKED | F03 KV/lease/AIBuffer/冷回填/reclaim 候选与 15 residency tests；round13 终态槽回收；共享只读候选 | native 共享只读入口/lease-version 元数据/迁移仍缺；ABI flags 只准 RO/RW |
| R-09 | PARTIAL_OWNER_BLOCKED | F05 Workspace/OutputSeal/ModelCache/EffectReceipt 与 F06 Cut/Plan 候选；round13 model cache reclaim 14 tests | 真实 FileSystem CoW、跨 owner Cut 四水位、EffectReceipt 键空间不能混用；单卷 snapshot 不能冒充 |
| R-10 | PARTIAL_OWNER_BLOCKED | F07 连接池/流窗口/期限/打开前 pool 重读；F08 DeviceQuery/Submit 候选及 12+3 tests | 无冻结 syscall 入口/F13 网络授权/policy_epoch/IOMMU/常规 IRQ；net polling-only |
| R-11 | PARTIAL_OWNER_BLOCKED | F09 arm generation/cancel-close/溢出/wrap、TimeRead 质量、F10 cost/energy 候选测试 | `domain_platform` 不在编译图、无真实 timer/clock/sensor owner、无 native/QEMU |
| R-12 | PARTIAL_OWNER_BLOCKED | round16 D5：默认 `validate_inventory`/`LifecycleBinding::new` 改由 `manifest.online_mask` 派生成员资格（含候选/负例）；默认 4-vCPU production-diagnostic QEMU PASS | role_loader/signed_control/signed_resident 仍多处 CPU0 硬编码；CPU1-3 manifest 可验证但 dispatch 仍 Denied；boot manifest mask 未改 |
| R-13 | PARTIAL_OWNER_BLOCKED | round15 `BusinessCapacityLedger` +9 tests；旧公式已从 domain_tasks 删除；gap guard 2 tests；round16 编译接入尝试失败（102 errors，已回滚） | domain_tasks 仍在默认编译图外（退役整图不可最小恢复）；RawFeatures.common 无 present 位；scheduler 准入未接 |
| R-14 | **CLOSED** | README 498/65/103 = CSV；verify_r710 计数断言；新 host 计数测试 3；manifest 34/34 | 无（值随设计更新必须同步） |
| R-15 | OWNER_BLOCKED | owner D10 接受 `HISTORICAL_UNAVAILABLE` 为诚实终态；verify_r710 输出 blocker、`--require-historical` exit 2；manifest/static_evidence 对齐；6 tests | 无 R7.9 固定解包（全树/git 对象/外置卷皆无）；若提供固定输入再转 ALL_HISTORICAL |
| R-16 | PARTIAL_OWNER_BLOCKED | 全部 host witness 构造器 `#[cfg(test)]`；witness 边界守卫 3；生产 evidence 类型保持独立 | 无生产 witness 适配器/差分等价测试；真实 TLS/DMA 运行未证 |

## 结果

- 16 项均有 disposition：**2 CLOSED（R-05、R-14）、13 PARTIAL_OWNER_BLOCKED、1 OWNER_BLOCKED（R-15）**。
- 没有任何条目处于“无候选/无证据且无 owner 阻断”的开放状态。
- 保留的正式状态：**bound=3 / unbound=86；verification_matrix 527 NOT_RUN；formal_verdict=false**。
- 最终树验证（第16轮）：`cargo test --workspace --locked --offline` → 4216 passed / 1 ignored；
  r710 host tests 66 passed；`verify_r710` / binding guard / coverage guard exit 0；legacy-desktop
  1-vCPU storage QEMU 6/6 PASS（round15 证据；round16 仅加 role membership 默认/注释）。

逐项详证见 `v040-closure-audit-01-14-20261226.md` … `v040-closure-audit-12-13-20261226.md`
与 round15 各专项记录；最终总表以本文件为准。

## 第17轮后补（2026-12-26）

- **R-01**：F04 `Objects::receive` 有了可执行 host/feature 证据（`test_r710_f04_receive_path.py`，
  feature on 12 + off 6 Rust 测试；覆盖 enroll/timeout/finish_copy/ACK retry），并已写入
  R2-ICD-015/018 evidence。仍不是 QEMU/EL0。
- **R-04**：`lookup_current_authorized`、`lookup_current_unified` 的 snapshot-view 成功路径也已
  接同一候选 gate（watermark 撤权→Stale，非 snapshot label 不受影响）。
- **R-03**：WindowAdmission 增加可选的 quiescent next-window `rotate`/`rotate_window_ledger`
  （旧 S 封存、接受调用方新 WindowKey/ledger、旧 U>0 拒绝；未接 signed/carry）。
- **R-08**：ResidencyTicket 终态槽回收（只回收 Denied/Retired，不回收 Granted/Finalized；
  回收后旧 key 重放会重新求值的权衡已记录）。
- **R-09**：EffectReceiptStore 新增显式 `retire_terminal`（可回收 Done/Partial，Unknown
  不静默丢；retired 围栏 8 槽；旧 handle/key Stale）。
- **R-10**：StreamWindow 增加 `submit_id` 幂等/冲突与未知结果收据（UNKNOWN 不清 credit、
  不可重试、drain 未完成）。
- **R-11**：`read_clock_quality_v3` 接入 feature-gated meter 观察（quality Unknown 进
  unmeasured；default 行为不变）。
- **R-12**：候选 `control_cpu_admitted`/role_loader 的门加 `REQUIRED_ONLINE.admits_cpu`；
  默认仍 CPU0，单写者约束未改。
- 验证：workspace **4231 passed, 1 ignored**；87 个相关 host tests OK；binding guard
  bound=3/unbound=86/dependency_entries=21；design verify 0；fmt/diff 0。
