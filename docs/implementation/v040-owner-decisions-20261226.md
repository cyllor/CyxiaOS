# V0.4.0 / R7.10 Owner 决策记录（2026-12-26）

用户于 2026-12-26 07:22 CST 明确授权：“按你的建议裁决”。以下把此前 owner 待决项
按建议落成可执行裁决；不据此提升 formal gate，不改变设计 manifest 的
`Proposed / runtime NOT_RUN / formal_verdict=false`。历史文档中的未决快照保留。

## 决策

- **D1 F04 窄 BOUND（WaitEnroll / ResultAck）**：批准现有两个 `BOUND` 行作为窄 scope
  （`Objects::receive` blocking-empty enroll；0x31 flags=2 非 stream 单槽 recv ACK）；
  接受 `v040-ipc-wait-bridge-trial` 默认启用的当前状态（取代 owner packet Q1 的
  “默认关闭”原建议）；Q2=`Objects::receive`、Q3=窄 scope、Q4=接受 host/feature 证据
  门槛；`verification_status=NOT_RUN`、527 行仍 NOT_RUN。真实 Objects::receive 路径
  证据仍是欠项，不把它说成已完成。
- **D2 F04 CompletionPoll / CancelWait**：采纳推荐 **C4**——本轮不新增 syscall 号、
  不改 0x31 flags、不扩 0x50 子协议，两项保持 `Proposed / UNBOUND`；只有 F02
  ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 真实 owner 握手与 G1 登记
  先完成，才再选 C1/C2/C3。
- **D3 F12 signed 预算**：接受当前 `DeploymentSchedulingBudget` 的
  100ms window / 10ms reserve / 90ms per-CPU ceiling / 70ms control / 360ms parent
  作为本分支参考部署候选（经 checked 构造；不是正式冻结，仍不是 REF-A53 唯一值）。
  保留 F12 单一多维账本、C_W^lo/WindowKey 来源、window gate 接入为未闭合项，不宣称
  R-02/R-03 因此正式通过。
- **D4 F13.CapabilityValidate**：授权把已默认启用的 native snapshot-view gate
  （per-view watermark，`NativeViewCandidateGate`）作为窄 scope 的
  `CapabilityValidate` 绑定候选；只有实现符号/依赖/用例镜像与边界都通过 guard 时才
  可以落 `BOUND`。通用对象 cap、持久化 watermark、跨 CPU 线性化、reissue、审计仍
  不在这个窄绑定内，不得声称 F13 完整。
- **D5 R-12 控制 CPU**：`ControlCpuMembership` 候选的成员资格来源取确认的
  `manifest.online_mask`（不再预设永久 CPU0）；只有默认 boot/role_loader 回归通过才
  允许改默认入口，否则保持默认 `LEGACY_CPU0` 并记录阻断。
- **D6 F07/F08**：本周期不扩 ABI；无 F13 网络授权/C_W^lo/IOMMU/IRQ 前保持
  `UNBOUND`，不把候选窗口/设备测试称为生产门。
- **D7 F09/F10**：无真实 sensor/校准时接受 `TimeQuality::Unknown` 与
  `NOT_MEASURABLE` 行为；不补造测量数据，不提升 native 证据。
- **D8 F03/F05/F06 及 F14/F15**：继续保留已收口的候选测试与 owner 阻断；
  真实共享只读 ABI/跨 owner checkpoint/TestRegistry/Judge 未完成，保持 UNBOUND。
- **D9 R-13**：接受 `BusinessCapacityLedger` 的窗口积分/零分母 Missing 语义作为
  field20 的候选定义；domain_tasks 编译图/missing presence/准入接线仍属未闭合项。
- **D10 R-15**：R7.9 输入不在本树/git/外置卷，owner 接受以
  `HISTORICAL_UNAVAILABLE + OWNER_BLOCKED` 作为诚实终态；若后来提供固定解包才重跑
  并升级到 ALL_HISTORICAL。
- **D11 R-16**：接受现有 host-only witness 边界（VerifiedTls/Queue/ReliableReset/
  FlushProof 构造器 `#[cfg(test)]`）；本周期不新增生产 witness 适配器，不得用
  host witness 宣称真实 TLS/DMA 已验证。
- **D12 R-05 残余**：接受只读诊断/离线重建、槽 parity 等作为后续 F05 owner 工作；
  fail-closed 主链的 CLOSED 判定仅覆盖原 R-05 复现场景，不覆盖这些附加能力。
- **D13 F04.SubmitAsync / BufferTransfer**：继续保持 `Proposed / UNBOUND`（现有候选
  测试保留）；本周期不为其新增 ABI，待 F02/F03/F12/F13 真实 owner 合同先冻结。
- **D14 F01/F02 CPU 接口**：保持 UNBOUND，不以 F12 budget 候选/CPU eligibility 模型
  替它们绑定；需真实 F01 拓扑/F02 scheduling slice 与 owner 证明。
- **D15 F12 BindAdmission/Bundle 等**：保持 candidate，不把 `resource_bundle_v040`
  或 `SharedItemLedger` 当唯一多维账本；等待统一账本/真实 grant owner。

## 适用边界

这些裁决只解除“等 owner 回答”的治理阻断，不伪造运行结果，不代替代码/测试，也不让
未满足的正式门自动通过。后续 lane 必须逐条用当前树验证；失败的裁决项保留为阻断。
