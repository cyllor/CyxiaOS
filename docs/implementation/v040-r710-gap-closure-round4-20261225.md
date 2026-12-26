# V0.4.0 / R7.10 缺口补齐 — 第四轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371`。设计仍 Proposed / NOT_RUN。**本轮全部是未接默认的候选纯模型，
未提升门、未新增 syscall 号、未产生正式 case PASS。**

## 本轮 8 路

| 路 | 新增候选模型 | 关键入口/行 | 测试 |
|---|---|---|---:|
| F01 HAL | `security::hal_capability_v040`：CapabilitySnapshot / TopologyView + eligibility / TopologyPublisher CAS / AIPathView | `hal_capability_v040.rs:375,637,772,901` | 13 |
| F02 Agent/Graph | `prototype::domains::tasks::agent_graph_v040`：AgentCreate/Bind/Change、GraphAdmit（Kahn/环/规模）、GraphRevisionPublish CAS、PhaseHint、Gang resize | `agent_graph_v040.rs:576,890,1213,1358,1569` | 5 |
| F05 ModelCache | `ai_fs::model_cache`：ModelCacheKey/lookup/publish provenance、reader/build generation、evict 需零读者 | `model_cache.rs:54,273,303,386,460` | 10 |
| F07 Stream | `net_transport::stream_window`：StreamRef 绑定 connection/key/gen、严格 seq、credit 背压、poll、close/drain、reclaim 旧代 Stale | `stream_window.rs`（约 1-553） | 10 + 3 单测 |
| F08 Device | `security::device_query_v040`：DeviceQuery 能力事实/generation；权限按 DeviceIdentity+scope+gen；MediaCaptureBind、Reset、DevicePowerApply（partial unknown 留义务） | `device_query_v040.rs:666,696,845,982` | 11 |
| F11 Attachment | `control_plane::attachment_state_v040`：Attachment DETACHED→ATTACHING→ATTACHED→DETACHING、Mode Off/Shadow/Assisted、Advice/Finding 不授权、duty 保留 | `attachment_state_v040.rs:84,137,400,478` | 11 |
| F15 Eval | `control_plane::f15_candidate_v040`：CandidateRegister（tree/digest/toolchain/Profile 绑定）、BenchmarkManifest、EvidenceEvaluate（缺证据 NOT_RUN、FAIL 粘性、缺 probe NOT_MEASURABLE） | `f15_candidate_v040.rs:381,535,745,1061` | 23 |
| F14 Recovery | `security::recovery_obligation_v040`：原义务六字段、StopProofRef、RecoveryCoordinate、ObligationQuery、attempt 失败≠义务失败、UNKNOWN/timeout 不删 | `recovery_obligation_v040.rs:200,523,719,874` | 15 |

## 校验（最终汇总）

| 命令（cwd=/Volumes/MacData/CyxiaOS/v0.4.0） | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test hal_capability_v040 --test device_query_v040 --test attachment_state_v040 --test f15_evidence_v040 --test recovery_obligation_v040 --locked --offline` | 0 | 5 个目标全部通过（13/11/11/23/15） |
| `git cyx-run cargo test -p cyxia-prototype --test f02_agent_graph_v040 --locked --offline` | 0 | 5 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --test model_cache_v040 --locked --offline` | 0 | 10 passed |
| `git cyx-run cargo test -p cyxia-net-transport --test stream_window_v040 --locked --offline` | 0 | 10 passed + lib 3 |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过（已 fmt） |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 本轮全部新增后重跑通过 |

## 仍未接入默认 / 下一轮

- F01：无平台探测/证据认证/reader refcount；无 F01→F02/F08 消费。
- F02：无 Scheduler/dispatcher/syscall 接线；无 F12 预算/真实 stop proof/核资格；
  AgentRef/Graph/Gang 仍只是 host 模型；M1 不强制 AgentRef。
- F05：ModelCache 未接 F05 owner 文件/映射/OFD/持久化。
- F07：StreamWindow 不接 socket/TLS/SIMH；无 endpoint Grant、现行权、deadline。
- F08：不接 CDI/LKC/DPT/DMA/IOMMU/IRQ/F10/F12/F13；无真实设备。
- F11：无真实控制面/模型 runner/RuleProfile/持久配置；AttachmentChange 未接门。
- F15：无正式 TestRegistry 编号、真实 probe/Judge；所有输入仍 UNBOUND。
- F14：未接 F02/F05/F08/F12/F13 真 owner、无持久化/冷启动 reload。
- 全局：89 interface implementation_symbol 仍 UNBOUND；没有 R7-* 正式运行证据；
  `cargo test` 全部为 host/模型测试，不能代替 native/QEMU。
