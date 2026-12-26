# V0.4.0 / R7.10 缺口补齐 — 第三轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。设计仍 Proposed / runtime NOT_RUN。
**新增全是候选纯模型：未接默认 owner 门，未提升门，未新增 syscall 号，未产生正式 case PASS。**
第二轮（第一组 8 路）见 `docs/implementation/v040-r710-gap-closure-round2-20261225.md`。

## 8 路新增切片

| 路 | 新增候选模型 | 关键入口（行） | 测试 |
|---|---|---|---:|
| F12 窗口下界 | `v0302::budget::window_ledger`：WindowKey/WindowAccount/WindowLedger；`S+U+F_new<=C_W^lo`；R_close=F+P+A+Q 状态机；跨窗债务、质量未知拒；`C_hi` 只诊断 | `window_ledger.rs:59,337,482,535,575,609,639,765` | 9 passed |
| F04 等待 | `security::ipc_wait_v040::WaitModel`：WaitEnroll 粘性完成（complete-before-register）、CompletionPoll cursor、CancelWait vs complete、ResultAck、容量满但完成不丢 | `ipc_wait_v040.rs:212,338,449,494,555,599` | 13 passed |
| F13 创建/审计 | `security::cap_creation_audit_v1`：目标类型 allowed_initial_rights 非跨类型交、缺源权拒绝、CreationScope、幂等/配额、SourceStale；CriticalAudit new-action 满仍保留 Completion/Revocation/Restore；脱敏 AuditProjection | `cap_creation_audit_v1.rs:108,250,344,399,640,741` | 9 passed |
| F03 冷匿名 | `prototype::domains::tasks::memory_cold`：K/W 键、ColdState、ColdRefill；同 K single-flight 多 W join、队满/取消/旧完成 stale、读错 FaultTerminal 不伪零页、四类资源独立计费 | `memory_cold.rs:26,48,64,181,308,370,436,481,538` | 11 passed |
| F05 工作区版本 | `ai_fs::workspace`：fork 共享快照、私有 workspace/root、commit expected-root CAS、epoch 单调、effect key 幂等、旧根 lease/refcount、auth 代撤销、有界 delta | `workspace.rs:358,453,569,676,733` | 11 passed |
| F06 切点/回放 | `security::checkpoint_cut_v040`：CutCollector owner watermarks（缺 ACK/因果缺口 Pending）、{Cut,Replay}Manifest、UNKNOWN limitation、旧 epoch Stale、completed effect 不重放、通知只一次、无 capability 复活 | `checkpoint_cut_v040.rs:268,394,427,637` | 10 passed |
| F10 成本观测 | `control_plane::cost_observation_v040`：CostFact + scope/window/clock_generation/source/quality/unit；NotMeasurable/NotRun 不返回数值；Unknown 质量拒；单位隔离；有界容量 | `cost_observation_v040.rs:65,95,153,182,246,334,372` | 8 passed |
| F14 事件/追踪 | `security::trace_events_v040`：EventSource(owner/generation/clock domain)、有界 TraceRing overwrite + loss_count/区间、查询按 scope/window/cursor/limit、字段投影、CriticalOwnerFact 拒 | `trace_events_v040.rs:98,217,517,590,625` | 9 passed |

## 合并校验

| 命令（cwd=/Volumes/MacData/CyxiaOS/v0.4.0） | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test window_ledger --test v040_ipc_wait --test cap_creation_audit_v1 --test checkpoint_cut_v040 --test trace_events_v040 --test v040_cost_observation --locked --offline` | 0 | 全部通过 |
| `git cyx-run cargo test -p cyxia-prototype --test f03_cold_refill_v040 --locked --offline` | 0 | 11 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --test workspace_v040 --locked --offline` | 0 | 11 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1023 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --lib --locked --offline` | 0 | 42 passed |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过（已先 fmt） |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 全部通过；首次与并行 agent 同时 build 曾因 stale rmeta 出现 E0460，所有 agent 停止后重跑通过 |

## 仍未完成

- **未接默认路径**：window_ledger / ipc_wait_v040 / cap_creation_audit_v1 /
  memory_cold / workspace / checkpoint_cut_v040 / cost_observation_v040 /
  trace_events_v040 都没有 production caller；真正 binding 仍 UNBOUND。
- F12：默认 Scheduler 仍用 REFERENCE 每核 90ms / 固定 360ms；唯一账本没接、
  F09 时钟窗口/供给 owner 质量证据没接。
- F04：WaitEnroll 未接 native syscall / F02 park token / F09 timer / ipc_receive_v3
  ticket 权威；现仅有阻塞重试 + 纯状态模型。
- F13：cap_family_v1 / cap_creation_audit_v1 未接 StaticControlCaps / authorize_cap_use /
  默认安全门；无跨 CPU 线性化/持久审计。
- F03：共享只读/冷匿名仍是 host model；native v3 MapOwned 未改，KV/租约仍未做。
- F05/F06：workspace/cut 模型未接 file owner、journal/durable、F04/F12/F13/F14 真门。
- F10/F11：cost 模型未接 sensor；F11 固定 CPU0 控制面、Attachment/真实模型未动。
- F14：trace ring 模型未接真实 owner；无 trace_root/因果边/跨时钟误差。
- 未运行 QEMU / 真实 EL0 / AArch64 运行；未使用 R7-* 正式 case 作为通过。
