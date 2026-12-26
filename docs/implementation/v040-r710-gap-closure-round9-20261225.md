# V0.4.0 / R7.10 缺口补齐 — 第九轮 8 路并行（2026-12-25/26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / NOT_RUN；未提升正式门、未新增 syscall 号、无运行 PASS。

## 本轮 8 路结果

| 路 | 结果 | 验证 |
|---|---|---:|
| F04 ACK 阻塞修复 | `WaitModel::retire_acked_completion` + `RecvWaitBridge::acknowledge_and_retire`; signed ACK 成功后按 completion 退休而不重建整桥；同桥 seq 1..4 ACK-retire 可循环、wait_generation 单调、旧 seq 重放 Stale；1+1 槽容量不泄漏 | wait 19 / bridge 12 / wiring 5 / blocking 5；catalog feature check 0 |
| F13 受保护撤销水位 | feature 下 `StaticRootRevocationState`：`StaticControlCaps` 持有 per-root record_watermark + RootRevocation；revoke 只 bump，旧 permit/旧 record_generation 的 validate 均 Stale；u64::MAX 饱和拒；跨 root 隔离；feature off 默认 1026 不变 | feature lib 1031；cap bridge 4；cap family 10；默认 1026 |
| F09 TimeRead 质量 | 候选 `clock_v3_domain(frequency_hz)` / `read_clock_quality_v3(ticks, freq)`；真实 ticks/frequency 换算，quality 诚实 Unknown（无校准误差界，不造 Bounded）；role_loader feature helper 无 caller；默认 Clock 返回值不变 | time_quality 12；read_clock_v3 1；AArch64 check 0 |
| F03 shared readonly helper | 新 `shared_readonly_v040.rs` shape/位布局校验（owned:false shared:true write:false execute:false present:true；flags 仅1；lease.shared/generation/页集）；task_vm feature helper 无 caller；默认 map() 未改。**native MapOwned 仍不能接**：ABI flags 无 shared 位、Mapping 五 bool 扩字段会改变元数据大小预算、无 ACL/lease 来源 | 3 tests；default+feature catalog check 0 |
| F12 signed window 挂接评估 | 未挂接：无合法 `C_W^lo`/WindowKey 来源、单窗无 rollover、Admission 仅 admit 未同步 dispatch/settle/remove/roll。仅给 `window_admission.rs` 加阻塞文档；未变更行为 | window 7；parent budget 5 |
| R-05 回归收口 | 确认全仓 `snapshot::preferred` 0 命中；RecoveryRequired/Failed 在 shell/os halt；checkpoint API Io；CDCF hash 一致；checkpoint_reuse harness 加 `!recovering()`/无写断言 + failed attach 终态负例；新增 source guard 测试；f06 plan/cut 仍通过 | driver-virtio 201；checkpoint_reuse 2 unittest / harness 7；cdcf 13 |
| 审计 E | E-01：coverage guard 的 impl 符号检测仍可被“外部 impl 连类型名 / 嵌套 impl”误放行 → 修成只认 impl 目标类型+顶层 fn；新增 2 回归。其余 R-05/R-12/R-16/F12/F04/F13 当前树无确认问题 | coverage unittest 18；guard 89/89；libs pass |
| Owner 决策包 | 新 `r710-owner-decision-packet-20261225.md`：选 F04.WaitEnroll 作为最小 BOUND 候选，列 5 个 owner 问题 + 方案 A/B + 批准后 exact 字段；**仍未改 ledger/设计**，0 BOUND/89 UNBOUND | 三 guards 0；未改设计 |

## 关键结论

- F04 trial ACK 重建 blocker 已关闭（改 `acknowledge_and_retire`），但 trial 仍默认关闭，
  无 F02 park/notify、F09 timer、WaitEnroll/CancelWait/CompletionPoll ABI；无 QEMU。
- F13 table watermark 已存在但仍非持久/非跨 CPU 线性化，无默认 gate caller。
- F09 TimeRead quality 已是 Unknown（正确），无摩擦证明；Clock ABI 仍只返 u64。
- F03 native MapOwned 共享只读仍 blocked by ABI/元数据/ACL（附 file:line）。
- F12 signed window ledger 仍 blocked（无 C_lo/WindowKey、无 rollover、无 S/U 同步）。
- R-05: fail-closed 默认路径改动保留，新增 source guard；真实 QEMU 负例未运行。
- Owner 决策包：F04.WaitEnroll 是最接近可 BOUND 的接口；接受窄 scope 后仍需补真实
  Objects::receive 路径证据及 sha 重算，不能现在直接改 UNBOUND。
- 89 interface `implementation_symbol` 仍 UNBOUND；verification 527 仍 NOT_RUN。
