# V0.4.0 当前状态索引（2026-12-26，第14轮收口审计后）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 本文件只是状态导航：不改写任何历史快照，也不复制验证数字；判定、证据、命令/退出码与
  残余以被链接的报告原文为准。
- 最新汇总与合并验证：[v040-r710-gap-closure-round14-20261226.md](v040-r710-gap-closure-round14-20261226.md)。
  第15轮后的最终状态：[v040-r710-review-closure-matrix-20261226.md](v040-r710-review-closure-matrix-20261226.md)、
  [v040-r710-gap-closure-round15-20261226.md](v040-r710-gap-closure-round15-20261226.md)。
- 设计门未变（第14轮各审计时点）：Proposed / `runtime_status=NOT_RUN` / `formal_verdict=false`。

## 第14轮收口审计状态（R-01..R-16）

| R | 状态 | 审计报告 |
|---|---|---|
| R-01 | PARTIAL_OWNER_BLOCKED | [01-14](v040-closure-audit-01-14-20261226.md) |
| R-02 | PARTIAL_OWNER_BLOCKED | [02-03](v040-closure-audit-02-03-20261226.md) |
| R-03 | PARTIAL_OWNER_BLOCKED | [02-03](v040-closure-audit-02-03-20261226.md) |
| R-04 | PARTIAL_OWNER_BLOCKED | [04-16](v040-closure-audit-04-16-20261226.md) |
| R-05 | CLOSED | [05-15](v040-closure-audit-05-15-20261226.md) |
| R-06 | PARTIAL_OWNER_BLOCKED | [06-07](v040-closure-audit-06-07-20261226.md) |
| R-07 | PARTIAL_OWNER_BLOCKED | [06-07](v040-closure-audit-06-07-20261226.md) |
| R-08 | PARTIAL_OWNER_BLOCKED | [08-09](v040-closure-audit-08-09-20261226.md) |
| R-09 | PARTIAL_OWNER_BLOCKED | [08-09](v040-closure-audit-08-09-20261226.md) |
| R-10 | PARTIAL_OWNER_BLOCKED | [10-11](v040-closure-audit-10-11-20261226.md) |
| R-11 | PARTIAL_OWNER_BLOCKED | [10-11](v040-closure-audit-10-11-20261226.md) |
| R-12 | PARTIAL_OWNER_BLOCKED | [12-13](v040-closure-audit-12-13-20261226.md) |
| R-13 | NOT_CLOSED | [12-13](v040-closure-audit-12-13-20261226.md) |
| R-14 | CLOSED | [01-14](v040-closure-audit-01-14-20261226.md) |
| R-15 | NOT_CLOSED（OWNER_BLOCKED） | [05-15](v040-closure-audit-05-15-20261226.md) |
| R-16 | PARTIAL_OWNER_BLOCKED | [04-16](v040-closure-audit-04-16-20261226.md) |

## 顶部 current-state 指针（第14轮后补）

- [r710-binding-readiness-20261225.md](r710-binding-readiness-20261225.md)
- [r710-candidate-coverage-20261225.md](r710-candidate-coverage-20261225.md)
- [v040-r710-gap-closure-round13-20261226.md](v040-r710-gap-closure-round13-20261226.md)
- [r710-implementation-binding-guard-20261225.md](r710-implementation-binding-guard-20261225.md)
- [r710-owner-decision-packet-20261225.md](r710-owner-decision-packet-20261225.md)
- [v040-binding-audit-20261226.md](v040-binding-audit-20261226.md)
- [persistent-storage.md](persistent-storage.md)（R-05 两处 `NOT_RUN` 后的“后补（2026-12-26）”）
- **Owner 接受（2026-12-26）**：[v040-f12-owner-acceptance-round16-20261226.md](v040-f12-owner-acceptance-round16-20261226.md)
  —— D3 仅接受 F12 signed 的 100/10/90/70/360 ms 为**本分支参考部署候选**（非正式冻结、
  非 REF-A53 唯一值），**不关闭 R-02/R-03、不提升门**。
- **F04 owner 裁决（2026-12-26）**：[v040-f04-owner-signoff-round16-20261226.md](v040-f04-owner-signoff-round16-20261226.md)
  —— D1 接受当前 default-enabled 状态并回答 Q1–Q5；D2 C4 保持 CompletionPoll/CancelWait
  UNBOUND；不改变 `NOT_RUN` / 527 行。

## R-05 QEMU 当前证据

- 当前说明：[persistent-storage.md](persistent-storage.md)
- 证据原文：[第12轮](v040-r710-gap-closure-round12-20261226.md)、
  [第13轮](v040-r710-gap-closure-round13-20261226.md)、
  [第14轮 R-05/R-15 审计](v040-closure-audit-05-15-20261226.md)

历史轮次（round13 及以前）的报告仍保留其当时数字；不要把其中的 `NOT_RUN` 当作当前状态。

**后补（第15轮）：** 本页第14轮表中的 `R-13 = NOT_CLOSED` 已推进为
`PARTIAL_OWNER_BLOCKED`（新增 `BusinessCapacityLedger` 候选与阻断记录），
`R-15 = NOT_CLOSED（OWNER_BLOCKED）` 改为显式 `HISTORICAL_UNAVAILABLE` + owner blocker；
最终逐项 disposition 以 [v040-r710-review-closure-matrix-20261226.md](v040-r710-review-closure-matrix-20261226.md)
为准。

**后补（第16轮）：** 用户授权按建议做 owner 裁决，D1–D10 见
[v040-owner-decisions-20261226.md](v040-owner-decisions-20261226.md)；F13.CapabilityValidate
已记窄 scope BOUND，接口计数 **bound=3 / unbound=86**、依赖条目 21；R-12 默认成员资格改由
`manifest.online_mask` 派生；F04 签字与 F12 候选接受见 round16 各记录
[v040-r710-gap-closure-round16-20261226.md](v040-r710-gap-closure-round16-20261226.md)。

**后补（第17轮）：** 8 路候选/接线（F13 lookup、F12 rotate、F03 ticket、F05 receipt、
F07 submit_id/UNKNOWN、F09 meter、R-12 boot 门、F04 可执行 Objects::receive 证据）见
[v040-r710-gap-closure-round17-20261226.md](v040-r710-gap-closure-round17-20261226.md)。
