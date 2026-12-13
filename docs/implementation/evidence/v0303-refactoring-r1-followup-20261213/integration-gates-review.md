# PR #350 集成分支规则与当前证据复核

查询时点：2026-12-13 14:38:45 +08:00。只读 GitHub connector 查询及本地源码读取；未修改 PR/分支/规则，未 merge、ready、重跑或构建。

## 结论

1. 集成分支公开 protection 摘要明确要求 **`host`、`native-builds`、`reference-registers`** 三个 GitHub Actions context（app_id 15368）。b763 上这三项均为 `completed / success`。
2. **目标分支已从 ed4bbb0… 前进到 0deb5db…**，合入 PR #349。现有 PR 快照仍记录 base ed4bbb0…，且 `mergeable_state=behind`。缓存测试 merge 39c7236… 的父提交确实是 ed4bbb0… + b7632052…；不能把它当成 b763 与最新目标的组合证据。
3. 本轮具体变更仍需修复和消费 `host-contracts`、Chromium `source-and-host` 等直接相关检查。它们不在上述平台强制 context 清单中，但 b763 当前为 failure，不能因三个强制 context 已绿而忽略。
4. `dynamic-sdk` 是 **skipped**，没有执行通过。本轮不据此声明动态 SDK/完整 Chromium 运行。

## 平台实际可读的规则

来源：[integration branch](https://api.github.com/repos/cyllor/CyxiaOS/branches/work/v0303-unified-integration)。返回 `protected=true`、`protection.enabled=true`、`enforcement_level=non_admins`，要求：

| 必需 context | GitHub Actions job | b763 查询结果 |
| --- | --- | --- |
| `host` | [150959246055](https://github.com/cyllor/CyxiaOS/actions/runs/49075747182/job/150959246055) | success |
| `native-builds` | [150959245784](https://github.com/cyllor/CyxiaOS/actions/runs/49075747182/job/150959245784) | success |
| `reference-registers` | [150959803395](https://github.com/cyllor/CyxiaOS/actions/runs/49075747182/job/150959803395) | success |

这些结果来自 Checks API，并匹配规则中的 app_id。旧 Commit Status API 返回 total_count=0/state=pending，是没有传统 status 条目的结果；不能据此把已经完成的 Checks 重新标成 pending。

完整 `/branches/.../protection` 查询返回 HTTP 403 `Resource not accessible by integration`。因此本次不能确认摘要未包含的 strict up-to-date、review/admin/bypass 等完整配置。没有推断这些配置不存在，也没有借权限边界进行其他身份探测。

仓库 ruleset 列表及两个 active 明细可读：

| Ruleset | enforcement / ref 条件 | 是否匹配本 PR 目标 |
| --- | --- | --- |
| [28390350：V0.30 production PR and CI gates](https://github.com/cyllor/CyxiaOS/rules/28390350) | active；仅 `refs/heads/CyxiaOS-V0.30` | 否；其 native-graph/local-network 不应搬成 integration 的平台强制 context |
| [28390443：V0.30.1 development PR gate](https://github.com/cyllor/CyxiaOS/rules/28390443) | active；仅 `refs/heads/work/v0301-refactor-r01` | 否；其 exact-source/host-tests/arm-build/x86-build/evidence-summary 不应搬成 integration 的平台强制 context |
| 28407401：CyxDev Single Writer | disabled | 不作为当前 active 限制 |

## 目标移动与证据身份

两次直接 ref 读取及一次 branch 读取均得到最新目标 `0deb5db067f82a639ce289f71502c5a8d73c3d3f`。[与 ed4 的比较](https://github.com/cyllor/CyxiaOS/compare/ed4bbb006c95f94fa69b3582e4372518fbc3383f...0deb5db067f82a639ce289f71502c5a8d73c3d3f) 显示 ahead_by=3、behind_by=0，合入 [PR #349](https://github.com/cyllor/CyxiaOS/pull/349)：

- `.github/workflows/v0302-development.yml`：补既有 native IPC opt-in 和 segmented FILE host coverage。
- `tests/host/test_segmented_file_inputs.py`：显式 non-browser fixture 适配。

这次目标移动没有修改生产代码，但改变了应执行的 CI/宿主测试覆盖，不能仅因生产前缀相同就视为当前组合已经验收。

[PR #350](https://github.com/cyllor/CyxiaOS/pull/350) 查询为 open、draft=true、head b7632052…、mergeable=true、mergeable_state=behind。其 cached `merge_commit_sha=39c7236c304b21b53777e232da6456c840099444` 的 commit message 和 parents 明确合并 ed4 与 b763；该 commit 的 tree 为 69ebfff…，与 b763 原 tree 相同。该 cached merge SHA 的 Checks 查询为零项，不影响 b763 head 上已有的 Checks，但也不能生成与 0deb 的新证据。

后续需由主任务整合新 target 和已准备的修复，再将必需 context 及直接受影响验证绑定到最终 source/tree/配置。这里仅提出动作，没有更新分支或发起 CI。

## 本轮变更所需验证与平台强制 context 的区别

| 检查/范围 | 与本轮改动的直接关系 | b763 当前状态 / 消费限制 |
| --- | --- | --- |
| `host-contracts`（Native owner executors） | RuntimeOwner 等待终态、arena/PendingFrame 紧凑表示及宿主提取接口 | [150959246313](https://github.com/cyllor/CyxiaOS/actions/runs/49075747185/job/150959246313) failure；后续 harness 修复需在匹配来源上关闭，不能用 native PASS 替代 |
| `source-and-host`（Chromium port foundation） | FrameMeta/VM、容量检查、共享 native harness | PR run 49075747192 和 push run 49075742406 均 failure；两次运行不算两个独立根因，兄弟 native-build/native-window success 不关闭宿主失败 |
| `rt-soft-reference` | 默认 RT trace、同一 Scheduler、typed-plan 注册与控制面验证路径 | [150959245571](https://github.com/cyllor/CyxiaOS/actions/runs/49075747142/job/150959245571) success；steps 明确 cold-OFF、多次启动、strict trial，以及默认 ON/OFF/budget-stop 都实际 success，无 skipped；仍分别按原 trial/正式范围解释 |
| 10 个 `native-executors` case | fixed/arena/runtime/派生/等待/JIT/OFD 的直接目标回归 | 全部 success；arena 原始证据另见 `arena/README.md`，不把 10 个 case 推广成完整应用支持 |
| `Control plane runtime results` | plan/bridge/native 及 D01 的实际结果汇总 | success；辅助解释源与范围，不增加平台规则 context |
| `app-net-optin` 与 CDCF/driver 原回归 | 本轮修改 VirtIO reset/transport/net/block，必须保留相同配置的语义与来源 | app-net-optin success；CDCF 已包含在 host/native/reference 路径。最终新增 host opt-in coverage 以新 target 的实际运行消费 |
| `linux-process-native`、`lac-security-host`、`native-build`、`native-window` | 原生 Linux/ABI 与 VM/停止共享后端的支持回归 | 对应已运行 job success；它们的 proof_class/配置不互相替代 |
| `documentation-skills-and-auxiliary-models` | 新增索引、复核与证据文档 | b763 的两个运行 success；后续文件修改应按新来源确认，不覆盖旧记录 |
| `target-sdk` | SDK 构建与输入支持记录 | success；不等于动态 SDK guest 或完整浏览器已执行 |
| `dynamic-sdk` | 单独动态 SDK guest 车道 | [150959247225](https://github.com/cyllor/CyxiaOS/actions/runs/49075747221/job/150959247225) skipped。工作流条件仅接受手动 dispatch、指定 content-shell 分支或 `work/v0303-ldso-main-` 前缀；本 PR 分支不满足。不能将该项写成 PASS，也不因它 skipped 自动新增全局构建门 |

Checks API 本次返回 30 条记录，其中 26 success、3 failure、1 skipped；存在 PR/push 重复车道，这只是检查记录计数，不是独立测试用例或产品能力分母。具体 JSON 来源和所有 job URL 保存在 `integration-gates-review.json`。
