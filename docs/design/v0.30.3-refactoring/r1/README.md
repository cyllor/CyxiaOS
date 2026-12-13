# V0.30.3 架构重构方案 R1 与 CyxAudit 复核

本目录同步 2026-12-13 交付的重构方案、工作包、候选验证与 CyxAudit 复核，供代码实施时就近查阅。方案保持 **Proposed**；文档同步本身不产生产品运行验收结果。

## 阅读顺序

| 资料 | 用途 |
| --- | --- |
| [重构方案 R1](CyxiaOS_V0303_Refactoring_Plan_R1_20261213.md) | 架构目标、11 个工作包、S0–S5 阶段、迁移与回退、18 个 RF 候选组 |
| [工作包清单](CyxiaOS_V0303_Refactoring_Work_Packages_R1_20261213.csv) | owner、直接依赖、出口、回退及候选验证关联 |
| [候选验证清单](CyxiaOS_V0303_Refactoring_Verification_R1_20261213.csv) | 18 组候选场景、验收条件、证据与阶段；状态保持 NOT_RUN |
| [CyxAudit 复核报告](CyxiaOS_V0303_Refactoring_CyxAudit_R1_20261213.md) | 本次方案范围内未发现阻断项；四项完善建议和一项来源级条件风险 |
| [建议与风险登记](CyxiaOS_V0303_Refactoring_CyxAudit_R1_20261213_Findings.csv) | RFA-S01–S04 为 OPEN_SUGGESTION；RFA-R01 为 PENDING_CLARIFICATION |
| [方案来源](CyxiaOS_V0303_Refactoring_Sources_R1_20261213.json)、[历史审计证据](CyxiaOS_V0303_Refactoring_CyxAudit_R1_20261213_Evidence.json) | 固定源提交、原产物摘要、原审计观察与范围 |
| [Word 原件](CyxiaOS_V0303_Refactoring_Plan_R1_20261213.docx) | 已交付的 Word 版本，按原字节归档 |
| [原 R1 交付包](CyxiaOS_V0303_Refactoring_Package_R1_20261213.zip) | 原方案交付包，按原字节归档；不包含后来产生的 CyxAudit 文件 |
| [同步清单](sync_manifest.json)、[目录摘要](SHA256SUMS.txt) | 原字节与仓库副本的对应、仅有的链接转换、本次同步基线 |

当前完整设计见 [V0.30.3 主包](../../v0.30.3/README_设计文档索引.md)。本目录是独立的重构提案与审核快照，未改写 SAD-00/F01–F15、已冻结件、软件 VERSION 或机器 TestRegistry。

## 固定快照与当前同步基线

| 记录 | 固定身份 | 解释 |
| --- | --- | --- |
| R1 方案输入 | `76e02d75940bc39ca5b56024e60a49175ac0d088` | 当前主包修订 browser-lac-candidate-integration-r2；原方案观察保留 |
| CyxAudit 分支观察 | `6ce8f6a887d710a14c4d4cc026bcc4c6cdd99184` | 原审计期间读取的快照，不以本次同步重写旧记录 |
| 本次同步基线 | `3120cdbcfc72e876bbd5f940eb68be5f7cc01c19` | 分支 `work/v0303-unified-integration`；同步记录时间 `2026-12-13T12:20:21+08:00` |

**本次查询已确认 [PR #341](https://github.com/cyllor/CyxiaOS/pull/341) 与 [PR #323](https://github.com/cyllor/CyxiaOS/pull/323) 均已合入集成分支。** 原方案和审计报告中的 OPEN/未合入描述仅属于其各自历史观察。消费这些工作成果时绑定实际最终提交、构建及适用证据；PR 合入本身不等于完整 Chromium、严格实时或全部原 case 已验收。

## 来源与文件身份

九个交付文件中，八个按原字节归档；审计 Markdown 仅把六个 `sandbox:` 文件链接转换为同目录相对链接。正文判断、优先级、建议、风险条件与原观察均保留。`sync_manifest.json` 同时记录原 SHA-256、仓库副本 SHA-256、Git blob SHA 和转换类型。

仓库属性沿用现有快照保真方式，仅对两个确切 Markdown 路径保留硬换行空格，并对三个确切 CSV 路径声明 CRLF 行尾；CSV 字节、字段与记录内容均保持原样。

审计 Evidence.json 中的 35 个本地路径，是原审计环境的历史提取/输出位置，不是仓库中的有效入口。其原摘要继续绑定原对象，特别是改链前的审计 Markdown；仓库改链后文件的身份以本目录同步清单为准。JSON 原件保持字节不变，避免让旧证据冒绑新对象。

原 ZIP 的 SHA256SUMS 只对应其原包内文件；本目录 SHA256SUMS 另外覆盖九个同步产物、README 与同步清单，不包含自身。可在本目录执行 `sha256sum -c SHA256SUMS.txt` 复核。

## 状态与后续执行

- 11 个工作包保持 `PROPOSED`，18 个候选验证组保持 `NOT_RUN`。
- RFA-S01–S04 共四项 P3 完善建议保持 `OPEN_SUGGESTION`；本次同步未实施这些修改。
- RFA-R01 保持 `PENDING_CLARIFICATION`：只有固定 256 GiB 窗口确为完整预留的唯一合法选址窗时，才形成所述单槽条件；在布局绑定时澄清，不能因文档同步将其升级为已证实漏洞或改为关闭。
- 既有 BA-01–07、BrowserProfile、正式 G/L/B 门及原验收分母保持各自原状态；历史 NOT_RUN 不因 PR 合入自动成为 PASS。
- 建议由 WP00 补阶段/原 case/浏览器契约映射，WP01/WP06 补遥测读取契约，各迁移 owner 明确回退证据消费点；既有实时实现按直接依赖和最终证据继续衔接。

本次仅同步文档并核对文件、链接、摘要及状态。产品代码、运行时配置、CI 规则和既有验收状态均未修改。
