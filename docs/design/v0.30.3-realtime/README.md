# CyxiaOS V0.30.3 实时能力设计增补

日期：2026-12-12（Asia/Shanghai）。内容修订：**R1.1**。仓库同步修订：`realtime-design-sync-r1`。设计状态 `Proposed`，产品运行验证 `NOT_RUN`。

本目录保存已经复核的实时设计及配套材料，作为 V0.30.3 的独立增补。原 V0.30.3 主包的 Word、合订本、审计记录和精确清单继续绑定其原始字节；本次同步通过仓库首页、文档总目录和设计总目录接入。

## 方案与复核

| 内容 | 文件 |
|---|---|
| 主设计 | [实时能力设计 R1.1](r1.1/CyxiaOS_V0.30.3_Realtime_Design_R1_20261212.md) |
| 架构决定 | [8 项 ADR](r1.1/CyxiaOS_RT_ADR_R1.md) |
| 配置候选 | [Profile 与待绑定条件](r1.1/CyxiaOS_RT_Profile_Candidate_R1.json) |
| 验收索引 | [50 个 case](r1.1/CyxiaOS_RT_Verification_Matrix_R1.csv) |
| 独立证据 | [134 项证据义务](r1.1/CyxiaOS_RT_Evidence_Plan_R1.json) |
| 六项复核处置 | [R1.1 复核报告](r1.1/CyxiaOS_RT_Reaudit_R1_1_20261212.md) |
| 完整交付导航 | [原 R1.1 包入口](r1.1/README.md) |
| 仓库纳入身份 | [同步记录](sync_record.json)、[清单](manifest.json)、[校验和](SHA256SUMS.txt) |
| 同步范围与复现 | [实施同步说明](../../implementation/v0303-realtime-design-sync.md) |

需求 RT-R01–20、用例 RT-T01–50、134 项独立证据义务和 77 个 UNBOUND 分别计数，不加入主包原 199+8、LAC 或浏览器的验收分母。RT-AUD-01–06 的设计修订已经定点复核；没有据此提升产品实现、正式门或硬实时支持状态。

## 单作业并行度 1 的含义

同一个实时 CPU 作业在任一时刻最多在一个 CPU 核上执行，首版一次作业内还保持放置 CPU 不变。多个不同作业可以同时在不同核上运行；系统仍支持多核并行。设备端到端工作流、CPU 作业及退休义务使用各自的计数与完成条件。上述说明解释 R1.1 的既有约束，不扩大或修改其分析模型。

## 来源与历史范围

`r1.1/` 中 23 个文件按已复核交付原字节保存，其中 `review_input_R1/` 的 9 份文件是本次复核的原 R1 输入。稳定文件名中的 R1 和内容修订 R1.1 有各自用途，不作批量重命名。

包内“本轮没有修改仓库”“repository_code_or_ci_modified=false”等文字描述原设计复核交付阶段；本次仓库纳入另记于外层同步记录，不追改原审计事实。`source_evidence.json` 中的 `b45cf85c8d79dab7247d9f9ac6194d29b5344e22` 是固定设计分析输入；同步提交由 Git 历史识别，不能用新的提交号替换该输入。

本次纳入只建立设计资料入口、清单和字节保真，不实现实时调度，不变更软件 VERSION、机器 ABI、正式 TestRegistry、原有 Word 或 CI 工作流。工作包与所有者映射继续以主设计 §15/§18 为实施输入。
