# CyxiaOS V0.30.3 实时能力设计增补

日期：2026-12-12（Asia/Shanghai）。当前内容修订：**R1.2**。仓库整合修订：`realtime-design-refresh-r1.2`。设计状态 **Proposed**，候选配置 **NOT_ACTIVE**，产品运行验证 **NOT_RUN**。

当前方案保留基础串行实时配置，并明确单作业多核并行的扩展合同。所有合格 CPU 继续使用统一调度和资源账本；普通应用的多线程、多核执行不受基础实时合同的并行度字段限制。

## 当前方案 R1.2

| 内容 | 文件 |
|---|---|
| 主设计 | [实时能力设计 R1.2](r1.2/CyxiaOS_V0.30.3_Realtime_Design_R1_2_20261212.md) |
| 架构决定 | [10 项 ADR](r1.2/CyxiaOS_RT_ADR_R1_2.md) |
| 多核作业扩展 | [并行合同](r1.2/CyxiaOS_RT_Parallel_Contract_R1_2.md) |
| 配置候选 | [SERIAL_V1](r1.2/CyxiaOS_RT_Profile_Candidate_R1_2.json)、[PARALLEL_DAG_V1](r1.2/CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json) |
| 验收索引 | [66 个 case](r1.2/CyxiaOS_RT_Verification_Matrix_R1_2.csv) |
| 独立证据义务 | [证据计划](r1.2/CyxiaOS_RT_Evidence_Plan_R1_2.json) |
| 修订与复核 | [修订说明](r1.2/revision_notes.md)、[定点复核](r1.2/design_review.md) |
| 完整交付导航 | [R1.2 包入口](r1.2/README.md) |
| 仓库纳入身份 | [R1.2 刷新记录](refresh_record_R1_2.json)、[清单](manifest.json)、[校验和](SHA256SUMS.txt) |
| 同步范围与校验 | [实施同步说明](../../implementation/v0303-realtime-design-refresh-r12.md) |

需求 RT-R01–28、用例 RT-T01–66 及各类独立证据义务分别计数，不加入主包原 199+8、Linux 或浏览器的验收分母。`RT-PAR0–3` 是并行能力的独立实施与验收路线，不替代原 RT-P0–4 或正式工程门。

## 并行度的适用范围

`SERIAL_V1` 中，同一个实时 CPU 作业在任一时刻最多在一个 CPU 上执行，作业内保持放置不变。不同任务可同时在不同 CPU 上运行。

`PARALLEL_DAG_V1` 允许同一作业的多个获准节点按依赖并行，最大并行度由有限 Profile 绑定。它继续使用 F02 唯一派发和 F12 唯一账本，并新增供给、预算、停止及结果发布的证明义务。最大并行度和同一任务的最大未完成作业数是两个不同约束；本次扩展的首个配置仍保持未完成作业数为 1。

## 历史与来源

[R1.1 完整原稿](r1.1/README.md)的 23 份文件保持原字节；[R1.1 复核报告](r1.1/CyxiaOS_RT_Reaudit_R1_1_20261212.md)中的六项修订继续继承。[首次同步记录](sync_record.json)及[首次实施说明](../../implementation/v0303-realtime-design-sync.md)描述原同步阶段，不追改历史事实。

原代码分析输入为 `b45cf85c8d79dab7247d9f9ac6194d29b5344e22`，R1.2 的文档输入为 `ea23e84021a18737b76373f2b07a4e683d9dab58`。R1.2 来源表复核了原证据登记的 12 个源码/规范 blob，字节身份一致。

原 V0.30.3 主包的 Word、合订本、审计记录和精确清单继续绑定其原始字节。本增补通过仓库首页、文档总目录和设计总目录接入；文件同步和静态核验不提升内核实现、正式门或硬实时支持状态。
