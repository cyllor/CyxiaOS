# CyxiaOS 实时能力设计包 R1.1

日期：2026-12-12（Asia/Shanghai）。状态：Proposed。固定基线：`b45cf85c8d79dab7247d9f9ac6194d29b5344e22`。主文件名及文档 ID 保持 R1，内容修订为 R1.1。

## 本轮复核结果

确认并修订 6 项设计问题：1 项 P1、5 项 P2；对应条款与附件已完成定点复核。涉及在线切换过渡期、持续保管容量、跨 CPU 共享干扰、独立证据记录、完成终点绑定和 deadline 边界。设计处置不等于实现验证，所有产品用例与证据义务仍为 NOT_RUN。

## 阅读顺序

| 文件 | 内容 |
|---|---|
| [CyxiaOS_RT_Reaudit_R1_1_20261212.md](CyxiaOS_RT_Reaudit_R1_1_20261212.md) | 六项发现、具体反例、修订、定点结论及剩余实施证据 |
| [CyxiaOS_V0.30.3_Realtime_Design_R1_20261212.md](CyxiaOS_V0.30.3_Realtime_Design_R1_20261212.md) | 完整主设计R1.1：20项需求、任务/时间/资源契约、8个工作包、5个阶段及F01–F15映射 |
| [CyxiaOS_RT_ADR_R1.md](CyxiaOS_RT_ADR_R1.md) | 八项架构决定，已同步本轮准入与验收条件 |
| [CyxiaOS_RT_Profile_Candidate_R1.json](CyxiaOS_RT_Profile_Candidate_R1.json) | 文档级配置候选；77个UNBOUND均有责任方和消费门 |
| [CyxiaOS_RT_Verification_Matrix_R1.csv](CyxiaOS_RT_Verification_Matrix_R1.csv) | 50个独立case，保留T01–40，新增T41–50；20项需求全映射 |
| [CyxiaOS_RT_Evidence_Plan_R1.json](CyxiaOS_RT_Evidence_Plan_R1.json) | 134项独立证据义务，按类别/阶段/范围/身份记录；CSV为派生索引 |
| [reaudit_manifest.json](reaudit_manifest.json) | 原始输入字节身份、六项发现的设计处置与验证映射 |
| [rt_audit_math_check.py](rt_audit_math_check.py) / [rt_audit_math_check.json](rt_audit_math_check.json) | 有限抽象切换反例：稳态界7，过渡需求7>供给4；不调用产品代码 |
| [source_evidence.json](source_evidence.json) | 固定代码提交、12份源文件Git对象身份和方法来源 |
| [design_review.md](design_review.md) | 初次R1有限复核历史，不替代本轮全包复核 |
| [artifact_validation.json](artifact_validation.json) | 文档/JSON/CSV/证据结构检查；不构成运行或硬实时时间验收 |
| [review_input_R1/README.md](review_input_R1/README.md) | 本轮输入的原R1完整九文件快照 |
| [SHA256SUMS.txt](SHA256SUMS.txt) | 除其自身外全部包内文件的字节身份 |

## 主要选择

同一F02调度器内固定优先级，F12独占可消费额度；任务受理时放置、作业内不迁核、每任务并行度1。首版事件burst=1、D<=T、预建工作集；已有硬承诺和必要完成恢复统一分析，CPU无永久控制角色。

在线激活另外消费共同静止边界及跨共享域准入证明。CPU作业、设备工作流、退休义务分别计数；有限容量必须覆盖声明服务区间。完成裁决按可信事实时间/误差/代际，deadline防护独立于CPU剩余额。不同证据类别和阶段独立记账，QEMU功能通过不能代替实体严格期限证明。

## 使用边界

Profile中的null是UNBOUND，不是零、无限或N/A；仅消费该字段的动作要求绑定。JSON保持文档候选，尚非生产Schema。RT-R/RT-T和接口名称只作设计追踪，不改变syscall/权限位/wire或正式注册表。

本轮没有修改内核、仓库、分支或CI，没有产品编译、QEMU、实体计时或正式形式化证明。有限反例核算与结构核验分别保留真实范围。下一实施切片先固定其直接依赖，再产生相应出口证据，不把未来阶段结果作为所有原型的共同前提。
