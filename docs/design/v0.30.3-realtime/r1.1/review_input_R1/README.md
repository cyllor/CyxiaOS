# CyxiaOS 实时能力设计包 R1

日期：2026-12-12（Asia/Shanghai）。状态：Proposed。基线：`b45cf85c8d79dab7247d9f9ac6194d29b5344e22`。

## 阅读顺序

| 文件 | 内容 |
|---|---|
| [CyxiaOS_V0.30.3_Realtime_Design_R1_20261212.md](CyxiaOS_V0.30.3_Realtime_Design_R1_20261212.md) | 完整设计：20项需求、任务/时间/资源契约、8个工作包、5个阶段及F01–F15映射 |
| [CyxiaOS_RT_ADR_R1.md](CyxiaOS_RT_ADR_R1.md) | 8项架构决定、候选比较、验证及重评条件 |
| [CyxiaOS_RT_Profile_Candidate_R1.json](CyxiaOS_RT_Profile_Candidate_R1.json) | 文档级部署配置候选、明确约束、未知值的责任方和消费点 |
| [CyxiaOS_RT_Verification_Matrix_R1.csv](CyxiaOS_RT_Verification_Matrix_R1.csv) | 40个独立设计级case及20项需求映射；新增运行状态全部NOT_RUN |
| [source_evidence.json](source_evidence.json) | 固定提交、12份源文件Git对象身份和方法来源 |
| [design_review.md](design_review.md) | 独立静态复核意见、修订和范围 |
| [artifact_validation.json](artifact_validation.json) | 文档/JSON/CSV/追踪结构检查；不是运行或架构验收结果 |
| [SHA256SUMS.txt](SHA256SUMS.txt) | 包内交付文件的字节身份 |

## 主要选择

同一F02调度器内采用固定优先级实时策略，F12独占可消费额度权威；任务受理时放置、作业内不迁核、每任务并行度1。首版严格事件受理burst=1，D<=T，工作集预建映射/预触，不依赖未分析的同步服务。已有硬承诺及必要完成恢复统一分析，CPU无永久控制角色。

## 使用边界

这是独立设计增补交付。Profile中的null表示UNBOUND，不是零或无限；JSON不是已冻结生产Schema。RT-R/RT-T、接口名称和状态标签仅作本方案追踪，不改变既有syscall/权限位/wire或正式测试注册表。

本轮未修改仓库、分支或CI，未执行编译、QEMU、实体计时或形式化证明。文件结构核验、静态设计复核和运行验证分别记录。下一实施切片先冻结其直接依赖，再产生并消费对应阶段的实际证据。
