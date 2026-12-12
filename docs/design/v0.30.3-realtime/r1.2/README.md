# CyxiaOS V0.30.3 实时能力设计 R1.2

日期：2026-12-12（Asia/Shanghai）。状态：**Proposed**；候选配置 **NOT_ACTIVE**；产品运行验证 **NOT_RUN**。

R1.2 将“单作业并行度 1”明确限定为基础串行实时执行模型 `SERIAL_V1` 的首版配置，并增加 `PARALLEL_DAG_V1` 多核并行作业的设计合同、准入输入、预算和生命周期规则。这两个名称只用于设计追踪，不是新增机器编码。

`GENERAL / RT_SOFT / RT_STRICT` 表示运行保障范围，执行模型表示一个实时作业内的执行结构。普通应用的多线程、多核执行不受基础实时合同的并行度字段限制。多个已经准入的串行实时任务仍可同时在不同 CPU 上执行。

## 当前交付

| 内容 | 文件 |
|---|---|
| 完整主设计 | [CyxiaOS_V0.30.3_Realtime_Design_R1_2_20261212.md](CyxiaOS_V0.30.3_Realtime_Design_R1_2_20261212.md) |
| 10 项架构决定 | [CyxiaOS_RT_ADR_R1_2.md](CyxiaOS_RT_ADR_R1_2.md) |
| 并行合同与方法边界 | [CyxiaOS_RT_Parallel_Contract_R1_2.md](CyxiaOS_RT_Parallel_Contract_R1_2.md) |
| 基础串行候选配置 | [CyxiaOS_RT_Profile_Candidate_R1_2.json](CyxiaOS_RT_Profile_Candidate_R1_2.json) |
| 多核并行候选配置 | [CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json](CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json) |
| 66 个验证 case | [CyxiaOS_RT_Verification_Matrix_R1_2.csv](CyxiaOS_RT_Verification_Matrix_R1_2.csv) |
| 独立证据义务与消费阶段 | [CyxiaOS_RT_Evidence_Plan_R1_2.json](CyxiaOS_RT_Evidence_Plan_R1_2.json) |
| 修订范围 | [revision_notes.md](revision_notes.md) |
| 定点设计复核 | [design_review.md](design_review.md) |
| 来源身份 | [source_evidence.json](source_evidence.json) |
| 结构核验 | [artifact_validation.json](artifact_validation.json) |
| 文件身份 | [manifest.json](manifest.json)、[SHA256SUMS.txt](SHA256SUMS.txt) |

## 实施顺序

保留串行实时基础链，覆盖真实释放、抢占、计量、预算耗尽、可靠停止与冷 OFF 新业务。需要多核加速的关键负载可在其直接输入和有限资源冻结后，进入独立的 `RT-PAR0–3` 路线：合同与模型输入、有界原生原型、组合负载与平台界、指定配置严格声明。无关的 Linux、浏览器或未来平台验证不作为并行原型的共同前置条件。

并行合同不能直接使用原串行响应式，也不能把 CPU 预算复制给各个 worker。父作业、节点/worker、派发票据、预留子租约、实际执行集合及结果发布都要纳入同一 F02/F12 权威及明确的完成边界。

## 历史与能力边界

[R1.1 原交付](../r1.1/README.md)及其 23 份文件原字节保留；[R1.1 六项复核处置](../r1.1/CyxiaOS_RT_Reaudit_R1_1_20261212.md)继续作为继承约束。本版增加 RT-R21–28、RT-T51–66；所有需求和 case 独立追踪，不改变主包原 199+8、Linux 或浏览器的分母。

文档输入为 `ea23e84021a18737b76373f2b07a4e683d9dab58`；原源码分析输入仍为 `b45cf85c8d79dab7247d9f9ac6194d29b5344e22`。两者之间，原证据登记的 12 个源码/规范 Git blob 身份一致。本版不形成内核实现、QEMU、实体计时或正式硬实时支持结论。
