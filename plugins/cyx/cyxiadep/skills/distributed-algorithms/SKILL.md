---
name: distributed-algorithms
description: "Use when designing CyxiaOS clusters, native inter-node protocols, discovery, membership, consensus, distributed scheduling, replication or recovery."
---

# 异构自治集群与分布式算法

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 正式成员必须原生运行 CyxiaOS。明确节点身份、ISA/平台适配、能力描述、消息协议、故障模型（崩溃/网络分区/拜占庭等按需求），不可默认可信或同步时钟。
2. 先定一致性目标与安全/活性性质：成员关系、所有权、选主、复制、调度、资源迁移、时钟/租约；清楚指出分区期间行为及故障预算。
3. 比较集中协调、共识/仲裁、CRDT 等候选，只在适用假设下选用；说明网络、存储与消息复杂度，拓扑异质性和容量变化。
4. 设计版本兼容、重试、去重、幂等、超时、背压、 fencing token/epoch（如适用）、恢复和防止双主；认证与授权独立确定性裁决。
5. AI 仅建议，不参与最终共识票决或授权，不使热路径等待模型。跨设备业务运行机制依靠原生系统协议，不引入宿主代理节点。
6. 测试网络分区、重复/乱序/丢包、重启、节点变化、时钟偏移和容量不足；输出状态机、消息格式/版本、正确性与恢复证据。
