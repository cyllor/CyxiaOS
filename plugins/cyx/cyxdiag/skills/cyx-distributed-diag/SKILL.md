---
name: cyx-distributed-diag
description: "Use for CyxiaOS native heterogeneous cluster membership, network partitions, node loss, protocol failures, consistency, replication and recovery diagnosis."
---

# 分布式故障定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 确认节点原生 CyxiaOS 身份、版本、协议和故障模型、网络拓扑与时间基准；不假设同步时钟、全局总序或特定共识算法。
2. 关联节点 ID、会话/请求 ID、epoch/term/版本、消息序列、超时、重试和持久状态；以可验证的因果顺序重建跨节点轨迹，标注时钟偏差。
3. 核对实际成员关系、所有权、授权、选主/租约（如适用）、复制/提交、幂等、去重、分区及恢复不变量；区分网络症状、节点故障与协议状态错误。
4. 在授权隔离测试环境内用可控丢包/乱序/重复、延迟、分区及重启复现；记录拓扑、参数、因果轨迹和恢复结果，不对生产成员做未授权故障注入。
5. 输出节点状态对照、因果链、被破坏的一致性/活性条件、影响与恢复/回归建议；AI 不参与最终共识裁决或执行。

## Linux 应用兼容增量

涉及 LAC 时，区分 Linux 应用 socket/DNS/TLS 故障与原生成员认证/服务故障；固定节点身份、连接/请求原键、取消与未知完成责任，不能用宿主应用成功或兼容代理替代原生集群证据。
