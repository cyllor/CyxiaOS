---
name: cyx-distributed-dev
description: "Use when implementing CyxiaOS native cluster membership, inter-node protocols, discovery, replication, coordination, distributed scheduling, or recovery."
---

# 分布式开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 核对原生节点身份、协议、版本、能力和故障模型；声明一致性、安全/活性、分区、时钟与身份认证假设，未确认的共识算法不得自行定为标准。
2. 定义消息 schema 与状态机、成员变更、幂等重试、去重、重放防护、超时、背压、epoch/租约（仅按已确认机制），明确崩溃后的恢复顺序。
3. 实现确定性权限与协议校验、持久化顺序、版本协商、故障隔离；运营/安全 AI 只能建议，不能最终票决、授权或执行。正式成员必须原生运行 CyxiaOS。
4. 测试丢包、重复、乱序、分区、重启、节点异构、时钟偏移及容量不足；记录故障预算与预期不变量，验证恢复、无双主（适用时）及降级，输出消息/状态版本及测试证据。

## Linux 应用兼容增量

涉及 LAC 时，Linux 应用仍由原生 CyxiaOS 节点承载，普通应用网络不绕过节点身份或原生认证端点。对跨节点重试、取消和保管者恢复保留主体、原键、唯一责任及有限供给，不用宿主代理替代正式成员。
