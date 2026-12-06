---
name: cyx-ai-systems-dev
description: "Use when implementing CyxiaOS AI control-plane code, operational or security AI recommendations, telemetry, policy validation, authorization boundaries, or asynchronous policy execution."
---

# AI 系统开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 明确统一 CPU 调度中的任务/主体预算、迁核记账、两脑隔离、可信遥测来源和非 AI 权限边界；实现可选接入与 OFF 来源门。分别列出所有涉及的内核机制、资源执行子系统、系统服务的同等接入契约；本地必要新业务和旧义务不依赖可选控制面。
2. 根据已确认规范定义消息类型、版本、时效、资源预算、权限及状态机；模型输出是待验证不可信输入。确定性验证/授权的具体机制若未确认，标为候选实现。
3. 实现有界异步遥测及候选建议通道、独立确定性校验与授权、已验证策略发布/撤回、执行面原子切换及降级；两个 AI 大脑均无最终授权、裁决及执行权限，热路径绝不等待模型。
4. 测试冷 OFF、不装载、无模型、恶意/过期建议、伪造遥测、版本竞争、队列饱和、隔离失效和回滚；核对可选来源被拒、本地必要新业务持续及旧义务可完成；测量适用的主体预算、迁核累计消耗与业务尾延迟。报告权限/数据流、策略状态机、失败路径与证据。

## Linux 应用兼容增量

涉及 LAC 时，迁移历史 CPU0 串行与 AI_DIRECT 路径时保持统一调度和独立确定性授权；验证不装载/冷 OFF 仍能新启动、fork/exec、I/O、退出和恢复。应用遥测异步有界，两脑保持隔离且仅建议。
