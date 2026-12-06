---
name: cyx-ai-systems-diag
description: "Use for CyxiaOS operational AI or security AI, unified CPU scheduling and optional control-plane attachment, telemetry, policy validation, isolation and asynchronous policy execution failures."
---

# AI 系统故障定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 按统一架构画出遥测→建议→独立确定性校验/授权→已验证策略发布→业务面异步执行的实际路径；检查统一 CPU 调度、可选接入状态、真实来源门、业务隔离和双脑隔离，不把候选校验实现当成既定事实。
2. 检查建议 ID/来源/版本/时效、队列容量、资源预算、授权证据及执行策略版本；区分模型输出错误、遥测污染、策略验证错误、授权错误、执行错误和资源竞争。
3. 验证运营 AI 与安全大脑均只建议；检查越权、跨脑数据泄漏、模型同步等待、错误降级和接入地位不一致。模型评分、生成解释不等同真实因果证据。
4. 在授权隔离环境比较冷 OFF、不装载、模型不可用、伪造/过期建议、拒绝、队列饱和、版本竞争、撤回及回滚；记录本地必要新业务、旧义务与确定性基线是否维持，实际主体预算、迁核累计消耗及尾延迟仅有测量时报告。
5. 输出责任边界、最早失效检查点、证据和确定性回归判据；不通过绕过任务预算、赋予 AI 权限、关闭本地必要业务或牺牲业务隔离规避问题。

## Linux 应用兼容增量

涉及 LAC 时，以冷 OFF 和不装载模型为对照，定位新启动、fork/exec、I/O 或恢复对模型/建议队列的异常等待；检查历史 CPU0/AI_DIRECT 依赖与主体预算，正常迁核不等于权限违规。
