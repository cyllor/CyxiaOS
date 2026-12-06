---
name: cyx-ai-architecture
description: "Design isolated AI control plane, two advisory brains, validated policy publication and deterministic execution."
---

# AI 系统架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 按统一 CPU 调度与可选接入设计 AI 控制面，明确 CPU 资格、任务/主体预算及 OFF 来源门；保持业务面隔离与运营 AI、安全 AI 的相互隔离，二者均只有分析建议权；CPU 身份和迁核不授予权限。
2. 为所有内核基础机制、资源执行子系统、系统服务定义平等架构地位的遥测、候选建议 schema、异步有界队列及验证入口。
3. 设计遥测→不可信 AI 建议→独立确定性验证/权限检查/授权→版本化策略→执行面异步采用→撤回；定义过期、冲突、拒绝、回退与审计，不让热路径等模型。
4. 分析建议污染、提示注入、模型失效、队列饱和、统一调度中的预算争用和迁核记账和双脑隔离风险；以恶意/超时/失效输入验证确定性基线。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/TM.md`
- `references/templates/ACM.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，将应用遥测和建议接入已有异步控制面；冷 OFF 下应用启动、fork/exec、I/O、新业务和既有恢复均有本地供给，不保留历史 CPU0 串行或 AI_DIRECT 授权依赖；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
