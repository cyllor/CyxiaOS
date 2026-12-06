---
name: cyx-overall-architecture
description: "Design CyxiaOS system context, decomposition, layers, deployment, responsibilities and architecture views."
---

# 总体架构设计

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 界定系统边界、正式成员与外部集成；分清已确认拓扑与候选部署。
2. 建立逻辑、运行、部署、信任与数据流视图；为组件标注职责、资源所有权、依赖方向，检查循环依赖。
3. 在视图中显式定位原生平台适配、AI 控制面与执行面、两个 AI 大脑和独立确定性授权点；核对所有机制、资源与服务的同等接入地位。
4. 比较结构候选与现状，评估质量属性、故障域和演进成本；为每个关键边界定义验收。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/SAD.md`
- `references/templates/ADR.md`
- `references/templates/ACM.md`

## Linux 应用兼容增量

涉及 LAC 时，明确 ABI 前端、固定运行时与原生后端的职责、依赖和唯一资源权威；保持原生配置可不装载兼容组件，把 CLI、网络、桌面及其他 ISA 的支持声明分别绑定工作流；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
