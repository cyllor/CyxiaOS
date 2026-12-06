---
name: cyx-communication-architecture
description: "Design native IPC, transport and message contracts, flow control and protocol compatibility."
---

# 通信架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 分类节点内 IPC 与节点间原生通信；明确提供/消费方、身份、信任边界、调用上下文、连接生命周期。
2. 定义消息类型、编码、字节序、长度、版本、状态机、权限、错误、超时、取消、顺序与重试/幂等。
3. 分析队列预算、背压、优先级、拥塞、丢失与降级；确定性授权、数据验证及 AI 异步建议不得阻塞热路径。
4. 比较传输与接口候选并设计互操作、非法输入、版本错配、乱序重放及负载验证。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，定义 Linux socket/SCM_RIGHTS 到原生对象的语义、转移白名单和配额；覆盖 V03 自环/循环在途引用、取消与接收发布竞争，应用网络不放宽原生认证端点；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
