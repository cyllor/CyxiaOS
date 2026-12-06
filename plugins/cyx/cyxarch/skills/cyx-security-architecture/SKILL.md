---
name: cyx-security-architecture
description: "Design trust boundaries, privilege, identity, authorization, isolation, threat models and secure lifecycle."
---

# 安全架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 识别资产、信任边界、主体/对象、威胁模型与硬件信任假设；未经确认的可信根不视作既定事实。
2. 定义最小权限、默认拒绝、生命周期、撤销、独立确定性授权、审计与 TOCTOU 防护；AI 双脑仅建议。
3. 检查内存、IPC、DMA、密钥、启动链（按适用）、回滚、重放、资源耗尽和故障隔离；明确失效开放/关闭策略与理由。
4. 建立威胁—控制—验证映射，说明剩余风险及人工风险接受；不把模型判断当安全证明。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/TM.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，按当前原生授权交集约束 Linux UID/capset、FD 转移、执行闭包与路径视图；核对 V04 映射撤销和 V05 已撤销旧运行时回退，分别证明拒绝新受理、硬件失效与安全复用；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
