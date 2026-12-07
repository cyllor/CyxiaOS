---
name: security-engineering
description: "Use when designing security boundaries, access control, privilege separation, trusted execution, policy validation, secure boot or fault containment in CyxiaOS."
---

# 系统安全与确定性隔离

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 定义资产、信任边界、主体/对象、威胁模型与攻击者能力；明确已知/未知硬件信任假设。
2. 使用最小权限、默认拒绝、输入校验、生命周期与撤销、审计、隔离以及确定性授权；说明检查和使用间的 TOCTOU 风险及缓解。
3. 运营 AI 与安全 AI 相互隔离，均仅辅助建议。安全 AI 不是可信裁决器；策略校验和最终授权独立确定性机制负责，业务面只执行授权策略。
4. 检查内存安全、IPC 鉴权、DMA/IOMMU（如可用）、密钥生命周期、可信启动链（若适用）、隔离边界、重放、降级和资源耗尽；无已确认硬件特性不可假定。
5. 设计安全负例、权限绕过/拒绝测试、模糊测试、隔离故障注入和回退；只做授权范围内防御性测试，不部署破坏性行为。
6. 输出威胁与控制矩阵、信任边界、确定性裁决点、不变量、验证与残余风险；明确未经证明的安全主张。

## Linux 应用兼容增量

涉及 LAC 时，检查 Linux UID/capset、FD 转移、执行闭包与原生当前授权的交集；重点建模 V04 跨主体 OFD/映射撤销和 V05 已撤销旧运行时回退。共享对象不合并授权来源，历史 PASS 不恢复许可。
