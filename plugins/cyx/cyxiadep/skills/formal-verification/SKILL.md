---
name: formal-verification
description: "Use when proving algorithm correctness, defining invariants, checking safety/liveness, specifying protocols, model checking or validating concurrent and resource mechanisms."
---

# 形式化验证与正确性证明

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 固定规范版本和抽象边界；定义状态空间、初始状态、转换关系、环境及公平性/故障假设。
2. 将需求写为不变量、安全性、活性、进展或精化关系。对算法给初始化、保持、终止（变元）与后置条件证明义务；对协议明确允许执行和环境。
3. 选择适当证据：手工证明、SMT、TLA+/PlusCal、Alloy、Coq/Lean、CBMC、Rust loom 等是候选，按现有工具链。模型检查的有限边界不是无界证明。
4. 构造反例、检查不变量是否非空洞、死锁/公平性与假设是否过强；记录边界、求解器版本、随机种子、运行命令和实际结果。
5. 区分模型、伪代码和实现；列出精化映射、未建模行为和可信基础。AI 产生证明候选不意味着证明已成立。
6. 输出规格、证明义务表、证据状态（已证明/有界已检查/测试覆盖/待验证）、反例与限制。没有验证工具时不可声称工具已通过。

## Linux 应用兼容增量

涉及 LAC 时，将 ABI 选择、exec/FD/OFD、映射撤销、SCM 在途环和 UNKNOWN 完成分别精化到原生权威状态；以 V01–V05 构造安全/活性反例及明确有界假设。文本检查、宿主模型和真实应用运行各自举证，不提升正式 MODEL_CHECK。
