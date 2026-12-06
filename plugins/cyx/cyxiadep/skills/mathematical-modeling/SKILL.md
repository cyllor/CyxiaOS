---
name: mathematical-modeling
description: "Use when deriving formulas, objective functions, numerical methods, optimization, probability models, or resource-allocation models."
---

# 数学建模与数值算法

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 明确定义变量、域、单位、量纲、约束、目标（单/多目标）与可观测输入；未知参数给区间或待测项。
2. 给出模型假设、可行性条件和极端情况；必要时区分离散/连续、确定性/随机、凸/非凸、在线/离线。
3. 推导公式，标注定理前提；比较精确求解、近似、启发式的成本和误差/最优性界，不虚构收敛证明。
4. 检查数值稳定性、精度、溢出、定点/浮点、容差、步长、终止准则及跨 ISA 一致性；核对量纲和边界值。
5. 用解析特例、小规模精确解、随机/极端数据与敏感性分析检验；有可执行工具时提供可复现计算，未执行仅标理论。
6. 输出变量表、公式、推导、算法、假设、误差界与验证。
