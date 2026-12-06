---
name: cyx-regression-diag
description: "Use for CyxiaOS regressions, git bisect, version comparison, behavior changes, configuration drift and identifying first bad changes."
---

# 回归问题定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 确定已知正常与异常版本/提交、可判定行为或性能指标；固定硬件、工具链、配置、负载、依赖与测试数据，记录无法固定因素。
2. 构建可重复、能够识别该回归的 pass/fail/skip 判据；性能或 flaky 回归使用预定义阈值、重复采样和不确定结果处理。
3. 先只读检查历史、diff、相关配置与构建产物；获授权后在隔离工作树或快照进行 bisection，保留用户未提交修改，无法构建的提交标 skip。
4. 验证首个异常版本及其相邻正常版本；追踪具体因果机制，不把相关提交作者或首个坏提交直接等同根因。处理合并、回退、多变更及非单调情况。
5. 输出版本范围、实际测试矩阵、定位的改动、机制证据、限制、修复/回退方案及回归用例。

## Linux 应用兼容增量

涉及 LAC 时，比较实际提交、构建、Profile、运行时/应用字节、平台和完整工作流；历史 PASS 只提供正常候选。检查已撤销旧包的回退拒绝及程序/数据版本关系，不以恢复旧许可作为修复。
