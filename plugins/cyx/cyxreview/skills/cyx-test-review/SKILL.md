---
name: cyx-test-review
description: "Use for reviewing CyxiaOS tests, regression coverage, failure injection, build evidence, static analysis, formal verification, and release readiness."
---

# 测试、验证与回归审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中测试域。建立需求与不变量到测试映射，区分正向、负向、边界、故障注入、并发、跨 ISA 和真实性能验证。检查测试能否触发原缺陷、是否会误通过、断言是否独立、是否真正执行；观察随机种子、超时、配置与可复现性。缺失测试按影响和风险分级，不捏造通过记录。记录实际命令、结果与范围，明确未执行测试；对重要风险提出复审门槛，但不代替人工合并/发布授权。

## Linux 应用兼容增量

涉及 LAC 时，核对 LA-R/LA-T 与切片条件依赖、固定工作流分母及独立判定器；审查适用 V01–V05、原始 glibc 冷启动/首次线程、OFF/迁核/恢复负例。skip/环境缺失、静态成功和历史 PASS 均不能生成当前运行通过。
