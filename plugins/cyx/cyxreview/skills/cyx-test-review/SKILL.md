---
name: cyx-test-review
description: "Use for reviewing CyxiaOS tests, regression coverage, failure injection, build evidence, static analysis, formal verification, and release readiness."
---

# 测试、验证与回归审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中测试域。建立需求与不变量到测试映射，区分正向、负向、边界、故障注入、并发、跨 ISA 和真实性能验证。检查测试能否触发原缺陷、是否会误通过、断言是否独立、是否真正执行；观察随机种子、超时、配置与可复现性。缺失测试按影响和风险分级，不捏造通过记录。记录实际命令、结果与范围，明确未执行测试；对重要风险提出复审门槛，但不代替人工合并/发布授权。
