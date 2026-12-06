---
name: cyx-concurrency-review
description: "Use for CyxiaOS concurrency, atomics, synchronization, lock-free code, interrupt context, scheduling races, or weak memory ordering reviews."
---

# 并发与内存模型审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中并发域。画出参与者、共享状态、锁顺序和原子读写关系，核对目标语言/ISA 的 happens-before、线性化点和安全/活性不变量。为疑似竞态、死锁、优先级反转和丢失唤醒构造具体交错，检查其是否可达；区分模型推演、测试观察与形式证明。核对 IRQ/抢占/睡眠限制及跨核回收。给出最小可检验修复和压力测试、litmus test、模型检查或目标硬件复现方案，不以 x86 行为推断所有架构。
