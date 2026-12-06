---
name: concurrent-programming
description: "Use when designing atomics, synchronization, lock-free or wait-free structures, concurrent queues, memory ordering, or multicore correctness."
---

# 并发与无锁算法

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 定义线程/中断/CPU 上下文，数据所有权、共享可变状态和并发 API；目标语言内存模型和 ISA 必须明确。
2. 写出不变量、线性化点或其他一致性契约；定义进展性质（阻塞、obstruction-free、lock-free、wait-free），不把 lock-free 等同于低延迟。
3. 先设计可审计的锁方案作为基线；验证锁顺序、优先级反转、重入、抢占和中断。无锁方案说明每个原子序和 happens-before，弱内存下不可依赖 x86 假设。
4. 说明 ABA、对象生命周期与回收（epoch/hazard pointers/RCU 等候选）、溢出、取消和回压。确保对象无并发释放后使用。
5. 用最小反例交错、litmus test、模型检查、竞争检测、压力与长时测试；检测工具的覆盖限制需说明。
6. 输出 API、状态/线性化点、内存序与理由、进展论证、回收协议、最坏情形及验证证据。

## Linux 应用兼容增量

涉及 LAC 时，为 exec 提交/FD 表解除共享、close 错误后复用、SCM 循环引用与受理/撤销建立线性化点、锁序、内存序和退休条件；用 V01–V04 的可达交错检查，不能仅用无锁名称或计数归零证明安全。
