---
name: cyx-concurrency-diag
description: "Use for CyxiaOS deadlocks, livelocks, starvation, data races, atomic operations, lock ordering, memory barriers and multicore faults."
---

# 并发问题定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 明确线程/核/IRQ 上下文、调度和阻塞规则、目标语言/ISA 内存模型、原子性与共享状态不变量；不要默认 x86 顺序等同其他 ISA。
2. 构建等待图、锁顺序、happens-before 关系及共享对象生命周期；区分死锁、活锁、饥饿、优先级反转、数据竞争和逻辑竞态。
3. 对发布/获取、屏障、CAS 失败、ABA、回收、IRQ 重入、抢占与跨核可见性逐项按实际代码推导；用最小交错解释违反不变量的路径。
4. 使用有界压力、可控交错、适用的竞态检测/模型检查或 trace；保留种子、交错、失败次数、目标架构及探针改变时序的风险。一次成功不能排除非确定性问题。
5. 输出最小反例、等待或因果图、依赖的内存模型假设、修复方向及跨核/跨 ISA 回归测试。

## Linux 应用兼容增量

涉及 LAC 时，为 V01 close 错误后 FD 复用、V02 CLONE_FILES/exec、V03 SCM 引用环、V04 受理/撤销与映射退休构造最小交错；分别追踪 FDtable、OFD、在途图和原请求责任，保留目标 ISA 内存序。
