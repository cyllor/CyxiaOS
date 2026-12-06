---
name: cyx-low-level-dev
description: "Use when implementing CyxiaOS C, Rust, assembly, unsafe code, ABI, FFI, linker-visible symbols, or low-level memory operations."
---

# 底层语言开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 从仓库确认语言标准、编译器、目标 triple、调用约定、数据布局、异常策略、目标字宽、端序及 freestanding/no_std 约束；不预设语言分工。
2. 用类型和显式契约表达所有权、生命周期、对齐、指针合法性、边界与整数行为；对每个 unsafe/内联汇编块记录安全前提、寄存器/内存 clobber、栈对齐和调用边界。
3. 最小实现 FFI/ABI 适配，检查表示、结构填充、错误传播、panic/unwind、跨语言分配与释放约定；按真实并发模型选择原子顺序，不能用 volatile 替代同步。
4. 执行适用编译告警、静态分析、布局/ABI 测试、符号检查、反汇编或目标测试；仅在适用且可用时使用 sanitizers/Miri 等，标记其目标覆盖限制。交付代码及安全前提表。

## Linux 应用兼容增量

涉及 LAC 时，以冻结 ISA/UAPI 的 golden vectors 检查寄存器、栈、结构体、符号扩展、errno 与部分副作用；Linux 与原生 ABI 按受保护属性分派。核对 ELF/auxv/TLS、vDSO/信号返回及 main 前初始化，不能只用 Rust/C 类型相同证明布局兼容。
