---
name: native-kernel-engineering
description: "Use when designing CyxiaOS native kernel mechanisms, drivers, HAL/platform adaptation, interrupts, system calls, IPC, boot, ABI, C, Rust, or assembly."
---

# 原生内核与底层编程

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 读取已确认的平台/内核/ABI 规范；识别目标 ISA、特权级、页表、异常、设备访问和中断模型。未知项明确标注。
2. 划定用户态/内核态、硬件抽象、资源执行面与 AI 控制面边界；定义能力、错误码、对象生命周期、调用上下文和允许阻塞条件。
3. 检查内存安全、整数溢出、对齐/端序、MMIO、DMA 一致性、屏障、中断重入、锁顺序与资源回收。区别可移植逻辑和 ISA 特定实现，避免凭经验搬用宿主 OS 假设。
4. 从最小可运行路径实现；C/Rust/汇编仅按已确认工具链，unsafe 需列明前置不变量和审计范围。提供异常恢复、故障隔离与回退路径。
5. 验证：静态分析、模拟器测试、目标硬件启动/中断/设备测试、压力与注入故障；未实测不可标为硬件兼容。
6. 输出模块边界、接口契约、状态机、实现/伪代码、平台差异矩阵和测试证据。

## Linux 应用兼容增量

涉及 LAC 时，围绕受保护 ABI 绑定、0x40/0x50 冲突及有限 continuation 建模；保持原生调度、页/文件状态与资源总账唯一权威。候选机制覆盖动态装载、main 前初始化、fork/exec 和信号返回，不改旧原生调用/wire 原义。
