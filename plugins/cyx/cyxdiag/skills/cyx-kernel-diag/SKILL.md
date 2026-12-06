---
name: cyx-kernel-diag
description: "Use for CyxiaOS kernel panic, boot faults, traps, exceptions, interrupts, system calls, IPC, and kernel crash diagnosis."
---

# 内核故障定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 获取正确构建 ID 的内核符号、崩溃转储、寄存器、异常码、异常上下文、栈和启动阶段；根据已知 ISA/ABI 解码，不猜测寄存器意义。
2. 比较正常执行路径，核对栈展开可靠性、特权级、页表/地址空间、异常入口/返回、IRQ 状态、重入、调用约定与锁/资源生命周期。
3. 区分异常触发点与先前破坏源：向前追踪非法状态来源、对象所有权、边界校验和故障恢复路径；转储缺失或符号不匹配则明确限制。
4. 用授权的模拟器或测试硬件复现，验证最小触发输入、异常语义、错误路径和恢复；严禁为诊断绕过权限隔离或关闭关键保护。
5. 输出可信调用链、故障指令/位置（若可确认）、首个失效不变量、复现及修复验证条件。

## Linux 应用兼容增量

涉及 LAC 时，追踪受保护 ABI 绑定、0x40/0x50 分派、装载到 main 前初始化及阻塞 continuation；检查 fork/exec、信号/TLS/futex 与原生调度交界，避免用旧 CPU0/AI_DIRECT 假设解释当前行为。
