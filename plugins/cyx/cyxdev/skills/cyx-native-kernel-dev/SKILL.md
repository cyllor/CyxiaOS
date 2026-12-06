---
name: cyx-native-kernel-dev
description: "Use when implementing or modifying CyxiaOS native kernel mechanisms, boot, system calls, interrupts, IPC, scheduling, or memory management code."
---

# 原生内核开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 读取实际内核接口、平台规范和调用上下文，确认启动阶段、特权级、中断/异常语义、锁、可阻塞条件、对象所有权和 ABI；未知架构决策标记待确认。
2. 先定义状态转换、不变量、失败路径和权限检查，映射到实际模块。创建最小启动或行为测试，确保失败/超时/取消时资源可回收。
3. 按已确认 ISA 与工具链实现机制，隔离平台特定代码；处理重入、锁顺序、抢占、内存屏障、对齐、整数溢出和异常恢复；业务面不得同步等待 AI。
4. 验证目标构建、系统调用边界、并发与压力、资源耗尽和模拟器启动；按授权执行实机测试。输出接口/状态机、变更和验证矩阵，区分模拟与实机。

## Linux 应用兼容增量

涉及 LAC 时，实现前冻结当前切片 ABI/进程/等待直接依赖；按可信进程属性分派 0x40/0x50 等冲突号，保持原生调度器和资源权威。为 fork/clone/exec、信号/TLS/futex、COW/文件映射建立有界提交、取消与退休路径。
