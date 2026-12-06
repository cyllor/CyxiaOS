---
name: cyx-debug-dev
description: "Use when diagnosing CyxiaOS crashes, hangs, boot failures, deadlocks, memory corruption, runtime errors, or performance regressions."
---

# 调试工程

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 保留崩溃信息、版本、符号、目标平台、工作负载和复现条件；对日志/转储做最小必要读取并脱敏，不擅自外传。优先稳定复现，避免先猜测修改。
2. 按症状选择最小诊断手段，如 backtrace、寄存器、锁图、事件追踪、内存检测、采样或模拟器；记录可观测性开销和数据可靠性。
3. 建立可证伪假设，逐项排除；定位根因与触发链并区分已证实、推测和未复现。构造 RED 回归测试后做最小修复，保持接口及架构基线。
4. 运行原复现与相关回归，检查引入的时序变化；无符号/硬件/环境时标注阻断和安全诊断步骤。输出根因、证据、补丁、验证结果及残余风险。

## Linux 应用兼容增量

涉及 LAC 时，先固定内核、ABI/Profile、runtime/app 字节与工作流；沿装载、main 前初始化、ABI 分派、续执行和原生后端找首次失效。V01–V05 作为可证伪场景，只有实际路径或复现支持时才登记缺陷。
