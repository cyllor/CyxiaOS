---
name: cyx-test-dev
description: "Use when writing or executing CyxiaOS unit, integration, system, property, fuzz, concurrency, regression, emulator, hardware, or fault-injection tests."
---

# 测试工程

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 从真实需求与缺陷建立测试矩阵：正常、边界、错误、取消、并发、权限、资源耗尽及恢复；明确测试层级、目标平台、可判定 oracle 和覆盖缺口。
2. 缺陷先创建能捕获旧行为的测试，功能先定义验收；固定随机种子/输入、初始化及清理条件，避免脆弱的时序断言，保留失败证据。
3. 写最小测试夹具，按适用性运行单元、契约、属性、模糊、并发、集成、系统和故障注入测试。针对跨 ISA、AI 隔离与热路径设计专项检查；测试期间保护真实硬件、用户数据和密钥。
4. 汇报执行命令、平台、断言、实际结果、失败日志及覆盖范围；区分 flaky、环境阻断和真实回归，不用未执行测试替代实测。给出回归测试及可复现步骤，不宣称覆盖等于正确性证明。

## Linux 应用兼容增量

涉及 LAC 时，从当前切片的 LA-R01–R10、LA-T01–T19 和条件依赖选测试，固定工作流分母与判定器；覆盖适用 V01–V05、原始 glibc 冷启动和首次线程、冷 OFF/迁核及恢复。分开设计、宿主/模型、QEMU、实体结果，缺环境标 BLOCKED/NOT_RUN，历史 PASS 不复制。
