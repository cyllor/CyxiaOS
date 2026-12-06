---
name: cyx-build-dev
description: "Use when implementing or repairing CyxiaOS build systems, cross compilation, compiler/linker configuration, target images, toolchains, or reproducible builds."
---

# 构建工程

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 阅读真实构建定义、工具链配置、目标 triple、链接脚本、依赖锁定和构建文档；记录工具版本和环境差异，不擅自更换构建系统或安装依赖。
2. 对失败先复现最小目标并定位编译/链接/打包阶段；核对 ABI、启动对象、段布局、链接符号、目标特性、宿主工具与目标库隔离。
3. 最小化变更，确保生成物、依赖图、增量与干净构建一致；对可复现构建验证输入、时间戳和输出哈希，若未达成说明原因。区分宿主工具与原生目标产物。
4. 执行可用目标矩阵构建、链接检查及模拟启动；记录确切命令、工具版本、退出码、产物路径与哈希（实际获得时）。不自动签名、发布、烧录或部署。

## Linux 应用兼容增量

涉及 LAC 时，固定 RuntimeBundle、loader/libc/依赖与应用字节，记录来源、构建和配置摘要；原始二进制不得经重链接后仍归入原始类别。Linux 重新构建、源码移植及各 ISA 产物分别标记，候选发行版名不能替代实际包冻结。
