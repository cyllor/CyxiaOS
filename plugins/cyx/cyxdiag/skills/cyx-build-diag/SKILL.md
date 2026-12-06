---
name: cyx-build-diag
description: "Use for CyxiaOS compiler errors, linker errors, symbol conflicts, cross-compilation, ABI mismatches, build artifacts and toolchain faults."
---

# 构建与链接诊断

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 记录最早失败命令、完整必要错误、目标 triple、编译器/链接器版本、构建配置、依赖和输入产物哈希；区分根错误与级联错误。
2. 比较已知正常构建，检查预处理宏、生成文件、包含路径、目标特性、符号定义/可见性/重名、库顺序、链接脚本、重定位、段布局、ABI/FFI 及工具链版本。
3. 对实际目标使用可用的预处理、符号/对象/段查看工具；区分编译失败、链接失败、装载失败和运行时 ABI 错误。保留精确命令及真实输出。
4. 构造最小编译/链接复现或隔离构建，验证一项差异；不未经授权安装工具、升级依赖、删除用户构建成果或改变系统选型。
5. 输出故障阶段、符号/配置/源文件证据、最小修复建议和目标矩阵构建验收条件。

## Linux 应用兼容增量

涉及 LAC 时，核对原始 ELF、loader、libc、依赖闭包与 Profile 摘要，分别定位宿主构建、目标链接、装载与 main 前初始化问题；重新构建或移植的产物不得继续标作原始二进制。
