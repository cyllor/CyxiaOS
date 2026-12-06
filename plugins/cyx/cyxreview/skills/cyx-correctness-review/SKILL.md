---
name: cyx-correctness-review
description: "Use for CyxiaOS code correctness, memory safety, C/Rust/assembly, error paths, kernel, drivers, ABI, or resource-lifetime reviews."
---

# 正确性与原生代码审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中正确性/内存域。定位接口契约与所有权，逐条追踪正常、失败、取消和重入路径；检查整数、边界、对象生命周期、资源释放、地址空间、FFI、ABI 与平台配置。证明或用最小反例说明缺陷；对无法确定的硬件语义引用实际 ISA/设备规范版本或标注待验证。对关键不变量给出触发条件、最小修复和单元/属性/目标平台验证；遵守通用输出契约。

## Linux 应用兼容增量

涉及 LAC 时，核对受保护 ABI 分派、0x40/0x50、errno 与部分副作用；追踪 exec 提交、FDtable/OFD、TLS/信号、COW/文件状态。对 V01 close 错误复用与 V02 CLONE_FILES/exec 给具体路径，缺代码时仅列补证场景。
