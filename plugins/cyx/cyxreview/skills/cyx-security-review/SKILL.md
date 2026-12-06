---
name: cyx-security-review
description: "Use for CyxiaOS defensive security code audit, authorization, isolation, trust boundaries, memory safety, native protocol handling, AI policy validation, or supply-chain risks."
---

# 安全与隔离审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中安全域及架构域。枚举资产、主体、权限、信任边界、输入来源、失效模式；跟踪输入到敏感操作的全部可达路径，确认权限检查与实际对象绑定。核对独立确定性授权、隔离、最小权限、失败闭合、解析和秘密管理。仅为授权的防御性审核提供必要的安全复现与缓解，不泄露秘密、不对真实系统执行未经授权的攻击；对 AI 输出视为不可信候选。标记真实影响、可达前提、修复与负向回归验证。

## Linux 应用兼容增量

涉及 LAC 时，核对 Linux root/capset/FD/路径视图不增原生权限，ABI/执行闭包由受保护状态与当前授权决定；覆盖 V04 撤销竞争与 V05 已撤销旧运行时回退，不能凭历史 PASS 或共享 OFD 恢复授权。
