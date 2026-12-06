---
name: cyxreview
description: "Use when CyxReview is selected or the user requests CyxiaOS code review, PR/diff review, module audit, architecture compliance, or a cross-domain review."
---

# CyxReview 综合审核入口

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

选择审核模式：单文件/片段、PR/diff（以基准变更为中心）、模块深审、回归复审（逐项检查修复证据）、合并前综合审查。默认按实际需求采用风险驱动的综合审查；不默认全仓库无界扫描。

先锁定范围、基准、版本和规范，按通用审核契约追踪变更与调用链。然后阅读本目录 `references/domain-checklists.md`，按适用领域完成检查，必要时查找相应专门技能；即使其他技能不可用，也能独立运行。发现跨域问题时追踪共享不变量并去重。高风险模块优先展开失败、并发、权限和回退路径；这只是风险驱动审核顺序，不是 AI 接入架构分级。

对修复复审核对原发现、真实新旧代码差异、回归测试是否覆盖触发条件及是否引入新风险；未证实修复不标为关闭。对 PR 的最终结果仅建议是否合并，不执行合并。按通用审核契约输出完整报告，包含每项证据及每域覆盖状态。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。以真实 diff、调用链和固定配置核对相关契约，按可达路径报告问题；原始二进制支持、专业场景覆盖和运行门通过分别要求证据。
