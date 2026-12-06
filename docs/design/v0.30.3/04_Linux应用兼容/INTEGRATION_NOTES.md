# Linux 应用兼容 0.3 主包纳入说明

日期：2026-12-06。主包整合修订：linux-app-integration-r1。当前设计为 Proposed，新增运行验证 NOT_RUN。

用户要求将方案合入 V0.30.3 设计文档。本修订把原独立方案纳入主设计，更新页首及 §0/§2/§20 的文档效力、原生配置范围、来源路径及当前修订号；技术路线、接口语义、阶段依赖和验证条件继承 0.2。verification_plan.json 仅将 proposal_revision 改为 0.3，其他结构和值与归档的 0.2 计划相同。

当前专章是主包内的兼容设计入口；SAD-00、F01–F15 及治理附件分别登记可选配置的所有者、原生边界、输入和验证责任。F02 原“无 fork/exec”与 F04 原“仅原生 ABI”明确限定于原生配置，独立 Linux personality 保持 Proposed；不将原生调用编号或既有 wire 重解释为 Linux ABI。

历史 0.1 提案及其 CyxAudit 报告保持原始字节。历史 0.2 提案、验证计划、manifest 和散列清单另行归档；0.2 定点静态复核只对其绑定对象建议关闭 LAC-AUD-001，不是 0.3 审核、正式关闭登记或运行验收。0.3 的具体编辑与主包 before/after 身份记录在 [Linux兼容合入记录](../03_来源与追溯/Linux兼容合入记录.json)。

LAC-AUD-001 仍为 STATIC_CLOSURE_CANDIDATE / PENDING；V01–V05 仍为待验证场景。新的 LA-ADR、G0/G1、正式 MODEL_CHECK 和运行状态不因纳入文档改变。原 199 项继承设计条目加 8 项 V303 候选保持原身份；LAC 的 10 项需求、19 个测试组单列，不合并不同统计口径。

本轮 [静态合入差异复核](../02_架构审核/Linux兼容合入复核.md) 已完成，范围限 0.2→0.3 来源与范围整合、跨分册责任和边界，以及 F02 exec 提交前后失败语义、专章 §2 原生配置口径的澄清；该记录单独绑定当前文件摘要，不沿用 0.2 的审核身份，不构成正式关闭或兼容运行验收。

完整内容见 [主设计索引](../README_设计文档索引.md) 与 [当前专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md)。原独立包位于 ../../v0.30.3-linux-app-compatibility，作为整合前快照保全。
