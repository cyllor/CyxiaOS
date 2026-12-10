# V0.30.3 Linux 应用兼容设计专章

本专章已纳入 V0.30.3 主设计包，文档修订 0.3，主包整合修订 linux-app-integration-r1。技术方案 Proposed；新增运行 NOT_RUN。统一 CPU 调度、控制面可选接入继续成立。

## 当前设计

- [完整专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) 与 [Word](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.docx)。
- [验证计划](verification_plan.json)：10 项需求、19 个 LA-T 组、7 阶段、31 条条件、5 个 Profile；当前命令均未实现，不能作为运行 PASS。
- [主包纳入说明](INTEGRATION_NOTES.md)、[包身份](manifest.json)与[散列清单](SHA256SUMS.txt)。
- 生产准入路径设计推进 `lac-admission-path-r1`（2026-12-09）：专章 §6.3/§7.5 定义“受保护装载器 → Linux AbiBinding → posix 原生对象后端”准入路径；[RuntimeBundle 冻结候选](runtime_bundle_candidate.json)（musl 1.2.6 静态 arm64，CANDIDATE/NOT_RUN）。机器 `proposal_revision` 仍 0.3；Linux 分支未取得验证装载器前保持 ENOSYS，不宣称 LA-R/G 门通过。
- [主设计索引](../README_设计文档索引.md)、[完整合订](../CyxiaOS-V0.30.3_完整合订设计.md)、[合入追溯](../03_来源与追溯/Linux兼容合入记录.json)。

## 审计与历史对象

- [0.1 审计展示副本](CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md)固定审计对象为[0.1 原提案](history/proposal-r0.1.md)，[原始报告](history/cyxaudit-r0.1.md)逐字节保留。
- [0.2 提案](history/proposal-r0.2.md)与[0.2 验证计划](history/verification-plan-r0.2.json)保持源身份；[0.1→0.2 历史修订说明](REVISION_NOTES.md)不自动成为0.3审核。
- [0.2 定点静态复核](../../../implementation/v0303-linux-compatibility-recheck.md)仅对准确历史对象建议关闭文本问题；正式关闭仍须相应登记。

## 实施与验证边界

当前切片的设计、来源、有限原型配置及预登记阈值在实现前冻结；依赖实现才能产生的多核/冷 OFF、故障、性能与回退证据在对应阶段退出或能力启用前取得。网络和桌面只作为实际依赖它们的切片前提。

主包资料检查命令为 `python3 -B tools/verify_v0303_sync.py --self-test` 与 `python3 -B tools/verify_linux_app_compatibility.py --self-test`，从仓库根目录执行。这些只核验资料身份、映射与状态，不能代替 ABI 实现、应用测试或正式工程门。

[G1 准备基线](../../v0.30.3-g1-preparation/README_G1准备索引.md)继续保留原始字节，其旧 ZIP、原 27 处修订和旧 Word 证据的适用对象由合入记录明确区分。
