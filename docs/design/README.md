# CyxiaOS 设计文档

## V0.30.3 完整设计与 G1 准备

最新完整设计包括 SAD-00、F01–F15、Word/Markdown、架构审核和来源追溯，延续用户确认的统一 CPU 调度、控制面可选接入方向。 [V0.30.3 设计索引](v0.30.3/README_设计文档索引.md) · [G1 准备索引](v0.30.3-g1-preparation/README_G1准备索引.md)

方向为 Accepted；细化契约为 Proposed。G0 `REVIEW_PENDING`、G1 `NOT_READY`，正式 `MODEL_CHECK`、G2/G3/G4-QEMU/G5-ARCH 仍为 `NOT_RUN`。准备包保留 207 项设计身份、九个接口族的 72 项冻结核对条件和 14 个未绑定部署参数；附带六个有限模型及其辅助运行记录，不将其提升为正式或原生验收。

主包现采用浏览器移植纳入修订 `browser-port-integration-r1`，继承 Linux 兼容整合，当前文件身份以主包清单与散列为准；原完整包、审核与修订证据按各自原始对象保留追溯。G1 准备包、V0.30.2 R2/R3 与下列历史代码和验收基线保留。文档合入不更改软件 `VERSION`、旧 wire/media、机器 TestRegistry 或历史运行结论。 [浏览器合入与复现](../implementation/v0303-browser-port-integration.md) · [Linux 兼容合入记录](../implementation/v0303-linux-compatibility-integration.md) · [首次同步记录](../implementation/v0303-design-skills-ci-sync.md) · [准备检查 CI](../../.github/workflows/v0303-preparation.yml) · [R2/R3 并存入口](v0.30.2-revisions.md)

从仓库根目录复现准备检查：

```sh
python3 -B -c 'import shutil; shutil.copytree("docs/design/v0.30.3-g1-preparation", "artifacts/v0303-preparation/manual-package")'
python3 -B artifacts/v0303-preparation/manual-package/tools/run_all.py --output results/reproduced
python3 -B tools/verify_v0303_sync.py --run-summary artifacts/v0303-preparation/manual-package/results/reproduced/run_summary.json
```

使用 Python 3.10+ 标准库。每轮选择新的副本目录，输出位于副本内新的或空的子目录；规范准备包的 66 个文件保持不变。命令成功不代表 G1 冻结完成。

## V0.30.3 Linux 应用兼容专章

兼容专章已纳入 V0.30.3 主设计包，采用同 ISA Linux 用户 ABI 前端、固定运行时和原生资源后端，候选目标先形成原始动态 CLI，再分别验收网络、桌面和平台扩展。当前修订 0.3 的变化为主包归属、来源定位与分册同步，技术方案延续 0.2；状态保持 `Proposed`，新增兼容运行全部 `NOT_RUN`。

修订 0.2 对原审计 P2 `LAC-AUD-001` 拆分当前切片实现前设计/来源/有限试验配置冻结与阶段退出/能力启用的运行证明，修订 0.3 保留该边界。原审计始终绑定 0.1，0.2 的定点静态复核不冒绑新对象；正式关闭登记独立进行。V01–V05 仍为待运行补证场景。机器清单核对文件摘要、对象身份、阶段依赖和需求/测试映射，不替代兼容验收或正式工程门。

[专章索引](v0.30.3/04_Linux应用兼容/README.md) · [当前提案 0.3](v0.30.3/04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) · [修订对照](v0.30.3/04_Linux应用兼容/REVISION_NOTES.md) · [机器清单](v0.30.3/04_Linux应用兼容/manifest.json) · [主包合入与复现](../implementation/v0303-linux-compatibility-integration.md) · [集成前 0.2 快照](v0.30.3-linux-app-compatibility/README.md)

## V0.30.3 浏览器移植专章

修订 0.2 将 CyxAudit BA-01–BA-07 的设计响应纳入主包。候选 Chromium SOURCE_PORT 消费同 ISA LAC 与原生后端，明确 VA 布局、全部 JIT 写入/发布/退休、受保护 ABI 安全入口、zygote 继承缩权及可信网页主体生命周期。首版 28 项需求/28 个验证组、124 个候选子场景与 38 项未绑定配置分别追踪；设计 `Proposed`、配置 `UNBOUND`、运行 `NOT_RUN`。

SAD-00、F01/F02/F03/F04/F13/F15、总览及 ICD/TM/AVP/ACM 同步责任，Word 与完整合订同步。原方案与审计保留，文档响应属于 `STATIC_CLOSURE_CANDIDATE`，不把未运行风险登记为正式关闭。[专章索引](v0.30.3/05_浏览器移植/README.md) · [方案 0.2](v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) · [主包同步记录](../implementation/v0303-browser-port-integration.md)

## V0.30.3 实时能力设计增补 R1.2

当前实时方案为 R1.2：`SERIAL_V1` 的并行度 1 是基础配置边界，`PARALLEL_DAG_V1` 提供有界静态 DAG 的多核扩展合同。统一 F02 派发与 F12 账本，补充并行供给分析、子租约、待入核票据/运行集合停止、结果发布和跨配置过渡期。28 项需求、66 个 case 及独立证据义务分别记录；候选仍为 `Proposed / NOT_ACTIVE / NOT_RUN`。

原 R1.1 的 23 份文件和六项复核修订保持追溯。原源码分析输入 `b45cf85c8d79dab7247d9f9ac6194d29b5344e22` 与本次文档输入 `ea23e84021a18737b76373f2b07a4e683d9dab58` 分别登记；主包 Word、合订本、原 199+8 目录及历史审计维持原身份。[增补入口](v0.30.3-realtime/README.md) · [方案 R1.2](v0.30.3-realtime/r1.2/CyxiaOS_V0.30.3_Realtime_Design_R1_2_20261212.md) · [并行合同](v0.30.3-realtime/r1.2/CyxiaOS_RT_Parallel_Contract_R1_2.md) · [刷新与校验](../implementation/v0303-realtime-design-refresh-r12.md) · [R1.1 历史](v0.30.3-realtime/r1.1/README.md)

## V0.30.2 设计草案

当前设计入口包含总体架构、15份功能分册及复核附件，Word与Markdown同步。`attachment-r2`（2026-12-05）根据架构审核补齐本地底座与可选接入、原生统一调度、恢复及验收边界；所有合格CPU可跑业务，容量由能力与部署配置约束。状态为`DRAFT`，G1为`NOT_READY`，运行验收均`NOT_RUN`。 [V0.30.2 文档索引](v0.30.2/README_设计文档索引.md)

文档对应开发线为`work/v0302-unified-cpu-refactor`；设计同步不改变软件版本、历史冻结件或运行验收结论。

配套复核与CI：[架构审核整改记录](v0.30.2-architecture-audit.md) · [G0来源复审](v0.30.2-g0-source-review.md) · [TestRegistry文本候选](v0.30.2-g1-test-registry-candidate.md) · [控制面开关性能对照任务](v0.30.2-control-plane-performance.md)。

系统服务通过身份、能力和资源预算保持隔离。ABI 与介质格式各自维护版本边界。 [版本兼容矩阵](v0.30.2/02_复核附件/版本兼容矩阵.md)

## V0.30.1 历史设计草案

历史设计包括总体架构、15 份功能分册和复核附件，保留作为版本来源。文档状态为 `DRAFT`，G1 为 `NOT_READY`。 [V0.30.1 文档索引](v0.30.1/README_设计文档索引.md)

## V0.20 代码和验收基线

仓库既有 V0.20 代码和验收基线、V0.19.9 冻结规范及 V0.20 介质和参数定义继续由下列文件维护；此次 V0.30.2 设计修订不重写这些冻结件。当前源码版本与运行结论以实际构建及验收记录为准。

- 原生单机架构及验收范围。 [V0.20 原生单机架构](v0.20-native-local-system.md)
- G0 的规范来源及冻结摘要。 [V0.19.9 实施规范](baselines/v0.19.9-implementation-spec.txt) · [G0 冻结说明](v0.20-g0-baseline-freeze.md) · [基线锁](v0.20-g0-baseline-lock.json)
- G1 介质、端点和参数定义。 [统一介质冻结件](v0.20-g1-media-freeze.md) · [快照端点字节格式](v0.20-g1-snapshot-wire.md) · [保护状态字节格式](v0.20-g1-protection-candidate.md) · [快照参数](v0.20-g1-snapshot-parameters.md) · [参数绑定](v0.20-g1-parameter-bindings.json)
- 快照与统一介质选型记录。 [V0.19.10 快照候选](v0.19.10-immutable-snapshots.md) · [G1 统一介质提案](v0.20-g1-media-unification-proposal.md)

## 历史设计与专项规格

- V0.17 的架构、平台选择及容量设计。 [总体设计](archive/CyxiaOS-design.md) · [详细设计](archive/CyxiaOS-detailed-design.md) · [平台设计](archive/CyxiaOS-v0.17-platform-design.md) · [容量设计](archive/v17-system-capacity-design-20261121.md)
- 桌面和兼容层的早期需求与验收范围。 [轻量桌面](archive/CyxiaOS-gui-design.md) · [Linux 应用兼容](archive/CyxiaOS-linux-compatibility-design.md) · [POSIX 兼容](archive/CyxiaOS-posix-design.md)
- 原型的设计及行为说明。配置 1.3 的 Word 规范仍由 V0.13 验收工具按 SHA-256 核验。 [最小原型配置 1.3](archive/CyxiaOS_Minimal_Prototype_Design_Final.docx) · [全系统交互原型](archive/CyxiaOS-system-prototype-design.md) · [学习原型](archive/CyxiaOS-learning-prototype-design.md)
- V0.18 及以前的 AI 决策设计。 [全系统 AI 决策契约](archive/CyxiaOS-ai-decision-contract.md)
- V0.16 至 V0.20 的分阶段设计，包含 x86 运行时、COSMIC 集成、容量调整及 V0.20 第十一波生产接线。 [专项规格目录](archive/specs/)

## 架构审核快照

R01 至 R04 的快照各自绑定该轮输入、摘要及审核记录，用于复现历史审核。 [轮次基线](../architecture-review/baselines/) · [审核报告](../architecture-review/CyxiaOS-architecture-review-report.md)
