# CyxiaOS 设计文档

## V0.30.2 设计草案

最新设计包括总体架构、15 份功能分册、对应 Markdown 阅读版和复核附件。V0.30.2 取消控制核与业务核的分类：CPU0 完成引导后与其他合格 CPU 一样可承载业务，系统服务通过身份、能力和资源预算保持隔离。容量及运行参数由硬件能力、实现上界和部署配置共同约束；ABI 与介质格式保持独立版本边界。

文档状态为 `DRAFT`，G0 待复审、G1 `NOT_READY`，G2/G3/G4-QEMU/G5-ARCH 均为 `NOT_RUN`。本次仅同步设计文档，未改变下面的软件与验收基线。 [V0.30.2 文档索引](v0.30.2/README_设计文档索引.md) · [复核记录](v0.30.2/02_复核附件/复核报告.md) · [兼容与待冻结项](v0.30.2/02_复核附件/版本兼容矩阵.md)

V0.30.1 作为本次修订的历史底稿保留。 [V0.30.1 文档索引](v0.30.1/README_设计文档索引.md)

## V0.20 代码和验收基线

当前工作树的软件版本为 `0.20.0-dev`。G0 校验及现有验收流程仍使用 V0.19.9 冻结规范和 V0.20 的设计、介质及参数定义。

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
