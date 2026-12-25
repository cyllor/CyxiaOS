# CyxiaOS 设计文档

## V0.30.3 开发设计

[融合设计目录](v0.30.3/README.md) · [总体架构](v0.30.3/01_总体架构设计.md) · [分册与接口](v0.30.3/02_架构决策与接口契约.md) · [需求与验收](v0.30.3/03_需求与验收追溯矩阵.md) · [实施与未决事项](v0.30.3/04_实施阶段与开放事项.md)

统一 CPU 调度与控制面可选接入已确认。其余新增契约保持 Proposed，G0 为 REVIEW_PENDING，G1 为 NOT_READY。正式 MODEL_CHECK 与运行门禁未提升。

[实施与验证记录](../implementation/)和[移植记录](../ports/)单独维护。查看[本轮 CyxAudit 复核](../implementation/v0303-consolidated-audit-20261214.md)或[复跑静态检查](v0.30.3/04_实施阶段与开放事项.md#verify)。

历史版本、融合前的 V0.30.3 专项和初稿已[打包归档](../archive/design/README.md)。日常修改只进入 `v0.30.3/`。原路径在归档内保留，供校验与追溯。

## V0.4 Agent-Native / R7.10（设计整改候选）

[总体架构与模块级设计](v0.4/r7.10/README.md) · [总体契约](v0.4/r7.10/00_Contract.md) · [实施与验收](v0.4/r7.10/16_Integration.md) · [统一 ICD](v0.4/r7.10/18_ICD.md) · [架构图](v0.4/r7.10/architecture_R7.10.svg) · [设计清单](v0.4/r7.10/manifest.json)

R7.10 是 V0.4 的独立复审整改设计候选（Proposed），静态自查通过，独立复审及实际运行验证待完成。该目录不替换 V0.30.3 当前开发基线，不提升正式门禁，也不修改内核源码。所有历史设计索引保留在包内供追溯。
