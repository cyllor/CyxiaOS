# CyxiaOS 设计文档

## V0.4 R7.12 代码与设计对照

[设计入口](v0.4/r7.12/README.md) · [总体契约](v0.4/r7.12/00_Contract.md) · [15 个分册](v0.4/r7.12/modules/) · [实施与验收 §19](v0.4/r7.12/16_Integration.md#r712-integration) · [共同合同](v0.4/r7.12/17_Common_Contracts.md) · [接口](v0.4/r7.12/18_ICD.md) · [设计清单](v0.4/r7.12/manifest.json) · [60 项开发进度](../implementation/r712-work-packages.md)

R7.12 仓库镜像取自 [PR #447](https://github.com/cyllor/CyxiaOS/pull/447) 的 `13d4d0e6`。执行 `python3 -B docs/design/v0.4/r7.12/verify_r712.py` 可复核设计包，`python3 -B tools/verify_r712_consumer.py --index` 可检查工程索引。设计自检、代码验证和正式验收分别记录。

## V0.30.3 开发设计

[融合设计目录](v0.30.3/README.md) · [总体架构](v0.30.3/01_总体架构设计.md) · [分册与接口](v0.30.3/02_架构决策与接口契约.md) · [需求与验收](v0.30.3/03_需求与验收追溯矩阵.md) · [实施与未决事项](v0.30.3/04_实施阶段与开放事项.md)

统一 CPU 调度与控制面可选接入已确认。其余新增契约保持 Proposed，G0 为 REVIEW_PENDING，G1 为 NOT_READY。正式 MODEL_CHECK 与运行门禁未提升。

[实施与验证记录](../implementation/)和[移植记录](../ports/)单独维护。查看[本轮 CyxAudit 复核](../implementation/v0303-consolidated-audit-20261214.md)或[复跑静态检查](v0.30.3/04_实施阶段与开放事项.md#verify)。

历史版本、融合前的 V0.30.3 专项和初稿已[打包归档](../archive/design/README.md)。V0.30.3 基线维护进入 `v0.30.3/`；V0.4 设计版本进入 `v0.4/`。原路径在归档内保留，供校验与追溯。

## V0.4 Agent-Native / R7.12（当前设计整改候选）

[总体架构与模块级设计](v0.4/r7.12/README.md) · [总体契约](v0.4/r7.12/00_Contract.md) · [现行实施与验收入口 §19](v0.4/r7.12/16_Integration.md#r712-integration) · [统一 ICD](v0.4/r7.12/18_ICD.md) · [架构图 SVG](v0.4/r7.12/architecture_R7.12.svg) · [高清 PNG](v0.4/r7.12/architecture_R7.12.png) · [工程索引](v0.4/r7.12/r712_schema.json) · [设计清单](v0.4/r7.12/manifest.json)

R7.12 针对 R7.11 独立设计复审的 8 项发现完成设计整改候选，保留 KOP-01、唯一原生执行路径、CDCF/LAX、安全六专项及原正式门；按域选择 527 原验证目录，保留原 66 实时用例、278 原义务、195 原 Profile 空值指针，统一现行证据消费及图文。运行 `python3 -B docs/design/v0.4/r7.12/verify_r712.py docs/design/v0.4/r7.11` 可复跑静态历史字段及设计一致性检查。实际 Profile/Registry/Judge/源码入口 UNBOUND，运行 NOT_RUN，独立复审 PENDING，不表示产品实现、正式通过或冻结。既有 R7.11/10 与 V0.30.3 原文均保留。

## V0.4 Agent-Native / R7.11（历史设计候选）

[总体架构与模块级设计](v0.4/r7.11/README.md) · [总体契约](v0.4/r7.11/00_Contract.md) · [实施与验收](v0.4/r7.11/16_Integration.md#r711-integration) · [统一 ICD](v0.4/r7.11/18_ICD.md) · [架构图](v0.4/r7.11/architecture_R7.11.svg) · [设计清单](v0.4/r7.11/manifest.json)

R7.11 将 V0.30.3 原生实时合同、28 项需求、66 用例及 278 原子证据义务融入 F01–F15，原统一执行路径、CDCF、LAX、安全与正式门不变；静态设计自查通过，独立复审及实际运行待完成。实际 Profile/Registry/Judge 均 UNBOUND。V0.30.3 继承基线与原源码不修改。

## V0.4 Agent-Native / R7.10（历史设计候选）

[总体架构与模块级设计](v0.4/r7.10/README.md) · [总体契约](v0.4/r7.10/00_Contract.md) · [实施与验收](v0.4/r7.10/16_Integration.md) · [统一 ICD](v0.4/r7.10/18_ICD.md) · [架构图](v0.4/r7.10/architecture_R7.10.svg) · [设计清单](v0.4/r7.10/manifest.json)

R7.10 是 V0.4 的独立复审整改设计候选（Proposed），静态自查通过，独立复审及实际运行验证待完成。该目录不替换 V0.30.3 当前开发基线，不提升正式门禁，也不修改内核源码。所有历史设计索引保留在包内供追溯。
