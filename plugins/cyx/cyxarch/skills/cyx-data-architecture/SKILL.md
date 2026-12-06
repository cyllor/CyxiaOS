---
name: cyx-data-architecture
description: "Design data models, ownership, state lifecycles, persistence, schema evolution and consistency."
---

# 数据架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 盘点状态、数据来源、所有权、可见性、保留和生命周期；区分易失、持久、复制与派生数据。
2. 定义数据模型、schema 版本、不变量、事务/原子性边界、持久化顺序、恢复语义和一致性目标。
3. 比较持久化、索引、复制或缓存候选；明确崩溃一致性、损坏检测、迁移兼容和保留/删除约束。
4. 规定 AI 建议与授权策略数据的隔离、版本与撤回；验证崩溃、重放、错误数据、升级和恢复。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/LLD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，保持原生文件脏状态、回写与物理页唯一权威，定义链接/目录同步/映射/锁的持久语义；不可变运行时与可变应用数据分开，介质 schema 和程序/数据回退分别举证；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
