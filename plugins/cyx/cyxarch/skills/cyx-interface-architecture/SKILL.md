---
name: cyx-interface-architecture
description: "Design module interfaces, APIs, ABIs, protocol contracts, compatibility and invariants."
---

# 接口与契约设计

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 识别提供方/消费方、所有权、作用域、平台及已批准 ABI/协议；接口名称及签名从证据取得或标为提案。
2. 定义输入/输出、前后条件、错误、调用上下文、生命周期、并发、内存序、阻塞与资源上限。
3. 规定版本、布局、编码、端序、弃用、兼容、权限和输入验证；明确边界处的不变量及确定性拒绝。
4. 按契约建立正/负例、兼容、故障和跨平台验证；为实现交付接口控制文档及未决条件。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/ICD.md`
- `references/templates/LLD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，冻结受保护 ABI 绑定、0x40/0x50 冲突、结构体布局、errno、副作用及重启语义；保护原生 19 个调用号和旧 wire/reserved，明确 V01 close 后置状态及 V02 FDtable/OFD/exec 关系；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
