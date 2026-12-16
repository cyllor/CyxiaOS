# V0.30.3 主设计包纳入 Linux 应用兼容方案

日期：2026-12-06。用户要求把 Linux 兼容方案合入 V0.30.3 设计文档，并同步持续任务及 cyx skills。本轮基于本地提交 `786c3243b25cfa4c96f4bc5f22876cb4da3dd76e` 整理；已发布设计读取基线仍可由提交 `82081bf009310850100be8c6bddaa1b64631dc67` 追溯。文档合入、远端发布、配置保存和实际运行分别取证。

## 当前规范入口

- [V0.30.3 主设计索引](../archive/design/README.md#member-8cf8576d2dc3)：SAD-00、F01–F15、治理附件、Word 和合订本。
- [Linux 应用兼容专章](../archive/design/README.md#member-a7fe2434c9f4)：当前主包内的兼容方案、审计对象、修订和验证映射。
- [集成前独立包](../archive/design/README.md#member-946933100e89)：0.2 历史快照，保留准确字节，不能作为另一份并行现行规范。
- [G1 契约与验证准备](../archive/design/README.md#member-2a81c2cfac01)：保留原接口核对项、未绑定参数与有限模型证据的适用对象。

当前专章修订为 0.3，原因是 0.2 正文中的“独立增量、未合入主设计”声明和来源路径已随本次操作变化；兼容路线、ABI 权限边界、阶段依赖与验收要求延续 0.2。0.2 主提案和验证计划按原字节归档。0.1 原审计、0.2 定点复审与 0.3 集成核对分别绑定对象，旧审核结论不能直接覆盖新文件。

## 设计与验收边界

统一 CPU 调度、控制面可选接入继续适用。兼容前端使用原生调度器、资源所有者、确定性授权与唯一账本；原生 syscall、旧 wire/media 和未交付能力的启用边界保持。Linux UID 0、调用号、CPU 位置和 AI 建议都不生成原生授权。

SAD、功能分册和治理材料共同登记兼容职责，完整合订本包含专章。既有 199 项继承设计目录与 8 项架构候选保留原身份，LAC 的 10 项需求、19 个 LA-T 测试组及阶段条件单列，不将不同计数单位混成验收通过总量。

兼容方案与新增 ADR 仍为 Proposed，新增运行仍为 NOT_RUN；G0 REVIEW_PENDING、G1 NOT_READY 不因合入文档或刷新技能而提升。LAC-AUD-001 的整改与静态关闭建议不代行规范所有者的正式关闭登记。

## 持续任务和技能同步

既有 15 项任务只刷新设计来源与关联要求，保留职责、生产分支、写入权限、计划、时区、模型、环境及版本完成条件。F14 原有 ON/OFF 成对测量要求继续完整保留。任务以准确提交和主包／专章清单摘要识别新来源；远端尚不可读时仅相关依赖记录 SOURCE_PENDING，其他已授权工作继续。任务不得代发被当前交互审批拦下的候选内容。

六个 cyx 插件的本地源以 1.2.1 纳入主包路径与专章修订 0.3，保持 80 个 skills 的分工及既有模板、接口和受众。六个私有插件已更新到 1.2.1，服务回读的 98 个变更文件与本地源逐字节相等；完整文件集合、插件 ID、说明及 USER/PRIVATE 受众保持。80 份 SKILL.md 及其 frontmatter、114 份模板/agent 文件未改。插件不能代替规范原件或批准兼容能力。

| 插件 | 1.2.1 发布身份 | 回读变更文件 |
| --- | --- | ---: |
| [CyxArch](https://chatgpt.com/plugins/plugins_6b085051c0ac8191bfd9f3952ca7b446) | `pluginrel_6b1541f327c881919d3633fc64afe2ef` | 20 |
| [CyxAudit](https://chatgpt.com/plugins/plugins_6b085e9d2e2c8191a9abf935c81597dc) | `pluginrel_6b1542080514819183e521c9a4f4e333` | 20 |
| [CyxDev](https://chatgpt.com/plugins/plugins_6b084270b6bc8191b9065ad8d3cd23ef) | `pluginrel_6b15421c4a908191855dd42d07f64d01` | 15 |
| [CyxReview](https://chatgpt.com/plugins/plugins_6b0840ce2570819193d3748c97959b2c) | `pluginrel_6b15422da6cc8191bd78c06223f7e188` | 10 |
| [CyxDiag](https://chatgpt.com/plugins/plugins_6b0843e4d24481919cfddd6c8a3076d3) | `pluginrel_6b15423deb888191bc90f0e40edd81df` | 17 |
| [CyxOpt / cyxiadep](https://chatgpt.com/plugins/plugins_6b0801aadf608191ad09dfd9514fe162) | `pluginrel_6b15424f8ec881918aa62917e6d6c72b` | 16 |

## 验证记录

本轮使用 Python 3.12.16，在仓库根目录执行以下两条命令，均返回 0：

```bash
python3 -B tools/verify_linux_app_compatibility.py --self-test --output artifacts/v0303-preparation/lac-integration-final.json
python3 -B tools/verify_v0303_sync.py --self-test --output artifacts/v0303-preparation/sync-integration-final.json
```

完整结果保存为 [LAC 资料检查](v0303-linux-integration-lac-check.json)与[主包/技能同步检查](v0303-linux-integration-sync-check.json)。原 17 项同步控制保留；LAC 31 项控制（原 27 项加 4 项合入控制）、新增 13 项主包整合控制及 4 项真实 Markdown/OOXML 链接控制均得到预期结果。3 个 CLI 负例均实际返回 1，分别精确报告 `audit_object_rebound`、`test_result_reused_or_promoted`、`stage_dependency_cycle`。这些是资料校验器控制，不是 Linux 应用或内核运行测试。

独立审阅发现并验证修复了三处漏检：新增专章 Word 漏登追溯行、完整合订混入未登记正文、Word 链接文字与目标互换。每项均以实际正控通过、对应变体被拒绝完成复核。新主包的 16 个所有者、24 个合订完整来源章节和 19 组 Markdown/Word 的有序正文、表格及链接一致性均通过。原 155 个设计文件的前像全部可追溯；当前 111 个原文件未改，42 个内容文件修改和 2 个自引用外层元数据另行登记。合入追溯共登记 63 个内容改动（42 修改、21 新增），旧独立兼容包的 10 文件精确保留。

18 份更新 Word 共渲染 364 页，304 页与此前准确对象逐像素一致；60 个变化页本轮实际目视通过。原审核 Word 保持原字节。详细证据见主包的[静态合入复核](../archive/design/README.md#member-d22d67797ce9)和[渲染核验](../archive/design/README.md#member-df5ae523d5f0)。

| 本轮身份 | SHA-256 |
| --- | --- |
| 主包 `包清单.json` | `ccca7c36f15208c92a3b89e19d5e2625d9db25d07ee8f0ab0046f48a28d37903` |
| 专章 `manifest.json` | `cccc45e140259baf2908a64b138ef3fe7b1885b913c905bde21c71aae3ad9043` |
| 主包/技能同步检查报告 | `079eda651ce2473e6d6cf74cb28837bff527d6f6333a3240c8c494a29fdab3fc` |
| LAC 资料检查报告 | `e05e65af1c71705b55869f58843aa40c2e20b519a2e8500fed201e8d78ead9ef` |

插件服务的 [1.2.1 发布回读证据](v0303-linux-integration-plugin-readback.json)记录六个发布身份与 98 个文件摘要；完整服务文件集合及受众也已核对。任务的 15 项受控提示词转换经独立比对，14 个专项的原职责正文逐字保留；主任务第 4 项起正文及 F14 完整 ON/OFF 要求逐字保留。实际提示词保存须在本设计提交生成后绑定准确提交与上述双清单，再回读核对；本记录本身不冒充任务运行回执。

本轮未重跑内容未变的六个有限模型；之前结果只沿用其原对象身份。未执行新 Linux 兼容实现、应用、原生、QEMU 或实体运行，也未因本地检查声称 GitHub 远端 CI 已执行。非 Markdown 变更的 `git diff --check` 通过；合订本保留来源中有意的双空格硬换行及登记的末尾拼接空行，不声称普通全量 whitespace 检查无告警。

此前 [0.2 同步记录](v0303-linux-compatibility-sync.md) 的测试、字节保真与插件 1.2.0 发布证据只覆盖其原对象，不冒充本轮结果。

[准备检查工作流](../../.github/workflows/v0303-preparation.yml) · [cyx 插件源索引](../../plugins/cyx/README.md)
