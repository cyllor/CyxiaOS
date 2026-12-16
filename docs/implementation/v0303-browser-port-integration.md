# V0.30.3 浏览器移植设计合入记录

日期：2026-12-07（Asia/Shanghai）。主包整合修订：`browser-port-integration-r1`。浏览器专章修订：`0.2`。本轮实施范围是 CyxAudit 建议的设计响应、文档同步与静态验证；Chromium 构建和浏览器运行均未执行。

## 合入结果与范围

基于 `01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567` 的 V0.30.3 主包及 LAC 0.3，新增 [05_浏览器移植](../archive/design/README.md#member-27a50ee88cd3)，包括完整方案 Markdown/Word、验证计划、候选配置、逐项审计响应与原始 0.1 方案/审计证据。主线为 Chromium SOURCE_PORT、同 ISA Linux/POSIX 用户态能力与 CyxiaOS 原生沙箱，候选首目标 AArch64。

| 对象 | 本轮变更 |
| --- | --- |
| 浏览器专章 | 五项关键契约、首版功能和 B0–B5 阶段、28 项 BR/28 个 BP-T/124 个独立子场景 |
| 候选配置 | 38 项绑定字段及责任、消费前冻结时点与校验规则；实际值全部 null/UNBOUND |
| SAD-00、F01/F02/F03/F04/F13/F15 | 追加本册浏览器职责、契约、需求/验证组关联 |
| 架构总览、ICD/TM/AVP/ACM | 同步范围、接口责任、威胁、阶段依赖和未决矩阵 |
| Word 与合订本 | 8 份已有 Word 增补，新增 1 份浏览器 Word；完整合订收录全部现文 |
| 来源与清单 | 保留合入前快照；逐文件前后摘要、所有者映射、主包/子包清单与 SHA256SUMS |
| 仓库导航与 CI | 新增浏览器入口；既有准备 CI 覆盖新校验器和生成器 |

统一 CPU 调度、控制面可选接入继续作为已确认基线。代码 `VERSION`、原生 19 个调用、wire/media/机器 TestRegistry、插件的既有 LAC 绑定、原 199+8 设计目录及 G1 准备包不因本次文档整合发生能力提升。

## 审计建议落实

| 原编号 | 具体设计落点 | 仍需取得的工程证据 |
| --- | --- | --- |
| BA-01 | §5.3.1 完整 VA 布局、包含关系/guard/对齐及预算；BR-22/BP-T22 | 固定 V8/HAL 组合与目标 VM/计账/失败验证 |
| BA-02 | §5.3.2 全 JIT 写入口、修改、发布与退休；BR-17/BP-T17 | 实际源码接点、所有启用路径、并发/迁核/ACK 与适用实体缓存证据 |
| BA-03 | §6.1 ABI→安装者→受保护入口→授权/失败矩阵；BR-18/BP-T18 | 实际 transport/编码/受理门及合法路径、撞号、伪造、安装失败负例 |
| BA-04 | §5.1.1 继承白名单和不可信执行前缩权提交；BR-19/BP-T19 | fork/COW 前置证据、真实对象视图和并发撤权 |
| BA-05 | §6.2 可信 frame/worker/origin/partition/导航及端点生命周期；BR-20/BP-T20 | 上游策略映射与伪造、重放、旧 factory/权限撤销负例 |
| BA-06 | §7.1/§8.1 及机器可读追踪；IME 四操作和四类资料分别计数 | 实际构建、输入/负载/判定器/阈值和各自原始结果 |
| BA-07 | §5.1 fork/COW 措辞改为取得匹配版本验证证据后适配 | 实际准入时消费对应前置证据 |

精确条目见 [audit_response.json](../archive/design/README.md#member-9c09d280211a)。设计响应登记为 `STATIC_CLOSURE_CANDIDATE`，独立复审/正式关闭 `PENDING`；五项待验证风险没有因增加文字而关闭。新接口 `Proposed`、实际配置 `UNBOUND`、新增运行 `NOT_RUN`。

## 来源、历史证据与无循环依赖

浏览器合入前完整快照为 [CyxiaOS-V0.30.3_设计文档包.zip](../archive/design/README.md#member-4bc0b3a8b7ce)，内有 177 个文件，ZIP 前缀为 `docs/design/v0.30.3/`，Git archive 提交注释绑定上述来源提交。SHA-256：`6382ad2e336c23b0555774d615669821d7312c0e9fe38f1e092b2f6db3ee09a2`。

旧 Linux 兼容合入校验完整运行在这一快照上，继续核验更早 155 文件基线、精确替换/所有者追加、历史证据和旧 Word 身份。当前设计由新浏览器校验器独立核对基线到现文的全量变化、当前全部 Word、合订正文、需求/配置和清单。没有删除旧断言或把旧报告绑定到新文件。`04_Linux应用兼容/`、旧合入记录、原审计与 G1 准备包保持原字节。

B0 只消费当前切片的设计/来源输入，登记实际配置和既有证据要求；B1–B4 在各自出口生产新运行证据。每个 case 的生产阶段与消费资格显式记录：同阶段结果用于出口，已在更早阶段生产的结果才可作为前置证据；资格清单不表示结果已经存在。端到端结果供相应正式门消费，首版能力启用另行核对适用正式门，不把尚未完成的自身结果设为准入前提。

## 复现静态检查

从仓库根目录运行，校验器仅需 Python 3.10+ 标准库：

```sh
python3 -B tools/verify_v0303_browser_integration.py --self-test --output /tmp/v0303-browser-check.json
python3 -B tools/verify_v0303_sync.py --self-test --output /tmp/v0303-sync-check.json
python3 -B tools/verify_linux_app_compatibility.py --self-test --output /tmp/v0303-lac-check.json
```

新工具的正负控制覆盖需求/case 漏项、未来证据前置、B0 运行循环、配置伪绑定、运行 PASS 伪造、原审计重绑/自批准、漏跟踪、所有者/合订正文与历史身份破坏。它们验证文档校验器能识别错误；不等于执行了浏览器的 124 个运行子场景。既有同步工具自动分派到当前浏览器整合检查，插件检查仍按其保留的 LAC 前驱绑定解释。

使用已配置的文档运行时重建增补、合订与 Word，再刷新当前检查报告及清单：

```sh
python3 -B tools/integrate_v0303_browser_design.py --content --word
python3 -B tools/verify_design_docx_content.py docs/design/v0.30.3 --output docs/design/v0.30.3/02_架构审核/交付证据/浏览器纳入_MD_Word保真.json
python3 -B tools/integrate_v0303_browser_design.py --finalize
```

生成器需要 `python-docx`，规范输入为固定基线 ZIP 与已审查的 05 专章。Word 重建保留原版式并追加本次内容；实际 DOCX 容器字节可能随生成运行时变化，须刷新摘要和重新检查变更页，不能复用失配的渲染结论。新渲染后完成逐页检查并更新报告，再执行 `--finalize`；正式运行证据不由本脚本产生。

## 本轮验证记录

当前内容保真记录见 [浏览器纳入_MD_Word保真.json](../archive/design/README.md#member-2a3533b78cee)，渲染范围与逐页结论见 [浏览器纳入_Word渲染核验.json](../archive/design/README.md#member-27653ae1092b)。二者绑定当前对象摘要；本文件中的检查范围不继承历史 327 页记录。

| 已执行检查 | 实际结果 |
| --- | --- |
| 当前 Markdown / Word 内容保真 | 全部 20 对的有序正文、表格结构和显式链接一致 |
| 本次 Word 渲染与逐页目视 | 9 份新增/改动文档，共 201 页实际检查；无阻断排版问题；继承的表内长字段折行及章末留白单列记录 |
| 浏览器整合校验器正负控制 | 36 项均符合预期，包含删除需求/case、未来证据前置、伪造配置/运行结果等拒绝路径 |
| 历史 Linux 整合与 Word 链接控制 | 13 项整合控制及 4 项 Word 链接控制均符合预期；旧断言完整执行于固定快照 |
| 综合同步控制 | 17 项均符合预期 |
| Linux 应用兼容控制 | 31 项控制和 3 个 CLI 拒绝场景均符合预期 |
| 精确追溯与保留范围 | 合入前 177 文件；22 个原文件变更和 14 个新增文件登记；125 个历史保护文件及 G1 全部 66 文件身份保持 |
| 当前主包与追踪契约 | 190 个内容文件、192 个总文件；25 个完整合订来源；28 项需求/28 组/124 个 case、38 个 UNBOUND 配置及阶段消费关系完整 |

完整静态报告为 [浏览器整合检查](v0303-browser-integration-browser-check.json)、[综合同步检查](v0303-browser-integration-sync-check.json)和 [Linux 兼容检查](v0303-browser-integration-lac-check.json)。报告放在主包之外，避免包含自身摘要的循环；其中的主包清单、追溯记录和输入身份均绑定本轮最终字节。三条检查命令均以 0 退出；这些控制验证的是文档检查器，不计作浏览器运行 case。

本轮尚未构建 Chromium、执行浏览器/沙箱攻击负例、运行原生 QEMU 或实机。正式状态保持：G0 `REVIEW_PENDING`、G1 `NOT_READY`，G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`。

## CI 集成修正

首次远端提交 `5a0b672792d1d9f62cb493a8409bb796f1c28b14` 的静态设计、LAC 和辅助模型步骤通过，但模型输出落在规范 G1 包内，使后续精确目录复核返回 `browser_inventory_incomplete`。准备工作流现将已核验的 G1 包完整复制到 `artifacts/v0303-preparation/package`，在该副本内运行原有 `run_all.py` 并消费新结果；规范包仍保持全部 66 个文件的精确身份和目录检查。副本、原始日志及结果一起保留为 CI artifact。

同次开发检查的空白检查将当前方案与两份历史 Markdown 的硬换行，以及原方案末尾空行，识别为格式错误。沿用仓库既有文档规则，在 `.gitattributes` 中仅为这三个精确路径声明对应空白语义；原审计对象字节、摘要检查和代码文件的空白检查均保留。修正只涉及 CI 输入/输出位置及文档空白属性，不改变浏览器方案、Word、验证用例或正式门状态。

根目录和设计目录的当前复现命令同步使用独立副本。本地按该流程执行六个有限模型，检查 23,376 个有限可达状态、335,019 条边并检出 16 个故意变异；随后 fresh-result 检查通过，规范 66 文件逐字节及目录均保持不变。独立临时 Git index 的代码尾空格负控仍返回 2，证明文档属性没有关闭代码空白检查。这些结果仍属于辅助模型与 CI 流程验证。
