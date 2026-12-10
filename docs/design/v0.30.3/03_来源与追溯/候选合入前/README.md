# browser-r1 前像与候选 r2 来源说明

当前修订：`browser-lac-candidate-integration-r2`。日期：2026-12-10。状态：DRAFT / Proposed；新增运行 NOT_RUN。

本目录为当前候选集成保存最小历史前像。它不是新的运行证据，也不会重标既有审核或渲染结论。

## 固定输入

| 输入 | 精确身份 |
| --- | --- |
| 完整 browser-r1 输入提交 | `e4b3e6fe4312ca62be312966eca81dadcffadf99` |
| r1 原主清单 SHA256 | `85f475c1ed95706119d6729567303cb7c750b97a8e246ed72d86ceb474eaf457` |
| 候选正文输入提交 | `cadbc662ec3982f4d369f2379088a3c6668abc23` |
| [前像归档](browser-r1-preimages.zip) SHA256 | `751fc677c92f354a6d478f6a4d5b639373e5eb6ac094ac02bda3acce70c57b70` |

归档只含 15 份被当前修订替换的设计文件前像（包含原清单、校验表）及 2 份原文导航目标。它没有重复复制完整的 192 文件 r1 包。ZIP 注释固定为 r1 输入提交；成员按仓库相对路径保存，时间固定 2026-12-10 00:00:00、普通文件模式 100644、DEFLATE 等级 9。

校验器从归档取得这些前像，对其余 177 份复用文件逐一检查原清单的长度与 SHA256，在临时目录重建全部 192 个 r1 文件。原 G1 准备包和独立 LAC 包继续按既有固定摘要核验。随后运行原 `verify_v0303_browser_integration.py` 及其原 LAC 校验/负例，原判据保持不变。

## 当前集成及证据边界

[候选合入记录](../浏览器与LAC候选合入记录.json)逐文件登记当前 before/after 摘要；[当前主清单](../../包清单.json)绑定记录、归档、当前正文及派生清单。主清单原 `integration` 与 `browser_integration` 字段保留 r1 身份，新增 `candidate_integration` 才是当前候选绑定。

旧 Linux/browser 合入记录、历史提案、审计记录、MD/Word 保真及 Word 渲染报告保持原字节。当前 r2 独立核验 25 节完整合订和 20 份 Word 正文、表格、显式链接；未新增页面渲染或原生执行结论。

本轮正文仅覆盖 LAC 准入路径候选、未冻结 RuntimeBundle 与浏览器路径 A 的 256 GiB 地址空间设计。原 SAD/F01–F15、治理附件、199+8 目录、LAC 10/19 目录、浏览器 28/28 组及 124 用例、38 个未绑定配置字段和验证计划身份保留。默认 Linux ENOSYS、feature 边界、正常 JIT 要求、预算及安全门不由文档校验改变。

G0 保持 REVIEW_PENDING，G1 保持 NOT_READY，G2/G3/G4-QEMU/G5-ARCH 保持 NOT_RUN。RuntimeBundle 保持 CANDIDATE / NOT_FROZEN，生产准入 BLOCKED；本检查不能提升这些状态。
