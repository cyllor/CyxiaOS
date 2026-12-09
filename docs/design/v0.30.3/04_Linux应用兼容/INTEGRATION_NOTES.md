# Linux 应用兼容 0.3 主包纳入说明

日期：2026-12-06。主包整合修订：linux-app-integration-r1。当前设计为 Proposed，新增运行验证 NOT_RUN。

用户要求将方案合入 V0.30.3 设计文档。本修订把原独立方案纳入主设计，更新页首及 §0/§2/§20 的文档效力、原生配置范围、来源路径及当前修订号；技术路线、接口语义、阶段依赖和验证条件继承 0.2。verification_plan.json 仅将 proposal_revision 改为 0.3，其他结构和值与归档的 0.2 计划相同。

当前专章是主包内的兼容设计入口；SAD-00、F01–F15 及治理附件分别登记可选配置的所有者、原生边界、输入和验证责任。F02 原“无 fork/exec”与 F04 原“仅原生 ABI”明确限定于原生配置，独立 Linux personality 保持 Proposed；不将原生调用编号或既有 wire 重解释为 Linux ABI。

历史 0.1 提案及其 CyxAudit 报告保持原始字节。历史 0.2 提案、验证计划、manifest 和散列清单另行归档；0.2 定点静态复核只对其绑定对象建议关闭 LAC-AUD-001，不是 0.3 审核、正式关闭登记或运行验收。0.3 的具体编辑与主包 before/after 身份记录在 [Linux兼容合入记录](../03_来源与追溯/Linux兼容合入记录.json)。

LAC-AUD-001 仍为 STATIC_CLOSURE_CANDIDATE / PENDING；V01–V05 仍为待验证场景。新的 LA-ADR、G0/G1、正式 MODEL_CHECK 和运行状态不因纳入文档改变。原 199 项继承设计条目加 8 项 V303 候选保持原身份；LAC 的 10 项需求、19 个测试组单列，不合并不同统计口径。

本轮 [静态合入差异复核](../02_架构审核/Linux兼容合入复核.md) 已完成，范围限 0.2→0.3 来源与范围整合、跨分册责任和边界，以及 F02 exec 提交前后失败语义、专章 §2 原生配置口径的澄清；该记录单独绑定当前文件摘要，不沿用 0.2 的审核身份，不构成正式关闭或兼容运行验收。

完整内容见 [主设计索引](../README_设计文档索引.md) 与 [当前专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md)。原独立包位于 ../../v0.30.3-linux-app-compatibility，作为整合前快照保全。

## 生产准入路径设计推进（lac-admission-path-r1，2026-12-09）

本节记录 LAC 缺口3 倡议 L1 车道在 0.3 整合包络内的**设计内容推进**。L1 原始产出未建立新的主包整合修订；当前由 browser-lac-candidate-integration-r2 单独追溯新增正文，不改变 0.2→0.3 的历史来源身份。

推进内容：在专章新增 §6.3“生产准入路径（受保护装载器 → Linux AbiBinding → posix 原生对象后端）”与 §7.5“静态 musl 装载基线、RuntimeBundle 冻结候选与 LA-R 前置序列”，把 §6.1 不变量落实为可实施的生产准入契约，解除“AbiBinding Linux 分支恒为 ENOSYS、无生产包加载入口”的设计缺口；新增 [RuntimeBundle 冻结候选](runtime_bundle_candidate.json)（musl 1.2.6 静态 arm64 闭包，CANDIDATE/NOT_RUN）。路径锚定既有代码基础（`linux_abi.rs::decode`、`executable.rs::parse_for_profile`、`syscall_binding.rs::AbiBinding`、`contracts/image.rs::ImageAbi`），不新增 syscall 号/wire/reserved 语义，默认构建闭包不变，新路径 opt-in feature-gated。

治理边界：技术选择仍 Proposed，新增运行 NOT_RUN；AbiBinding Linux 分支在取得验证装载器前保持 ENOSYS（AArch64 `-38`），不回退 native v3/历史 NativeOs；personality 不可被寄存器/ELF 标签/角色串/CPU 编号改装；不宣称任何 LA-R/G 门通过或 Linux 后端已运行。候选未下载目标包、未验证签名、未计算字节哈希，相应字段标 UNBOUND/NOT_RUN，不虚构摘要。LAC-AUD-001 仍 STATIC_CLOSURE_CANDIDATE/PENDING；LA-ADR-001–008 身份与计数不变（本次不新增 ADR 编号）。

修订号处理（重要）：机器校验的 `proposal_revision` 保持 **0.3**。`tools/verify_linux_app_compatibility.py` 将 `CURRENT_REVISION` 钉为 0.3，且 `validate_integrated_plan` 要求 `verification_plan.json` 与归档 0.2 计划逐值一致（仅 `proposal_revision=0.3`）；`tools/integrate_v0303_linux_design.py` 的 machinery 亦产出 0.3。因此本次**不改** `verification_plan.json` 语义，也不把机器修订号 bump 到 0.4——数值 bump 需另立修订并同步比较基准；本次用独立主包 r2 修订绑定当前候选（见下）。设计推进以 `design_advancement=lac-admission-path-r1` 标识，登记于 manifest 新增字段、专章页首、本说明与候选记录。

## 当前主包追溯处理（browser-lac-candidate-integration-r2，2026-12-10）

本轮集成保留 `proposal_revision=0.3`、LA-T 验证计划及 0.1/0.2 历史字节，用独立主包修订 `browser-lac-candidate-integration-r2` 绑定本次候选正文、子清单与完整合订。当前 before/after 身份见[候选合入记录](../03_来源与追溯/浏览器与LAC候选合入记录.json)，复核边界见[前像归档说明](../03_来源与追溯/候选合入前/README.md)。

`Linux兼容合入记录.json`、`浏览器移植合入记录.json`、既有 MD/Word 保真、Word 渲染及审计证据均恢复或保留原字节，只对应原 r1 对象；不把它们的摘要更新成当前对象。主清单的 `integration`、`browser_integration` 同样保留旧绑定，新增 `candidate_integration` 负责当前 LAC/浏览器正文、RuntimeBundle 候选和合订的摘要。

校验器先以最小前像归档及原清单摘要重建完整 browser-r1，重新运行未修改的 r1 检查；再核验当前清单、25 节完整合订及 20 份 Word 的正文、表格与显式链接。当前 Word 页级渲染未新增验收结论；本次内容检查结果由对应提交的 CI 另行输出，不沿用旧对象的结论。

本修订只完成候选来源与正文同步。默认 Linux 分支 ENOSYS、opt-in feature 边界、未冻结 RuntimeBundle、LA-R/LA-T 及正式 G 门的状态保持原声明。
