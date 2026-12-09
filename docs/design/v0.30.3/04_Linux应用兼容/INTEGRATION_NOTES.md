# Linux 应用兼容 0.3 主包纳入说明

日期：2026-12-06。主包整合修订：linux-app-integration-r1。当前设计为 Proposed，新增运行验证 NOT_RUN。

用户要求将方案合入 V0.30.3 设计文档。本修订把原独立方案纳入主设计，更新页首及 §0/§2/§20 的文档效力、原生配置范围、来源路径及当前修订号；技术路线、接口语义、阶段依赖和验证条件继承 0.2。verification_plan.json 仅将 proposal_revision 改为 0.3，其他结构和值与归档的 0.2 计划相同。

当前专章是主包内的兼容设计入口；SAD-00、F01–F15 及治理附件分别登记可选配置的所有者、原生边界、输入和验证责任。F02 原“无 fork/exec”与 F04 原“仅原生 ABI”明确限定于原生配置，独立 Linux personality 保持 Proposed；不将原生调用编号或既有 wire 重解释为 Linux ABI。

历史 0.1 提案及其 CyxAudit 报告保持原始字节。历史 0.2 提案、验证计划、manifest 和散列清单另行归档；0.2 定点静态复核只对其绑定对象建议关闭 LAC-AUD-001，不是 0.3 审核、正式关闭登记或运行验收。0.3 的具体编辑与主包 before/after 身份记录在 [Linux兼容合入记录](../03_来源与追溯/Linux兼容合入记录.json)。

LAC-AUD-001 仍为 STATIC_CLOSURE_CANDIDATE / PENDING；V01–V05 仍为待验证场景。新的 LA-ADR、G0/G1、正式 MODEL_CHECK 和运行状态不因纳入文档改变。原 199 项继承设计条目加 8 项 V303 候选保持原身份；LAC 的 10 项需求、19 个测试组单列，不合并不同统计口径。

本轮 [静态合入差异复核](../02_架构审核/Linux兼容合入复核.md) 已完成，范围限 0.2→0.3 来源与范围整合、跨分册责任和边界，以及 F02 exec 提交前后失败语义、专章 §2 原生配置口径的澄清；该记录单独绑定当前文件摘要，不沿用 0.2 的审核身份，不构成正式关闭或兼容运行验收。

完整内容见 [主设计索引](../README_设计文档索引.md) 与 [当前专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md)。原独立包位于 ../../v0.30.3-linux-app-compatibility，作为整合前快照保全。

## 生产准入路径设计推进（lac-admission-path-r1，2026-12-09）

本节记录 LAC 缺口3 倡议 L1 车道在 0.3 整合包络内的一次**设计内容推进**，不是新的主包整合修订，也不改变 0.2→0.3 的来源整合身份。

推进内容：在专章新增 §6.3“生产准入路径（受保护装载器 → Linux AbiBinding → posix 原生对象后端）”与 §7.5“静态 musl 装载基线、RuntimeBundle 冻结候选与 LA-R 前置序列”，把 §6.1 不变量落实为可实施的生产准入契约，解除“AbiBinding Linux 分支恒为 ENOSYS、无生产包加载入口”的设计缺口；新增 [RuntimeBundle 冻结候选](runtime_bundle_candidate.json)（musl 1.2.6 静态 arm64 闭包，CANDIDATE/NOT_RUN）。路径锚定既有代码基础（`linux_abi.rs::decode`、`executable.rs::parse_for_profile`、`syscall_binding.rs::AbiBinding`、`contracts/image.rs::ImageAbi`），不新增 syscall 号/wire/reserved 语义，默认构建闭包不变，新路径 opt-in feature-gated。

治理边界：技术选择仍 Proposed，新增运行 NOT_RUN；AbiBinding Linux 分支在取得验证装载器前保持 ENOSYS（AArch64 `-38`），不回退 native v3/历史 NativeOs；personality 不可被寄存器/ELF 标签/角色串/CPU 编号改装；不宣称任何 LA-R/G 门通过或 Linux 后端已运行。候选未下载目标包、未验证签名、未计算字节哈希，相应字段标 UNBOUND/NOT_RUN，不虚构摘要。LAC-AUD-001 仍 STATIC_CLOSURE_CANDIDATE/PENDING；LA-ADR-001–008 身份与计数不变（本次不新增 ADR 编号）。

修订号处理（重要）：机器校验的 `proposal_revision` 保持 **0.3**。`tools/verify_linux_app_compatibility.py` 将 `CURRENT_REVISION` 钉为 0.3，且 `validate_integrated_plan` 要求 `verification_plan.json` 与归档 0.2 计划逐值一致（仅 `proposal_revision=0.3`）；`tools/integrate_v0303_linux_design.py` 的 machinery 亦产出 0.3。因此本次**不改** `verification_plan.json` 语义，也不把机器修订号 bump 到 0.4——数值 bump 需同步更新上述共享校验器常量与主包绑定，属集成串行点（见下）。设计推进以 `design_advancement=lac-admission-path-r1` 标识，登记于 manifest 新增字段、专章页首、本说明与候选记录。

L1 产出后需由集成者统一处理的串行点（L1 不碰这些文件）：

- 主包绑定重绑：`docs/design/v0.30.3/包清单.json`、`03_来源与追溯/Linux兼容合入记录.json`、`02_架构审核/交付证据/Linux兼容纳入_MD_Word保真.json`、`Linux兼容纳入_Word渲染核验.json` 中绑定的旧 LAC proposal/manifest/docx 摘要需更新为新值；`03_来源与追溯/浏览器移植合入记录.json`、`05_浏览器移植/history/cyxaudit-evidence-r0.1.json`、`02_架构审核/交付证据/浏览器纳入_MD_Word保真.json` 中引用旧 LAC proposal 摘要处由集成者判定属历史证据（保留旧值作历史对象）还是当前绑定（更新）。
- 若决定数值 bump `proposal_revision` 0.3→0.4：同步更新 `tools/verify_linux_app_compatibility.py` 的 `CURRENT_REVISION` 与 `validate_integrated_plan` 比较基准、`tools/integrate_v0303_linux_design.py` machinery 修订号，并重绑主包；否则保持 0.3。
- 机制车道（L2–L10）所需的 `crates/posix/src/lib.rs`、`kernel/Cargo.toml`、`crates/kernel-core/src/security/mod.rs`、`.github/workflows/*` 串行点由各车道报告声明，集成者统一加。

本次推进只改 `04_Linux应用兼容/` 子树（Proposal.md/docx、manifest.json、SHA256SUMS.txt、README.md、REVISION_NOTES.md、本说明、新增 runtime_bundle_candidate.json）；`verification_plan.json` 与历史归档字节不变。
